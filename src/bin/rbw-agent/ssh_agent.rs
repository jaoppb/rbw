use signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const MAX_MESSAGE_SIZE: usize = 256 * 1024;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

trait SshKeyProvider: Send + Sync {
    async fn public_keys(&self) -> anyhow::Result<Vec<String>>;
    async fn private_key(
        &self,
        pubkey: &ssh_key::PublicKey,
    ) -> anyhow::Result<ssh_key::PrivateKey>;
}

#[derive(Clone)]
struct AgentKeyProvider {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshKeyProvider for AgentKeyProvider {
    async fn public_keys(&self) -> anyhow::Result<Vec<String>> {
        crate::actions::get_ssh_public_keys(self.state.clone()).await
    }

    async fn private_key(
        &self,
        pubkey: &ssh_key::PublicKey,
    ) -> anyhow::Result<ssh_key::PrivateKey> {
        crate::actions::find_ssh_private_key(self.state.clone(), pubkey).await
    }
}

#[derive(Clone)]
pub struct SshAgent {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshAgent {
    pub fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self { state }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let socket = rbw::dirs::ssh_agent_socket_file();

        let _ = std::fs::remove_file(&socket); // Ignore error if it doesn't exist

        let listener = tokio::net::UnixListener::bind(socket)?;
        let provider = AgentKeyProvider { state: self.state };
        loop {
            let (stream, _) = listener.accept().await?;
            let provider = provider.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, &provider).await {
                    log::warn!("SSH agent connection error: {e}");
                }
            });
        }
    }
}

async fn handle_connection(
    mut stream: tokio::net::UnixStream,
    provider: &impl SshKeyProvider,
) -> anyhow::Result<()> {
    loop {
        let Some(payload) = read_frame(&mut stream).await? else {
            return Ok(());
        };
        let response = handle_message(&payload, provider).await;
        write_frame(&mut stream, &response).await?;
    }
}

async fn handle_message(
    payload: &[u8],
    provider: &impl SshKeyProvider,
) -> Vec<u8> {
    let Some((&opcode, rest)) = payload.split_first() else {
        return vec![SSH_AGENT_FAILURE];
    };

    match opcode {
        SSH_AGENTC_REQUEST_IDENTITIES => request_identities(provider).await,
        SSH_AGENTC_SIGN_REQUEST => sign_request(rest, provider).await,
        other => {
            log::debug!("SSH agent unsupported opcode: {other}");
            vec![SSH_AGENT_FAILURE]
        }
    }
}

fn is_supported_signing_algorithm(alg: &ssh_key::Algorithm) -> bool {
    matches!(
        alg,
        ssh_key::Algorithm::Ed25519
            | ssh_key::Algorithm::Rsa { .. }
            | ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256
                    | ssh_key::EcdsaCurve::NistP384
                    | ssh_key::EcdsaCurve::NistP521
            }
            | ssh_key::Algorithm::MlDsa44Ed25519
    )
}

async fn request_identities(provider: &impl SshKeyProvider) -> Vec<u8> {
    let pubkeys = match provider.public_keys().await {
        Ok(keys) => keys,
        Err(e) => {
            log::warn!("SSH agent REQUEST_IDENTITIES failed: {e}");
            return vec![SSH_AGENT_FAILURE];
        }
    };

    let mut encoded_keys = Vec::new();
    for p in pubkeys {
        let pk = match p.parse::<ssh_key::PublicKey>() {
            Ok(pk) => pk,
            Err(e) => {
                log::warn!("skipping unparseable SSH public key: {e}");
                continue;
            }
        };
        let alg = pk.algorithm();
        if !is_supported_signing_algorithm(&alg) {
            log::warn!(
                "skipping unsupported SSH public key algorithm: {alg}"
            );
            continue;
        }
        match pk.to_bytes() {
            Ok(bytes) => encoded_keys.push(bytes),
            Err(e) => {
                log::warn!("skipping unsupported SSH public key: {e}");
            }
        }
    }

    let Ok(count) = u32::try_from(encoded_keys.len()) else {
        return vec![SSH_AGENT_FAILURE];
    };

    let mut out = Vec::new();
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&count.to_be_bytes());
    for blob in encoded_keys {
        if write_ssh_string(&mut out, &blob).is_err()
            || write_ssh_string(&mut out, &[]).is_err()
        {
            return vec![SSH_AGENT_FAILURE];
        }
    }
    out
}

async fn sign_request(
    payload: &[u8],
    provider: &impl SshKeyProvider,
) -> Vec<u8> {
    let mut cursor = payload;
    let Ok(key_blob) = read_ssh_string(&mut cursor) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(data) = read_ssh_string(&mut cursor) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(flags) = read_u32(&mut cursor) else {
        return vec![SSH_AGENT_FAILURE];
    };
    if !cursor.is_empty() {
        return vec![SSH_AGENT_FAILURE];
    }

    let pubkey = match ssh_key::PublicKey::from_bytes(key_blob) {
        Ok(pk) => pk,
        Err(e) => {
            log::warn!("SSH agent invalid public key in SIGN_REQUEST: {e}");
            return vec![SSH_AGENT_FAILURE];
        }
    };

    let private_key = match provider.private_key(&pubkey).await {
        Ok(pk) => pk,
        Err(e) => {
            log::warn!("SSH agent failed to find signing key: {e}");
            return vec![SSH_AGENT_FAILURE];
        }
    };

    let sig = match sign_with_key(&private_key, data, flags) {
        Ok(sig) => sig,
        Err(e) => {
            log::warn!("SSH agent signing failed: {e}");
            return vec![SSH_AGENT_FAILURE];
        }
    };

    let mut sig_wire = Vec::new();
    if write_ssh_string(&mut sig_wire, sig.algorithm().as_str().as_bytes())
        .is_err()
        || write_ssh_string(&mut sig_wire, sig.as_bytes()).is_err()
    {
        return vec![SSH_AGENT_FAILURE];
    }

    let mut out = Vec::new();
    out.push(SSH_AGENT_SIGN_RESPONSE);
    if write_ssh_string(&mut out, &sig_wire).is_err() {
        return vec![SSH_AGENT_FAILURE];
    }
    out
}

fn sign_with_key(
    private_key: &ssh_key::PrivateKey,
    data: &[u8],
    flags: u32,
) -> anyhow::Result<ssh_key::Signature> {
    match private_key.key_data() {
        ssh_key::private::KeypairData::Ed25519(key) => {
            key.try_sign(data).map_err(anyhow::Error::new)
        }

        ssh_key::private::KeypairData::Ecdsa(key) => {
            key.try_sign(data).map_err(anyhow::Error::new)
        }

        ssh_key::private::KeypairData::MlDsa44Ed25519(key) => {
            key.try_sign(data).map_err(anyhow::Error::new)
        }

        ssh_key::private::KeypairData::Rsa(key) => {
            let rsa_key =
                rsa::PrivateKey::try_from(key).map_err(anyhow::Error::new)?;

            let mut rng = rand::rng();

            let (algorithm, sig_bytes) = if flags & SSH_AGENT_RSA_SHA2_512
                != 0
            {
                let signing_key =
                    rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa_key);
                let signature = signing_key
                    .try_sign_with_rng(&mut rng, data)
                    .map_err(anyhow::Error::new)?;
                ("rsa-sha2-512", signature.to_vec())
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                let signing_key =
                    rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_key);
                let signature = signing_key
                    .try_sign_with_rng(&mut rng, data)
                    .map_err(anyhow::Error::new)?;
                ("rsa-sha2-256", signature.to_vec())
            } else {
                let signing_key =
                    rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new_unprefixed(
                        rsa_key,
                    );
                let signature = signing_key
                    .try_sign_with_rng(&mut rng, data)
                    .map_err(anyhow::Error::new)?;
                ("ssh-rsa", signature.to_vec())
            };

            ssh_key::Signature::new(
                ssh_key::Algorithm::new(algorithm)
                    .map_err(anyhow::Error::new)?,
                sig_bytes,
            )
            .map_err(anyhow::Error::new)
        }

        other => {
            let alg = other
                .algorithm()
                .map_or_else(|_| "unknown".to_string(), |a| a.to_string());
            Err(anyhow::anyhow!("Unsupported SSH key algorithm: {alg}"))
        }
    }
}

async fn read_frame(
    stream: &mut tokio::net::UnixStream,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut len_buf = [0_u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    }

    let len = usize::try_from(u32::from_be_bytes(len_buf))?;
    if len == 0 || len > MAX_MESSAGE_SIZE {
        return Err(anyhow::anyhow!(
            "SSH agent frame size out of bounds: {len}"
        ));
    }

    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

async fn write_frame(
    stream: &mut tokio::net::UnixStream,
    payload: &[u8],
) -> anyhow::Result<()> {
    let len = u32::try_from(payload.len())?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

fn read_u32(cursor: &mut &[u8]) -> Result<u32, ()> {
    if cursor.len() < 4 {
        return Err(());
    }
    let (head, tail) = cursor.split_at(4);
    *cursor = tail;
    Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
}

fn read_ssh_string<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], ()> {
    let len = usize::try_from(read_u32(cursor)?).map_err(|_| ())?;
    if cursor.len() < len {
        return Err(());
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn write_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ()> {
    let len = u32::try_from(bytes.len()).map_err(|_| ())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockProvider {
        pubkeys: Vec<String>,
        privkeys: Vec<ssh_key::PrivateKey>,
    }

    impl SshKeyProvider for MockProvider {
        fn public_keys(
            &self,
        ) -> impl std::future::Future<Output = anyhow::Result<Vec<String>>>
        {
            std::future::ready(Ok(self.pubkeys.clone()))
        }

        fn private_key(
            &self,
            pubkey: &ssh_key::PublicKey,
        ) -> impl std::future::Future<Output = anyhow::Result<ssh_key::PrivateKey>>
        {
            let res = (|| {
                let target = pubkey.to_bytes()?;
                for sk in &self.privkeys {
                    if sk.public_key().to_bytes()? == target {
                        return Ok(sk.clone());
                    }
                }
                Err(anyhow::anyhow!("No matching private key found"))
            })();
            std::future::ready(res)
        }
    }

    fn ed25519_keypair() -> ssh_key::PrivateKey {
        let mut rng = rand::rng();
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .unwrap()
    }

    fn rsa_keypair() -> ssh_key::PrivateKey {
        let mut rng = rand::rng();
        ssh_key::PrivateKey::random(
            &mut rng,
            ssh_key::Algorithm::Rsa { hash: None },
        )
        .unwrap()
    }

    fn build_sign_request(pubkey: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut req, pubkey).unwrap();
        write_ssh_string(&mut req, data).unwrap();
        req.extend_from_slice(&flags.to_be_bytes());
        req
    }

    #[tokio::test]
    async fn test_wire_identities_skips_corrupt_and_keeps_open_on_unsupported(
    ) {
        let ed = ed25519_keypair();
        let ed_pub_str = ed.public_key().to_openssh().unwrap();
        let ed_pub_bytes = ed.public_key().to_bytes().unwrap();

        let provider = MockProvider {
            pubkeys: vec![
                "not-a-valid-ssh-key".to_string(),
                ed_pub_str,
                "ssh-unknown AAAA".to_string(),
            ],
            privkeys: vec![ed],
        };

        let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            handle_connection(server, &provider).await
        });

        // 1. Mutation and extension opcodes return SSH_AGENT_FAILURE and keep socket open
        for opcode in [17_u8, 18, 22, 23, 27] {
            write_frame(&mut client, &[opcode, 1, 2, 3]).await.unwrap();
            let resp = read_frame(&mut client).await.unwrap().unwrap();
            assert_eq!(resp, vec![SSH_AGENT_FAILURE]);
        }

        // 2. REQUEST_IDENTITIES still works on the same connection, returning only valid key
        write_frame(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .unwrap();
        let resp = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut cursor = &resp[1..];
        let count = read_u32(&mut cursor).unwrap();
        assert_eq!(count, 1);
        let blob = read_ssh_string(&mut cursor).unwrap();
        let comment = read_ssh_string(&mut cursor).unwrap();
        assert_eq!(blob, ed_pub_bytes.as_slice());
        assert_eq!(comment, b"");
        assert_eq!(cursor, b"");

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_wire_sign_ed25519_and_rsa_flags() {
        let ed = ed25519_keypair();
        let rsa = rsa_keypair();
        let ed_pub_bytes = ed.public_key().to_bytes().unwrap();
        let rsa_pub_bytes = rsa.public_key().to_bytes().unwrap();

        let provider = MockProvider {
            pubkeys: vec![
                ed.public_key().to_openssh().unwrap(),
                rsa.public_key().to_openssh().unwrap(),
            ],
            privkeys: vec![ed.clone(), rsa],
        };

        let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            handle_connection(server, &provider).await
        });

        let msg = b"ssh-agent-signing-challenge";

        // Ed25519 sign + verify
        write_frame(&mut client, &build_sign_request(&ed_pub_bytes, msg, 0))
            .await
            .unwrap();
        let resp = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
        let mut cursor = &resp[1..];
        let mut sig_wire = read_ssh_string(&mut cursor).unwrap();
        let alg = read_ssh_string(&mut sig_wire).unwrap();
        let sig_bytes = read_ssh_string(&mut sig_wire).unwrap();
        assert_eq!(alg, b"ssh-ed25519");
        let sig = ssh_key::Signature::new(
            ssh_key::Algorithm::Ed25519,
            sig_bytes.to_vec(),
        )
        .unwrap();
        signature::Verifier::verify(ed.public_key(), msg, &sig).unwrap();

        // RSA SHA-2 512, SHA-2 256, and legacy ssh-rsa
        for (flags, expected_alg) in [
            (SSH_AGENT_RSA_SHA2_512, b"rsa-sha2-512".as_slice()),
            (SSH_AGENT_RSA_SHA2_256, b"rsa-sha2-256".as_slice()),
            (0, b"ssh-rsa".as_slice()),
        ] {
            write_frame(
                &mut client,
                &build_sign_request(&rsa_pub_bytes, msg, flags),
            )
            .await
            .unwrap();
            let resp = read_frame(&mut client).await.unwrap().unwrap();
            assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
            let mut cursor = &resp[1..];
            let mut sig_wire = read_ssh_string(&mut cursor).unwrap();
            let alg = read_ssh_string(&mut sig_wire).unwrap();
            let sig_bytes = read_ssh_string(&mut sig_wire).unwrap();
            assert_eq!(alg, expected_alg);
            assert_ne!(sig_bytes, b"");
        }

        // Unknown key returns SSH_AGENT_FAILURE and keeps socket open
        let other = ed25519_keypair().public_key().to_bytes().unwrap();
        write_frame(&mut client, &build_sign_request(&other, msg, 0))
            .await
            .unwrap();
        let resp = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(resp, vec![SSH_AGENT_FAILURE]);

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_wire_oversized_frame_is_rejected() {
        let provider = MockProvider {
            pubkeys: vec![],
            privkeys: vec![],
        };
        let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            handle_connection(server, &provider).await
        });

        let oversized = u32::try_from(MAX_MESSAGE_SIZE + 1).unwrap();
        client.write_all(&oversized.to_be_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let res = server_task.await.unwrap();
        assert!(res.is_err());
    }

    fn keypair(alg: ssh_key::Algorithm) -> ssh_key::PrivateKey {
        let mut rng = rand::rng();
        ssh_key::PrivateKey::random(&mut rng, alg).unwrap()
    }

    fn dummy_dsa_pubkey() -> ssh_key::PublicKey {
        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"ssh-dss").unwrap();
        for _ in 0..4 {
            write_ssh_string(&mut blob, &[1]).unwrap();
        }
        ssh_key::PublicKey::from_bytes(&blob).unwrap()
    }

    fn dummy_sk_ed25519_pubkey() -> ssh_key::PublicKey {
        let ed = ed25519_keypair();
        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"sk-ssh-ed25519@openssh.com").unwrap();
        write_ssh_string(
            &mut blob,
            ed.public_key().key_data().ed25519().unwrap().as_ref(),
        )
        .unwrap();
        write_ssh_string(&mut blob, b"ssh:").unwrap();
        ssh_key::PublicKey::from_bytes(&blob).unwrap()
    }

    async fn read_identities_over_wire(
        client: &mut tokio::net::UnixStream,
    ) -> Vec<Vec<u8>> {
        write_frame(client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .unwrap();
        let resp = read_frame(client).await.unwrap().unwrap();
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut cursor = &resp[1..];
        let count = read_u32(&mut cursor).unwrap();
        let mut blobs = Vec::with_capacity(usize::try_from(count).unwrap());
        for _ in 0..count {
            let blob = read_ssh_string(&mut cursor).unwrap().to_vec();
            let comment = read_ssh_string(&mut cursor).unwrap();
            assert_eq!(comment, b"");
            blobs.push(blob);
        }
        assert_eq!(cursor, b"");
        blobs
    }

    async fn sign_over_wire(
        client: &mut tokio::net::UnixStream,
        pubkey: &[u8],
        data: &[u8],
        flags: u32,
    ) -> (String, Vec<u8>) {
        write_frame(client, &build_sign_request(pubkey, data, flags))
            .await
            .unwrap();
        let resp = read_frame(client).await.unwrap().unwrap();
        assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
        let mut cursor = &resp[1..];
        let mut sig_wire = read_ssh_string(&mut cursor).unwrap();
        assert_eq!(cursor, b"");
        let alg =
            std::str::from_utf8(read_ssh_string(&mut sig_wire).unwrap())
                .unwrap()
                .to_string();
        let sig_bytes = read_ssh_string(&mut sig_wire).unwrap().to_vec();
        assert_eq!(sig_wire, b"");
        (alg, sig_bytes)
    }

    #[tokio::test]
    async fn test_wire_identities_skips_dsa_and_sk_keys() {
        let ed = ed25519_keypair();
        let p256 = keypair(ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        });
        let mldsa = keypair(ssh_key::Algorithm::MlDsa44Ed25519);
        let dsa_pub = dummy_dsa_pubkey();
        let sk_pub = dummy_sk_ed25519_pubkey();

        let provider = MockProvider {
            pubkeys: vec![
                dsa_pub.to_openssh().unwrap(),
                sk_pub.to_openssh().unwrap(),
                ed.public_key().to_openssh().unwrap(),
                p256.public_key().to_openssh().unwrap(),
                mldsa.public_key().to_openssh().unwrap(),
            ],
            privkeys: vec![],
        };

        let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            handle_connection(server, &provider).await
        });

        let blobs = read_identities_over_wire(&mut client).await;
        assert_eq!(
            blobs,
            vec![
                ed.public_key().to_bytes().unwrap(),
                p256.public_key().to_bytes().unwrap(),
                mldsa.public_key().to_bytes().unwrap(),
            ]
        );

        // Signing with ssh-dss or sk-* returns SSH_AGENT_FAILURE and keeps socket open
        for unsupported in
            [dsa_pub.to_bytes().unwrap(), sk_pub.to_bytes().unwrap()]
        {
            write_frame(
                &mut client,
                &build_sign_request(&unsupported, b"msg", 0),
            )
            .await
            .unwrap();
            let resp = read_frame(&mut client).await.unwrap().unwrap();
            assert_eq!(resp, vec![SSH_AGENT_FAILURE]);
        }

        // Socket remains open and functional after unsupported sign requests
        let blobs_after = read_identities_over_wire(&mut client).await;
        assert_eq!(blobs_after.len(), 3);

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_wire_sign_ecdsa_all_curves() {
        let p256 = keypair(ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        });
        let p384 = keypair(ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP384,
        });
        let p521 = keypair(ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP521,
        });

        let keys = [
            (
                p256.clone(),
                ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP256,
                },
                "ecdsa-sha2-nistp256",
            ),
            (
                p384.clone(),
                ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP384,
                },
                "ecdsa-sha2-nistp384",
            ),
            (
                p521.clone(),
                ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP521,
                },
                "ecdsa-sha2-nistp521",
            ),
        ];

        let provider = MockProvider {
            pubkeys: keys
                .iter()
                .map(|(k, _, _)| k.public_key().to_openssh().unwrap())
                .collect(),
            privkeys: keys.iter().map(|(k, _, _)| k.clone()).collect(),
        };

        let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            handle_connection(server, &provider).await
        });

        let msg = b"ecdsa-agent-signing-challenge";
        for (key, expected_alg, expected_alg_str) in &keys {
            let pub_bytes = key.public_key().to_bytes().unwrap();
            // Pass non-zero RSA flags to verify non-RSA keys ignore them
            let (alg, sig_bytes) = sign_over_wire(
                &mut client,
                &pub_bytes,
                msg,
                SSH_AGENT_RSA_SHA2_512,
            )
            .await;
            assert_eq!(alg, *expected_alg_str);
            let sig =
                ssh_key::Signature::new(expected_alg.clone(), sig_bytes)
                    .unwrap();
            signature::Verifier::verify(key.public_key(), msg, &sig).unwrap();
        }

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_wire_sign_mldsa44_ed25519() {
        let mldsa = keypair(ssh_key::Algorithm::MlDsa44Ed25519);
        let pub_bytes = mldsa.public_key().to_bytes().unwrap();

        let provider = MockProvider {
            pubkeys: vec![mldsa.public_key().to_openssh().unwrap()],
            privkeys: vec![mldsa.clone()],
        };

        let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            handle_connection(server, &provider).await
        });

        let msg = b"mldsa44-ed25519-agent-signing-challenge";
        let (alg, sig_bytes) = sign_over_wire(
            &mut client,
            &pub_bytes,
            msg,
            SSH_AGENT_RSA_SHA2_256,
        )
        .await;
        assert_eq!(alg, "ssh-mldsa44-ed25519");
        let sig = ssh_key::Signature::new(
            ssh_key::Algorithm::MlDsa44Ed25519,
            sig_bytes,
        )
        .unwrap();
        signature::Verifier::verify(mldsa.public_key(), msg, &sig).unwrap();

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_openssh_mldsa44_ed25519_interop() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_mldsa");
        // Needs OpenSSH >= 10.6p2 (provided by the Nix devShell); older
        // releases use a draft algorithm name the agent does not serve.
        let keygen_out = std::process::Command::new("ssh-keygen")
            .args(["-t", "mldsa44-ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .output()
            .expect("ssh-keygen (OpenSSH >= 10.6p2) must be on PATH");
        assert!(
            keygen_out.status.success(),
            "ssh-keygen -t mldsa44-ed25519 failed (OpenSSH >= 10.6p2 \
             required): {}",
            String::from_utf8_lossy(&keygen_out.stderr)
        );

        let priv_openssh = std::fs::read_to_string(&key_path).unwrap();
        let pub_openssh =
            std::fs::read_to_string(dir.path().join("id_mldsa.pub")).unwrap();
        let privkey =
            ssh_key::PrivateKey::from_openssh(&priv_openssh).unwrap();

        let sock_path = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let provider = MockProvider {
            pubkeys: vec![pub_openssh.clone()],
            privkeys: vec![privkey],
        };

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let p = MockProvider {
                    pubkeys: provider.pubkeys.clone(),
                    privkeys: provider.privkeys.clone(),
                };
                tokio::spawn(async move {
                    let _ = handle_connection(stream, &p).await;
                });
            }
        });

        let add_l = tokio::process::Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", &sock_path)
            .output()
            .await
            .unwrap();
        assert!(
            add_l.status.success(),
            "ssh-add -L failed: {}",
            String::from_utf8_lossy(&add_l.stderr)
        );
        let listed = String::from_utf8_lossy(&add_l.stdout);
        assert!(listed.contains("ssh-mldsa44-ed25519"));

        let payload_path = dir.path().join("payload.txt");
        std::fs::write(&payload_path, b"openssh-10.6p2-mldsa-interop")
            .unwrap();

        let sign_out = tokio::process::Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(dir.path().join("id_mldsa.pub"))
            .args(["-n", "file"])
            .arg(&payload_path)
            .env("SSH_AUTH_SOCK", &sock_path)
            .output()
            .await
            .unwrap();
        assert!(
            sign_out.status.success(),
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );

        let allowed_signers = dir.path().join("allowed_signers");
        std::fs::write(
            &allowed_signers,
            format!("test@example.com {}", pub_openssh.trim()),
        )
        .unwrap();

        let sig_path = dir.path().join("payload.txt.sig");
        let payload_file = std::fs::File::open(&payload_path).unwrap();
        let verify_out = tokio::process::Command::new("ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_signers)
            .args(["-I", "test@example.com", "-n", "file", "-s"])
            .arg(&sig_path)
            .stdin(payload_file)
            .output()
            .await
            .unwrap();
        assert!(
            verify_out.status.success(),
            "ssh-keygen -Y verify failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );

        server_task.abort();
    }
}
