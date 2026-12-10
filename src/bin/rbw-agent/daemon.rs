use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;

use anyhow::Context as _;

pub struct StartupAck {
    writer: std::os::unix::io::OwnedFd,
}

impl StartupAck {
    pub fn ack(self) -> anyhow::Result<()> {
        rustix::io::write(&self.writer, &[0])?;
        Ok(())
    }
}

enum PidFileError {
    AlreadyLocked,
    Other(anyhow::Error),
}

fn lock_and_write_pid_file(
    path: &std::path::Path,
) -> Result<(), PidFileError> {
    let mut pidfile = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o666)
        .open(path)
        .context("failed to open pid file")
        .map_err(PidFileError::Other)?;
    if let Err(err) = rustix::fs::flock(
        &pidfile,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    ) {
        if err == rustix::io::Errno::WOULDBLOCK
            || err == rustix::io::Errno::AGAIN
        {
            return Err(PidFileError::AlreadyLocked);
        }
        return Err(PidFileError::Other(
            anyhow::Error::new(err).context("failed to lock pid file"),
        ));
    }
    pidfile
        .set_len(0)
        .context("failed to truncate pid file")
        .map_err(PidFileError::Other)?;
    writeln!(pidfile, "{}", std::process::id())
        .context("failed to write pid file")
        .map_err(PidFileError::Other)?;
    // don't close the pidfile until the process exits, to ensure it
    // stays locked
    std::mem::forget(pidfile);
    Ok(())
}

fn fork_process() -> anyhow::Result<Option<libc::pid_t>> {
    // SAFETY: `fork` has no pointer arguments; the caller immediately
    // branches on the returned PID and the child only performs
    // single-threaded daemon setup before returning or calling `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to fork");
    }
    if pid == 0 {
        Ok(None)
    } else {
        Ok(Some(pid))
    }
}

fn reap_child(pid: libc::pid_t) {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` points to a valid `c_int` for `waitpid`.
        let res = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if res != -1
            || std::io::Error::last_os_error().raw_os_error()
                != Some(libc::EINTR)
        {
            break;
        }
    }
}

fn redirect_stdio(
    stdout: &std::fs::File,
    stderr: &std::fs::File,
) -> anyhow::Result<()> {
    let devnull = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("failed to open /dev/null")?;

    for (src, dst) in [
        (devnull.as_raw_fd(), libc::STDIN_FILENO),
        (stdout.as_raw_fd(), libc::STDOUT_FILENO),
        (stderr.as_raw_fd(), libc::STDERR_FILENO),
    ] {
        // SAFETY: `src` is an open fd and `dst` is a standard stdio fd.
        if unsafe { libc::dup2(src, dst) } < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to redirect standard streams");
        }
    }

    Ok(())
}

pub fn daemonize(no_daemonize: bool) -> anyhow::Result<Option<StartupAck>> {
    if no_daemonize {
        return match lock_and_write_pid_file(&rbw::dirs::pid_file()) {
            Ok(()) => Ok(None),
            Err(PidFileError::AlreadyLocked) => {
                anyhow::bail!("failed to lock pid file")
            }
            Err(PidFileError::Other(err)) => Err(err),
        };
    }

    let stdout = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(rbw::dirs::agent_stdout_file())?;
    let stderr = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(rbw::dirs::agent_stderr_file())?;

    let (r, w) = rustix::pipe::pipe()?;
    if let Some(first_child) = fork_process()? {
        drop(w);
        reap_child(first_child);
        let mut buf = [0; 1];
        loop {
            match rustix::io::read(&r, &mut buf) {
                Ok(_) => break,
                Err(rustix::io::Errno::INTR) => (),
                Err(err) => {
                    return Err(anyhow::Error::new(err)
                        .context("failed to read startup ack"));
                }
            }
        }
        drop(r);
        std::process::exit(0);
    }
    drop(r);

    std::env::set_current_dir("/")
        .context("failed to change working directory")?;
    // SAFETY: `setsid` takes no arguments and creates a new session in the
    // forked child before the second fork.
    if unsafe { libc::setsid() } < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to detach session");
    }
    // SAFETY: `umask` is always safe and matches the previous `daemonize`
    // default (`0o027`).
    unsafe {
        libc::umask(0o027);
    }

    if fork_process()?.is_some() {
        // SAFETY: intermediate child exits immediately after double-fork
        // without flushing parent stdio buffers.
        unsafe {
            libc::_exit(0);
        }
    }

    match lock_and_write_pid_file(&rbw::dirs::pid_file()) {
        Ok(()) => (),
        Err(PidFileError::AlreadyLocked) => {
            // this means that there is already an agent running, so
            // return a special exit code to allow the cli to detect
            // this case and not error out
            std::process::exit(23);
        }
        Err(PidFileError::Other(err)) => return Err(err),
    }

    redirect_stdio(&stdout, &stderr)?;

    Ok(Some(StartupAck { writer: w }))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_lock_and_write_pid_file_truncates_and_detects_lock() {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("agent.pid");

        std::fs::write(&pid_path, "999999999\n").unwrap();

        let holder = std::fs::OpenOptions::new()
            .write(true)
            .open(&pid_path)
            .unwrap();
        rustix::fs::flock(
            &holder,
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        )
        .unwrap();

        assert!(matches!(
            lock_and_write_pid_file(&pid_path),
            Err(PidFileError::AlreadyLocked)
        ));

        drop(holder);

        assert!(lock_and_write_pid_file(&pid_path).is_ok());
        let contents = std::fs::read_to_string(&pid_path).unwrap();
        assert_eq!(contents, format!("{}\n", std::process::id()));
    }
}
