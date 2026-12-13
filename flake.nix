{
  description = "rbw developer environment and static packages";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    tools = {
      url = "github:jaoppb/tools/v0.4.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay, tools }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forDevShellSystems = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      pkgsFor = system: import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
        config.allowUnfreePredicate = pkg:
          let name = nixpkgs.lib.getName pkg;
          in nixpkgs.lib.hasPrefix "aarch64-unknown-linux-android-ndk" name
             || nixpkgs.lib.hasPrefix "android-ndk" name
             || nixpkgs.lib.hasPrefix "android-sdk-" name
             || name == "platform-tools"
             || name == "ndk";
      };
      manifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          static = pkgs.pkgsStatic;
          toolchain =
            if isLinux then
              (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
                targets = [ static.stdenv.hostPlatform.rust.rustcTarget ];
              }
            else
              pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          rustPlatform =
            if isLinux then
              static.makeRustPlatform {
                cargo = toolchain;
                rustc = toolchain;
              }
            else
              pkgs.makeRustPlatform {
                cargo = toolchain;
                rustc = toolchain;
              };
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./rust-toolchain.toml
              ./src
              ./bin
              ./LICENSE
              ./README.md
              ./CHANGELOG.md
            ];
          };
          rbw = rustPlatform.buildRustPackage {
            pname = manifest.package.name;
            inherit (manifest.package) version;
            inherit src;
            cargoLock.lockFile = ./Cargo.lock;
            # Tests run inside the devShell (`just test`).
            doCheck = false;
            # pkgsStatic exports `-static` in NIX_CFLAGS_LINK, which the build-platform (glibc)
            # compiler also reads: cargo then links every build script statically against glibc
            # and the binary jumps to a null `__libc_start_main`. The musl target links static
            # through `-C target-feature=+crt-static`, so the variable is not needed.
            preBuild = pkgs.lib.optionalString isLinux "unset NIX_CFLAGS_LINK";
            postInstall = ''
              mkdir -p $out/share/bash-completion/completions \
                $out/share/zsh/site-functions \
                $out/share/fish/vendor_completions.d
              $out/bin/rbw gen-completions bash > $out/share/bash-completion/completions/rbw
              $out/bin/rbw gen-completions zsh > $out/share/zsh/site-functions/_rbw
              $out/bin/rbw gen-completions fish > $out/share/fish/vendor_completions.d/rbw.fish
            '';
            meta = {
              inherit (manifest.package) description;
              homepage = manifest.package.repository;
              license = pkgs.lib.licenses.mit;
              mainProgram = "rbw";
              platforms = pkgs.lib.platforms.linux ++ pkgs.lib.platforms.darwin;
            };
          };
          androidPkgs = pkgs.pkgsCross.aarch64-android-prebuilt;
          androidToolchain = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
            targets = [ androidPkgs.stdenv.hostPlatform.rust.rustcTarget ];
          };
          androidRustPlatform = androidPkgs.makeRustPlatform {
            cargo = androidToolchain;
            rustc = androidToolchain;
          };
          rbw-android = androidRustPlatform.buildRustPackage {
            pname = manifest.package.name;
            inherit (manifest.package) version;
            inherit src;
            cargoLock.lockFile = ./Cargo.lock;
            buildNoDefaultFeatures = true;
            doCheck = false;
            postInstall = ''
              mkdir -p $out/share/bash-completion/completions \
                $out/share/zsh/site-functions \
                $out/share/fish/vendor_completions.d
              ${rbw}/bin/rbw gen-completions bash > $out/share/bash-completion/completions/rbw
              ${rbw}/bin/rbw gen-completions zsh > $out/share/zsh/site-functions/_rbw
              ${rbw}/bin/rbw gen-completions fish > $out/share/fish/vendor_completions.d/rbw.fish
            '';
            meta = {
              inherit (manifest.package) description;
              homepage = manifest.package.repository;
              license = pkgs.lib.licenses.mit;
              mainProgram = "rbw";
              platforms = [ "aarch64-linux" "x86_64-linux" ];
            };
          };
        in
        {
          inherit rbw;
          default = rbw;
        }
        // pkgs.lib.optionalAttrs isLinux { inherit rbw-android; }
      );

      checks = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          pkg = self.packages.${system}.rbw;
        in
        {
          rbw-static-check = pkgs.runCommand "rbw-static-check"
            { nativeBuildInputs = [ pkgs.file ]; }
            ''
              for bin in rbw rbw-agent; do
                ${if pkgs.stdenv.hostPlatform.isLinux then ''
                  file -b -L "${pkg}/bin/$bin" | grep -qE '(statically|static-pie) linked' || {
                    echo "$bin is not statically linked" >&2
                    exit 1
                  }
                '' else ''
                  file -b -L "${pkg}/bin/$bin" | grep -q 'Mach-O' || {
                    echo "$bin is not a Mach-O binary" >&2
                    exit 1
                  }
                ''}
              done
              for comp in \
                share/bash-completion/completions/rbw \
                share/zsh/site-functions/_rbw \
                share/fish/vendor_completions.d/rbw.fish; do
                [ -s "${pkg}/$comp" ] || {
                  echo "rbw package lacks $comp" >&2
                  exit 1
                }
              done
              touch "$out"
            '';
        }
      );

      devShells = forDevShellSystems (system:
        let
          pkgs = pkgsFor system;
          rustToolchain = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
            targets = [ "aarch64-linux-android" ];
          };
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustToolchain
              cargo-nextest
              cargo-deny
              just
              lefthook
              rumdl
              gh
              tools.packages.${system}.tools
              jq
              actionlint
              shellcheck
              file
              # ssh-keygen/ssh-add for the mldsa44-ed25519 agent interop test;
              # needs >= 10.6p2, so do not rely on the system OpenSSH.
              openssh
            ];
            # Checked by the justfile's `_devshell` guard.
            RBW_DEVSHELL = "1";
          };
        }
      );
    };
}
