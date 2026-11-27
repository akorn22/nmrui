{
  description = "nmrui: a LazyVim-flavored NetworkManager TUI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "nmrui";
          version = "0.1.0";

          # Only what cargo needs, so `target/`, `graft/` and notes do not
          # change the derivation.
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./README.md
              ./LICENSE
              ./src
              ./tests
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;

          # The tests read $HOME and the temp dir (config and log paths), which
          # the Nix build sandbox does not provide; run them in the dev shell.
          doCheck = false;

          meta = {
            description = "A LazyVim-flavored NetworkManager TUI";
            license = pkgs.lib.licenses.mit;
            mainProgram = "nmrui";
            platforms = pkgs.lib.platforms.linux;
          };
        };
      });

      # nmrui is pure Rust (no -sys crates, D-Bus through zbus), so the shell
      # needs only the toolchain. `rust-version` in Cargo.toml is 1.90.
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            cargo-audit
          ];
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
