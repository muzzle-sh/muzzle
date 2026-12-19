# Nix flake (REL-INST-012): `nix run github:muzzle-sh/muzzle`, `nix profile install
# github:muzzle-sh/muzzle`. Builds the `muzzle` binary from source with the toolchain pinned in
# rust-toolchain.toml. Unsigned like any source build; the signed binaries are the release's.
{
  description = "muzzle: sandbox local AI coding agents";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # nixpkgs' rustc may lag the pinned toolchain.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f system (import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      }));
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
    in
    {
      packages = forAll (system: pkgs:
        let
          toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          rustPlatform = pkgs.makeRustPlatform { cargo = toolchain; rustc = toolchain; };
        in
        {
          default = rustPlatform.buildRustPackage {
            pname = "muzzle";
            inherit version;
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "-p" "muzzle" ];
            # The tests need Landlock, network access and a terminal, which the Nix build sandbox
            # doesn't offer; CI runs them everywhere else.
            doCheck = false;
            # No .git in a flake build (CLI-CMD-007).
            MUZZLE_BUILD_COMMIT = self.shortRev or self.dirtyShortRev or "unknown";
            # Thin LTO: the release profile's fat LTO needs more memory than many machines that
            # build from source have; the released binaries keep fat LTO.
            CARGO_PROFILE_RELEASE_LTO = "thin";
            CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "16";
            meta = {
              description = "Sandbox for local AI coding agents";
              homepage = "https://github.com/muzzle-sh/muzzle";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "muzzle";
              platforms = systems;
            };
          };
        });

      apps = forAll (system: pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/muzzle";
        };
      });
    };
}
