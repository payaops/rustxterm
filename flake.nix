{
  description = "RustXterm: a dark-themed, MobaXterm-style terminal workspace";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      forAllSystems = f: lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        rustxterm = pkgs.callPackage ./packaging/nix/package.nix { };
        default = rustxterm;
      });

      overlays.default = final: _prev: {
        rustxterm = final.callPackage ./packaging/nix/package.nix { };
      };

      # `cargo run` finds the dlopen'ed libraries through LD_LIBRARY_PATH.
      devShells = forAllSystems (pkgs:
        let
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) rustxterm;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ rustxterm ];
            packages = with pkgs; [ clippy rustfmt rust-analyzer ] ++ rustxterm.runtimeTools;
            LD_LIBRARY_PATH = lib.makeLibraryPath rustxterm.runtimeLibs;
          };
        });
    };
}
