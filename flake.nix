{
  description = "Reproducible SPARKFIDO2 build, proof, and third-party interop environment";

  inputs = {
    # Pinned to a nixpkgs revision providing GNAT 15, gnatprove FSF 15, Z3, cvc5,
    # OpenSSH, and Python fido2/cbor2/cryptography.
    nixpkgs.url = "github:NixOS/nixpkgs/2c423e03bbafcff28bfadc6781a4a8257f205cb5";
  };

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          interopPython = pkgs.python3.withPackages (ps: [
            ps.cbor2
            ps.cryptography
            ps.fido2
          ]);
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              bash
              coreutils
              cvc5
              gnat15
              gnatprove
              gprbuild
              openssh
              interopPython
              z3
            ];

            shellHook = ''
              echo "SPARKFIDO2 dev shell: run 'bash ci/check.sh' for proofs, tests, and third-party interop."
            '';
          };
        }
      );
    };
}
