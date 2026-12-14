{
  description = "Sentinel development shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
  };

  outputs = inputs @ {flake-parts, ...}:
    flake-parts.lib.mkFlake {inherit inputs;} {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem = {pkgs, ...}: {
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            # keep-sorted start
            gcc # cgo, for `go test -race`
            go
            just
            keep-sorted
            podman
            # keep-sorted end
          ];

          # nixpkgs builds Go with GOTOOLCHAIN=local. With auto, the go command
          # downloads the toolchain that go.mod pins when the nixpkgs Go is
          # older.
          GOTOOLCHAIN = "auto";
        };
      };
    };
}
