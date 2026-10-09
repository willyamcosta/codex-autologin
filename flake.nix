{
  description = "Headless CLI auto-login bridge for Codex and OpenAI OAuth";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux" "aarch64-darwin"];
    forAllSystems = nixpkgs.lib.genAttrs systems;
  in {
    packages = forAllSystems (system: let
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      default = pkgs.buildGoModule {
        pname = "codex-autologin";
        version = "0.1.0";
        src = self;
        vendorHash = "sha256-2TMC3So8IwDC88CsEMkbRIZdCHRT/Y+If4Pe2Ocj630=";

        subPackages = ["cmd/codex-autologin"];
        ldflags = ["-s" "-w"];

        meta = {
          description = "Headless CLI auto-login bridge for Codex and OpenAI OAuth";
          mainProgram = "codex-autologin";
          license = pkgs.lib.licenses.gpl3Only;
        };
      };
    });

    devShells = forAllSystems (system: let
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      default = pkgs.mkShell {
        packages = with pkgs; [
          go
          gofumpt
          golangci-lint
          just
          nodejs
        ];
      };
    });

    formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.alejandra);
  };
}
