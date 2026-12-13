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
      vendorHash = "sha256-sniETdwOYcq58+zOlmAOM2cGqTosmeK4RInngLBOpjc=";
    in rec {
      default = pkgs.buildGoModule {
        pname = "codex-autologin";
        version = "0.1.0";
        src = self;
        inherit vendorHash;

        subPackages = ["cmd/codex-autologin"];
        ldflags = ["-s" "-w"];

        meta = {
          description = "Headless CLI auto-login bridge for Codex and OpenAI OAuth";
          mainProgram = "codex-autologin";
          license = pkgs.lib.licenses.gpl3Only;
        };
      };

      cliproxyapi-plugin = pkgs.buildGoModule {
        pname = "codex-autologin-cliproxyapi-plugin";
        version = "0.1.0";
        src = self;
        inherit vendorHash;

        buildPhase = ''
          runHook preBuild
          go build -buildmode=c-shared -trimpath \
            -ldflags "-s -w -X main.defaultHelperExecutable=${default}/bin/codex-autologin" \
            -o codex-autologin.so ./cmd/cliproxyapi-plugin
          runHook postBuild
        '';
        doCheck = false;
        installPhase = ''
          runHook preInstall
          install -Dm444 codex-autologin.so $out/lib/cliproxyapi/codex-autologin.so
          runHook postInstall
        '';

        meta = {
          description = "CLIProxyAPI plugin for managing and logging in codex-autologin accounts";
          license = pkgs.lib.licenses.gpl3Only;
          platforms = pkgs.lib.platforms.linux ++ pkgs.lib.platforms.darwin;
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
