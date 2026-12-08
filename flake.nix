{
  description = "idac";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    pyproject-nix = {
      url = "github:pyproject-nix/pyproject.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    uv2nix = {
      url = "github:pyproject-nix/uv2nix";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.pyproject-nix.follows = "pyproject-nix";
    };
  };

  outputs = { self, nixpkgs, pyproject-nix, uv2nix }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      workspace = uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ./.; };
      workspaceOverlay = workspace.mkPyprojectOverlay { sourcePreference = "wheel"; };
    in
    {
      packages = forAllSystems (pkgs:
        let
          python = pkgs.python312;
          pythonSet = (pkgs.callPackage pyproject-nix.build.packages { inherit python; })
            .overrideScope workspaceOverlay;
          idaRuntimeLibs = pkgs.lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib pkgs.stdenv.cc.cc.libgcc ];

          # Nexus finds its worker in sysconfig's scripts directory, and idac
          # invokes HCLI with sys.executable. Both need the same interpreter.
          runtime = pythonSet.mkVirtualEnv "idac-env" { idac = [ ]; };
          inherit (pythonSet.idac) version;
        in
        {
          default = pkgs.runCommand "idac-${version}" {
            inherit version;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            meta.mainProgram = "idac";
          } ''
            makeWrapper ${runtime}/bin/python "$out/bin/idac" --add-flags "-P -m idac" --suffix LD_LIBRARY_PATH : "${idaRuntimeLibs}"
          '';
        });

      checks = forAllSystems (pkgs: {
        cli-runtime = pkgs.runCommand "idac-cli-runtime-check" {
          nativeBuildInputs = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default pkgs.jq ];
        } ''
          export IDAUSR="$TMPDIR/ida" IDA_NEXUS_STATE_DIR="$TMPDIR/nexus" XDG_CONFIG_HOME="$TMPDIR/config"
          mkdir -p "$IDAUSR" "$IDA_NEXUS_STATE_DIR" "$XDG_CONFIG_HOME"
          # No licensed IDA is available in the build sandbox.
          idac doctor --json --timeout 5 > doctor.json || test "$?" -eq 1
          interpreter=$(jq -er '.checks[] | select(.component == "runtime" and .name == "python") | .details.executable' doctor.json)
          "$interpreter" -m hcli --help > /dev/null
          scripts=$("$interpreter" -c 'import sysconfig; print(sysconfig.get_path("scripts"))')
          "$scripts/ida-nexus" --help > /dev/null
          touch "$out"
        '';
      });

      devShells = forAllSystems (pkgs:
        let
          # uv installs Linux wheels for the build backend and verification tools.
          # Give just uv and its children the ELF loader and C++ runtime they need.
          uv = pkgs.buildFHSEnv {
            name = "uv";
            targetPkgs = p: [ p.stdenv.cc.cc.lib ];
            runScript = "${pkgs.uv}/bin/uv";
          };
        in {
          default = pkgs.mkShell {
            packages = [ pkgs.python312 uv self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          };
        });
    };
}
