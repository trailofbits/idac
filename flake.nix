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
    pyproject-build-systems = {
      url = "github:pyproject-nix/build-system-pkgs";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.uv2nix.follows = "uv2nix";
    };
  };

  outputs = { self, nixpkgs, pyproject-nix, uv2nix, pyproject-build-systems }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      workspace = uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ./.; };
      workspaceOverlay = workspace.mkPyprojectOverlay { sourcePreference = "wheel"; };
      editableOverlay = workspace.mkEditablePyprojectOverlay { root = "$REPO_ROOT"; };
      pythonSets = forAllSystems (pkgs:
        let
          python = pkgs.python312;
        in
          (pkgs.callPackage pyproject-nix.build.packages { inherit python; }).overrideScope (
            pkgs.lib.composeManyExtensions [
              pyproject-build-systems.overlays.wheel
              workspaceOverlay
              (_final: prev: pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
                idapro = prev.idapro.overrideAttrs (old: {
                  # libidalib is supplied by the user's IDA installation. Load its C++
                  # runtime here so the dependency is local to processes that import idapro.
                  postInstall = (old.postInstall or "") + ''
                    substituteInPlace "$out/${python.sitePackages}/idapro/__init__.py" \
                      --replace-fail '        libida = ctypes.CDLL(idalib_path, mode=ctypes.RTLD_GLOBAL)' \
                      '        ctypes.CDLL("${pkgs.stdenv.cc.cc.lib}/lib/libstdc++.so.6", mode=ctypes.RTLD_GLOBAL)
                            libida = ctypes.CDLL(idalib_path, mode=ctypes.RTLD_GLOBAL)'
                  '';
                });
              })
            ]
          ));
    in
    {
      packages = forAllSystems (pkgs:
        let
          pythonSet = pythonSets.${pkgs.stdenv.hostPlatform.system};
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
            makeWrapper ${runtime}/bin/python "$out/bin/idac" --add-flags "-P -m idac"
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
          pythonSet = pythonSets.${pkgs.stdenv.hostPlatform.system}.overrideScope editableOverlay;
          devEnv = pythonSet.mkVirtualEnv "idac-dev-env" { idac = [ "dev" ]; };
        in {
          default = pkgs.mkShell {
            packages = [ devEnv pkgs.uv ];
            env = {
              UV_NO_SYNC = "1";
              UV_PROJECT_ENVIRONMENT = "${devEnv}";
              UV_PYTHON_DOWNLOADS = "never";
            };
            shellHook = ''
              unset PYTHONPATH
              export REPO_ROOT="$(git rev-parse --show-toplevel)"
            '';
          };
        });
    };
}
