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

  outputs =
    {
      self,
      nixpkgs,
      pyproject-nix,
      uv2nix,
      pyproject-build-systems,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
      workspace = uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ./.; };
      lockedPackages = workspace.mkPyprojectOverlay { sourcePreference = "wheel"; };
      lockedSources = workspace.mkPyprojectOverlay { sourcePreference = "sdist"; };
      editableIdac = workspace.mkEditablePyprojectOverlay { root = "$IDAC_SOURCE_ROOT"; };
      mkPythonSet =
        pkgs: python:
        let
          pythonBase = pkgs.callPackage pyproject-nix.build.packages { inherit python; };
        in
        pythonBase.overrideScope (
          lib.composeExtensions pyproject-build-systems.overlays.wheel lockedPackages
        );
      pythonSets = forAllSystems (_: pkgs: mkPythonSet pkgs pkgs.python312);
      idaSetup = forAllSystems (
        _: pkgs:
        let
          idaPythonSet = mkPythonSet pkgs pkgs.python313;
          idaPython = idaPythonSet.mkVirtualEnv "ida-nexus-python" { ida-nexus = [ ]; };
          idaSourceSet =
            (pkgs.callPackage pyproject-nix.build.packages {
              python = pkgs.python313;
            }).overrideScope
              lockedSources;
          idaPlugins = pkgs.stdenvNoCC.mkDerivation {
            pname = "ida-nexus-plugin";
            inherit (idaPythonSet.ida-nexus) version;
            inherit (idaSourceSet.ida-nexus) src;
            dontBuild = true;
            installPhase = ''
              install -Dm644 ida-plugin.json "$out/plugins/ida-nexus/ida-plugin.json"
              install -m644 ida_nexus_plugin.py "$out/plugins/ida-nexus/ida_nexus_plugin.py"
            '';
          };
        in
        ''
          IDAUSR="''${IDAUSR:-$HOME/.idapro}"
          if test -n "''${IDAC_NIX_PLUGIN_DIR:-}"; then
            IDAUSR="''${IDAUSR%":$IDAC_NIX_PLUGIN_DIR"}"
          fi
          export IDAC_NIX_PLUGIN_DIR="${idaPlugins}"
          export IDAUSR="$IDAUSR:$IDAC_NIX_PLUGIN_DIR"
          export IDAPYTHON_VENV_EXECUTABLE="${idaPython}/bin/python"
        ''
      );
    in
    {
      packages = forAllSystems (
        system: pkgs:
        let
          pythonSet = pythonSets.${system};
          inherit (pkgs.callPackages pyproject-nix.build.util { }) mkApplication;
        in
        {
          default =
            (mkApplication {
              venv = pythonSet.mkVirtualEnv "idac-env" { idac = [ ]; };
              package = pythonSet.idac;
            }).overrideAttrs
              (old: {
                nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.makeWrapper ];
                postInstall = ''
                  wrapProgram "$out/bin/idac" --run ${lib.escapeShellArg idaSetup.${system}}
                '';
              });
        }
      );

      checks = forAllSystems (
        system: pkgs: {
          cli-runtime = pkgs.testers.testVersion { package = self.packages.${system}.default; };
        }
      );

      devShells = forAllSystems (
        system: pkgs:
        let
          pythonSet = pythonSets.${system}.overrideScope editableIdac;
          devEnv = pythonSet.mkVirtualEnv "idac-dev-env" workspace.deps.default;
        in
        {
          default = pkgs.mkShell {
            packages = [
              devEnv
              pkgs.uv
            ];
            env = {
              UV_PROJECT_ENVIRONMENT = toString devEnv;
              UV_NO_SYNC = "1";
              UV_PYTHON_DOWNLOADS = "never";
            };
            shellHook = ''
              unset PYTHONPATH
              export IDAC_SOURCE_ROOT="$(git rev-parse --show-toplevel)"
              ${idaSetup.${system}}
            '';
          };
        }
      );
    };
}
