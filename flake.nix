{
  description = "idac";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          python = pkgs.python312;
          pythonPackages = python.pkgs;

          uvBuildWheel = if pkgs.stdenv.hostPlatform.isAarch64 then {
            url = "https://files.pythonhosted.org/packages/49/e6/006e3582d43f7ce855406180e64c6b41c9c9927e2928d665033ce05ce82f/uv_build-0.13.10-py3-none-manylinux_2_28_aarch64.whl";
            hash = "sha256-4OrIdGPLXeD2N/xLz4Od0di4iCVkD0phMtgssh7ZO4I=";
          } else {
            url = "https://files.pythonhosted.org/packages/66/8c/11a5de9b9be1eca3b99004bfb89a5584816ffa596d399bf6fa0dc3ac6cd5/uv_build-0.13.10-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl";
            hash = "sha256-yx1jxrIyD/AfJRMvLY+FPEd6FiU/7jdlGO+TCHPZSYY=";
          };

          uvBuild = pythonPackages.buildPythonPackage {
            pname = "uv-build";
            version = "0.13.10";
            format = "wheel";
            src = pkgs.fetchurl uvBuildWheel;
            nativeBuildInputs = [ pkgs.autoPatchelfHook ];
            buildInputs = [ pkgs.stdenv.cc.cc.lib ];
          };

          idaHcli = pythonPackages.buildPythonPackage {
            pname = "ida-hcli";
            version = "0.29.0";
            format = "wheel";
            src = pkgs.fetchurl {
              url = "https://files.pythonhosted.org/packages/d6/bb/f1cd29c5221c18ae8b1d6fcf9cd28f4e4fa13fe7fec4d8d2d63a65a5367f/ida_hcli-0.29.0-py3-none-any.whl";
              hash = "sha256-vgGvxkrqnwD9gEm2qt2PYO4Q76JXaSZu8qV5/HbskD4=";
            };
            propagatedBuildInputs = with pythonPackages; [
              click httpx idapro packaging pip platformdirs pydantic questionary rich
              rich-click semantic-version tenacity truststore zstandard
            ];
          };

          idaNexus = pythonPackages.buildPythonPackage {
            pname = "ida-nexus";
            version = "0.14.2";
            format = "wheel";
            src = pkgs.fetchurl {
              url = "https://files.pythonhosted.org/packages/60/3d/e586084689d1b246c05591325857286bc1281021fa93653e2a081a840780/ida_nexus-0.14.2-py3-none-any.whl";
              hash = "sha256-ZgjSkpR+B2vq1o6JkwTOP0sXmhRo3rka/qk45Zm2XKY=";
            };
            propagatedBuildInputs = [ pythonPackages.ida-domain ];
          };
          idac = pythonPackages.buildPythonPackage {
            pname = "idac";
            version = (builtins.fromTOML (builtins.readFile "${self}/pyproject.toml")).project.version;
            src = self;
            pyproject = true;
            build-system = [ uvBuild ];
            propagatedBuildInputs = [
              pythonPackages.click pythonPackages.ida-domain idaHcli idaNexus
              pythonPackages.packaging pythonPackages.pydantic pythonPackages.typing-extensions
            ];
            doCheck = false;
          };

          # Nexus finds its worker in sysconfig's scripts directory, and idac
          # invokes HCLI with sys.executable. Both need the same interpreter.
          runtime = python.withPackages (_: [ idac ]);
          # The Nexus worker loads libidalib from a separately installed IDA.
          idaRuntimeLibs = pkgs.lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib pkgs.stdenv.cc.cc.libgcc ];
        in
        {
          default = pkgs.runCommand "idac-${idac.version}" {
            inherit (idac) version;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            meta.mainProgram = "idac";
          } ''
            makeWrapper ${runtime}/bin/python "$out/bin/idac" \
              --add-flags "-P -m idac" \
              --suffix LD_LIBRARY_PATH : "${idaRuntimeLibs}"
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
