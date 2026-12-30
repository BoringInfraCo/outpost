{
  description = "Outpost command-line client for macOS";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" ];
      forDarwin = nixpkgs.lib.genAttrs systems;
      version = "0.1.3";
      buildNumber = "11";
      archive = "Outpost-${version}-macOS.zip";

      package = system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in pkgs.stdenvNoCC.mkDerivation {
          pname = "outpost";
          inherit version;
          src = pkgs.fetchurl {
            name = archive;
            url = "https://github.com/BoringInfraCo/outpost/releases/download/v${version}/${archive}";
            hash = "sha256-AE92thN4TXQu16HOr6inYN1GXRDiMiyL9Zmc7Sf0VKk=";
          };

          nativeBuildInputs = [ pkgs.unzip ];
          dontUnpack = true;
          dontConfigure = true;
          dontBuild = true;
          # Keep the signed universal Mach-O intact, including its original load commands.
          dontFixup = true;
          installPhase = ''
            runHook preInstall
            mkdir -p "$out/bin" "$out/share/doc/outpost"
            unzip -p "$src" Outpost.app/Contents/MacOS/outpost > "$out/bin/outpost"
            chmod 755 "$out/bin/outpost"
            for file in LICENSE THIRD_PARTY_NOTICES.md; do
              unzip -p "$src" "Outpost.app/Contents/Resources/$file" > "$out/share/doc/outpost/$file"
            done
            runHook postInstall
          '';

          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck
            test "$("$out/bin/outpost" --version)" = "Outpost ${version}"
            test "$("$out/bin/outpost" --version --verbose)" = "Outpost ${version} (build ${buildNumber})"
            runHook postInstallCheck
          '';

          meta = {
            description = "CLI for the Outpost macOS app and its local daemon";
            homepage = "https://github.com/BoringInfraCo/outpost";
            license = nixpkgs.lib.licenses.mit;
            mainProgram = "outpost";
            platforms = systems;
            sourceProvenance = [ nixpkgs.lib.sourceTypes.binaryNativeCode ];
          };
        };
    in {
      packages = forDarwin (system: rec {
        outpost = package system;
        default = outpost;
      });

      apps = forDarwin (system: rec {
        outpost = {
          type = "app";
          program = "${self.packages.${system}.outpost}/bin/outpost";
          meta.description = "Run the Outpost macOS CLI";
        };
        default = outpost;
      });
    };
}
