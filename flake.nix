{
  description = "aisec: security findings from many scanners, ranked, with attack paths and fixes";

  # nixpkgs from the channel server of NixOS: the revision that passed the channel's own tests. flake.lock pins it.
  inputs.nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.xz";

  outputs =
    { self, nixpkgs }:
    let
      # The systems the CI builds and runs the flake on (.github/workflows/nix.yml): none is listed on trust.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forEachSystem = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      project = (builtins.fromTOML (builtins.readFile ./pyproject.toml)).project;
    in
    {
      packages = forEachSystem (
        pkgs:
        let
          python = pkgs.python3Packages;
        in
        {
          default = python.buildPythonApplication {
            pname = project.name;
            version = project.version;
            pyproject = true;
            src = self;

            build-system = [ python.setuptools ];

            # The run-time dependencies of pyproject.toml, in the versions nixpkgs has: not those of uv.lock, which
            # the project is tested with. From Python 3.14 the standard library reads zstd.
            dependencies = [
              python.defusedxml
              python.pyyaml
              python.requests
            ]
            ++ pkgs.lib.optionals (python.pythonOlder "3.14") [ python.zstandard ];

            # The test suite needs the development dependencies and the network: it runs in the project's CI.
            doCheck = false;
            pythonImportsCheck = [ "aisec" ];

            meta = {
              description = project.description;
              homepage = project.urls.Homepage;
              changelog = project.urls.Changelog;
              license = pkgs.lib.licenses.asl20;
              mainProgram = "aisec";
            };
          };
        }
      );

      # `nix flake check`: the command that was built answers with the version of pyproject.toml.
      checks = forEachSystem (pkgs: {
        version = pkgs.runCommand "aisec-version" { } ''
          ${pkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.default} --version | tee $out
          grep -F "${project.version}" $out
        '';
      });
    };
}
