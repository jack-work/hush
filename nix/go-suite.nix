{
  pkgs,
  package,
  root,
  without ? [ ],
  tools ? [ ],
  variables ? { },
  skip ? [ ],
}:
let
  inherit (pkgs) lib;
  programs = [
    pkgs.bash
    pkgs.coreutils
    pkgs.git
    pkgs.python3
  ]
  ++ tools;
  suite = pkgs.writeShellScript "go-suite" ''
    set -euo pipefail
    go vet ./...
    go test ${lib.optionalString (skip != [ ]) "-skip '^(${lib.concatStringsSep "|" skip})$'"} ./...
  '';
in
package.overrideAttrs (old: {
  name = "${lib.getName package}-go-suite";
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.difference root (
      lib.fileset.unions (
        [
          (root + "/flake.nix")
          (root + "/flake.lock")
          (root + "/nix")
        ]
        ++ without
      )
    );
  };
  ldflags = [ ];
  rev = null;
  env = (old.env or { }) // variables;
  nativeBuildInputs = old.nativeBuildInputs ++ programs ++ [ pkgs.bubblewrap ];
  dontBuild = true;
  dontFixup = true;
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    mkdir -p "$NIX_BUILD_TOP/t"
    bwrap --unshare-user --die-with-parent \
      --ro-bind /nix/store /nix/store --bind /proc /proc --dev-bind /dev /dev --ro-bind /etc /etc \
      --symlink ${pkgs.bash}/bin/sh /bin/sh --symlink ${pkgs.coreutils}/bin/true /bin/true \
      --symlink ${pkgs.coreutils}/bin/env /usr/bin/env \
      --bind "$NIX_BUILD_TOP" "$NIX_BUILD_TOP" --bind "$NIX_BUILD_TOP/t" /t --perms 1777 --tmpfs /tmp --perms 1777 --tmpfs /var/tmp \
      --dir /tmp/home --setenv HOME /tmp/home --setenv TMPDIR /t --setenv GOTMPDIR /t \
      --chdir "$PWD" ${suite}
    runHook postCheck
  '';
  installPhase = "touch $out";
})
