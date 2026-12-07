{ pkgs, self, nixpkgs }:
let
  hush = self.packages.${pkgs.stdenv.hostPlatform.system}.hush;
  instances = {
    anthropic-main.kind = "anthropic";
    gemini.kind = "antigravity";
    anthropic-work = {
      kind = "refresh_token";
      clientId = "c";
      authorizeUrl = "https://claude.example/oauth/authorize";
      tokenUrl = "https://console.example/v1/oauth/token";
      redirectUri = "https://console.example/oauth/code/callback";
    };
  };
  rendered = extra: (system extra).config.environment.etc."hush/config.toml".source;
  system = extra: (nixpkgs.lib.nixosSystem {
    system = "x86_64-linux";
    modules = [
      self.nixosModules.hush
      {
        boot.isContainer = true;
        system.stateVersion = "25.11";
        services.hush = {
          enable = true;
          recipient = "age1q420hq4mgxjlq2nw589e8hehfv3c6ld32z772qldwwlsvg89yqlqcgq8rd";
          identityFile = "/run/keys/hush-cred";
          inherit instances;
          credUsers = [ "root" ];
          dropUsers = [ "root" ];
        } // extra;
      }
    ];
  });
  staticNeedsExclusive = nixpkgs.lib.any (a: !a.assertion && nixpkgs.lib.hasInfix "is kind static and needs exclusive = true" a.message)
    (system { instances = instances // { loose = { kind = "static"; }; }; }).config.assertions;

  cases = {
    default = rendered { };
    narrowed = rendered { dropRefresh = [ "anthropic-work" ]; };
    no-refresh = rendered { dropRefresh = [ ]; };
    client-secret = rendered { instances = instances // { gemini = { kind = "antigravity"; clientSecretFile = "/run/secrets/hush-gemini-client-secret"; }; }; };
    github-app = rendered {
      instances = instances // {
        gh-admin = { kind = "github-app"; appId = "31337"; installationId = "4040404"; keyFile = "/run/secrets/gh-app"; exclusive = true; permissions = { administration = "write"; metadata = "read"; }; };
        gh-release = { kind = "github-app"; appId = "31337"; installationId = "4040404"; keyFile = "/run/secrets/gh-app"; exclusive = true; permissions.contents = "write"; repositories = [ "alpha-repo" ]; };
      };
      principals.gw = { users = [ "root" ]; credentials = [ "gh-admin" "gh-release" ]; };
    };
    static = rendered { instances = instances // { fakelabs = { kind = "static"; lease = "10m"; exclusive = true; tags = [ "fakelabs" ]; attrs = [ "fakelabs.api.key" ]; }; }; };
  };

  refused = pkgs.writeText "refused.toml" ''
    recipient = "age1q420hq4mgxjlq2nw589e8hehfv3c6ld32z772qldwwlsvg89yqlqcgq8rd"
    [instances.a]
    kind = "anthropic"
    [principals.drop]
    users = ["root"]
    credentials = []
    login = true
    refresh = true
    socket = "/run/hush/drop.sock"
  '';
in
assert staticNeedsExclusive;
pkgs.runCommand "hush-cred-config-parse" { nativeBuildInputs = [ hush ]; } ''
  export HOME=$TMPDIR
  loads() {
    answer=$(hush cred serve --config "$1" --state-dir $TMPDIR/state --identity-file $TMPDIR/absent 2>&1) || true
    case "$answer" in
      *"cred config:"*) echo "$1 refused: $answer" >&2; return 1 ;;
      *"identity file:"*) return 0 ;;
      *) echo "$1 gave an unexpected answer: $answer" >&2; return 1 ;;
    esac
  }
  ${pkgs.lib.concatStringsSep "\n" (pkgs.lib.mapAttrsToList (n: c: ''
    echo "case ${n}"
    loads ${c}
  '') cases)}
  grep -qx 'client_secret_file = "/run/credentials/hush.service/gemini-client-secret"' ${cases.client-secret}
  grep -qx 'key_file = "/run/credentials/hush.service/gh-admin-app-key"' ${cases.github-app}
  grep -qx 'key_file = "/run/credentials/hush.service/gh-release-app-key"' ${cases.github-app}
  grep -qx 'api_url = "https://api.github.com"' ${cases.github-app}
  grep -qx 'repositories = \["alpha-repo"\]' ${cases.github-app}
  test "$(grep -cx 'exclusive = true' ${cases.github-app})" = 2
  if sed -n '/^\[principals.cred\]/,/^\[/p' ${cases.github-app} | grep -q gh-; then
    echo "the builtin cred principal was granted an App instance" >&2
    exit 1
  fi
  if sed -n '/^\[principals.drop\]/,/^\[/p' ${cases.github-app} | grep -q gh-; then
    echo "the drop box may refresh an App instance" >&2
    exit 1
  fi
  if grep -q -e key_file -e api_url -e permissions -e tags -e attrs ${cases.default}; then
    echo "an instance of another kind rendered a github-app key" >&2
    exit 1
  fi
  if grep -q client_secret ${cases.default}; then
    echo "an instance with no clientSecretFile rendered one" >&2
    exit 1
  fi
  grep -qx 'lease = "10m"' ${cases.static}
  if grep -qE '^(tags|attrs) =' ${cases.static}; then
    echo "a Nix-only tag or attr reached the rendered config" >&2
    exit 1
  fi
  if sed -n '/^\[principals.cred\]/,/^\[/p' ${cases.static} | grep -q fakelabs; then
    echo "the cred socket's builtin principal was granted a static instance" >&2
    exit 1
  fi
  sed -n '/^\[principals.cred\]/,/^\[/p' ${cases.static} | grep -q anthropic-work
  if loads ${refused} 2>/dev/null; then
    echo "a refresh principal granting no instance loaded: the parse check cannot fail" >&2
    exit 1
  fi
  touch $out
''
