{ pkgs, self }:
let
  hush = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/hush";
  pki = pkgs.runCommand "hush-existing-ca-pki" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    cd $out
    ca() {
      openssl req -x509 -newkey "$2" ''${3:+-pkeyopt "$3"} -nodes -keyout "$1.key" -out "$1.pem" -subj "/O=Site/CN=$1" -days 3650 \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
    }
    node() {
      ${hush} ca keygen "$1.key" > /dev/null
      ${hush} ca csr example alpha --key "$1.key" > "$1.csr"
      openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -days 3000 -copy_extensions copy -out "$1.pem"
    }
    ca old rsa:3072
    ca next ec ec_paramgen_curve:P-384
    node first old
    node second next
  '';
in
pkgs.testers.runNixOSTest {
  name = "hush-workload-existing-ca";

  nodes.alpha = { ... }: {
    imports = [ self.nixosModules.hush-workload ];
    services.hush-workload = {
      enable = true;
      trustDomain = "example";
      node = "alpha";
      rootCert = "/var/lib/site-ca/roots.pem";
      intermediateCert = "/var/lib/site-ca/node.pem";
      intermediateKey = "/var/lib/site-ca/node.key";
    };
    environment.systemPackages = [ pkgs.openssl ];
  };

  testScript = ''
    def signed_under(name):
        alpha.succeed("rm -rf /tmp/svid && ${hush} workload x509 --trust-domain example /tmp/svid")
        out = alpha.succeed("openssl storeutl -noout -text -certs /tmp/svid/svid.pem | grep Issuer:")
        assert f"CN={name}" in out, out

    def put(roots, node):
        alpha.succeed(f"cd ${pki} && cat {roots} > /var/lib/site-ca/roots.pem && install -m 0400 {node}.key /var/lib/site-ca/node.key && install -m 0444 {node}.pem /var/lib/site-ca/node.pem")

    alpha.wait_for_unit("sockets.target")
    alpha.succeed("mkdir -p /var/lib/site-ca")
    put("old.pem", "first")
    signed_under("old")
    pid = alpha.succeed("systemctl show -p MainPID --value hush-workload").strip()

    with subtest("a reload brings the second root in, then the new intermediate with its new key, then the old root goes"):
        for roots, node, under in [("old.pem next.pem", "first", "old"), ("old.pem next.pem", "second", "next"), ("next.pem", "second", "next")]:
            put(roots, node)
            alpha.succeed("systemctl reload hush-workload")
            alpha.wait_until_succeeds(f"rm -rf /tmp/svid && ${hush} workload x509 --trust-domain example /tmp/svid && openssl storeutl -noout -text -certs /tmp/svid/svid.pem | grep 'CN={under}$'", timeout=30)
        assert alpha.succeed("grep -c x5c /tmp/svid/bundle.json").strip() == "1"

    with subtest("a reload that will not do changes nothing"):
        put("old.pem", "second")
        alpha.succeed("systemctl reload hush-workload")
        alpha.wait_until_succeeds("journalctl -u hush-workload | grep 'reload refused'", timeout=30)
        signed_under("next")

    with subtest("it is still the same process"):
        assert pid == alpha.succeed("systemctl show -p MainPID --value hush-workload").strip()
  '';
}
