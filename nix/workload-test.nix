{ pkgs, self }:
let
  hush = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/hush";
  pki = pkgs.runCommand "hush-workload-test-pki" { } ''
    mkdir $out
    cd $out
    ${hush} ca keygen root.key > /dev/null
    ${hush} ca root example < root.key > root.pem
    ${hush} ca keygen inter.key > inter.pub
    ${hush} ca intermediate example alpha --public-key inter.pub < root.key > inter.pem
    ${hush} ca keygen beta.key > beta.pub
    ${hush} ca intermediate example beta --public-key beta.pub < root.key > beta.pem
    ${hush} ca keygen --jwt jwt.key > /dev/null
  '';
in
pkgs.testers.runNixOSTest {
  name = "hush-workload";

  nodes.alpha = { ... }: {
    imports = [ self.nixosModules.hush-workload ];
    environment.etc."hush-test/inter.key" = { source = "${pki}/inter.key"; mode = "0400"; };
    environment.etc."hush-test/jwt.key" = { source = "${pki}/jwt.key"; mode = "0400"; };
    services.hush-workload = {
      enable = true;
      trustDomain = "example";
      node = "alpha";
      rootCert = "${pki}/root.pem";
      intermediateCert = "${pki}/inter.pem";
      intermediateKey = "/etc/hush-test/inter.key";
      jwtKey = "/etc/hush-test/jwt.key";
    };
    users.users.user1 = { isNormalUser = true; uid = 1000; };
    environment.systemPackages = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default pkgs.openssl ];
    systemd.services."inst@" = {
      serviceConfig = {
        Type = "oneshot";
        DynamicUser = true;
        StateDirectory = "inst-%i";
        ExecStart = "${hush} workload x509 --trust-domain example /var/lib/inst-%i/svid";
      };
    };
    systemd.services.demo = {
      serviceConfig = {
        Type = "oneshot";
        DynamicUser = true;
        StateDirectory = "demo";
        ExecStart = "${hush} workload x509 --trust-domain example /var/lib/demo/svid";
      };
    };
  };

  testScript = ''
    alpha.wait_for_unit("sockets.target")
    alpha.succeed("test \"$(stat -c %a /run/hush/workload.sock)\" = 666")

    with subtest("(i) a system unit gets its unit identity"):
        alpha.succeed("systemctl start demo.service")
        alpha.succeed("openssl x509 -in /var/lib/demo/svid/svid.pem -noout -ext subjectAltName | grep -F 'URI:spiffe://example/node/alpha/unit/demo.service'")

    with subtest("(i-b) an instanced unit gets its template and instance"):
        alpha.succeed("systemctl start inst@user1.service")
        alpha.succeed("openssl x509 -in /var/lib/inst-user1/svid/svid.pem -noout -ext subjectAltName | grep -F 'URI:spiffe://example/node/alpha/unit/inst.service/user1'")

    with subtest("(ii) a user inside a root unit (su from the test backdoor) gets its uid identity, not the unit's, and a JWT-SVID"):
        out = alpha.succeed("su - user1 -c '${hush} workload x509 --trust-domain example /tmp/svid'")
        assert "spiffe://example/node/alpha/uid/1000" in out, out
        alpha.succeed("su - user1 -c '${hush} workload jwt --trust-domain example alpha' | grep -E '^ey'")

    with subtest("(ii-b) a unit gets its own token by the credential path, and the bundle verifies it elsewhere"):
        import base64, json
        def cred(how):
            out = json.loads(alpha.succeed(how + "${pkgs.curl}/bin/curl -sf --unix-socket /run/hush/workload.sock http://hush/cred/gateway"))
            body = out["token"].split(".")[1]
            head = out["token"].split(".")[0]
            read = lambda x: json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
            return out, read(head), read(body)
        out, head, body = cred("systemd-run --quiet --wait --pipe --collect -p DynamicUser=yes --unit=asker ")
        assert body["sub"] == "spiffe://example/node/alpha/unit/asker.service" and body["aud"] == ["gateway"] and body["exp"] == out["expires_at"], body
        assert cred("runuser -u user1 -- ")[2]["sub"] == "spiffe://example/node/alpha/uid/1000"
        bundle = json.loads(alpha.succeed("${hush} workload bundle --trust-domain example"))
        assert head["kid"] in [k.get("kid") for k in bundle["keys"]] and '"d"' not in json.dumps(bundle), bundle

    with subtest("(iii) the issuer runs with no network, no capabilities, its own uid"):
        pid = alpha.succeed("systemctl show -p MainPID --value hush-workload").strip()
        assert pid != "0", "hush-workload is not running"
        alpha.succeed(f"test \"$(stat -c %U /proc/{pid})\" != root")
        alpha.succeed(f"grep -E '^CapEff:\\s+0+$' /proc/{pid}/status")
        alpha.succeed(f"test \"$(readlink /proc/{pid}/ns/net)\" != \"$(readlink /proc/1/ns/net)\"")

    with subtest("(iv) the intermediate key is not readable by workloads"):
        alpha.fail("su - user1 -c 'cat /etc/hush-test/inter.key'")

    with subtest("(v) an intermediate for another node is refused at start"):
        alpha.succeed("cp ${pki}/beta.key /etc/hush-test/beta.key")
        out = alpha.fail("${hush} workload serve --trust-domain example --node alpha --root-cert ${pki}/root.pem --intermediate-cert ${pki}/beta.pem --intermediate-key /etc/hush-test/beta.key --socket /tmp/x.sock 2>&1")
        assert "beta" in out, out
  '';
}
