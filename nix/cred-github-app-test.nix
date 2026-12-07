{ pkgs, self }:
let
  recipient = "age1q420hq4mgxjlq2nw589e8hehfv3c6ld32z772qldwwlsvg89yqlqcgq8rd";
  appId = "777001";
  installationId = "55500055";

  material = pkgs.runCommand "hush-github-app-test-material" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj /CN=test-ca -keyout ca.key -out $out/ca.pem
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj /CN=api.github.com -keyout $out/leaf.key -out leaf.csr
    printf 'subjectAltName=DNS:api.github.com\n' > ext
    openssl x509 -req -in leaf.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial \
      -days 3650 -extfile ext -out $out/leaf.pem
    openssl genrsa -traditional -out $out/app.pem 2048
    openssl rsa -in $out/app.pem -pubout -out $out/app.pub
  '';

  fakeGitHub = pkgs.writeText "fake-github.py" ''
    import base64, json, os, ssl, sys, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    PUB = serialization.load_pem_public_key(open(sys.argv[3], "rb").read())
    STATE = "/run/fake"
    lock = threading.Lock()
    n = 0

    def b64(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, status, doc):
            data = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-GitHub-Request-Id", f"VMFAKE:{n:04d}")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            global n
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            jwt = self.headers.get("Authorization", "").removeprefix("Bearer ")
            head, claims, sig = jwt.split(".")
            try:
                PUB.verify(b64(sig), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
                ok = True
            except Exception:
                ok = False
            with lock:
                n += 1
                record = {"path": self.path, "body": body, "claims": json.loads(b64(claims)), "signed": ok,
                          "version": self.headers.get("X-GitHub-Api-Version")}
                with open(f"{STATE}/calls.jsonl", "a") as f:
                    f.write(json.dumps(record) + "\n")
                if not ok:
                    self.reply(401, {"message": "A JSON web token could not be decoded"})
                    return
                perms = {"metadata": "read", **body.get("permissions", {})}
                from datetime import datetime, timedelta, timezone
                exp = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
                answer = {"token": f"ghs_vmfake{n}", "expires_at": exp, "permissions": perms, "repository_selection": "all"}
                if body.get("repositories"):
                    answer["repository_selection"] = "selected"
                    answer["repositories"] = [{"name": r} for r in body["repositories"]]
                self.reply(201, answer)

    os.makedirs(STATE, exist_ok=True)
    srv = ThreadingHTTPServer(("0.0.0.0", 443), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[1], sys.argv[2])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
  '';

in
pkgs.testers.runNixOSTest {
  name = "hush-github-app";

  nodes.github = { nodes, ... }: {
    networking.firewall.allowedTCPPorts = [ 443 ];
    networking.firewall.allowedUDPPorts = [ 53 ];
    services.dnsmasq = {
      enable = true;
      resolveLocalQueries = false;
      settings = {
        no-resolv = true;
        address = [ "/api.github.com/${nodes.github.networking.primaryIPAddress}" ];
      };
    };
    systemd.services.fake-github = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3.withPackages (ps: [ ps.cryptography ])}/bin/python3 ${fakeGitHub} ${material}/leaf.pem ${material}/leaf.key ${material}/app.pub";
    };
  };

  nodes.minter = { nodes, ... }: {
    imports = [ self.nixosModules.hush ];
    security.pki.certificateFiles = [ "${material}/ca.pem" ];
    environment.systemPackages = [ pkgs.curl pkgs.nftables ];
    networking.nameservers = pkgs.lib.mkForce [ "127.0.0.1" ];
    services.dnsmasq = {
      enable = true;
      settings = {
        no-resolv = true;
        server = [ nodes.github.networking.primaryIPAddress ];
        listen-address = [ "127.0.0.1" ];
        bind-interfaces = true;
      };
    };
    environment.etc."hush-cred-test/identity" = { source = ./cred-test-identity.txt; mode = "0400"; };
    environment.etc."hush-gh-test/app.pem" = { source = "${material}/app.pem"; mode = "0400"; };

    users.users.gw = { isSystemUser = true; group = "gw"; };
    users.groups.gw = { };
    users.users.figaro = { isSystemUser = true; group = "figaro"; };
    users.groups.figaro = { };

    services.hush = {
      enable = true;
      credUsers = [ "figaro" ];
      inherit recipient;
      identityFile = "/etc/hush-cred-test/identity";
      instances.github-app = {
        kind = "github-app";
        inherit appId installationId;
        keyFile = "/etc/hush-gh-test/app.pem";
        exclusive = true;
        tags = [ "test" ];
        attrs = [ "github.app.vm-owner" ];
        permissions = { administration = "write"; contents = "write"; metadata = "read"; };
        audit = true;
      };
      instances.shared = { kind = "exec"; command = [ "${pkgs.coreutils}/bin/false" ]; };
      principals.gw = { users = [ "gw" ]; credentials = [ "github-app" ]; };
    };
  };

  testScript = { nodes, ... }: ''
    import json, urllib.parse

    start_all()
    github.wait_for_unit("fake-github.service")
    github.wait_for_unit("dnsmasq.service")
    github.wait_for_open_port(443)
    for u in ["hush-fence.service", "dnsmasq.service", "hush-admin.socket", "hush-cred.socket", "hush-gw.socket", "hush.service"]:
        minter.wait_for_unit(u)

    replies = []

    def calls():
        return [json.loads(l) for l in github.succeed("cat /run/fake/calls.jsonl 2>/dev/null || true").splitlines()]

    def cred(user, sock, narrow=None):
        q = "?narrow=" + urllib.parse.quote(narrow, safe="") if narrow is not None else ""
        out = minter.succeed(
            f"runuser -u {user} -- curl -s -H 'X-Request-Id: vm-req-{len(replies)}' -w '\\n%{{http_code}}' --unix-socket /run/hush/{sock}.sock 'http://m/cred/github-app{q}'"
        )
        body, status = out.rsplit("\n", 1)
        replies.append(body)
        return int(status), json.loads(body)

    with subtest("the key reaches hush.service alone"):
        unit = minter.succeed("systemctl cat hush.service | grep ^LoadCredential")
        assert "github-app-app-key:/etc/hush-gh-test/app.pem" in unit, unit
        minter.fail("runuser -u gw -- cat /etc/hush-gh-test/app.pem")

    with subtest("the gateway's principal gets a token narrowed to exactly what it asks"):
        contents = '{"permissions":{"contents":"write"},"repositories":["vm-alpha","vm-beta"]}'
        status, doc = cred("gw", "gw", contents)
        assert status == 200 and doc["token"].startswith("ghs_vmfake"), (status, doc)
        assert doc["narrow"] == json.loads(contents), doc
        status, doc2 = cred("gw", "gw", '{"permissions":{"administration":"write"}}')
        assert status == 200 and doc2["token"] != doc["token"], doc2
        seen = calls()
        assert len(seen) == 2, seen
        for c in seen:
            assert c["signed"], c
            assert c["path"] == "/app/installations/${installationId}/access_tokens", c
            assert c["claims"]["iss"] == ${appId}, c
            assert c["claims"]["exp"] - c["claims"]["iat"] == 600, c
            assert c["version"] == "2022-11-28", c
        assert seen[0]["body"] == json.loads(contents), seen[0]
        assert seen[1]["body"] == {"permissions": {"administration": "write"}}, seen[1]

    with subtest("the same narrowing within the hour is the cached token"):
        status, again = cred("gw", "gw", '{"repositories":["vm-beta","vm-alpha"],"permissions":{"contents":"write"}}')
        assert again["token"] == doc["token"] and len(calls()) == 2, again

    with subtest("a narrowing beyond the ceiling is refused and GitHub is not asked"):
        status, refused = cred("gw", "gw", '{"permissions":{"issues":"write"}}')
        assert status == 403 and refused["error"] == "narrow_exceeds_ceiling", refused
        assert len(calls()) == 2

    with subtest("no other socket serves it"):
        status, other = cred("figaro", "cred")
        assert status == 403 and other["error"] == "not_granted", other
        status, owner = cred("hush", "admin")
        assert status == 403 and owner["error"] == "not_granted", owner
        minter.fail("runuser -u figaro -- curl -sf --unix-socket /run/hush/gw.sock http://m/cred/github-app")
        assert len(calls()) == 2

    with subtest("status shows the instance ok, and no token"):
        out = minter.succeed("runuser -u hush -- curl -s --unix-socket /run/hush/admin.sock http://m/status")
        st = json.loads(out)["github-app"]
        assert st["kind"] == "github-app" and st["state"] == "ok", out
        assert "ghs_" not in out, out

    with subtest("the fence opens api.github.com to the minter"):
        minter.succeed("nft list set inet hush allow4 | grep -q ${nodes.github.networking.primaryIPAddress}")

    with subtest("the journal has the audit lines, never a token, the JWT or the key"):
        journal = minter.succeed("journalctl -u hush.service -o cat --no-pager")
        for line in [
            "cred: audit github-app principal=gw uid=",
            "-> 200 request=vm-req-0 narrow=sha256:",
            "cred: github-app: minted an installation token until",
            "cred: REFUSED a narrowing of github-app: issues=write is beyond this instance's permissions",
            "cred: REFUSED github-app on the owner socket: exclusive",
        ]:
            assert line in journal, (line, journal)
        for secret in ["ghs_vmfake", "eyJ", "PRIVATE KEY"]:
            assert secret not in journal, secret
        for body in replies:
            assert "PRIVATE KEY" not in body and "eyJ" not in body, body
  '';
}
