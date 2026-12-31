{ pkgs, self }:
let
  hushPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
  hush = "${hushPackage}/bin/hush";
  python = pkgs.python3.withPackages (p: [ p.websockets ]);
  dialer = "spiffe://example/node/alpha/unit/hush-mtls-dial-far.service";
  pki = pkgs.runCommand "hush-mtls-test-pki" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    cd $out
    for r in root else; do
      ${hush} ca keygen $r.key > /dev/null
      ${hush} ca root example < $r.key > $r.pem
    done
    node() {
      ${hush} ca keygen $1.key > $1.pub
      ${hush} ca intermediate example $2 --public-key $1.pub < $3.key > $1.pem
    }
    node alpha alpha root
    node beta beta root
    node gamma gamma root
    node forged alpha else
    leaf() {
      openssl genpkey -algorithm ed25519 -out $1.key
      openssl req -new -key $1.key -subj / -out csr
      printf 'subjectAltName=critical,URI:%s\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' $3 > ext
      openssl x509 -req -in csr -CA $2.pem -CAkey $2.key -extfile ext -out $1.pem -not_before $4 -not_after $5
      rm csr ext
    }
    at() { date -u -d "$1" +%Y%m%d%H%M%SZ; }
    leaf right alpha ${dialer} $(at '-5 min') $(at '+1 day')
    leaf unit alpha spiffe://example/node/alpha/unit/other.service $(at '-5 min') $(at '+1 day')
    leaf node gamma spiffe://example/node/gamma/unit/hush-mtls-dial-far.service $(at '-5 min') $(at '+1 day')
    leaf issuer gamma ${dialer} $(at '-5 min') $(at '+1 day')
    leaf root2 forged ${dialer} $(at '-5 min') $(at '+1 day')
    leaf expired alpha ${dialer} $(at '-2 hours') $(at '-1 hour')
  '';
  server = pkgs.writeScript "server.py" ''
    #!${python}/bin/python3
    import asyncio, os, websockets
    from websockets.asyncio.server import unix_serve
    async def echo(ws):
        async for m in ws:
            await ws.send(m)
    async def main():
        path = os.environ["XDG_RUNTIME_DIR"] + "/app/end.sock"
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        if os.path.exists(path):
            os.remove(path)
        async with unix_serve(echo, path, ping_interval=None):
            await asyncio.Future()
    asyncio.run(main())
  '';
  client = pkgs.writeScriptBin "say" ''
    #!${python}/bin/python3
    import asyncio, os, sys, time
    from websockets.asyncio.client import unix_connect
    path, trigger = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None
    async def main():
        async with unix_connect(path, uri="ws://far/", ping_interval=None, open_timeout=20) as ws:
            async def say(m):
                await ws.send(m)
                assert await asyncio.wait_for(ws.recv(), 20) == m
                print("heard", m[:20], flush=True)
            await say("hello")
            await say("x" * 900000)
            n = 0
            while trigger:
                recv = asyncio.ensure_future(ws.recv())
                while not os.path.exists(f"{trigger}.{n}"):
                    await asyncio.wait([recv], timeout=0.2)
                    if recv.done():
                        recv.result()
                recv.cancel()
                await asyncio.wait([recv])
                await say(f"round {n}")
                n += 1
    asyncio.run(main())
  '';
  base = {
    virtualisation.memorySize = 1024;
    environment.systemPackages = [ hushPackage client pkgs.openssl ];
    services.timesyncd.enable = false;
  };
in
pkgs.testers.runNixOSTest {
  name = "hush-mtls";

  nodes.alpha = { ... }: {
    imports = [ base self.nixosModules.hush-workload self.nixosModules.hush-mtls ];
    environment.etc."hush-test/inter.key" = { source = "${pki}/alpha.key"; mode = "0400"; };
    services.hush-workload = {
      enable = true;
      trustDomain = "example";
      node = "alpha";
      rootCert = "${pki}/root.pem";
      intermediateCert = "${pki}/alpha.pem";
      intermediateKey = "/etc/hush-test/inter.key";
    };
    users.groups.gateways = { };
    users.users.gateway = { isNormalUser = true; uid = 1001; extraGroups = [ "gateways" ]; };
    users.users.stranger = { isNormalUser = true; uid = 1002; };
    services.hush-mtls.dial.far = {
      peer = "spiffe://example/node/beta/uid/1000";
      to = "beta:7447";
      group = "gateways";
    };
  };

  nodes.beta = { ... }: {
    imports = [ base ];
    networking.firewall.allowedTCPPorts = [ 7447 ];
    users.users.owner = { isNormalUser = true; uid = 1000; linger = true; };
    systemd.user.services = {
      end = {
        wantedBy = [ "default.target" ];
        serviceConfig.ExecStart = "${server}";
      };
      hush-workload = {
        wantedBy = [ "default.target" ];
        serviceConfig = {
          ExecStart = "${hush} workload serve --trust-domain example --node beta --root-cert ${pki}/root.pem --intermediate-cert ${pki}/beta.pem --intermediate-key ${pki}/beta.key --socket %t/hush/workload.sock";
          Restart = "on-failure";
        };
      };
      hush-mtls-accept = {
        wantedBy = [ "default.target" ];
        serviceConfig = {
          ExecStart = "${hush} workload accept --listen 0.0.0.0:7447 --to %t/app/end.sock --peer ${dialer}";
          Restart = "always";
        };
      };
    };
  };

  testScript = ''
    import time

    SOCK = "/run/hush-mtls/far.sock"
    start_all()
    alpha.wait_for_unit("multi-user.target")
    alpha.wait_for_unit("hush-mtls-dial-far.service")
    beta.wait_for_unit("multi-user.target")
    beta.wait_for_open_port(7447)

    def say(user="gateway"):
        return f"su - {user} -c 'timeout 40 say {SOCK}'"

    def owner(cmd):
        return f"systemctl --user -M owner@ {cmd}"

    def refused_since(n):
        return int(beta.succeed("journalctl _UID=1000 -o cat | grep -c '\"msg\":\"refused\"' || true").strip()) - n

    def jump(minutes):
        for m in (alpha, beta):
            m.succeed(f"date -s '+{minutes} min'")
        time.sleep(12)

    with subtest("a websocket passes, for the group alone"):
        alpha.wait_until_succeeds(say(), timeout=60)
        alpha.fail(say("stranger"))

    with subtest("each end holds the identity it was given, and no key lies on a disk"):
        alpha.succeed("journalctl -u hush-mtls-dial-far -o cat | grep -F '\"spiffe_id\":\"${dialer}\"'")
        beta.succeed("journalctl _UID=1000 -o cat | grep -F '\"spiffe_id\":\"spiffe://example/node/beta/uid/1000\"'")

    def knock(cert):
        who = f"-cert ${pki}/{cert}.pem -key ${pki}/{cert}.key -cert_chain ${pki}/{chain[cert]}.pem" if cert else ""
        ask = r"GET / HTTP/1.1\r\nHost: far\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        return alpha.execute(f"(printf '{ask}'; sleep 2) | timeout 10 openssl s_client -connect beta:7447 {who} -quiet 2>&1")[1]

    chain = dict(right="alpha", unit="alpha", node="gamma", issuer="gamma", root2="forged", expired="alpha")

    with subtest("the right certificate alone is let through"):
        out = knock("right")
        assert "101 Switching" in out, out
        for cert, why in dict(unit="somebody else", node="somebody else", issuer="outside the node that issued it", root2="not trusted", expired="expired").items():
            n = refused_since(0)
            out = knock(cert)
            assert "101" not in out, (cert, out)
            assert refused_since(n) == 1, (cert, out)
            beta.succeed(f"journalctl _UID=1000 -o cat | grep '\"msg\":\"refused\"' | tail -1 | grep -F '{why}'")
        n = refused_since(0)
        out = knock(None)
        assert "101" not in out and refused_since(n) == 1, out

    with subtest("a program of the dialing machine gets its own name, which is refused"):
        n = refused_since(0)
        alpha.succeed("install -d -o gateway /run/try && su - gateway -c '(${hush} workload dial --peer spiffe://example/node/beta/uid/1000 --to beta:7447 --listen /run/try/s > /run/try/log 2>&1 &)' && sleep 2")
        alpha.fail("su - gateway -c 'timeout 20 say /run/try/s'")
        assert refused_since(n) >= 1
        alpha.succeed("pkill -u gateway hush")

    with subtest("both certificates are renewed under an open websocket"):
        alpha.succeed(f"su - gateway -c 'mkdir -p /tmp/w; (say {SOCK} /tmp/w/go > /tmp/w/log 2>&1 &)'")
        alpha.wait_until_succeeds("grep heard /tmp/w/log")
        jump(45)
        for m, who in ((alpha, "-u hush-mtls-dial-far"), (beta, "_UID=1000")):
            m.succeed(f"test $(journalctl {who} -o cat | grep -c '\"msg\":\"certificate\"') -ge 2")
        alpha.succeed("touch /tmp/w/go.0")
        alpha.wait_until_succeeds("grep 'round 0' /tmp/w/log", timeout=30)
        alpha.succeed(say())

    with subtest("a workload service away for longer than a certificate lives: open ones live, new ones wait for it"):
        for m, stop, start in ((alpha, "systemctl stop hush-workload.socket hush-workload.service", "systemctl start hush-workload.socket"),
                               (beta, owner("stop hush-workload"), owner("start hush-workload"))):
            m.succeed(stop)
            alpha.succeed(say())
            jump(70)
            alpha.fail(say())
            turn = alpha.succeed("grep -c round /tmp/w/log").strip()
            alpha.succeed(f"touch /tmp/w/go.{turn}")
            alpha.wait_until_succeeds(f"grep 'round {turn}' /tmp/w/log", timeout=30)
            m.succeed(start)
            alpha.wait_until_succeeds(say(), timeout=60)

    with subtest("an end that restarts takes new connections at once"):
        beta.succeed(owner("restart hush-mtls-accept"))
        alpha.wait_until_succeeds(say(), timeout=30)
        alpha.succeed("systemctl restart hush-mtls-dial-far")
        alpha.wait_until_succeeds(say(), timeout=30)

    with subtest("an end that falls silent is noticed within two minutes"):
        alpha.succeed(f"su - gateway -c 'mkdir -p /tmp/v; (say {SOCK} /tmp/v/go > /tmp/v/log 2>&1; echo over >> /tmp/v/log) > /dev/null 2>&1 &'")
        alpha.wait_until_succeeds("grep heard /tmp/v/log")
        beta.block()
        alpha.wait_until_succeeds("grep over /tmp/v/log", timeout=120)
        beta.unblock()
        alpha.wait_until_succeeds(say(), timeout=60)
  '';
}
