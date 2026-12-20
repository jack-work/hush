{ pkgs, self }:
let
  common = import ./cred-test-common.nix { inherit pkgs; };
  inherit (common) recipient forbiddenIP ptyLogin;

  # Connects to the LoadCredential socket the way systemd does (bound to "\0<random>/unit/<unit>/<id>"), or from an
  # unbound address when no unit is given, and prints how many bytes came back.
  lcPeer = pkgs.writeText "lc-peer.py" ''
    import os, socket, sys
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if len(sys.argv) > 2:
        s.bind(f"\0forged{os.getpid()}/unit/{sys.argv[2]}/{sys.argv[3]}")
    s.settimeout(20)
    s.connect(sys.argv[1])
    got = b""
    while True:
        try:
            chunk = s.recv(4096)
        except ConnectionResetError:
            break
        if not chunk:
            break
        got += chunk
    print(len(got))
  '';

  # A unit that reads credentials through the socket and copies what it got (possibly nothing) to /run/lc.
  lcUnit = name: ids: {
    serviceConfig = {
      Type = "oneshot";
      LoadCredential = map (id: "${id}:/run/hush/systemd.sock") ids;
      ExecStart = "${pkgs.bash}/bin/bash -c '${pkgs.lib.concatMapStrings (id: "${pkgs.coreutils}/bin/cp %d/${id} /run/lc/${name}-${id}; ") ids}'";
      RuntimeDirectory = "lc";
      RuntimeDirectoryPreserve = true;
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "hush";

  nodes.endpoint = common.endpoint;

  nodes.minter = { nodes, ... }: {
    imports = [ self.nixosModules.hush common.minterBase ];
    users.users.figaro = { isSystemUser = true; group = "figaro"; };
    users.groups.figaro = { };
    users.users.user1 = { isNormalUser = true; };
    users.users.intruder = { isSystemUser = true; group = "intruder"; extraGroups = [ "figaro" "hush" ]; };
    users.groups.intruder = { };
    users.users.outsider = { isSystemUser = true; group = "outsider"; };
    users.groups.outsider = { };

    # credUsers is left at its default, [ "figaro" ].
    services.hush = {
      enable = true;
      dropUsers = [ "user1" ];
      inherit recipient;
      identityFile = "/etc/hush-cred-test/identity";
      instances.anthropic-work = {
        kind = "refresh_token";
        clientId = "test-client";
        authorizeUrl = "https://claude.test/oauth/authorize";
        tokenUrl = "https://tokens.test/v1/oauth/token";
        redirectUri = "https://tokens.test/oauth/code/callback";
        scopes = "user:inference";
        audit = true;
      };
      instances.chatgpt-main.kind = "chatgpt";
      instances.fakelabs = { kind = "static"; lease = "10m"; audit = true; exclusive = true; };
      # A principal with its own socket: outsider may read anthropic-work and fakelabs there and nothing else.
      principals.builder = { users = [ "outsider" ]; credentials = [ "anthropic-work" "fakelabs" ]; };
      # LoadCredential: lc-granted may read anthropic-work as "token" and nothing else; lc-ungranted has no grant.
      unitGrants."lc-granted.service".token = "anthropic-work";
    };
    systemd.services.lc-granted = lcUnit "granted" [ "token" "other" ];
    systemd.services.lc-ungranted = lcUnit "ungranted" [ "token" ];

    systemd.services.local-http = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server --bind 127.0.0.1 8080 --directory /etc";
    };

    environment.etc."restic-pw".text = "test";
    services.restic.backups.vmtest = {
      repository = "/srv/restic";
      passwordFile = "/etc/restic-pw";
      paths = [ "/var/lib" ];
      initialize = true;
      timerConfig = null;
    };
    systemd.tmpfiles.rules = [ "f /var/lib/backup-control/present 0644 root root - here" ];
  };

  testScript = { nodes, ... }: ''
    import json, time

    CANARY = "rt-canary-vm"
    replies = []

    def cred(user, expect_status=None):
        out = minter.succeed(
            f"runuser -u {user} -- curl -s -w '\\n%{{http_code}}' --unix-socket /run/hush/cred.sock http://m/cred/anthropic-work"
        )
        body, status = out.rsplit("\n", 1)
        replies.append(body)
        if expect_status is not None:
            assert int(status) == expect_status, f"{user}: {status} {body}"
        return int(status), json.loads(body)

    def fake(key, value):
        endpoint.succeed(f"echo {value} > /run/fake/{key}")

    def count(name):
        return int(endpoint.succeed(f"cat /run/fake/{name} 2>/dev/null || echo 0").strip())

    def sign_in(expires_in, *args):
        # login refuses while `cred serve` owns the state (.credential-owner.lock): stop the owner first, as an operator would.
        fake("login_expires_in", expires_in)
        minter.succeed("systemctl stop hush-cred.socket hush-drop.socket hush-admin.socket hush-builder.socket hush-loadcredential.socket hush.service")
        print(minter.succeed("${pkgs.python3}/bin/python3 ${ptyLogin} hush " + " ".join(args)))
        minter.succeed("systemctl start hush-cred.socket hush-drop.socket hush-admin.socket hush-builder.socket hush-loadcredential.socket")

    start_all()
    endpoint.wait_for_unit("fake-endpoint.service")
    endpoint.wait_for_unit("dnsmasq.service")
    endpoint.wait_for_open_port(443)
    for u in ["hush-fence.service", "dnsmasq.service", "hush-cred.socket", "hush-drop.socket", "hush-admin.socket", "hush-builder.socket", "hush-loadcredential.socket", "hush.service", "local-http.service"]:
        minter.wait_for_unit(u)
    minter.wait_for_open_port(8080)

    with subtest("sockets: 0600 hush, each opened to its users by a uid ACL only"):
        for sock, user in [("cred", "figaro"), ("drop", "user1"), ("admin", None)]:
            path = f"/run/hush/{sock}.sock"
            minter.succeed(f"test \"$(stat -c '%U %G' {path})\" = 'hush hush'")
            acl = minter.succeed(f"getfacl -p {path}").splitlines()
            for line in ["user::rw-", "group::---", "other::---"]:
                assert line in acl, (path, acl)
            named = [l for l in acl if l.startswith("user:") and not l.startswith("user::")]
            assert named == ([f"user:{user}:rw-"] if user else []), (path, acl)
        minter.succeed("test \"$(id -u hush)\" = 476")
        minter.fail("id hush-cred")

    with subtest("(iii) the egress fence: DNS and resolved token endpoints only"):
        minter.succeed("curl -sf --max-time 5 https://forbidden.test/")
        minter.succeed("curl -sf --max-time 5 http://127.0.0.1:8080/")
        minter.succeed("runuser -u hush -- curl -sf --max-time 5 https://tokens.test/")
        minter.fail("runuser -u hush -- curl -sf --max-time 5 https://forbidden.test/")
        minter.fail("runuser -u hush -- curl -sf --max-time 5 https://${forbiddenIP}/")
        minter.fail("runuser -u hush -- curl -sf --max-time 5 http://127.0.0.1:8080/")
        minter.succeed("nft list set inet hush allow4 | grep -q ${nodes.endpoint.networking.primaryIPAddress}")
        minter.fail("nft list set inet hush allow4 | grep -q ${forbiddenIP}")

    with subtest("before sign-in: sign-in needed"):
        status, doc = cred("figaro", 503)
        assert doc["reason"] == "sign-in needed", doc

    with subtest("(v) login refuses a piped code"):
        out = minter.fail("echo 'the-code#x' | runuser -u hush -- hush-cred login anthropic-work 2>&1")
        assert "not a terminal" in out, out
        assert count("logins") == 0

    with subtest("(v) login reads code#state from the terminal"):
        # An hour-long token: nothing below refreshes it until a subtest asks for that (wait on state, not time).
        sign_in(3600)
        assert count("logins") == 1
        status, doc = cred("figaro", 200)
        assert doc["token"] == "at-login-1", doc

    with subtest("principal socket: 0600 hush plus a uid ACL, its grant only"):
        # 0600 plus one named-user entry: stat shows the ACL mask in the group bits, so read the ACL itself.
        minter.succeed("test \"$(stat -c '%U' /run/hush/builder.sock)\" = 'hush'")
        acl = minter.succeed("getfacl -p /run/hush/builder.sock")
        for line in ["user::rw-", "user:outsider:rw-", "group::---", "other::---"]:
            assert line in acl.splitlines(), acl
        out = minter.succeed("runuser -u outsider -- curl -s --unix-socket /run/hush/builder.sock http://m/cred/anthropic-work")
        replies.append(out)
        assert json.loads(out)["token"] == "at-login-1", out
        out = minter.succeed("runuser -u outsider -- curl -s -w '\n%{http_code}' --unix-socket /run/hush/builder.sock http://m/cred/not-granted")
        body, status = out.rsplit("\n", 1)
        assert status == "403" and json.loads(body)["error"] == "not_granted", out
        minter.fail("runuser -u figaro -- curl -sf --unix-socket /run/hush/builder.sock http://m/cred/anthropic-work")
        journal = minter.succeed("journalctl -u hush.service -o cat --no-pager")
        assert "cred: audit anthropic-work principal=builder" in journal, journal
        assert "at-login-1" not in journal, "a token reached the journal"

    def call(user, sock, method, path, body=None):
        data = f" -H 'Content-Type: application/json' -d '{body}'" if body is not None else ""
        out = minter.succeed(
            f"runuser -u {user} -- curl -s -X {method}{data} -w '\\n%{{http_code}}' --unix-socket /run/hush/{sock}.sock http://m{path}"
        )
        body, status = out.rsplit("\n", 1)
        replies.append(body)
        return int(status), json.loads(body)

    def wait_due():
        # A GET refreshes once fewer than 30 s (the serve floor) remain; /status itself never refreshes.
        for _ in range(120):
            status, doc = call("hush", "admin", "GET", "/status")
            if doc["anthropic-work"]["expires_at"] - int(minter.succeed("date +%s")) < 30:
                return
            time.sleep(0.5)
        raise AssertionError(f"anthropic-work never came due: {doc}")

    def figaro_gets(tag, together):
        # 20 GET /cred calls from inside the VM in one command: a second or two, whatever the driver's latency.
        sep = " &" if together else ";"
        minter.succeed(
            "for i in $(seq 20); do runuser -u figaro -- curl -s --unix-socket /run/hush/cred.sock "
            f"http://m/cred/anthropic-work > /tmp/{tag}$i{sep} done; wait"
        )
        bodies = [minter.succeed(f"cat /tmp/{tag}{i}") for i in range(1, 21)]
        replies.extend(bodies)
        return bodies

    with subtest("cred socket: figaro's uid only; groups and other uids are refused"):
        status, doc = cred("figaro", 200)
        assert doc["token"] == "at-login-1", doc
        for user in ["intruder", "outsider", "user1"]:
            minter.fail(f"runuser -u {user} -- curl -s --unix-socket /run/hush/cred.sock http://m/cred/anthropic-work")
        # root passes the file mode; the SO_PEERCRED check in the server refuses it.
        status, doc = cred("root", 403)
        assert "token" not in doc, doc
        status, doc = call("figaro", "cred", "GET", "/status")
        assert status == 404 and "token" not in doc, doc
        status, doc = call("figaro", "cred", "POST", "/login-start/chatgpt-main", "{}")
        assert status == 404, doc
        status, doc = call("figaro", "cred", "POST", "/refresh/anthropic-work", "{}")
        assert status == 404, doc

    with subtest("drop box: a drop user signs in and refreshes, and can read nothing back"):
        status, doc = call("user1", "drop", "POST", "/login-start/chatgpt-main", "{}")
        assert status == 200 and doc["status"] == "started", doc
        assert sorted(doc) == ["authorize_url", "handle", "status"], doc
        assert doc["authorize_url"].startswith("https://auth.openai.com/oauth/authorize?"), doc
        status, doc = call("user1", "drop", "POST", "/login-complete/chatgpt-main", '{"handle":"not-the-handle","code":"c"}')
        assert status == 400 and doc["error"] == "invalid_session", doc
        for name in ["anthropic-work", "chatgpt-main"]:
            status, doc = call("user1", "drop", "GET", f"/cred/{name}")
            assert status == 403 and doc["error"] == "not_granted" and "token" not in doc, doc
        status, doc = call("user1", "drop", "GET", "/status")
        assert status == 404, doc
        # The sign-in started above holds chatgpt-main, so this reaches the refresh route without touching upstream.
        status, doc = call("user1", "drop", "POST", "/refresh/chatgpt-main", "{}")
        assert status == 409 and doc["error"] == "operation_busy" and "token" not in doc, doc
        for user in ["figaro", "intruder", "outsider"]:
            minter.fail(f"runuser -u {user} -- curl -s --unix-socket /run/hush/drop.sock http://m/status")
        status, doc = call("root", "drop", "POST", "/login-start/chatgpt-main", "{}")
        assert status == 403, doc

    with subtest("static: a drop user puts a key; only a principal that lists it reads it"):
        KEY = "fk-vm-static-5e2d81c0a7"
        status, doc = call("figaro", "cred", "GET", "/cred/fakelabs")
        assert status == 403 and doc["error"] == "not_granted", doc
        status, doc = call("outsider", "builder", "GET", "/cred/fakelabs")
        assert status == 503 and doc["reason"] == "sign-in needed", doc
        status, doc = call("figaro", "cred", "PUT", "/secret/fakelabs", f'{{"secret":"{KEY}"}}')
        assert status == 404, doc
        status, doc = call("root", "drop", "PUT", "/secret/fakelabs", f'{{"secret":"{KEY}"}}')
        assert status == 403, doc
        status, doc = call("user1", "drop", "PUT", "/secret/anthropic-work", f'{{"secret":"{KEY}"}}')
        assert status == 404, doc
        status, doc = call("user1", "drop", "PUT", "/secret/fakelabs", f'{{"secret":"{KEY}"}}')
        assert status == 200 and doc == {"stored": True}, doc
        before = int(minter.succeed("date +%s"))
        status, doc = call("outsider", "builder", "GET", "/cred/fakelabs")
        assert status == 200 and doc["token"] == KEY and 590 <= doc["expires_at"] - before <= 610, doc
        for user, sock in [("figaro", "cred"), ("user1", "drop")]:
            status, doc = call(user, sock, "GET", "/cred/fakelabs")
            assert status == 403 and doc["error"] == "not_granted" and KEY not in json.dumps(doc), (user, doc)
        minter.succeed("test \"$(stat -c '%U %a' /var/lib/hush/secret/fakelabs)\" = 'hush 600'")
        minter.fail(f"grep -rq {KEY} /var/lib/hush")
        minter.succeed("systemctl restart hush.service")
        status, doc = call("outsider", "builder", "GET", "/cred/fakelabs")
        assert status == 200 and doc["token"] == KEY, doc
        journal = minter.succeed("journalctl -u hush.service -o cat --no-pager")
        assert "cred: fakelabs: secret put by uid" in journal and "cred: audit fakelabs principal=builder" in journal, journal
        assert KEY not in journal, "a static key reached the journal"

    with subtest("admin socket: the hush uid reads status; nobody else"):
        status, doc = call("hush", "admin", "GET", "/status")
        assert status == 200, doc
        assert doc["anthropic-work"]["state"] == "ok" and doc["anthropic-work"]["expires_at"] > 0, doc
        assert doc["chatgpt-main"]["state"] == "unminted", doc
        # No token value and no token field; the word itself may appear in a failing reason ("token expired ...").
        assert "at-login-1" not in json.dumps(doc) and all("token" not in e for e in doc.values()), doc
        for user in ["figaro", "user1", "intruder"]:
            minter.fail(f"runuser -u {user} -- curl -s --unix-socket /run/hush/admin.sock http://m/status")
        status, doc = call("root", "admin", "GET", "/status")
        assert status == 403, doc

    with subtest("(ii) N concurrent calls during a refresh cost one POST"):
        # A 35 s sign-in comes due within 5 s (fewer than 30 s left); the background renewal waits at least a minute.
        sign_in(35, "--replace")
        wait_due()
        fake("mode", "slow")
        fake("expires_in", 45)
        bodies = figaro_gets("r", together=True)
        assert count("posts") == 1, count("posts")
        for body in bodies:
            assert json.loads(body)["token"] == "at-1", body

    with subtest("(ii) repeated calls cannot storm the endpoint"):
        fake("mode", "ok")
        # Due again (at-1 lives 45 s) about 15 s after the refresh above, so the 30 s pacing window has ~15 s left.
        # The calls run inside the VM in one go: driver round trips (seconds each on a loaded worker) cannot carry
        # them past the window, which is what failed before.
        wait_due()
        figaro_gets("s", together=False)
        assert count("posts") == 1, count("posts")

    with subtest("persist-before-use: killed between the POST and the write"):
        fake("mode", "hang")
        minter.succeed("systemctl restart hush.service")
        minter.succeed("setsid sh -c 'runuser -u figaro -- curl -s --max-time 30 --unix-socket /run/hush/cred.sock http://m/cred/anthropic-work > /tmp/killed 2>&1' >/dev/null 2>&1 < /dev/null &")
        endpoint.wait_until_succeeds("test $(cat /run/fake/posts) = 2")
        minter.succeed("systemctl kill -s KILL hush.service")
        fake("mode", "ok")
        fake("expires_in", 45)
        minter.succeed("systemctl restart hush.service")
        status, doc = cred("figaro", 200)
        assert doc["token"] == "at-3", doc
        last = endpoint.succeed("cat /run/fake/last_refresh").strip()
        assert last == "rt-canary-vm-7c1e9f3a2b-1", f"the next life refreshed with {last}, not the persisted token"
        assert "at-killed" not in minter.succeed("cat /tmp/killed")

    with subtest("(i) the token endpoint's echo of a refresh token stays inside"):
        wait_due()
        fake("mode", "fail-echo")
        minter.succeed("systemctl restart hush.service")
        cred("figaro")
        assert count("posts") == 4, count("posts")
        fake("mode", "refuse-echo")
        minter.succeed("systemctl restart hush.service")
        status, doc = cred("figaro", 503)
        assert doc["reason"] == "sign-in needed", doc
        assert endpoint.succeed("cat /run/fake/last_refresh").startswith(CANARY), "the canary never reached the endpoint"
        journal = minter.succeed("journalctl -o cat --no-pager")
        assert CANARY not in journal, "a refresh token reached the journal"
        for body in replies:
            assert CANARY not in body, body
        minter.fail("grep -r rt-canary-vm /var/lib/hush")

    with subtest("(iv) the state directory is left out of backups"):
        minter.succeed("systemctl start restic-backups-vmtest.service")
        listing = minter.succeed("restic -r /srv/restic --password-file /etc/restic-pw ls latest")
        assert "/var/lib/backup-control/present" in listing, "CONTROL: the backup missed /var/lib"
        assert "/var/lib/hush" not in listing, "the minter's state was backed up"

    with subtest("LoadCredential socket: a granted unit gets the raw token; anything else gets nothing"):
        # Last, on a fresh hour-long sign-in.
        fake("mode", "ok")
        sign_in(3600, "--replace")
        minter.succeed("test \"$(stat -c '%U %a' /run/hush/systemd.sock)\" = 'hush 600'")
        minter.succeed("systemctl start lc-granted.service lc-ungranted.service")
        got = minter.succeed("cat /run/lc/granted-token")
        assert got == "at-login-3", got
        # Refused: systemd starts the unit with an EMPTY credential file.
        minter.succeed("test -e /run/lc/granted-other && test ! -s /run/lc/granted-other")
        minter.succeed("test -e /run/lc/ungranted-token && test ! -s /run/lc/ungranted-token")
        # Control: root (the manager's uid) with the granted unit's address is served.
        assert minter.succeed("${pkgs.python3}/bin/python3 ${lcPeer} /run/hush/systemd.sock lc-granted.service token").strip() == "10"
        # The same forged address from the hush uid (it owns the socket, so it can connect): the uid check refuses it.
        assert minter.succeed("runuser -u hush -- ${pkgs.python3}/bin/python3 ${lcPeer} /run/hush/systemd.sock lc-granted.service token").strip() == "0"
        # Root without systemd's address: nothing.
        assert minter.succeed("${pkgs.python3}/bin/python3 ${lcPeer} /run/hush/systemd.sock").strip() == "0"
        # Anyone else cannot connect at all (0600).
        minter.fail("runuser -u figaro -- ${pkgs.python3}/bin/python3 ${lcPeer} /run/hush/systemd.sock lc-granted.service token")
        journal = minter.succeed("journalctl -u hush.service -o cat --no-pager")
        for line in ['systemd: delivered anthropic-work to lc-granted.service as "token"',
                     'systemd: REFUSED lc-granted.service credential "other": no grant',
                     'systemd: REFUSED lc-ungranted.service credential "token": no grant',
                     "systemd: REFUSED uid 476 (only the system manager, uid 0)",
                     "systemd: REFUSED a peer whose address is not systemd's /unit/<unit>/<id>",
                     "cred: audit anthropic-work principal=systemd:lc-granted.service uid=0 -> 200"]:
            assert line in journal, (line, journal)
        assert "at-login-3" not in journal, "a token reached the journal"
  '';
}
