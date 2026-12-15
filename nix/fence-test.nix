{ pkgs, self }:
let
  common = import ./cred-test-common.nix { inherit pkgs; };
  inherit (common) recipient;

  egress = [
    { row = "root reaches a token endpoint"; user = "root"; url = "https://tokens.test/"; expect = "open"; }
    { row = "root reaches a host outside the fence"; user = "root"; url = "https://forbidden.test/"; expect = "open"; }
    { row = "another user reaches a host outside the fence"; user = "figaro"; url = "https://forbidden.test/"; expect = "open"; }
    { row = "the minter reaches its token endpoint"; user = "hush"; url = "https://tokens.test/"; expect = "open"; }
    { row = "the minter is refused a host outside the fence"; user = "hush"; url = "https://forbidden.test/"; expect = "refused"; }
  ];

  preFix = pkgs.writeText "pre-fix-fence.nft" ''
    table inet hush
    delete table inet hush
    table inet hush {
      set allow4 { type ipv4_addr; }
      set allow6 { type ipv6_addr; }
      chain out {
        type filter hook output priority 0; policy accept;
        meta skuid != 476 accept
        ct state established,related accept
        ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 53 accept
        ip daddr @allow4 tcp dport 443 accept
        ip6 daddr @allow6 tcp dport 443 accept
        counter reject
      }
    }
  '';

  join = pkgs.writeText "join.py" ''
    import socket, struct, sys, time
    group, dev = sys.argv[1], sys.argv[2]
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", socket.if_nametoindex(dev)))
    time.sleep(2)
  '';
in
pkgs.testers.runNixOSTest {
  name = "hush-fence";

  nodes.endpoint = common.endpoint;

  nodes.minter = {
    imports = [ self.nixosModules.hush common.minterBase ];
    users.users.figaro = { isSystemUser = true; group = "figaro"; };
    users.groups.figaro = { };
    specialisation.moved.configuration.services.hush.egress.resolvers = [ "127.0.0.1" "192.0.2.53" ];
    services.hush = {
      enable = true;
      inherit recipient;
      identityFile = "/etc/hush-cred-test/identity";
      instances.anthropic-work = {
        kind = "refresh_token";
        clientId = "test-client";
        authorizeUrl = "https://claude.test/oauth/authorize";
        tokenUrl = "https://tokens.test/v1/oauth/token";
        redirectUri = "https://tokens.test/oauth/code/callback";
        scopes = "user:inference";
      };
    };
  };

  testScript = { nodes, ... }: ''
    import json, re

    def snmp6(counter):
        return int(minter.succeed(f"awk '$1 == \"{counter}\" {{ print $2 }}' /proc/net/snmp6").strip())

    def ns_passes():
        minter.succeed("ip -6 neigh flush dev eth1")
        endpoint.succeed("ip -6 neigh flush dev eth1")
        return minter.execute(f"ping -6 -c 1 -W 5 {peer}")[0] == 0

    def minter_pid():
        pid = minter.succeed("systemctl show -P MainPID hush.service").strip()
        assert pid != "0", "the minter is not running"
        return pid

    def fence():
        return minter.succeed("nft list table inet hush")

    def egress_rows():
        for row in json.loads(${builtins.toJSON (builtins.toJSON egress)}):
            status, out = minter.execute(f"runuser -u {row['user']} -- curl -sf --max-time 5 {row['url']}")
            got = "open" if status == 0 else "refused"
            assert got == row["expect"], (row, got, out)

    def v6(node):
        found = re.search(r"inet6 ([0-9a-f:]+)/", node.succeed("ip -6 -o addr show dev eth1 scope global"))
        assert found is not None
        return found.group(1)

    start_all()
    endpoint.wait_for_unit("fake-endpoint.service")
    endpoint.wait_for_unit("dnsmasq.service")
    endpoint.wait_for_open_port(443)
    for u in ["hush-fence.service", "dnsmasq.service", "hush.service"]:
        minter.wait_for_unit(u)
    for node in [minter, endpoint]:
        node.wait_until_succeeds("ip -6 -o addr show dev eth1 scope global | grep -v tentative | grep -q inet6")
    peer = v6(endpoint)

    with subtest("egress rows: the fence holds the minter's uid and no other"):
        egress_rows()

    with subtest("socketless kernel packets pass: neighbour solicitation"):
        solicits = snmp6("Icmp6OutNeighborSolicits")
        assert ns_passes(), "ping over IPv6 failed with no cached neighbour"
        assert snmp6("Icmp6OutNeighborSolicits") > solicits, "the kernel sent no neighbour solicitation"

    with subtest("socketless kernel packets pass: MLD report on a group join"):
        reports = snmp6("Icmp6OutMLDv2Reports")
        minter.succeed("${pkgs.python3}/bin/python3 ${join} ff12::f1c5 eth1")
        assert snmp6("Icmp6OutMLDv2Reports") > reports, "the kernel sent no MLD report on a group join"

    with subtest("a reload turns the pre-fix table into the fixed one in place"):
        pid = minter_pid()
        minter.succeed("nft -f ${preFix}")
        assert not ns_passes(), "the pre-fix table let a neighbour solicitation out; this row proves nothing"
        minter.succeed("nft add element inet hush allow4 { 192.0.2.10, ${nodes.endpoint.networking.primaryIPAddress} }")
        minter.succeed("systemctl reload hush-fence.service")
        table = fence()
        assert "meta skuid 476 jump fenced" in table and "!=" not in table, table
        assert "192.0.2.10" in minter.succeed("nft list set inet hush allow4"), "the reload emptied the allow set"
        assert ns_passes(), "ping over IPv6 failed after the reload"
        assert minter_pid() == pid, "the reload restarted the minter"
        egress_rows()

    with subtest("a switch that changes the fence reloads it and leaves the minter running"):
        pid = minter_pid()
        out = minter.succeed("/run/current-system/specialisation/moved/bin/switch-to-configuration test 2>&1")
        print(out)
        reloaded = [l for l in out.splitlines() if l.startswith("reloading the following units: ")]
        assert len(reloaded) == 1 and "hush-fence.service" in reloaded[0].split(": ", 1)[1].split(", "), out
        for line in out.splitlines():
            if line.startswith(("stopping the following units", "restarting the following units", "starting the following units")):
                assert "hush" not in line, line
        table = fence()
        assert "ip daddr 192.0.2.53" in table and table.count("meta skuid 476 jump fenced") == 1, table
        assert "192.0.2.10" in minter.succeed("nft list set inet hush allow4"), "the switch emptied the allow set"
        assert minter_pid() == pid, "the switch restarted the minter"
        assert ns_passes(), "ping over IPv6 failed after the switch"
        egress_rows()
  '';
}
