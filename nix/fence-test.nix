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

  testScript = ''
    import json, re

    def snmp6(counter):
        return int(minter.succeed(f"awk '$1 == \"{counter}\" {{ print $2 }}' /proc/net/snmp6").strip())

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
        for row in json.loads(${builtins.toJSON (builtins.toJSON egress)}):
            status, out = minter.execute(f"runuser -u {row['user']} -- curl -sf --max-time 5 {row['url']}")
            got = "open" if status == 0 else "refused"
            assert got == row["expect"], (row, got, out)

    with subtest("socketless kernel packets pass: neighbour solicitation"):
        solicits = snmp6("Icmp6OutNeighborSolicits")
        minter.succeed("ip -6 neigh flush dev eth1")
        endpoint.succeed("ip -6 neigh flush dev eth1")
        minter.succeed(f"ping -6 -c 1 -W 5 {peer}")
        assert snmp6("Icmp6OutNeighborSolicits") > solicits, "the kernel sent no neighbour solicitation"

    with subtest("socketless kernel packets pass: MLD report on a group join"):
        reports = snmp6("Icmp6OutMLDv2Reports")
        minter.succeed("${pkgs.python3}/bin/python3 ${join} ff12::f1c5 eth1")
        assert snmp6("Icmp6OutMLDv2Reports") > reports, "the kernel sent no MLD report on a group join"
  '';
}
