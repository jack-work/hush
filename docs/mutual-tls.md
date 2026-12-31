# Mutual TLS between two machines

`hush workload accept` and `hush workload dial` are the two ends of one way between machines. Each asks the workload socket of its own machine for its certificate ([identity-contracts.md](identity-contracts.md)), names the one it wants to talk to, and passes bytes. What runs inside, HTTP or a websocket, is not looked at, and no name is added to it.

```
program > unix socket > hush workload dial ==mutual TLS==> hush workload accept > unix socket > program
```

```
hush workload accept --listen 192.0.2.10:7447 --to /run/app/app.sock --peer spiffe://example/node/alpha/unit/hush-mtls-dial-app.service
hush workload dial --to 192.0.2.10:7447 --peer spiffe://example/node/beta/uid/1000 --listen /run/user/1000/app.sock
```

- **Who.** `--peer` is a whole SPIFFE ID. `accept` takes the flag more than once. The other end is checked with `svid`: its node must be the one that issued its certificate, which a stock verifier does not see. TLS 1.3 only, no resumption, so each connection is checked.
- **Certificates** last an hour, stay in memory, and are replaced after two thirds of it, each time with a new key. A connection is checked when it opens and lives on past the certificate it began with. To end the open ones, restart an end.
- **The trust bundle** is read again with each certificate and at least every five minutes: a root taken out of it is no longer trusted for new connections.
- **Without the workload service** the certificate in hand is used until it expires. After that new connections fail and open ones live; the first connection after the service is back works.
- **A silent peer** (a machine asleep, a cable out) is given up after about a minute.
- **Who may use the way** is who may open the socket of `dial`. The identity is that of the `dial` process, not of the program behind it.

`dial` adopts a socket from systemd. On NixOS:

```nix
imports = [ hush.nixosModules.hush-workload hush.nixosModules.hush-mtls ];
services.hush-mtls.dial.app = {
  peer = "spiffe://example/node/beta/uid/1000";
  to = "192.0.2.10:7447";
  group = "app-clients";          # opens /run/hush-mtls/app.sock
};
services.hush-mtls.accept.app = { peers = [ "..." ]; listen = "192.0.2.10:7447"; to = "/run/app/app.sock"; };
```

The units are `hush-mtls-dial-<name>.service` and `hush-mtls-accept-<name>.service`, and so are their identities: `/node/<node>/unit/hush-mtls-dial-<name>.service`.

A program that wants to be an end itself imports `mtls`:

```go
src := mtls.NewSource(workload.NewClient("example", workload.SocketPath()))
go src.KeepRenewed(ctx)
conn, err := src.Dial(ctx, "192.0.2.10:7447", peer)   // or tls.Server(c, src.ServerConfig(peer))
```
