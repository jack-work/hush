# Changelog

## Unreleased

- `GET /cred/<audience>` on the workload socket hands a program its own token for that audience in the shape of any hush credential, `token` and `expires_at`. A program that reads credentials from a hush socket can so show who it is, with nothing to keep. [docs/identity-contracts.md](docs/identity-contracts.md), section 6
- `hush workload bundle` prints the trust bundle, for a service that verifies tokens on another machine.
- The whole Go suite is a flake check, `go`. A test that waited ten minutes where `/bin/true` is missing no longer needs it.

## 0.27.0

**Mutual TLS between machines**
- `hush workload accept` and `hush workload dial` are the two ends of a way between two machines. Each proves itself with a certificate of one hour from its own machine's workload service, names the one other identity it takes, and passes bytes. They renew by themselves; open connections live on. [docs/mutual-tls.md](docs/mutual-tls.md)
- The same for Go programs: the package `mtls`. For NixOS: `nixosModules.hush-mtls`.

**A certificate authority that already exists**
- A node's intermediate may be signed by your own CA instead of a hush root: RSA from 2048 bits, ECDSA P-256 and P-384, Ed25519, with CAs in between. `hush ca csr` writes the request, `hush ca check` says what a certificate lacks, `hush ca keygen --alg` makes the key. [docs/existing-ca.md](docs/existing-ca.md)
- `hush workload serve` takes several roots and a chain, and reads them again on SIGHUP, all or nothing, so roots change without a stop.

**To know before you upgrade**
- `svid.VerifyX509` wants the whole shape of a node's intermediate in the certificate that signed the leaf. Every intermediate hush has signed has it.
- The trust bundle carries `spiffe_refresh_hint` 300, and its `spiffe_sequence` is a clock. A client that has seen the new number refuses the bundle of an older hush until it restarts: when you go back, restart the clients.
- hush 0.26.3 and older refuses a whole bundle with an RSA or P-384 root in it, and chains longer than three. Upgrade every machine that verifies before you bring in such a root.

Earlier versions are described in their tags.
