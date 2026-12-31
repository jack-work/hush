# hush: current state

A map of the code as it stands, for whoever picks hush up next. Every claim
names the file that holds it; when this page and the code disagree, the code
wins and this page is the bug.

## What hush is

One Go binary (module `github.com/jack-work/hush`) with three jobs:

1. **The agent**, per user: holds an age identity in memory and answers secret
   and OAuth requests on a unix socket.
2. **The minter**, `hush cred serve`, per host: keeps plan sign-ins (ChatGPT,
   Anthropic, Copilot, Antigravity, any refresh-token OAuth app, or a token
   another tool keeps) and serves short-lived bearers to named uids.
3. **The CA and workload agent**: a root, node intermediates, X.509 and JWT
   SVIDs, a trust bundle and SSH user certificates, under the contracts in
   [identity-contracts.md](identity-contracts.md).

The minter and workload attestation are Linux only (`//go:build linux` in
`internal/credserve`, `workload`, most of `internal/daemon`); the agent also
builds for macOS and Windows (`flake.nix`, `internal/daemon/daemon_windows.go`).

## Packages

Public (importable):

| package | what it is |
|---|---|
| `client` | socket client of the agent: Decrypt, Encrypt, Status, Version, Grants, Ping, Shutdown, the OAuth calls; `DefaultSocket` |
| `config` | directory and config resolution, `hush.toml`, `AppDirs` for embedders |
| `managed` | embed hush: embedded mode (own identity, agent and dirs) or external mode (use the user's) |
| `spiffeid` | SPIFFE ID type, trust domain and path validation |
| `bundle` | the JWK-set trust bundle; `spiffe_sequence` only grows |
| `svid` | `VerifyX509`, `VerifyJWT`: a subject must sit under its issuer's `/node/<node>/` |
| `ca` | root, node intermediate, node leaf, X.509-SVID, JWT-SVID, SSH user certificate; the TTL constants |
| `workload` | the workload socket server, attestation (pid, uid, cgroup, machined), policies, client |
| `mtls` | mutual TLS with the workload's certificates: a source that renews them, dial, accept, a relay |

Internal:

| package | what it is |
|---|---|
| `internal/cli` | every cobra command, the command spec loader, shim dispatch |
| `internal/agent` | the agent: socket loop, ops, TTL, socket activation, spawn |
| `internal/credserve` | the minter: config, server, principal sockets, LoadCredential socket, consent grants, remote sign-in, `exec` kind, status, egress fence, state lock, drain |
| `internal/oauth` | the credential manager: persist before publish (a pair whose write failed is kept in memory and written again), single flight, proactive refresh, relogin latch, leases, the compiled-in grants |
| `internal/daemon` | detached agent spawn with the identity over an inherited pipe, transient systemd scope |
| `internal/unlock` | passphrase sources: `auto`, `passphrase`, `keyring`, `exec`, `file` |
| `internal/identity`, `secrets`, `singleton`, `oskeyring`, `units`, `version` | identity holder with zeroing, per-value age encryption, flock single instance, OS keyring, the embedded user units, build version |
| `interop` | its own `go.mod`: checks the SVID and bundle shapes against go-spiffe |
| `e2e` | hermetic end-to-end tests of the built binary |
| `nix/` | `cred-module.nix` (`services.hush`, and the old `services.hush-cred`), `workload-module.nix`, `mtls-module.nix`, the checks |

## Commands (`internal/cli`)

A first argument that is not a built-in is a command name
(`internal/cli/root.go`); an argv[0] other than `hush` is a shim.

| command | what it does |
|---|---|
| `hush <name> [args]` | decrypt through the agent, render the template or the environment, exec, forget (`run.go`, `spec.go`) |
| `hush init`, `hush reset` | create the passphrase-wrapped identity; delete it and everything sealed to it |
| `hush up [-d] [--ttl]`, `hush down` | start the agent, stop it |
| `hush status`, `hush version`, `hush help`, `hush doctor [cmd] [--migrate]` | state, versions, help, per-command delivery report |
| `hush secret new\|encrypt\|decrypt\|seal` | scaffold a command, one value in or out, seal a plaintext file |
| `hush shim install\|ls\|rm\|dir` | commands under their real names |
| `hush oauth login\|device-login\|register\|get\|refresh\|list\|delete` | agent-held OAuth credentials |
| `hush keyring set\|get\|clear` | the passphrase entry for the keyring unlock |
| `hush install-units [--print] [--no-enable]` | write `hush-agent.socket` and `hush-agent.service` for the user |
| `hush cred serve`, `hush cred login <name> [--replace]` | the minter, and a terminal sign-in with the minter stopped |
| `hush ca keygen\|root\|intermediate` | a key, the root certificate, a node's intermediate |
| `hush ca csr\|check` | a node's request to a CA that exists, and a check of what it signed ([existing-ca.md](existing-ca.md)) |
| `hush workload serve\|jwt\|x509\|bundle` | the workload socket, and a process asking it for an SVID or the trust bundle |
| `hush workload accept\|dial` | the two ends of a mutual TLS way between machines (`docs/mutual-tls.md`) |

`hush cred serve` and `hush cred login` default `--config` and `--state-dir` to
the old names, `/etc/hush-cred/config.toml` and `/var/lib/hush-cred`
(`internal/cli/cred.go`). The NixOS module's `hush-cred` wrapper and its unit
pass `/etc/hush/config.toml` and `/var/lib/hush`.

A command spec, `<config dir>/commands/<name>/command.toml`, has `description`,
`delivery` (`script`, the default, or `env`), `exec` (an absolute path),
`args`, `env`, `secrets`, `oauth` and `timeout` (`internal/cli/spec.go`;
environment rules in [command-env.md](command-env.md)).

## Minter credential kinds

Kinds are compiled in; config names a kind, never describes a grant
(`internal/oauth/grant.go`). The minter accepts six
(`internal/credserve/config.go`, `exec.go`). The oauth package also has
`client_credentials` and `entra`, which only the agent's `hush oauth register`
uses.

| kind | config | sign-in |
|---|---|---|
| `chatgpt` | all endpoints, client, callback and scopes pinned | remote (drop or admin socket), or terminal; the bearer reply carries `account_id` ([chatgpt-credentials.md](chatgpt-credentials.md)) |
| `anthropic` | pinned | remote, the human pastes `code#state`; or terminal ([anthropic-credentials.md](anthropic-credentials.md)) |
| `antigravity` | pinned; optional absolute `client_secret_file` | remote; the only kind whose start may name a `redirect_port` ([antigravity-credentials.md](antigravity-credentials.md)) |
| `copilot` | `token_url`, `device_url`, `github_token_url`, https only | GitHub device flow inside the minter |
| `refresh_token` | `token_url`, `authorize_url`, `redirect_uri`, `client_id` | terminal only: the remote routes take the four kinds above |
| `exec` | absolute `command`, `timeout` (default 30 s, at most 5 min) | none: the tool signs itself in; output at most 64 KiB, exit 3 means sign-in needed |

Instance and principal names match `^[a-z][a-z0-9-]{0,62}$`; unknown config
keys are refused. A pinned-config mismatch makes the instance stale rather
than serving it. The minter may reach only its instances' token hosts
(`internal/credserve/fence.go`); the module adds an nftables fence for the
`hush` uid.

## Sockets and who may connect

The minter runs one HTTP-over-unix server on several listeners. Each
connection is tagged with its principal and the peer uid is read with
SO_PEERCRED (`internal/credserve/principal.go`, `peercred.go`). Group
membership grants nothing. Paths below are the module's.

| socket | unit | who | answers |
|---|---|---|---|
| `/run/hush/cred.sock` | `hush-cred.socket` | `credUsers` (default `["figaro"]`) | `GET /cred/<name>` for every instance; any other path 404 |
| `/run/hush/drop.sock` | `hush-drop.socket` | `dropUsers` (default none, and then no socket) | `POST /login-start/<name>`, `/login-complete/<name>`, `/refresh/<name>` for `dropRefresh` (default every instance) or under a live consent grant to `drop`; never a token |
| `/run/hush/admin.sock` | `hush-admin.socket` | the `hush` uid only | `GET /status`, sign-in, `POST /refresh/<name>`, `GET /cred/<name>` |
| `/run/hush/<principal>.sock` | `hush-<principal>.socket` | the principal's `users` | `GET /cred/<name>` for its `credentials`, plus sign-in or refresh if its `login` or `refresh` is set; ungranted is 403 `not_granted`, checked before existence |
| `/run/hush/systemd.sock` | `hush-loadcredential.socket` | systemd (peer uid 0), for units in `unitGrants` (default none, and then no socket) | raw token bytes for `LoadCredential=`, no HTTP |
| `/run/hush/workload.sock` | `hush-workload.socket` | anyone (mode 0666): identity comes from attestation | `POST /v1/x509-svid`, `POST /v1/jwt-svid`, `GET /v1/bundle`, `GET /cred/<audience>` |

Socket files are `0600 hush:hush` plus one `u:<user>:rw` ACL per listed user,
set in `ExecStartPost` (`nix/cred-module.nix`). Reserved principal names:
`cred`, `drop`, `admin`, `loadcredential`.

Consent grants: an optional JSON file, `consent_grants`, of `{id, principal,
credential, expires_at, approved_by}`, read at every use; any failure grants
nothing and every use is logged by grant id and approver
(`internal/credserve/consent.go`). hush reads this file and never writes it.

Audit: an instance with `audit = true` logs one line per `GET /cred`
(credential, principal, uid, status; never the token).

The agent's socket: `$HUSH_RUNTIME_DIR`, else `$XDG_RUNTIME_DIR/hush`, else a
temp dir; `agent.sock` (0600) and `agent.pid` (flock). An agent refuses to bind
over a live socket. `hush up -d` moves the detached agent into a transient
scope `hush-agent-<hash>-<pid>.scope` (the hash names the agent instance)
where the user manager allows it, unless `HUSH_NO_AGENT_SCOPE=1`
(`internal/daemon/scope.go`).

The workload client finds its socket at `$HUSH_WORKLOAD_SOCKET`, else
`/run/hush/workload.sock`, else `$XDG_RUNTIME_DIR/hush/workload.sock`
(`workload/client.go`).

## Identities (SVIDs)

SPIFFE ID `spiffe://<td>/node/<node>[/unit/<unit>|/uid/<uid>|/figaro/<aria>]`;
the verifiers refuse a subject outside its issuer's node. Lifetimes
(`ca/ca.go`): X.509-SVID 1 hour (5 minutes to 24 hours), node leaf 7 days
(1 to 30), intermediate 1 year, JWT-SVID 5 minutes (at most 1 hour), SSH user
certificate 10 minutes (at most 24 hours).

The workload server attests the peer and a policy maps it to an ID; any
failure is 403 `unattested`. Policy `node` gives a unit identity to the only
uid in its unit's cgroup tree, else a uid identity; `node+machines` also maps
sandboxes from a file, checked against machined
(`workload/attest.go`, `workload/machined_linux.go`). Without `--jwt-key`,
JWT-SVIDs are refused.

## Configuration

Agent, `<config dir>/hush.toml` (`config/config.go`):

| key | default |
|---|---|
| `ttl` | `30m`; `HUSH_TTL`, then `hush up --ttl`, override |
| `identity` | `<config dir>/identity.age`; `HUSH_IDENTITY` overrides |
| `unlock.method` | `auto`: the keyring, then a prompt that verifies and stores; also `passphrase`, `keyring`, `exec`, `file` (0600 or tighter) |
| `unlock.keyring.service`, `.account` | `hush`, `default`; `HUSH_KEYRING_SERVICE` overrides the service |
| directories | `HUSH_CONFIG_DIR`, `HUSH_STATE_DIR`, `HUSH_RUNTIME_DIR`; else XDG plus `/hush`; else `~/.config/hush`, `~/.local/state/hush`, a temp dir |

Minter, `/etc/hush/config.toml` (`internal/credserve/config.go`): `recipient`
(required), `allow_user`, `instances`, `principals`, `systemd`
`{socket, manager_uid, units}`, `consent_grants`. A principal has `users`,
`credentials`, `socket`, `login`, `refresh`, `refresh_credentials`.

Minter constants (`internal/credserve/server.go`,
`remote_login_linux.go`): one refresh per credential per 30 s; a bearer is
served only with 30 s of life left; 5 s header timeout; a remote sign-in
handle lives 5 minutes; control bodies at most 10 KiB.

NixOS (`nix/cred-module.nix`): `services.hush` runs as user `hush`, uid 476,
`StateDirectory=hush` (0700), `ProtectSystem=strict`, `MemoryMax=128M`.
`recipient` and `identityFile` (a host path, handed over by `LoadCredential`)
are required. `egress.fence` defaults on. The old `services.hush-cred` is the
same module under the old names and is refused alongside `services.hush`; see
[hush-system-service.md](hush-system-service.md).
`services.hush-agent.enable` (`flake.nix`) writes the user socket and service.

## What's on disk (from the code)

| path | content |
|---|---|
| `<config dir>/identity.age`, `.pub` | the passphrase-wrapped age identity and its public key |
| `<config dir>/commands/<name>/` | `command.sh`, `command.toml`, `secrets.toml` (`key = "AGE-ENC[...]"`); dir 0700, files 0600 |
| `<state dir>/oauth/<name>.toml` | sealed access and refresh tokens, `grant`, URLs, client, scopes, `issued_at`, `expires_at`, plaintext `metadata`, relogin fields; 0600, written by rename (`internal/oauth/persist.go`) |
| `<state dir>/agent.log` | the detached agent's stderr, 0600, rolls at 1 MiB |
| `/var/lib/hush/oauth/<instance>.toml` | the minter's token files, same format, sealed to `recipient` |
| `/var/lib/hush/.credential-owner.lock` | single-owner flock: two minters on one refresh chain strand it |
| `/var/lib/hush/stale.json` | open stale episodes, so `/status` survives a restart |

A token file with no `grant` is `refresh_token`. The module leaves
`/var/lib/hush` out of restic backups.

## Request paths

1. `hush <name>`: load the spec, have the agent decrypt the sealed values,
   resolve OAuth credentials (starting the agent if needed), exec the child
   with the shims directory removed from `PATH`.
2. Agent ops: JSON over the socket, one request per connection
   (`internal/agent/protocol.go`); `oauth_get` never blocks on a refresh.
3. `GET /cred/<name>` (`internal/credserve/server.go`): lease; a latched
   sign-in or pinned-config mismatch is 503 `credential_stale`; a due refresh
   runs once, paced; an unresolved drain is 503 `credential_uncertain`; under
   30 s left is 503 `refresh_failing`; success is
   `{name, token, expires_at, account_id?}`.
4. `POST /refresh/<name>`: replies `{"ready", "refreshed"}`, never a token;
   an `exec` instance runs its command.
5. Sign-in: `/login-start/<name>` returns an authorize URL and a one-use
   handle (Copilot: a device code), and how long they last, `expires_in`, in
   seconds: 300 for a pasted code; `/login-complete/<name>` takes the handle
   and the code. For a device code it asks GitHub only when a poll is due and
   otherwise answers 202 `pending` at once, with `next_poll_in` and
   `expires_in` in seconds; a device sign-in ends after ten minutes. While a
   token endpoint has told hush to wait, a sign-in there is refused with 503
   `endpoint_cooling` and the time; a Copilot sign-in checks GitHub's and the
   Copilot token endpoint. A refresh or sign-in that meets the 429 itself
   gets the same answer. One operation per credential at a time (409
   `operation_busy`), paced (429 `rate_limited`).
6. `/status`, admin socket only: per instance `kind`, `state` (`ok`,
   `unminted`, `stale`, `failing`), `expires_at`, `since`, `reason`.
7. LoadCredential (`internal/credserve/systemd.go`): peer uid must be 0, the
   unit is read from the abstract address, authorised by the same check as
   every route, then the raw token or nothing.
8. Shutdown: connections drain before the manager stops
   ([refresh-drain.md](refresh-drain.md)).

## Testing

- `go test ./...` at the root. Run it with `HUSH_CONFIG_DIR`,
  `HUSH_STATE_DIR`, `HUSH_RUNTIME_DIR` and `XDG_RUNTIME_DIR` set to temp dirs,
  `HUSH_KEYRING_SERVICE` set to a throwaway name and
  `DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent`. Unsetting the bus address
  is not enough: the D-Bus client falls back to the user's session bus, and a
  keyring test can then reach the real keyring entry.
- `e2e/` builds the binary and runs it in temp XDG dirs with a generated
  identity.
- `interop/` has its own module: `go test ./...` inside it.
- NixOS checks, x86_64-linux: `cred-vm`, `cred-no-container`,
  `cred-config-parse`, `cred-rename-vm`, `workload-vm`,
  `workload-machines-vm`, `workload-unit`, `go`
  (`nix build .#checks.x86_64-linux.<name>`).
- Fixtures are generated keys and fake token endpoints
  (`nix/cred-fake-endpoint.py`, the test-only `nix/cred-test-identity.txt`).
- `nix develop` scopes the dirs and keyring service to a dev root.

## Known gaps

1. `services.hush-cred` still ships; it goes once no host uses it.
2. `hush cred serve` and `hush cred login` default to the old `hush-cred`
   paths; outside the module, pass `--config` and `--state-dir`.
3. `refresh_token` has no remote sign-in route; it signs in only at a
   terminal with the minter stopped.
4. The consent grants file has no writer, schema version or replica in hush.
5. No per-request narrowing of a credential, no GitHub App kind and no
   GitHub OAuth kind.
