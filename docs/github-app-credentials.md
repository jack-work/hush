# GitHub App credentials

Kind `github-app` mints GitHub App installation tokens from the App's private key, for one gateway to apply. There is no sign-in and no state: each mint signs a fresh JWT with the key and asks GitHub for an installation token, which lives one hour.

```toml
[instances.github-app]
kind = "github-app"
app_id = "123456"
installation_id = "7890123"
key_file = "/run/credentials/hush.service/github-app-app-key"
exclusive = true
permissions = { administration = "write", contents = "write", metadata = "read" }
repositories = []                  # optional ceiling: only these repositories
api_url = "https://api.github.com" # the default
audit = true

[principals.gw]
users = ["gw"]
credentials = ["github-app"]
```

`permissions` and `repositories` are the ceiling. `exclusive = true` is required: the token is an admin of everything it reaches, so only the sockets of principals whose `credentials` name it answer it. The owner socket, the builtin `cred` and `drop` principals, consent grants and `unitGrants` never do.

The Nix module takes the same fields as `appId`, `installationId`, `keyFile` (a host path), `exclusive`, `permissions`, `repositories` and `apiUrl`, and hands `keyFile` to `hush.service` alone by `LoadCredential` as `<instance>-app-key`. It leaves exclusive instances out of the builtin cred principal and the drop box's refresh list. Nix-only `tags` and `attrs` let a consumer's Nix (a gateway binding) resolve an instance key; they are never rendered.

## Narrowing per request

`GET /cred/<name>?narrow=<url-escaped JSON>` on the socket of a principal that names the instance:

```json
{"permissions": {"contents": "write"}, "repositories": ["some-repo"]}
```

hush checks it against the ceiling, canonicalises it (keys and repositories sorted), mints a token for exactly that and answers `{"name", "token", "expires_at", "narrow"}`, where `narrow` is the canonical narrowing it applied. A caller that asked for a narrowing refuses an answer whose `narrow` is missing or different. Tokens are cached per (instance, narrowing) until 30 seconds before expiry, at most 256 per instance. Without `narrow` the token carries the whole ceiling and the answer has no `narrow`.

| status | error | when |
|---|---|---|
| 400 | `invalid_narrow` | not one JSON object of `permissions` (non-empty, read or write) and `repositories` (at most 500 names) |
| 403 | `narrow_exceeds_ceiling` | a permission, level or repository beyond the ceiling (`metadata: read` is always within it) |
| 400 | `narrow_unsupported` | `narrow` on a kind that cannot narrow |
| 400 | `invalid_request` | any other query parameter, on every kind |
| 403 | `not_granted` | the socket's principal does not name the instance |
| 502 | `transient` | see below; nothing is served |

## What a mint does

1. Reads `key_file` (a regular file owned by the minter or root, no group write, nothing for others, at most 16 KiB, PKCS#1 or PKCS#8 RSA). The key is read at each mint and not kept.
2. Signs a JWT, RS256, `iat` 60 s in the past, `exp` 9 minutes ahead, `iss` the App id.
3. `POST {api_url}/app/installations/{installation_id}/access_tokens` with the narrowing (or the ceiling).
4. Refuses an answer that grants a permission or level beyond the request (`metadata: read` excepted) or repositories beyond it.

The egress fence opens the host of `api_url` on 443 and nothing more. The token, the JWT and the key never reach a log; the key never reaches a reply. The audit line adds the caller's `X-Request-Id` and `narrow=sha256:<12 hex>` of the narrowing; a mint line names GitHub's `X-GitHub-Request-Id`.

## Failures (502 `transient`, the reason in `reason` and in status)

| reason | meaning |
|---|---|
| `github app key unreadable` | the key file is missing, open to others or not an RSA key; the log says which. GitHub was not asked. |
| `github refused the app: check the key, the app id and the installation` | 401, 403, 404 or 422: the key was deleted, the App suspended or uninstalled, an id is wrong, or a repository is outside the installation. |
| `github granted more than the instance asks for` | the answer was wider than the request. |
| `github app token mint failed` | GitHub unreachable, a 5xx, or an answer without a usable token. |

## Rotation

The key has no expiry. Generate a second key on the App's page, replace the key file's contents, restart `hush.service` (`LoadCredential` copies the file at start, and the cache goes with the process), then delete the old key on GitHub. Both keys work during the overlap. Suspending or uninstalling the App on GitHub stops every mint at once.
