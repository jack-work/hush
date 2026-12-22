# Antigravity credentials for a gateway

The system credential minter can own a Google sign-in made with the Antigravity OAuth client, the one figaro's `gemini` provider uses for Code Assist (`cloudcode-pa.googleapis.com`). It is a fresh sign-in with its own refresh chain, never a copy of figaro's.

```toml
[instances.gemini]
kind = "antigravity"
```

The Nix module accepts `services.hush.instances.gemini.kind = "antigravity"`. Every other field is filled in and pinned, and an override is refused when the config loads:

| field | value |
|---|---|
| authorize_url | `https://accounts.google.com/o/oauth2/v2/auth` |
| token_url | `https://oauth2.googleapis.com/token` |
| redirect_uri | `http://127.0.0.1:1/oauth2callback` (nothing listens there; the address is pasted) |
| client_id | `1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com` |
| scopes | `cloud-platform`, `userinfo.email`, `userinfo.profile`, `cclog`, `experimentsandconfigs` under `https://www.googleapis.com/auth/` |

The authorize request adds `access_type=offline` and `prompt=consent`, so every sign-in returns a refresh token. The egress fence opens `oauth2.googleapis.com:443` only.

## Public client

No client secret is held or sent. Google documents desktop clients as public clients and marks `client_secret` optional on both the code exchange and the refresh (developers.google.com/identity/protocols/oauth2/native-app). The exchange is the form `authorization_code` grant with the PKCE verifier; the refresh is the form `refresh_token` grant with the client id. Whether this client accepts both without its secret is proved only by a live sign-in. If Google answers that the client needs its secret, the sign-in is refused, the live chain is left as it was, and the log says `cred: login gemini refused: the Google OAuth client asks for its client secret`.

## Custody

The OAuth Manager is the only refresher. It serializes refreshes, persists each pair before publishing it, encrypts both tokens at rest, and keeps the old refresh token when Google's answer omits one (Google normally does). A 429, a 5xx, or the error codes `temporarily_unavailable` and `slow_down` is transient (the stored pair is kept and the next attempt waits for the whole Retry-After, up to 24 hours); any other refusal marks the credential sign-in needed. Response text, tokens, codes and the ID token never reach a reply, a log or an error; only Google's error code (`invalid_grant` and its like) is named. Redirects are not followed. State written under any other config is not served and its refresh token is never spent.

Google keeps up to 100 refresh tokens per account and client and drops the oldest past that, so a new sign-in here never disturbs figaro's own. Never copy figaro's chain into this service.

## Sign-in

Both ways are a browser sign-in by the account owner, not something an agent runs.

Remote, from the gateway (its `login gemini` command): `POST /login-start/gemini` returns `{"status":"started","authorize_url","expires_in","handle"}`. The owner opens the URL and signs in; the browser ends on `http://127.0.0.1:1/oauth2callback?state=...&code=...`, a page that does not load. That whole address is pasted. `POST /login-complete/gemini` with `{"handle","code"}`, where `code` is the address, checks the host, port, path, a single state matching this login's and a single code before any code is spent. A foreign or malformed paste answers 400 and spends nothing.

Local, as the minter's user with the service stopped: `hush cred login gemini`, pasting the same address at the prompt. `--replace` signs over a live credential.

`GET /cred/gemini` returns `{"name","token","expires_at"}`.
