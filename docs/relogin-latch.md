# The relogin latch

When a token endpoint refuses a credential for good, the credential file gets `relogin_required` (a scrubbed sentence), plus `relogin_status` (the HTTP status) and `relogin_code` (the OAuth error code) when the endpoint gave them. A latched credential is never refreshed; the human signs in again.

## What clears by itself

A latch whose recorded refusal is transient is dropped, with no sign-in, when the agent (or `hush cred`) loads the credential and when a refresh is asked for. Transient means the same thing it does for a live refusal: HTTP 408, 425, 429, any 5xx, a redirect, an error answer with no OAuth error in it (except a 401 from GitHub's Copilot token exchange, which ends the credential, in an old sentence too), or the error codes `temporarily_unavailable`, `slow_down`, `rate_limit_error`, `overloaded_error` and `api_error`. An old sentence counts only for the statuses and codes, not for a missing error. Every other latch stays: `invalid_grant`, `invalid_client` and the rest are terminal and cost no request.

A transient refusal writes no latch. A 429, or a 503 with a `Retry-After`, closes the token endpoint for every credential that uses it, for the whole `Retry-After` (seconds or an HTTP date, up to 24 hours), or for ten minutes when a 429 names none. Until then nothing is sent there and every caller is told the time of the next try. Then one request goes first. A 200, or a 400 or 401 with an OAuth error code, opens the endpoint, except a code that says it is busy (`temporarily_unavailable`, `rate_limit_error`, `overloaded_error`, `api_error`). Anything else keeps it closed for 20 seconds, doubling up to ten minutes. A new sign-in stores its tokens but does not end the wait: the wait is about our address, not the credential.

The limit is per endpoint, so one account's bare 429 also holds the other accounts there for ten minutes. A cached token is served meanwhile; a Copilot token, good for about half an hour, can run out in it.

Refreshes that hush starts by itself go to one endpoint at least five seconds apart, so credentials that were loaded together are not refreshed in the same second. A caller who asks for a token is never held back for that.

Any other transient refusal holds only its own credential, with a jittered backoff of one second to five minutes. That wait is held in memory, so an agent restart forgets it.

The endpoint's wait is kept in `<state dir>/token-cooldown/`, one file per wait, named `<hash of the endpoint>.<end, unix seconds>`. Only the name is read. Every hush process on the state dir obeys it, a restart keeps it, and a file that is gone means the endpoint is open. The process that sends the first request afterwards says so with `<that name>.claim.<n>`, which lasts 35 seconds; after claim 999 each process tries by itself. The directory must be the user's own and closed to others; if it is not, or cannot be written, waits are kept in memory only and the log says why.

`hush oauth cooldown` lists the waits and `hush oauth cooldown clear <endpoint>` ends one, for example after the server was restarted. For the minter it is `hush cred cooldown`, run as its user. A running agent sees it at the next request somebody makes; a background refresh already asleep keeps to the old time.

The decision reads `relogin_status` and `relogin_code`. Files written before those fields existed carry only the sentence, which `legacyReasonFacts` reads each time the latch is judged, against the formats the grants wrote (`token endpoint 429: ...`, `entra token endpoint ...`, `copilot token exchange ...`, `... token request refused (HTTP 400, code)`) and, when no status is named, against transport failure phrases (`unreachable`, `dial tcp`, `connection refused`, `i/o timeout`). A reason in none of those formats, including the bare `refresh refused` a quoted transport error is scrubbed to, stays latched.

Dropping a latch rewrites the credential file atomically (temp file and rename) with its existing mode, every token and metadata field intact, and logs one line with the credential name and the class (`408`, `425`, `429`, `5xx`, `temporarily_unavailable`, `slow_down` or `network`). If the write fails the latch stays and the refresh reports a transient error.

A latch dropped by a refresh that finds one in memory does not restart the proactive loop; a latch dropped at load does, because the loop starts after it.
