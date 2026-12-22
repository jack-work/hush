# The relogin latch

When a token endpoint refuses a credential for good, the credential file gets `relogin_required` (a scrubbed sentence), plus `relogin_status` (the HTTP status) and `relogin_code` (the OAuth error code) when the endpoint gave them. A latched credential is never refreshed; the human signs in again.

## What clears by itself

A latch whose recorded refusal is transient is dropped, with no sign-in, when the agent (or `hush cred`) loads the credential and when a refresh is asked for. Transient means the same thing it does for a live refusal: HTTP 429, any 5xx, or the error codes `temporarily_unavailable` and `slow_down`. Every other latch stays: `invalid_grant`, `invalid_client` and the rest are terminal and cost no request.

A transient refusal writes no latch. The next request waits for the endpoint's whole `Retry-After` (seconds or an HTTP date, up to 24 hours), or for a jittered backoff of one second to five minutes when that is longer. A new sign-in or registration ends the wait. The wait is held in memory, so an agent restart forgets it.

The decision reads `relogin_status` and `relogin_code`. Files written before those fields existed carry only the sentence, which `legacyReasonFacts` reads each time the latch is judged, against the formats the grants wrote (`token endpoint 429: ...`, `entra token endpoint ...`, `copilot token exchange ...`, `... token request refused (HTTP 400, code)`) and, when no status is named, against transport failure phrases (`unreachable`, `dial tcp`, `connection refused`, `i/o timeout`). A reason in none of those formats, including the bare `refresh refused` a quoted transport error is scrubbed to, stays latched.

Dropping a latch rewrites the credential file atomically (temp file and rename) with its existing mode, every token and metadata field intact, and logs one line with the credential name and the class (`429`, `5xx`, `temporarily_unavailable`, `slow_down` or `network`). If the write fails the latch stays and the refresh reports a transient error.

A latch dropped by a refresh that finds one in memory does not restart the proactive loop; a latch dropped at load does, because the loop starts after it.
