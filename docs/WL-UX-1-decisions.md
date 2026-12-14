# WL-UX-1: workload identity, truthful and predictable

Status: decided (founder: "do recommended", 2026-12-14). Scope: one platform PR and one tunnex-web PR
for the release after v0.1.63. Purpose: a customer can give an application model access without a
provider key, and tutorial video 32 can show it without a surprise.

## What the review found (W1-W10)

Read on origin/main `8749b920e`. Workload identity has shipped since v0.1.26 with no build tag or feature
flag; the only gate is RBAC `ai_workload:view/manage`.

- W1 the guides and README call it an unreleased local preview. W2 a new enrollment key defaults to
  ephemeral instances, which are retired after 24 hours without contact, also for "Single instance".
- W3 the guide states a 35-second upstream timeout; the code default is 5 minutes per request and 10 per
  stream. W4 the local endpoint refuses every query string, so the Anthropic SDK's `?beta=true` fails.
- W5 the guide omits static API keys, `rotate`, `token`, ephemeral instances, and names the downloaded
  file wrongly. W6 the console says "Linux and macOS"; macOS comes through the Homebrew tap only.
- W7 after a revoke, model calls fail at once but the wrapper keeps the app running until its next token
  renewal, up to about five minutes. W8 the app's stderr is merged into stdout and its exit code is lost.
- W9 workload policy and enrollment-key events read "AI policy <id>" in the Audit Log. W10 the token
  endpoint answers every 4xx with 401, which the CLI treats as final, so a rate limit would stop the app.

## Decisions

**D1 — It is released; say so (W1).** The preview banners and the pointer to a local branch go. The guide
gets a short "Current limits": no Windows runtime, no OIDC or trusted-issuer federation, no central MCP
execution, no scheduled key rotation (manual `rotate` exists), multi-replica API failover not qualified.

**D2 — Ephemeral follows the enrollment type (W2).** Choosing "Single instance" selects durable instances;
"Autoscaling deployment" selects ephemeral. The checkbox stays. Its help says ephemeral instances are
retired after 24 hours without contact (a running wrapper renews, which counts as contact).

**D3 — The Anthropic beta marker is accepted (W4).** The Anthropic SDK adds `?beta=true` to beta
requests; the beta features themselves travel in the `anthropic-beta` header. The local endpoint accepts
exactly `beta=true` on `POST /v1/messages` and does not forward it, so it also works with control planes
before 0.1.64. The control plane's AI gateway accepts the same marker on `/ai/anthropic/v1/messages` and
drops it (for static API keys and other direct clients). Every other query string stays refused.
Found on the walk: the first version forwarded the marker, and the gateway refused it.

**D4 — A refused request ends the app promptly (W7).** When the gateway answers a proxied request with
401, the wrapper renews its token at once instead of at the next scheduled renewal. If the instance was
revoked or disabled, that renewal is refused, the wrapper stops the app and exits with the existing
"workload access refused" message. Forced renewals are limited to one every 5 seconds.

**D5 — The app keeps its own streams and exit code (W8).** The app's stdout and stderr go to the
wrapper's stdout and stderr. When the app exits non-zero, `tunnex workload run` exits with the same code
and prints nothing extra; wrapper failures keep exit code 1.

**D6 — Audit events name the workload (W9).** Policy changes are recorded with target type `ai_workload`
and enrollment-key creation with `ai_workload_enrollment_key`; the Audit Log shows "Workload · <name>"
and "Workload enrollment key · <name>". Rows already written keep their old type.

**D7 — A rate limit is not a refusal (W10).** The token endpoint answers 429 for a rate limit, with
`Retry-After` when known; the CLI already retries 429. Other 4xx stay 401 `invalid_client`.

**D8 — Platform text is consistent (W6).** The console card says "Linux (macOS through Homebrew)". The
guides say the same. The video shows Linux only.

**D9 — The guide matches the code (W3, W5).** Timeouts as configured (5 minutes, 10 for streams,
`TUNNEX_AI_REQUEST_TIMEOUT` / `TUNNEX_AI_STREAM_TIMEOUT`); static API keys and when to use them; `rotate`
and `token`; ephemeral versus durable; the downloaded file name `enrollment-key`.

## Not changed

- Token lifetime (300 s), loopback design, file-permission rules, and the 401-as-terminal rule for
  token issuance.
- No migration. No change to policy enforcement.

## Tests (before code)

- Web: Single instance selects durable, Autoscaling ephemeral; help text names 24 hours; card text.
- CLI: `?beta=true` on messages accepted and not forwarded; other queries and other routes refused; a
  gateway 401 forces renewal and a refused renewal stops the child; the forced renewal is rate limited;
  child stderr reaches stderr; child exit code returned.
- API: the gateway accepts and drops the beta marker on messages only; token endpoint 429 mapping; audit target types and name resolution for workload and enrollment key.

## Walk

`fqdn-cli` (Ubuntu 24.04) runs the branch CLI against the `fqdn-test` control plane. The founder adds a
provider key and model. A Python app using the OpenAI and Anthropic SDKs calls a model; revoking the
instance in the console stops the app within seconds.

## Walk result (2026-12-15)

Against `cp.tunnex.app` (v0.1.62 control plane) with the branch CLI on a stock Ubuntu 24.04 VM, workload
`production/support-bot`, a Single instance key with durable instances:
- Enrollment, then an OpenAI-style chat call through the local endpoint: 200.
- Anthropic messages with `?beta=true`: 200 (after the D3 change above); another query: 400.
- The application exited 7: `tunnex workload run` exited 7, the application's stderr stayed on stderr.
- Revoking the instance in the console at 20:00:15: the next call got 401 at 20:00:23 and the wrapper
  stopped the application at once with "workload access refused".

