# AI-UX-2: AI stack fixes found while recording the AI videos

Status: in progress on `story/ai-ux-2` (local, not pushed).

## Problem

Videos 22 to 24 (AI Gateway, AI Agents, MCP) were recorded against the demo
control plane on v0.1.53 as a first-time administrator would use it. Seven places
left the administrator stuck, misled or silently refused.

| # | Where | What happened | Cause |
|---|---|---|---|
| 1 | Add Model, Review & test | "Tunnex HTTP 429. Too many connection tests. Wait a minute and retry." after searching the catalog and pressing Test Connect a few times | One budget of 6 provider operations per organization per minute is shared by catalog search and connection tests; no `Retry-After`; the text does not say how long to wait |
| 2 | Usage & cost, Requests | The request table is squeezed to the left, columns touch | The full-width table rule is scoped to `.ai-provider-workspace`; the request log is outside it |
| 3 | Add agent, Gateway | The select offers revoked gateways | Options are every node, unfiltered |
| 4 | Agent, Activity | Red alert "MCP calls could not be loaded: Turn on MCP for this organization first." | `opt_in_required` is rendered as a failure |
| 5 | Agents, Model access | A saved group policy gives no agent any model; the agent is refused with `ai_policy_denied` until a second "Assign agent" step that nothing points to | Team policy and per-agent assignment are separate writes and the page does not connect them |
| 6 | Agent host | An agent has no documented or built-in way to call a model. The VPN endpoint refuses agents; the real path needs the root-only runtime credential, a call to `/api/v1/agent/runtime/ai-credential` and a five-minute token | No runtime helper and no console snippet |
| 7 | Any endpoint | `model: "gemini-flash-lite-latest"`, the name every console table shows, is refused; only `gemini/gemini-flash-lite-latest` works | Ids are provider-prefixed; tables strip the prefix for display |

## Decisions

### D1. Connection tests and catalog search have separate budgets, and a refusal says when to retry

- `providerOperations` keeps two windows per organization: `probe` (connection
  tests, 6 per minute, unchanged) and `catalog` (model search, 30 per minute).
  The single-flight rule (one operation per organization at a time) and the
  global cap of 8 stay shared, because they protect the engine.
- A refusal carries `Retry-After` in whole seconds: the time until the window
  that refused resets, or 1 when the refusal is only the single-flight rule.
- The console reads `Retry-After`, shows "Try again in N seconds", counts down,
  and disables Test Connect until then. With no header it keeps today's text.
- The message names the limiter as Tunnex's own ("Tunnex limits connection
  tests…"). A provider's 429 already has its own text ("The provider rate limit
  or quota was exceeded").

Not changed: the limit of 6 tests per minute, and testing one model per request.

### D2. The request table uses the full width

The table rule moves to a class the request log carries itself.

### D3. Add agent offers active gateways only

Revoked gateways are filtered out. With no active gateway the step says so and
links to Gateways.

### D4. Activity shows a neutral "MCP is off" state

`opt_in_required` renders the same inline enable control as the MCP tab, not an
alert. Other errors stay alerts.

### D5. Saving a group model policy offers to give its members access

After a team policy is saved, the page lists the active members of that group
that have no assignment and offers one action, "Give N agents access", which
writes the default assignment (inherit all team models) for each. The dialog
states "N of M active members of this group can use these models". No server-side
automatic assignment: an administrator still decides which agent may call a
model, and an agent added to the group later is still off until assigned.

### D6. The agent runtime serves models on its loopback address

The managed runtime already listens on `127.0.0.1:17100` for MCP. It gains
`/ai/v1/*`:

- The runtime obtains the short-lived AI credential itself with its runtime
  credential (`POST /api/v1/agent/runtime/ai-credential`) and caches it until
  30 seconds before expiry. A 401 from the gateway drops the cached credential,
  so the next request obtains a new one. The request is forwarded to the
  control plane address the runtime is enrolled with.
- The caller's `Authorization` header and cookies are discarded; SDKs may send
  any key.
- The same browser guard as MCP: Host must be the loopback listener, no
  `Origin`, no query string. Every operation is a POST with a JSON body (chat,
  completions, embeddings, responses, rerank, images, speech, Anthropic
  messages). There is no model list here: the control plane has none for an
  agent credential, and the agent page lists the agent's model ids. Audio transcription is
  not offered here because it is a multipart upload, which a browser page can
  send without a preflight. Streaming responses pass through unbuffered.
- When the agent has no model access the address answers 503
  `ai_credential_unavailable` and points to Tunnex; the control plane's reason
  is not repeated on the host.
- Access is unchanged: the gateway still decides per request from the agent's
  group policy and assignment. A process on the agent host can already use the
  agent's MCP tools through the same listener; this gives it the agent's models
  on the same terms and nothing more.
- The agent page shows a "Use a model" snippet (base URL
  `http://127.0.0.1:17100/ai/v1`, the agent's model ids) once the agent has an
  applied assignment.

Hosts with an older runtime keep working as before; the snippet says the address
needs the current runtime and points to "Update runtime".

### D7. Tables show the id a caller must send

Models & endpoints and the per-model rows under Access keep the short name and
add the provider-prefixed id under it, in monospace, whenever the two differ.
That is the same id the connection panel and the workload page already show.

Rejected: resolving a bare name on the server. The adapter forwards the
normalized request body to the engine unchanged and accounts usage by the
requested id; accepting a second spelling means rewriting the body inside the
security adapter and in the request log. The confusion is that the console
shows one name and the API needs another, so the console is where it is fixed.

## Out of scope

- The one-click upgrade experience (UPG-UX-1).
- Enrolment-token handling and the agent install step.
- A CLI command for agents; the loopback address covers SDKs directly.

## Verification

Targeted unit tests per decision (Go for D1 and D6; web tests for D1 to D5, D7
and the D6 snippet). Local results on 2026-11-29: web 277 files / 3794 tests,
`apps/cli` all packages, `apps/api` `aigateway`, `apierr` and the AI provider
tests of `http`, web production build, Linux builds of `apps/cli` and
`apps/node`.

### Walk of D6 on a real agent host

The branch runtime (linux/amd64) replaced the release runtime on the demo agent
host (`support-bot`, group policy: one Gemini model) against the demo control
plane on v0.1.53, which needed no change. The release runtime was restored
afterwards.

| Check | Result |
|---|---|
| `POST http://127.0.0.1:17100/ai/v1/chat/completions`, granted model, any API key | 200, answer returned |
| Same call with `stream: true` | SSE chunks arrive |
| Model outside the agent's policy | 403 from the gateway |
| Request with an `Origin` header | 403 `local_request_refused`, nothing forwarded |
| `Host: evil.example:17100` | 403 |
| `Content-Type: text/plain` | 415 |
| MCP on the same listener (allowed tool, tool that is off) | unchanged: runs / denied by policy |
| Release runtime (before this change) on `/ai/v1/...` | 404, as before |

Found in the walk and changed: the first build also offered `GET /ai/v1/models`.
The control plane answers 401 there for an agent credential (that route serves
workloads only), so the model list was removed from the loopback address rather
than shipped broken.

### Walk of the console and limiter changes on the test deployment

Branch build `62978615` (API and web) on the test control plane, 2026-11-29.

| Decision | Check | Result |
|---|---|---|
| D1 | Eight connection tests in a row through the public origin | six succeed, then 429 `ai_provider_probe_limited` with `Retry-After: 57` |
| D1 | Model search in Add Model while the test budget is spent | live "Provider catalog" result, no fallback list |
| D1 | Test Connect while limited | "Tunnex limits how often connection tests can run. Try again in 33 seconds. Nothing was sent to the provider."; the button reads "Test Connect in 32s" and is disabled |
| D2 | Usage & cost, Requests | table spans the panel, columns separated |
| D5 | Save a policy for a group with one unassigned active agent | "0 of 1 active member…", "Give 1 agent access"; after it, "1 of 1" and the assignment is `applied` |
| D6 | Agent Access tab with an applied assignment | "Use a model" with the local base URL, the model id and the example |
| D7 | Models & endpoints | provider-prefixed id under each model name |

Changed after this walk: spacing of the members panel in the policy dialog.

Not walked on a deployment: D3 (the test deployment has no revoked gateway) and
D4 (MCP is on there); both are covered by the web tests.
