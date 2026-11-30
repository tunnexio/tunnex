# AI-EGRESS-1: a custom provider's answer is not cut at 35 seconds, and a full gateway says "busy"

Status: on `story/ai-egress-1`.

## Why

The AI gateway was load tested on the test deployment on 2026-11-29 with a
custom provider (an OpenAI-compatible mock that streams). Requests to custom,
SageMaker and Azure Foundry providers leave the engine through the egress
proxy (`cmd/ai-egress`, `internal/aiegress`); the other providers do not.

| # | What happened | Cause |
|---|---|---|
| 1 | A streamed answer longer than 35 seconds was cut at 35.06 s, twice out of two. | Every tunnel through the proxy is closed 35 seconds after it opens (`lifetime: 35 * time.Second`). The gateway's own limits are 10 minutes for a stream and 5 minutes for a request. |
| 2 | One request in 250 short ones failed with 502. Engine log: "the server closed connection before returning the first response byte". | The same 35 seconds. The engine keeps a tunnel open and uses it again; the proxy closes it by age while the next request is being written to it. |
| 3 | With 100 requests at once, exactly 64 passed and 36 got 502 "AI engine is unavailable". | The proxy allows 64 tunnels. The API admits 256 requests. The 65th is refused by the proxy with 503, the engine reports a connection failure, and the API says the engine is unavailable, which reads as an outage and not as "try again". |
| 4 | The client of a cut stream received `data: {"is_bifrost_error":false,"status_code":502,"error":{"error":"unexpected EOF","type":"provider_connection_failed","message":"provider closed the stream ..."}}`. | The engine writes its own error object into the stream and the API relays it. Only the `extra_fields` member is removed. The engine's name, its error types and the low-level error reach the caller. This is not limited to custom providers: any stream the engine ends with an error is relayed this way. |

## Decisions

### D1. A tunnel ends when it is silent, not when it is old

The 35 second lifetime is removed. A tunnel is closed when no byte has passed in
either direction for the tunnel idle time.

The tunnel idle time is the gateway's idle timeout plus 30 seconds. The proxy
reads the same `TUNNEX_AI_IDLE_TIMEOUT` the API reads (150 s by default, 5 s to
30 min), so the default is 180 s and the two cannot be set apart by mistake. The
30 seconds make the API the one that ends a silent request, with its own error,
before the proxy does.

There is no maximum age. The API already bounds a request (5 minutes) and a
stream (10 minutes) and ends them itself; a second bound in the proxy is what
caused rows 1 and 2. A tunnel the engine keeps for the next request stays open
while it is used and is closed after the idle time when it is not.

What a tunnel may reach is unchanged: the destination policy is checked when the
tunnel opens, as before, and the proxy still requires its credentials.

### D2. The proxy allows as many tunnels as the gateway can use

Tunnels allowed = twice `TUNNEX_AI_MAX_CONCURRENT` (256 by default, so 512).
Twice, because the engine may hold a tunnel it is not using at the moment while
it opens another, and connection tests and model listings use tunnels too. The
proxy reads the same variable the API reads.

A tunnel is two copy loops and two sockets; 512 of them are well inside the
container's memory limit.

### D3. A full proxy is answered as "busy", with a time to retry

When the proxy has no free tunnel it still answers 503. The engine reports that
as a connection failure that names the proxy's answer. The API now recognises
that one failure and answers:

`503 ai_gateway_busy` "The AI gateway is at capacity. Try again shortly." with
`Retry-After: 1`.

Every other engine or transport failure stays `502 ai_engine_unavailable`.

### D4. A stream that the engine ends with an error ends with a Tunnex error

An event whose data is the engine's error object is not relayed. In its place
the caller receives one event with the same static, public descriptions the API
uses before a stream starts:

`data: {"error":{"code":"ai_provider_unavailable","message":"The AI provider is temporarily unavailable. Try again later.","type":"upstream_error"}}`

The code and sentence are chosen from the status inside the engine's object by
the existing mapping (`upstreamErrorStatus`): provider refused, billing,
provider rate limit, provider unavailable, or `ai_engine_unavailable` for the
rest. A provider connection that ends mid-stream is `ai_provider_unavailable`.
No engine field, engine error type, provider text or low-level error is in it.

After that event the connection is aborted, as it already is for every other
early end, so a cut answer is never read as a complete one.

An event that carries the engine's error marker and cannot be parsed is not
relayed either; the stream ends the same way.

### D5. The two settings reach the proxy in every install shape

`TUNNEX_AI_IDLE_TIMEOUT` and `TUNNEX_AI_MAX_CONCURRENT` are passed to the proxy
where they are passed to the API: `deploy/tunnex.yml`,
`deploy/ai-gateway/compose-custom.yml` and the Helm chart
(`aiGateway.limits`). Absent means the default. A value outside the range stops
the proxy at start, as it stops the API.

## Found and not changed here

- The engine's own connection pool and its idle time are the engine's defaults.
- The proxy has no metrics; tunnels in use cannot be read from outside.
- A provider whose stream is silent for longer than the idle timeout is cut by
  the API (150 s by default). That is the existing setting, not this change.
- Standard providers (not through the proxy) were not load tested.
- Through the public edge a client reads the error event of D4 and then a
  normal end of the response; the abort between the API and the edge is not
  passed on as a broken connection. A client must read the error event.
- The engine opens a tunnel per new connection, so the first burst after an
  idle period waits for that many connections to the provider (first byte
  p95 4.8 s for 100 at once on the test deployment, 0.4 s on the next round).

## Verification

Go: `internal/aiegress` (a tunnel outlives the old lifetime while bytes pass,
ends after the idle time, frees its slot; settings and their ranges; the busy
answer), `internal/aigateway` (the busy mapping with the engine's recorded
answer; the stream error event for each status; nothing of the engine in it).

Also: the chart check (`deploy/ai-gateway/verify-helm.rb`) renders the proxy
with and without the two limits.

Local results on 2026-11-30: `internal/aiegress` with the race detector, the
full `internal/aigateway` package against a migrated database, the chart check.

### Load test on the test deployment

2026-11-30, this branch built on the test deployment (4 vCPU), the same mock
provider (60 chunks in 2.4 s; 900 chunks in 45 s for the long stream), the same
client on a second machine through the public address, throwaway workload keys.

| Check | Before (2026-11-29) | With this change |
|---|---|---|
| One 45 s stream, twice | cut at 35.06 s both times | complete both times (45.6 s, completion marker received) |
| 50 at once over 4 workloads, 5 rounds | 249 of 250, one 502 | 250 of 250; first byte p95 0.17 to 0.33 s |
| 100 at once over 7 workloads, 3 rounds | 64 of 100 each round, 36 with 502 | 100 of 100 each round |
| 110 at once, 2 rounds | not run | 110 of 110 each round; first byte p95 0.5 s |
| Tunnels open after the load | not measured | 110 right after, 0 within 20 s: the engine closes the ones it does not use |
| Proxy memory after the load | not measured | 8 MiB |
| A 45 s stream whose provider is stopped at 12 s | engine error object in the stream | 434 chunks, then the `ai_provider_unavailable` event; nothing of the engine in the response |
| Proxy started with 20 tunnels, 50 at once, 2 rounds | (64 tunnels) 502 "AI engine is unavailable" | 20 pass, 30 get `503 ai_gateway_busy` with `Retry-After: 1` |

The proxy is back on its defaults. The throwaway keys are revoked, the account
is deactivated, and the key files are removed.
