package aigateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/aiegress"
)

// The engine's answers below are the ones recorded on the test deployment
// during the load test of 2026-11-29.
const (
	engineProxyBusy   = `{"is_bifrost_error":false,"status_code":502,"error":{"error":"could not connect to proxyAddr: ai-egress:8190 status code: 503","type":"provider_connection_failed","message":"failed to execute HTTP request to provider API"}}`
	engineStaleTunnel = `{"is_bifrost_error":false,"status_code":502,"error":{"error":"the server closed connection before returning the first response byte. Make sure the server returns 'Connection: close' response header before closing the connection","type":"provider_connection_failed","message":"failed to execute HTTP request to provider API"}}`
	engineStreamCut   = `{"is_bifrost_error":false,"status_code":502,"error":{"error":"unexpected EOF","type":"provider_connection_failed","message":"provider closed the stream before sending a completion marker (upstream connection ended mid-stream)"}}`
)

func engineAnswer(t *testing.T, status int, contentType, body string, stream bool) (w *deadlineRecorder, aborted bool) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer up.Close()
	a, err := NewAdapter(up.URL, fixture)
	if err != nil {
		t.Fatal(err)
	}
	req := `{"model":"openrouter/allowed","messages":[{"role":"user","content":"OK"}]` + map[bool]string{true: `,"stream":true`}[stream] + `}`
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(req))
	r.Header.Set("Authorization", "Bearer fixture-agent-a")
	w = newDeadlineRecorder()
	defer func() {
		if p := recover(); p != nil {
			if p != http.ErrAbortHandler {
				panic(p)
			}
			aborted = true
		}
	}()
	a.ServeHTTP(w, r)
	return w, false
}

// AI-EGRESS-1 D3: a provider egress proxy with no free tunnel is "busy, try
// again", not "the engine is unavailable".
func TestAIEGRESS1FullProxyIsBusyNotAnOutage(t *testing.T) {
	w, _ := engineAnswer(t, 502, "application/json", engineProxyBusy, false)
	var body struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 || body.Error.Code != "ai_gateway_busy" || body.Error.Message != "The AI gateway is at capacity. Try again shortly." || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("status=%d retry=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	for _, private := range []string{"bifrost", "proxyAddr", "ai-egress", "provider_connection_failed"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatalf("%q reached the caller: %s", private, w.Body.String())
		}
	}
	// Any other connection failure is still an engine or transport failure.
	for _, other := range []string{engineStaleTunnel, `{"error":{"type":"provider_connection_failed","error":"could not connect to proxyAddr: ai-egress:8190 status code: 407"}}`, `{"error":{"type":"other","error":"could not connect to proxyAddr: x status code: 503"}}`, `not json`} {
		w, _ := engineAnswer(t, 502, "application/json", other, false)
		if w.Code != 502 || !strings.Contains(w.Body.String(), "ai_engine_unavailable") || w.Header().Get("Retry-After") != "" {
			t.Fatalf("%s: status=%d body=%s", other, w.Code, w.Body.String())
		}
	}
}

// AI-EGRESS-1 D4: the engine's error object never reaches the caller of a
// stream; a public error event takes its place and the connection is aborted.
func TestAIEGRESS1StreamErrorIsPublic(t *testing.T) {
	chunk := `{"id":"c","object":"chat.completion.chunk","choices":[{"delta":{"content":"tok691 "}}]}`
	event := func(code, message string) string {
		return `data: {"error":{"code":"` + code + `","message":"` + message + `","type":"upstream_error"}}` + "\n\n"
	}
	for _, tc := range []struct{ name, engine, want string }{
		{"provider connection ended", engineStreamCut, event("ai_provider_unavailable", "The AI provider is temporarily unavailable. Try again later.")},
		{"provider rate limit", `{"is_bifrost_error":false,"status_code":429,"error":{"type":"tokens","code":"rate_limit_exceeded","message":"Rate limit reached for model x in organization org_1"}}`, event("ai_provider_rate_limited", "The AI provider is limiting requests. Try again later.")},
		{"provider overloaded", `{"is_bifrost_error":false,"status_code":529,"error":{"type":"overloaded_error","message":"Overloaded"}}`, event("ai_provider_unavailable", "The AI provider is temporarily unavailable. Try again later.")},
		{"engine failure", `{"is_bifrost_error":true,"error":{"message":"plugin pipeline failed at stage 3"}}`, event("ai_engine_unavailable", "AI engine is unavailable")},
		{"with metadata", `{"is_bifrost_error":false,"status_code":502,"error":{"type":"provider_connection_failed","error":"unexpected EOF"},"extra_fields":` + leakedMetadata + `}`, event("ai_provider_unavailable", "The AI provider is temporarily unavailable. Try again later.")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The engine ends its side cleanly after the error object, and adds a
			// later event that must not follow the error.
			w, aborted := engineAnswer(t, 200, "text/event-stream", "data: "+chunk+"\n\ndata: "+tc.engine+"\n\ndata: "+chunk+"\n\n", true)
			if got, want := w.Body.String(), "data: "+chunk+"\n\n"+tc.want; got != want {
				t.Fatalf("\n got %q\nwant %q", got, want)
			}
			if !aborted {
				t.Fatal("a stream that ended with an error was closed as if complete")
			}
			for _, private := range []string{"bifrost", "provider_connection_failed", "unexpected EOF", "completion marker", "org_1", "status_code", "stage 3", "extra_fields"} {
				if strings.Contains(w.Body.String(), private) {
					t.Fatalf("%q reached the caller: %s", private, w.Body.String())
				}
			}
		})
	}
}

func TestAIEGRESS1StreamErrorMarkerInContentIsNotAnError(t *testing.T) {
	// A model that writes the marker as text is ordinary content.
	said := `{"id":"c","object":"chat.completion.chunk","choices":[{"delta":{"content":"the field is_bifrost_error is internal"}}]}`
	in := "data: " + said + "\n\ndata: [DONE]\n\n"
	w, aborted := engineAnswer(t, 200, "text/event-stream", in, true)
	if aborted || w.Body.String() != in {
		t.Fatalf("aborted=%v body=%q", aborted, w.Body.String())
	}
	// The marker in data that is not JSON is refused, not relayed.
	w, aborted = engineAnswer(t, 200, "text/event-stream", "data: "+said+"\n\ndata: {\"is_bifrost_error\":false,\"status_co", true)
	if !aborted || strings.Contains(w.Body.String(), "status_co") || w.Body.String() != "data: "+said+"\n\n" {
		t.Fatalf("aborted=%v body=%q", aborted, w.Body.String())
	}
}

// AI-EGRESS-1 D1, D2: the proxy's defaults are derived from the gateway's.
func TestAIEGRESS1ProxyLimitsCoverTheGatewayDefaults(t *testing.T) {
	gateway, proxy := DefaultAdapterLimits(), aiegress.DefaultLimits()
	if proxy.Idle != gateway.IdleTimeout+30*time.Second {
		t.Fatalf("proxy idle %s, gateway idle %s", proxy.Idle, gateway.IdleTimeout)
	}
	if proxy.Tunnels != 2*gateway.MaxConcurrent {
		t.Fatalf("proxy tunnels %d, gateway concurrency %d", proxy.Tunnels, gateway.MaxConcurrent)
	}
	// The same variables, read with the same ranges.
	env := func(k string) string {
		return map[string]string{"TUNNEX_AI_IDLE_TIMEOUT": "30m", "TUNNEX_AI_MAX_CONCURRENT": "4096"}[k]
	}
	g, gerr := LoadAdapterLimits(env)
	p, perr := aiegress.LoadLimits(env)
	if gerr != nil || perr != nil || p.Idle != g.IdleTimeout+30*time.Second || p.Tunnels != 2*g.MaxConcurrent {
		t.Fatalf("gateway=%v/%v proxy=%+v/%v", g.IdleTimeout, gerr, p, perr)
	}
	for _, bad := range []map[string]string{{"TUNNEX_AI_IDLE_TIMEOUT": "31m"}, {"TUNNEX_AI_IDLE_TIMEOUT": "4s"}, {"TUNNEX_AI_MAX_CONCURRENT": "4097"}} {
		get := func(k string) string { return bad[k] }
		_, gerr := LoadAdapterLimits(get)
		_, perr := aiegress.LoadLimits(get)
		if gerr == nil || perr == nil {
			t.Fatalf("%v: gateway err %v, proxy err %v", bad, gerr, perr)
		}
	}
}
