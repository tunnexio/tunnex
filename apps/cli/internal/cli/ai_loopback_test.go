package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const aiListen = "127.0.0.1:17100"

type aiUpstream struct {
	server *httptest.Server
	seen   chan *http.Request
	status atomic.Int32
}

func newAIUpstream(t *testing.T) *aiUpstream {
	t.Helper()
	u := &aiUpstream{seen: make(chan *http.Request, 8)}
	u.status.Store(200)
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		clone := r.Clone(context.Background())
		clone.Body = io.NopCloser(strings.NewReader(string(body)))
		u.seen <- clone
		w.Header().Set("Set-Cookie", "session=upstream")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(u.status.Load()))
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func aiRequest(method, path, body string, edit func(*http.Request)) *http.Request {
	r := httptest.NewRequest(method, "http://"+aiListen+path, strings.NewReader(body))
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "Bearer caller-key")
	r.Header.Set("Cookie", "local=1")
	if edit != nil {
		edit(r)
	}
	return r
}

// The runtime calls the gateway with the agent's own credential; nothing the
// caller sent as a credential leaves the host (AI-UX-2 D6).
func TestAILoopbackForwardsWithTheAgentCredential(t *testing.T) {
	u := newAIUpstream(t)
	var issued atomic.Int32
	source := func(context.Context) (string, time.Time, error) {
		issued.Add(1)
		return "tnx_ai_agent", time.Now().Add(5 * time.Minute), nil
	}
	h, err := aiLoopbackHandler(aiListen, u.server.URL, source, http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, body, target string }{
		{http.MethodPost, "/ai/v1/chat/completions", `{"model":"gemini/x"}`, "/ai/v1/chat/completions"},
		{http.MethodPost, "/ai/v1/messages", `{"model":"anthropic/x"}`, "/ai/anthropic/v1/messages"},
		{http.MethodPost, "/ai/v1/embeddings", `{"model":"openai/e","input":"a"}`, "/ai/v1/embeddings"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, aiRequest(c.method, c.path, c.body, nil))
		if w.Code != 200 || w.Body.String() != `{"ok":true}` || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: status=%d body=%q headers=%v", c.method, c.path, w.Code, w.Body.String(), w.Header())
		}
		got := <-u.seen
		sent, _ := io.ReadAll(got.Body)
		if got.URL.Path != c.target || got.Header.Get("Authorization") != "Bearer tnx_ai_agent" || got.Header.Get("Cookie") != "" || string(sent) != c.body {
			t.Fatalf("%s %s reached upstream as %s auth=%q cookie=%q body=%q", c.method, c.path, got.URL.Path, got.Header.Get("Authorization"), got.Header.Get("Cookie"), sent)
		}
	}
	if issued.Load() != 1 {
		t.Fatalf("credential issued %d times, want one cached credential", issued.Load())
	}
}

// A page in a browser on the agent host must not be able to spend the agent's
// model access: same guard as the MCP listener.
func TestAILoopbackRefusesAnythingButLocalJSON(t *testing.T) {
	u := newAIUpstream(t)
	h, err := aiLoopbackHandler(aiListen, u.server.URL, func(context.Context) (string, time.Time, error) {
		return "tnx_ai_agent", time.Now().Add(time.Minute), nil
	}, http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		request *http.Request
		status  int
	}{
		"browser origin":   {aiRequest(http.MethodPost, "/ai/v1/chat/completions", `{}`, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }), 403},
		"rebound host":     {aiRequest(http.MethodPost, "/ai/v1/chat/completions", `{}`, func(r *http.Request) { r.Host = "evil.example:17100" }), 403},
		"query string":     {aiRequest(http.MethodPost, "/ai/v1/chat/completions?x=1", `{}`, nil), 403},
		"model list":       {aiRequest(http.MethodGet, "/ai/v1/models", "", nil), 404},
		"form post":        {aiRequest(http.MethodPost, "/ai/v1/chat/completions", `a=b`, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }), 415},
		"multipart upload": {aiRequest(http.MethodPost, "/ai/v1/audio/transcriptions", `x`, func(r *http.Request) { r.Header.Set("Content-Type", "multipart/form-data; boundary=x") }), 404},
		"other path":       {aiRequest(http.MethodPost, "/ai/v1/../../api/v1/organizations", `{}`, nil), 404},
		"wrong method":     {aiRequest(http.MethodDelete, "/ai/v1/chat/completions", "", nil), 404},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, c.request)
		if w.Code != c.status {
			t.Errorf("%s: status=%d want %d body=%s", name, w.Code, c.status, w.Body.String())
		}
	}
	select {
	case r := <-u.seen:
		t.Fatalf("a refused request reached the gateway: %s %s", r.Method, r.URL.Path)
	default:
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest(http.MethodPost, "/ai/v1/chat/completions", `{}`, func(r *http.Request) { r.Host = "localhost:17100" }))
	if w.Code != 200 {
		t.Fatalf("localhost name refused: %d", w.Code)
	}
}

func TestAILoopbackCredentialLifecycle(t *testing.T) {
	u := newAIUpstream(t)
	now := time.Unix(1_800_000_000, 0)
	var issued atomic.Int32
	fail := atomic.Bool{}
	source := func(context.Context) (string, time.Time, error) {
		if fail.Load() {
			return "", time.Time{}, errors.New("403 ai_policy_denied")
		}
		n := issued.Add(1)
		return "tnx_ai_" + string(rune('a'+n-1)), now.Add(5 * time.Minute), nil
	}
	cache := &aiCredentialCache{source: source, now: func() time.Time { return now }}
	first, _ := cache.get(context.Background())
	if again, _ := cache.get(context.Background()); first != "tnx_ai_a" || again != first {
		t.Fatalf("not cached: %q %q", first, again)
	}
	now = now.Add(4*time.Minute + 31*time.Second) // inside the 30 second margin
	if renewed, _ := cache.get(context.Background()); renewed != "tnx_ai_b" {
		t.Fatalf("not renewed before expiry: %q", renewed)
	}
	cache.drop("tnx_ai_a") // a stale token must not evict the current one
	if kept, _ := cache.get(context.Background()); kept != "tnx_ai_b" {
		t.Fatalf("current credential dropped: %q", kept)
	}
	cache.drop("tnx_ai_b")
	if fresh, _ := cache.get(context.Background()); fresh != "tnx_ai_c" {
		t.Fatalf("refused credential reused: %q", fresh)
	}

	// The gateway answering 401 drops the credential; no access answers 503 locally.
	h, err := aiLoopbackHandler(aiListen, u.server.URL, source, http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	u.status.Store(401)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest(http.MethodPost, "/ai/v1/chat/completions", `{}`, nil))
	before := issued.Load()
	u.status.Store(200)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest(http.MethodPost, "/ai/v1/chat/completions", `{}`, nil))
	if w.Code != 200 || issued.Load() != before+1 {
		t.Fatalf("no fresh credential after 401: status=%d issued %d -> %d", w.Code, before, issued.Load())
	}
	fail.Store(true)
	denied, err := aiLoopbackHandler(aiListen, u.server.URL, source, http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	denied.ServeHTTP(w, aiRequest(http.MethodPost, "/ai/v1/chat/completions", `{}`, nil))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "ai_credential_unavailable") || strings.Contains(w.Body.String(), "ai_policy_denied") {
		t.Fatalf("no model access: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestAILoopbackSharesTheListenerWithMCP(t *testing.T) {
	mcp := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) })
	ai := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(298) })
	for path, want := range map[string]int{"/ai/v1/models": 298, "/acme-backoffice": 299, "/mcp": 299, "/": 299, "/ai": 299} {
		w := httptest.NewRecorder()
		withAILoopback(mcp, ai).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://"+aiListen+path, nil))
		if w.Code != want {
			t.Errorf("%s: handled by %d want %d", path, w.Code, want)
		}
	}
	w := httptest.NewRecorder()
	withAILoopback(mcp, nil).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://"+aiListen+"/ai/v1/models", nil))
	if w.Code != 299 {
		t.Fatalf("without a model handler MCP must keep the whole listener: %d", w.Code)
	}
	if _, err := aiLoopbackHandler(aiListen, "not a url", func(context.Context) (string, time.Time, error) { return "", time.Time{}, nil }, nil); err == nil {
		t.Fatal("bad control plane address accepted")
	}
	if _, err := aiLoopbackHandler(aiListen, "https://cp.example", nil, nil); err == nil {
		t.Fatal("missing credential source accepted")
	}
}
