package cli

import (
	"context"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// AI-UX-2 D6: the managed runtime serves the agent's models on its loopback
// listener, next to MCP. An SDK on the agent host points at
// http://127.0.0.1:17100/ai/v1 and sends any API key; the runtime obtains the
// agent's short-lived AI credential itself and the gateway still decides every
// request from the agent's model policy.

// AICredentialSource issues the agent's short-lived AI Gateway credential.
type AICredentialSource func(context.Context) (token string, expires time.Time, err error)

const aiLoopbackPrefix = "/ai/"

// aiCredentialCache keeps one credential until shortly before it expires.
type aiCredentialCache struct {
	mu      sync.Mutex
	source  AICredentialSource
	token   string
	expires time.Time
	now     func() time.Time
}

func (c *aiCredentialCache) get(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.expires.After(c.now().Add(30*time.Second)) {
		return c.token, nil
	}
	token, expires, err := c.source(ctx)
	if err != nil || token == "" {
		c.token = ""
		if err == nil {
			err = errors.New("no AI credential")
		}
		return "", err
	}
	c.token, c.expires = token, expires
	return token, nil
}

// drop forgets token, so a credential the gateway refused is not offered again.
func (c *aiCredentialCache) drop(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
	}
}

// aiLoopbackTarget maps a loopback request to the control plane's inference
// path. Only JSON operations are offered: a browser page on the agent host
// cannot send them without a preflight this listener never answers.
func aiLoopbackTarget(method, path string) (string, bool) {
	if method != http.MethodPost {
		// The control plane has no model list for an agent credential; the
		// agent page in Tunnex lists the agent's model ids.
		return "", false
	}
	switch path {
	case "/ai/v1/chat/completions", "/ai/v1/completions", "/ai/v1/embeddings", "/ai/v1/responses", "/ai/v1/rerank", "/ai/v1/images/generations", "/ai/v1/audio/speech":
		return path, true
	case "/ai/v1/messages":
		return "/ai/anthropic/v1/messages", true
	}
	return "", false
}

type aiLoopbackContextKey struct{}
type aiLoopbackIdentity struct{ target, token string }

func writeAILoopbackError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":{"code":"`+code+`","message":"`+message+`"}}`)
}

// aiLoopbackHandler serves /ai/v1/* on the runtime's loopback listener.
func aiLoopbackHandler(listen, server string, source AICredentialSource, transport http.RoundTripper) (http.Handler, error) {
	remote, err := url.Parse(server)
	if err != nil || remote.Host == "" || (remote.Scheme != "https" && remote.Scheme != "http") {
		return nil, errors.New("AI loopback needs the control plane address")
	}
	if source == nil {
		return nil, errors.New("AI loopback needs a credential source")
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{listen: true, net.JoinHostPort("localhost", port): true}
	cache := &aiCredentialCache{source: source, now: time.Now}
	if transport == nil {
		transport = workloadProxyTransport()
	}
	proxy := &httputil.ReverseProxy{Transport: transport, FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			identity := p.In.Context().Value(aiLoopbackContextKey{}).(aiLoopbackIdentity)
			p.Out.URL = &url.URL{Scheme: remote.Scheme, Host: remote.Host, Path: identity.target}
			p.Out.Host = remote.Host
			p.Out.GetBody = nil
			// The caller's own Authorization and cookies never leave the host.
			p.Out.Header = make(http.Header)
			for _, name := range []string{"Content-Type", "Accept", "Idempotency-Key", "Anthropic-Version", "Anthropic-Beta"} {
				for _, value := range p.In.Header.Values(name) {
					p.Out.Header.Add(name, value)
				}
			}
			p.Out.Header.Set("Authorization", "Bearer "+identity.token)
		},
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Set-Cookie")
			res.Header.Del("Location")
			res.Header.Set("Cache-Control", "no-store")
			if res.StatusCode >= 300 && res.StatusCode < 400 {
				return errors.New("upstream redirects are refused")
			}
			if res.StatusCode == http.StatusUnauthorized {
				if identity, ok := res.Request.Context().Value(aiLoopbackContextKey{}).(aiLoopbackIdentity); ok {
					cache.drop(identity.token)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			writeAILoopbackError(w, http.StatusBadGateway, "ai_gateway_unreachable", "The Tunnex control plane could not be reached from this host.")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[r.Host] || len(r.Header.Values("Origin")) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
			writeAILoopbackError(w, http.StatusForbidden, "local_request_refused", "The agent model address accepts local requests only.")
			return
		}
		target, ok := aiLoopbackTarget(r.Method, r.URL.Path)
		if !ok {
			writeAILoopbackError(w, http.StatusNotFound, "not_found", "This operation is not served on the agent model address.")
			return
		}
		if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
			writeAILoopbackError(w, http.StatusUnsupportedMediaType, "json_required", "Send a JSON body with Content-Type application/json.")
			return
		}
		token, err := cache.get(r.Context())
		if err != nil {
			writeAILoopbackError(w, http.StatusServiceUnavailable, "ai_credential_unavailable", "This agent could not obtain model access. Check its model access in Tunnex.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), aiLoopbackContextKey{}, aiLoopbackIdentity{target: target, token: token})))
	}), nil
}

// withAILoopback sends /ai/* to the model handler and everything else to MCP.
func withAILoopback(mcp, ai http.Handler) http.Handler {
	if ai == nil {
		return mcp
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, aiLoopbackPrefix) {
			ai.ServeHTTP(w, r)
			return
		}
		mcp.ServeHTTP(w, r)
	})
}
