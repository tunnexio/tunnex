package apptransport

import (
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/tunnexio/tunnex/packages/apptransport/originpolicy"
)

// ProxyErrorHeader marks a response the connector itself produced (SMOKE-FIX-1 F15), so the public proxy
// can replace it with its branded page. The connector strips the header from every origin response, so an
// application cannot set it.
const ProxyErrorHeader = "X-Tunnex-Proxy-Error"

// Marker values for ProxyErrorHeader.
const (
	ProxyErrorOriginUnreachable = "origin_unreachable"
	ProxyErrorRefused           = "refused"
)

// LegacyUnavailableBody is what connectors before SMOKE-FIX-1 answered with; the proxy still recognises it.
const LegacyUnavailableBody = "Application unavailable\n"

func connectorError(w http.ResponseWriter, status int, marker, heading string) {
	h := w.Header()
	h.Set(ProxyErrorHeader, marker)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` + heading + ` · Tunnex</title><style>body{margin:0;background:#0d0f12;color:#f4f5f7;font:16px/1.6 system-ui,sans-serif}main{max-width:38rem;margin:12vh auto;padding:2rem}</style></head><body><main><h1>` + heading + `</h1><p>Try again in a moment. If it keeps happening, tell your administrator.</p></main></body></html>`))
}

// BrowserOrigin serves only a proxy-authorized browser channel's immutable
// assignment. It is installed on an outbound stream, never an inbound listener.
// The channel broker and public proxy enforce current route/session leases.
func BrowserOrigin(binding Binding, transport *originpolicy.Transport) http.Handler {
	reverse := &httputil.ReverseProxy{Transport: originMeasuredTransport{base: transport}, FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
		// Keep only forwarding metadata constructed by the trusted public proxy.
		forwardedFor := p.In.Header.Get("X-Forwarded-For")
		StripCredentials(p.Out.Header)
		p.Out.Header.Set("X-Forwarded-For", forwardedFor)
		p.Out.Header.Set("X-Forwarded-Host", binding.Hostname)
		p.Out.Header.Set("X-Forwarded-Proto", "https")
	}, ModifyResponse: func(r *http.Response) error {
		r.Header.Del(ProxyErrorHeader)
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
		connectorError(w, http.StatusBadGateway, ProxyErrorOriginUnreachable, "This application isn&#39;t responding")
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if binding.Purpose != "browser_proxy" || binding.Hostname == "" || binding.AuthorityVersion < 1 || binding.ValidateHeaders(r.Header) != nil || r.Host != binding.Hostname || r.Method == "CONNECT" || r.Method == "TRACE" || len(r.Header.Values("X-App-Stream-ID")) != 1 || r.Header.Get("X-App-Stream-ID") == "" || len(r.Header.Get("X-App-Stream-ID")) > 128 || r.ContentLength > 64<<20 || strings.Contains(r.Header.Get("X-Forwarded-For"), "\n") {
			connectorError(w, http.StatusForbidden, ProxyErrorRefused, "You can&#39;t open this application")
			return
		}
		if _, err := RelativeTarget(r.URL); err != nil {
			connectorError(w, http.StatusForbidden, ProxyErrorRefused, "You can&#39;t open this application")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
		reverse.ServeHTTP(w, r)
	})
}
