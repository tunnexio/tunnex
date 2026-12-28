package http

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/accountaudit"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
)

// Forwarded transport is trusted only from explicit immediate proxy peers. DNS
// entries support recreated container services without trusting a whole network.
// Resolve on each request: retaining an old proxy IP could trust its next owner.
type requestTransport struct {
	prefixes []netip.Prefix
	names    []string
	lookup   func(context.Context, string, string) ([]netip.Addr, error)
}

type requestTransportKey struct{}
type requestTransportState struct {
	secure           bool
	splitCookies     bool
	flowBinding      string
	ssoFlowBinding   string // SSO-SEC-1 D8: the Google/Microsoft flow's browser binding
	sessionToken     string
	ambiguousSession bool
	authority        string
	// clientAddr is the caller's address from the trusted proxy chain only
	// (AI-KEYS-1): X-Real-IP from a trusted immediate peer, or the raw peer
	// when no trusted proxy is configured. Invalid when unknown.
	clientAddr netip.Addr
}

var proxyDNSName = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)

func newRequestTransport(peers []string) (*requestTransport, error) {
	t := &requestTransport{lookup: net.DefaultResolver.LookupNetIP}
	for _, peer := range peers {
		peer = strings.TrimSpace(peer)
		if ip, err := netip.ParseAddr(peer); err == nil {
			ip = ip.Unmap()
			t.prefixes = append(t.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		} else if prefix, err := netip.ParsePrefix(peer); err == nil {
			t.prefixes = append(t.prefixes, prefix.Masked())
		} else if len(peer) <= 253 && proxyDNSName.MatchString(peer) {
			t.names = append(t.names, peer)
		} else {
			return nil, fmt.Errorf("invalid TUNNEX_TRUSTED_PROXIES entry %q: use an IP, CIDR, or DNS peer name", peer)
		}
	}
	return t, nil
}

func (t *requestTransport) trusted(ctx context.Context, remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	peer = peer.Unmap()
	for _, prefix := range t.prefixes {
		if prefix.Contains(peer) {
			return true
		}
	}
	// Bound total DNS work, including when more than one peer name is supplied.
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	for _, name := range t.names {
		ips, err := t.lookup(ctx, "ip", name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if ip.Unmap() == peer {
				return true
			}
		}
	}
	return false
}

func (t *requestTransport) middleware(next http.Handler) http.Handler {
	configured := len(t.prefixes)+len(t.names) > 0
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := requestTransportState{secure: r.TLS != nil, splitCookies: configured, authority: r.Host}
		if !configured {
			state.clientAddr = peerAddr(r.RemoteAddr)
		}
		if configured {
			values := r.Header.Values("X-Forwarded-Proto")
			trusted := t.trusted(r.Context(), r.RemoteAddr)
			if trusted {
				if real := r.Header.Values("X-Real-IP"); len(real) == 1 {
					if addr, err := netip.ParseAddr(strings.TrimSpace(real[0])); err == nil && addr.Zone() == "" {
						state.clientAddr = addr.Unmap()
					}
				}
			}
			if len(values) > 0 && (trusted || !state.secure) {
				if len(values) != 1 || (values[0] != "http" && values[0] != "https") || !trusted {
					apierr.Write(w, r, apierr.BadRequest("invalid_forwarded_transport", "request transport could not be verified"))
					return
				}
				state.secure = values[0] == "https"
			} else if len(values) == 0 && trusted {
				// A configured proxy must supply its observed client scheme.
				// Never silently mint an insecure cookie on a broken TLS path.
				apierr.Write(w, r, apierr.BadRequest("invalid_forwarded_transport", "request transport could not be verified"))
				return
			}
		}
		ctx := context.WithValue(r.Context(), requestTransportKey{}, state)
		sessionCookies := 0
		for _, cookie := range r.Cookies() {
			if cookie.Name == sessionCookieName(ctx) {
				sessionCookies++
				state.ambiguousSession = sessionCookies > 1
				state.sessionToken = cookie.Value
			}
		}
		ctx = context.WithValue(r.Context(), requestTransportKey{}, state)
		if c, err := r.Cookie(connectionFlowCookieName(ctx)); err == nil {
			state.flowBinding = c.Value
			ctx = context.WithValue(r.Context(), requestTransportKey{}, state)
		}
		if c, err := r.Cookie(ssoFlowCookieName(ctx)); err == nil {
			state.ssoFlowBinding = c.Value
			ctx = context.WithValue(r.Context(), requestTransportKey{}, state)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func peerAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// requestClientAddr returns the client address recorded from the trusted
// proxy chain before middleware.RealIP rewrites RemoteAddr. It never reads a
// forwarding header from an untrusted peer.
func requestClientAddr(ctx context.Context) (netip.Addr, bool) {
	state, ok := ctx.Value(requestTransportKey{}).(requestTransportState)
	if !ok || !state.clientAddr.IsValid() {
		return netip.Addr{}, false
	}
	return state.clientAddr, true
}

// requestHTTPS reports the observed request transport, never APP_BASE_URL. The
// second value is false only when a handler is invoked without HTTP middleware.
func requestHTTPS(ctx context.Context) (bool, bool) {
	state, ok := ctx.Value(requestTransportKey{}).(requestTransportState)
	return state.secure, ok
}

func sessionCookieName(ctx context.Context) string {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	if state.secure {
		return "__Host-tunnex_session"
	}
	if !state.splitCookies {
		return session.CookieName
	}
	return "tunnex_session_http"
}

func requestCookieSecure(ctx context.Context, legacy bool) bool {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	if state.secure {
		return true
	}
	if state.splitCookies {
		return state.secure
	}
	return legacy
}

func connectionFlowCookieName(ctx context.Context) string {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	if state.secure {
		return "__Host-tnx_oidc_flow"
	}
	if !state.splitCookies {
		return "tnx_oidc_flow"
	}
	return "tnx_oidc_flow_http"
}

// ssoFlowCookieName is the browser binding cookie of the Google and Microsoft flow (SSO-SEC-1 D8). It is
// separate from the connections cookie so the two flows cannot overwrite each other.
func ssoFlowCookieName(ctx context.Context) string {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	if state.secure {
		return "__Host-tnx_sso_flow"
	}
	if !state.splitCookies {
		return "tnx_sso_flow"
	}
	return "tnx_sso_flow_http"
}

// ssoFlowBinding is the value of that cookie on this request; empty when the browser did not send it.
func ssoFlowBinding(ctx context.Context) string {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	return state.ssoFlowBinding
}

func connectionFlowBinding(ctx context.Context, legacy *string) string {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	if state.splitCookies || state.secure {
		return state.flowBinding
	}
	if legacy != nil {
		return *legacy
	}
	return ""
}

func clearSessionCookies(w http.ResponseWriter, name string, secure bool) {
	session.ClearNamedCookie(w, name, secure)
	if name == "" || name == session.CookieName {
		return
	}
	// Clear the pre-migration cookie too; HTTP never writes the HTTPS cookie.
	session.ClearNamedCookie(w, session.CookieName, secure)
	if secure {
		// SCAN-1: the HTTP-origin cookie is expired from an HTTPS response, so the expiry itself is
		// marked Secure. A cookie is replaced by name, host and path; the Secure flag does not stop an
		// HTTPS response from overwriting a cookie that was set without it.
		session.ClearNamedCookie(w, "tunnex_session_http", true)
	}
}

// IdP callback URLs are registered against APP_BASE_URL. An HTTP flow cannot
// carry its isolated browser binding into an HTTPS callback. Direct users to
// that console before creating a flow rather than weakening the secure cookie.
func requireSSOCallbackTransport(ctx context.Context, baseURL string) error {
	state, known := ctx.Value(requestTransportKey{}).(requestTransportState)
	if known && !state.secure && strings.HasPrefix(baseURL, "https://") {
		return apierr.BadRequest("sso_https_required", "Open the HTTPS console to sign in with SSO or test an SSO connection.")
	}
	if known && state.authority != "" {
		base, err := url.Parse(baseURL)
		if err != nil || !strings.EqualFold(originAuthority(base.Host, state.secure), originAuthority(state.authority, state.secure)) {
			return apierr.BadRequest("sso_portal_required", "Open the configured portal address to sign in with SSO or test an SSO connection.")
		}
	}
	return nil
}

// Browsers serialize origins without the default port; Host may retain it.
func originAuthority(authority string, secure bool) string {
	port := ":80"
	if secure {
		port = ":443"
	}
	return strings.TrimSuffix(strings.ToLower(authority), port)
}

// accountAuditContext carries the caller's address (trusted proxy chain only) to the sign-in audit rows.
func accountAuditContext(ctx context.Context) context.Context {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	return accountaudit.WithClientAddr(ctx, state.clientAddr)
}

// auditSignIn records a sign-in before its session is minted (OBS-SEC-1 D3). A sign-in that cannot be
// recorded is refused: the session would otherwise act with no record of how it began.
func (s apiServer) auditSignIn(ctx context.Context, userID uuid.UUID, method string) error {
	var store accountaudit.Store
	switch {
	case s.accountAudit != nil:
		store = s.accountAudit
	case s.system != nil:
		store = s.system
	default:
		return apierr.New(http.StatusServiceUnavailable, "sign_in_unavailable", "Sign-in could not be recorded. Please retry.")
	}
	if err := accountaudit.SignedIn(accountAuditContext(ctx), store, userID, method); err != nil {
		return apierr.New(http.StatusServiceUnavailable, "sign_in_unavailable", "Sign-in could not be recorded. Please retry.")
	}
	return nil
}
