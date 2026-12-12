package http

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/sso"
)

// SSO-SEC-1 at the HTTP boundary: what the browser gets back from start and callback.

type ssoSEC1Stub struct {
	ssoPort
	result       sso.LoginResult
	err          error
	startBinding string
	gotBinding   string
	gotActor     uuid.UUID
	gotCode      string
}

func (s *ssoSEC1Stub) StartLogin(_ context.Context, _, _, _, binding string) (string, error) {
	s.startBinding = binding
	return "https://idp.example/authorize", nil
}
func (s *ssoSEC1Stub) HandleCallback(_ context.Context, _, code, _, binding string, actor uuid.UUID) (sso.LoginResult, error) {
	s.gotCode, s.gotBinding, s.gotActor = code, binding, actor
	return s.result, s.err
}

func ssoSEC1Cookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func ssoSEC1Sessions(t *testing.T) *session.Store {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return session.NewWithClient(rdb, time.Hour, 8*time.Hour)
}

// D9, D10: every refusal of the service reaches the login page under its own code, with no session
// cookie. Before, sso_link_required was not on the list and read as the generic failure.
func TestSSOSEC1CallbackRefusalsReachTheLoginPage(t *testing.T) {
	sessions := ssoSEC1Sessions(t)
	ctx := requestTransportTestContext(true)
	for code, want := range map[string]string{
		"sso_link_required":       "sso_link_required",
		"sso_membership_required": "sso_membership_required",
		"sso_domain_not_allowed":  "sso_domain_not_allowed",
		"account_deactivated":     "account_deactivated",
		"unverified_local_exists": "unverified_local_exists",
		"idp_email_unverified":    "idp_email_unverified",
		"edition_required":        "edition_required",
		"invalid_state":           "invalid_state",
		"sso_consent_denied":      "sso_consent_denied",
		// SSO-UX-1 D11: a failed verification has its own sentence now; see ssoux1_test.go.
		"sso_verification_failed": "sso_verification_failed",
		"internal_detail":         "sso_failed",
	} {
		stub := &ssoSEC1Stub{err: apierr.New(403, code, "private detail"), result: sso.LoginResult{Next: "/devices"}}
		server := apiServer{sessions: sessions, appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s"}})
		if err != nil {
			t.Fatalf("%s: the browser got a raw error: %v", code, err)
		}
		w := httptest.NewRecorder()
		if err = response.VisitSsoCallbackResponse(w); err != nil {
			t.Fatal(err)
		}
		location, _ := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusFound || location.Path != "/login" || location.Query().Get("sso_error") != want || location.Query().Get("next") != "/devices" {
			t.Fatalf("%s: landed on %s", code, w.Header().Get("Location"))
		}
		if strings.Contains(w.Header().Get("Location"), "private") {
			t.Fatalf("%s: error text in the address", code)
		}
		if ssoSEC1Cookie(w, "__Host-tunnex_session") != nil {
			t.Fatalf("%s: a refused sign-in got a session cookie", code)
		}
		if c := ssoSEC1Cookie(w, "__Host-tnx_sso_flow"); c == nil || c.MaxAge >= 0 {
			t.Fatalf("%s: the flow cookie was not cleared", code)
		}
	}
	// The connections callback passes the deactivated refusal too, with no session cookie.
	server := apiServer{sessions: sessions, appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}}
	response, err := server.completeSSOConnectionResponse(ctx, sso.ConnectionResult{ConnectionID: uuid.New()}, apierr.New(403, "account_deactivated", "this account has been deactivated"))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err = response.VisitSsoConnectionCallbackResponse(w); err != nil {
		t.Fatal(err)
	}
	location, _ := url.Parse(w.Header().Get("Location"))
	if location.Path != "/login" || location.Query().Get("sso_error") != "account_deactivated" || ssoSEC1Cookie(w, "__Host-tunnex_session") != nil {
		t.Fatalf("connections callback for a deactivated account: %s", w.Header().Get("Location"))
	}
}

// D8: start hands the browser a binding cookie, and the callback passes on only what the browser sent.
func TestSSOSEC1StartSetsTheBindingCookieAndTheCallbackReadsIt(t *testing.T) {
	for _, secure := range []bool{true, false} {
		stub := &ssoSEC1Stub{result: sso.LoginResult{UserID: uuid.New(), AppAuthEpoch: 1}}
		server := apiServer{sessions: ssoSEC1Sessions(t), accountAudit: signInAuditSink{}, sso: stub}
		ctx := requestTransportTestContext(secure)
		response, err := server.StartSsoLogin(ctx, api.StartSsoLoginRequestObject{Provider: api.StartSsoLoginParamsProviderGoogle})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if err = response.VisitStartSsoLoginResponse(w); err != nil {
			t.Fatal(err)
		}
		name, path := "tnx_sso_flow_http", "/api/v1/auth/sso"
		if secure {
			name, path = "__Host-tnx_sso_flow", "/"
		}
		cookie := ssoSEC1Cookie(w, name)
		if cookie == nil || len(cookie.Value) < 32 || cookie.Value != stub.startBinding || !cookie.HttpOnly || cookie.Secure != secure || cookie.Path != path || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 600 {
			t.Fatalf("secure=%v: binding cookie %+v, binding given to the service %q", secure, cookie, stub.startBinding)
		}
		var body api.SsoRedirect
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || body.RedirectUrl != "https://idp.example/authorize" {
			t.Fatalf("start body: %s", w.Body.String())
		}
		if strings.Contains(w.Body.String(), cookie.Value) {
			t.Fatal("the binding is in the response body")
		}

		// The transport middleware reads that cookie, and only that cookie, for the callback.
		transport, err := newRequestTransport(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, sent := range []*http.Cookie{{Name: "tnx_sso_flow", Value: cookie.Value}, {Name: "tnx_oidc_flow", Value: cookie.Value}, nil} {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sso/google/callback?state=s&code=c", nil)
			if sent != nil {
				request.AddCookie(sent)
			}
			var seen string
			transport.middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				code := "c"
				_, _ = server.SsoCallback(r.Context(), api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s", Code: &code}})
				seen = stub.gotBinding
			})).ServeHTTP(httptest.NewRecorder(), request)
			want := ""
			if sent != nil && sent.Name == "tnx_sso_flow" {
				want = cookie.Value // plain HTTP without a proxy: the unprefixed name
			}
			if seen != want {
				t.Fatalf("callback binding from cookie %+v: got %q want %q", sent, seen, want)
			}
		}
	}
	// A cancelled sign-in (no code) is not answered with a raw error; the service decides.
	stub := &ssoSEC1Stub{err: apierr.BadRequest("sso_consent_denied", "cancelled")}
	server := apiServer{sso: stub}
	response, err := server.SsoCallback(requestTransportTestContext(true), api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s"}})
	if err != nil || stub.gotCode != "" {
		t.Fatalf("cancelled sign-in: %v", err)
	}
	w := httptest.NewRecorder()
	_ = response.VisitSsoCallbackResponse(w)
	if !strings.Contains(w.Header().Get("Location"), "sso_error=sso_consent_denied") {
		t.Fatalf("cancelled sign-in landed on %s", w.Header().Get("Location"))
	}
}

// D5: a link flow returns to Settings with its outcome and makes no session.
func TestSSOSEC1LinkCallbackReturnsToSettingsWithoutASession(t *testing.T) {
	org, actor := uuid.New(), uuid.New()
	ctx := authctx.WithPrincipal(requestTransportTestContext(true), &authctx.Principal{UserID: actor, SessionID: "s", EmailVerified: true, AuthMethod: authctx.AuthLocalPassword})
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "linked"},
		{apierr.New(409, "sso_link_required", "x"), "sso_link_required"},
		{apierr.New(409, "sso_test_stale", "x"), "sso_test_stale"},
		{apierr.New(403, "sso_domain_not_allowed", "x"), "sso_domain_not_allowed"},
		{apierr.New(500, "boom", "private"), "sso_failed"},
	} {
		stub := &ssoSEC1Stub{err: tc.err, result: sso.LoginResult{Link: true, OrgID: org, Provider: "google"}}
		server := apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		code := "c"
		response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s", Code: &code}})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if err = response.VisitSsoCallbackResponse(w); err != nil {
			t.Fatal(err)
		}
		location, _ := url.Parse(w.Header().Get("Location"))
		q := location.Query()
		if location.Path != "/settings" || q.Get("section") != "authentication" || q.Get("sso_test") != tc.want || q.Get("sso_org") != org.String() || q.Get("sso_provider") != "google" {
			t.Fatalf("%s: landed on %s", tc.want, w.Header().Get("Location"))
		}
		if ssoSEC1Cookie(w, "__Host-tunnex_session") != nil {
			t.Fatalf("%s: a link flow made a session", tc.want)
		}
		if stub.gotActor != actor {
			t.Fatal("the signed-in account was not passed to the link flow")
		}
	}
	// A bearer credential is not a browser session: it is not an actor for a link.
	stub := &ssoSEC1Stub{err: apierr.New(409, "sso_test_stale", "x"), result: sso.LoginResult{Link: true}}
	server := apiServer{sso: stub}
	bearer := authctx.WithPrincipal(requestTransportTestContext(true), &authctx.Principal{UserID: actor, EmailVerified: true, AuthMethod: "cli"})
	if _, err := server.SsoCallback(bearer, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s"}}); err != nil || stub.gotActor != uuid.Nil {
		t.Fatalf("a non-browser credential was passed as the link actor: %v", err)
	}
}

// A deployment without SSO has nothing to link: the list is empty for a member, and a link cannot start.
func TestSSOSEC1LinkEndpointsWithoutSSO(t *testing.T) {
	org := uuid.New()
	server := apiServer{}
	member := authctx.WithPrincipal(requestTransportTestContext(true), &authctx.Principal{UserID: uuid.New(), SessionID: "s", EmailVerified: true, AuthMethod: authctx.AuthLocalPassword, Roles: map[uuid.UUID]string{org: "member"}})
	response, err := server.ListSsoProviderLinks(member, api.ListSsoProviderLinksRequestObject{OrgId: org})
	if err != nil || len(response.(api.ListSsoProviderLinks200JSONResponse).Items) != 0 {
		t.Fatalf("link list without SSO: %+v %v", response, err)
	}
	if _, err = server.LinkSsoProvider(member, api.LinkSsoProviderRequestObject{OrgId: org, Provider: "google"}); apiCode(err) != "sso_not_configured" {
		t.Fatalf("link start without SSO: %v", err)
	}
	if _, err = server.ListSsoProviderLinks(requestTransportTestContext(true), api.ListSsoProviderLinksRequestObject{OrgId: org}); apiCode(err) != "unauthenticated" {
		t.Fatalf("link list without sign-in: %v", err)
	}
	if _, err = server.LinkSsoProvider(requestTransportTestContext(true), api.LinkSsoProviderRequestObject{OrgId: org, Provider: "google"}); err == nil {
		t.Fatal("link start without sign-in")
	}
	other := authctx.WithPrincipal(requestTransportTestContext(true), &authctx.Principal{UserID: uuid.New(), SessionID: "s", EmailVerified: true, Roles: map[uuid.UUID]string{uuid.New(): "owner"}})
	if _, err = server.ListSsoProviderLinks(other, api.ListSsoProviderLinksRequestObject{OrgId: org}); err == nil {
		t.Fatal("a person of another organization read the link list")
	}
}

// ssoSEC1IdP is a signing OpenID provider for the handler tests below.
type ssoSEC1IdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any
}

func newSSOSEC1IdP(t *testing.T) *ssoSEC1IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &ssoSEC1IdP{key: key}
	b64 := base64.RawURLEncoding.EncodeToString
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u := f.server.URL
		write(w, map[string]any{"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token", "jwks_uri": u + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}, "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		e := make([]byte, 4)
		binary.BigEndian.PutUint32(e, uint32(key.E))
		write(w, map[string]any{"keys": []map[string]any{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k", "n": b64(key.N.Bytes()), "e": b64([]byte(strings.TrimLeft(string(e), "\x00")))}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		claims := map[string]any{"iss": f.server.URL, "aud": "test-client", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
		for k, v := range f.claims {
			claims[k] = v
		}
		head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k"})
		body, _ := json.Marshal(claims)
		input := b64(head) + "." + b64(body)
		digest := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, stdcrypto.SHA256, digest[:])
		write(w, map[string]any{"access_token": "a", "token_type": "Bearer", "expires_in": 60, "id_token": input + "." + b64(sig)})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

type ssoSEC1Fixture struct {
	*rbac0Fixture
	idp *ssoSEC1IdP
}

// newSSOSEC1Fixture is the RBAC-0 fixture (two organizations, real people, real sessions) with the real
// SSO service behind the handlers and the fake provider as its issuer.
func newSSOSEC1Fixture(t *testing.T) *ssoSEC1Fixture {
	t.Helper()
	f := newRBAC0Fixture(t, false)
	idp := newSSOSEC1IdP(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	sealer, err := crypto.NewSealer(bytes.Repeat([]byte{7}, crypto.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	factory := func(ctx context.Context, c sso.Config, redirect string) (sso.Provider, error) {
		return sso.NewOIDCProvider(ctx, c.Provider, idp.server.URL, c.ClientID, c.ClientSecret, redirect, []string{"openid", "email"}, sso.NormalizerFor(c.Provider))
	}
	svc := sso.NewService(f.pool, sso.NewConfigService(f.pool, sealer), sso.NewFlowStore(rdb, 10*time.Minute), factory, "https://portal.example.test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.server.sso = &ssoAdapter{pool: f.pool, svc: svc}
	f.server.licence = licence.NewTestManager("starter", time.Now().Add(time.Hour))
	f.server.appBaseURL = "https://portal.example.test"
	return &ssoSEC1Fixture{rbac0Fixture: f, idp: idp}
}

// browser is one browser: its binding cookie travels from start to callback.
type ssoSEC1Browser struct {
	f       *ssoSEC1Fixture
	binding string
	state   string
	nonce   string
}

func (f *ssoSEC1Fixture) withBinding(ctx context.Context, binding string) context.Context {
	state, _ := ctx.Value(requestTransportKey{}).(requestTransportState)
	state.secure, state.splitCookies, state.ssoFlowBinding = true, true, binding
	return context.WithValue(ctx, requestTransportKey{}, state)
}

func (b *ssoSEC1Browser) started(t *testing.T, response interface {
	VisitStartSsoLoginResponse(http.ResponseWriter) error
}) {
	t.Helper()
	w := httptest.NewRecorder()
	if err := response.VisitStartSsoLoginResponse(w); err != nil {
		t.Fatal(err)
	}
	cookie := ssoSEC1Cookie(w, "__Host-tnx_sso_flow")
	var body api.SsoRedirect
	if cookie == nil || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("start gave no binding cookie or redirect: %s", w.Body.String())
	}
	u, _ := url.Parse(body.RedirectUrl)
	b.binding, b.state, b.nonce = cookie.Value, u.Query().Get("state"), u.Query().Get("nonce")
}

// callback finishes the flow in this browser as ctx (signed in or not) with the provider's claims.
func (b *ssoSEC1Browser) callback(t *testing.T, ctx context.Context, provider string, claims map[string]any) (*url.URL, *http.Cookie) {
	t.Helper()
	claims["nonce"] = b.nonce
	b.f.idp.claims = claims
	code := "code"
	response, err := b.f.server.SsoCallback(b.f.withBinding(ctx, b.binding), api.SsoCallbackRequestObject{Provider: api.SsoCallbackParamsProvider(provider), Params: api.SsoCallbackParams{State: b.state, Code: &code}})
	if err != nil {
		t.Fatalf("callback answered a raw error: %v", err)
	}
	w := httptest.NewRecorder()
	if err = response.VisitSsoCallbackResponse(w); err != nil {
		t.Fatal(err)
	}
	location, _ := url.Parse(w.Header().Get("Location"))
	return location, ssoSEC1Cookie(w, "__Host-tunnex_session")
}

func (f *ssoSEC1Fixture) signIn(t *testing.T, provider string, claims map[string]any) (*url.URL, *http.Cookie) {
	t.Helper()
	slug := "rbac0-" + f.orgA.String()
	anonymous := f.withBinding(f.ctx, "")
	response, err := f.server.StartSsoLogin(anonymous, api.StartSsoLoginRequestObject{Provider: api.StartSsoLoginParamsProvider(provider), Params: api.StartSsoLoginParams{Org: &slug}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	b := &ssoSEC1Browser{f: f}
	b.started(t, response)
	return b.callback(t, anonymous, provider, claims)
}

func (f *ssoSEC1Fixture) configure(t *testing.T, provider string, domains *[]string) {
	t.Helper()
	tenant := "tenant-a"
	secret := "secret"
	body := api.SsoConfigRequest{ClientId: "test-client", ClientSecret: &secret, Enabled: true, AllowedDomains: domains}
	if provider == "microsoft" {
		body.TenantId = &tenant
	}
	if _, err := f.server.SetSsoConfig(f.as(t, f.adminA), api.SetSsoConfigRequestObject{OrgId: f.orgA, Provider: provider, Body: &body}); err != nil {
		t.Fatalf("configure %s: %v", provider, err)
	}
}

// The attack of finding 1, through the real handlers: organization A's administrator configures
// Microsoft, and the tenant asserts another organization's owner and a deployment administrator.
func TestSSOSEC1AttackGetsNoSessionThroughTheCallback(t *testing.T) {
	f := newSSOSEC1Fixture(t)
	f.configure(t, "microsoft", nil)
	root, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Email: "root@deployment.test", Name: "Root"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE users SET email_verified_at=now(), cp_admin=true, password_hash='x' WHERE id=$1`, root.ID); err != nil {
		t.Fatal(err)
	}
	sessionsBefore := f.sessionCount(t)
	for name, victim := range map[string]string{
		"owner of organization B (member of A)": f.multi.Email,
		"member of organization B only":         f.outsider.Email,
		"deployment administrator":              "root@deployment.test",
		"owner of organization A":               f.ownerA.Email,
	} {
		for how, claims := range map[string]map[string]any{
			"email attribute": {"sub": "p-" + name, "oid": "o-" + name, "preferred_username": "attacker@evil.onmicrosoft.com", "email": victim},
			"sign-in name":    {"sub": "q-" + name, "oid": "r-" + name, "preferred_username": victim},
		} {
			location, cookie := f.signIn(t, "microsoft", claims)
			code := location.Query().Get("sso_error")
			if cookie != nil || location.Path != "/login" || (code != "sso_link_required" && code != "sso_membership_required") {
				t.Fatalf("%s by %s: landed on %s, session cookie %v", name, how, location, cookie != nil)
			}
		}
	}
	if got := f.sessionCount(t); got != sessionsBefore {
		t.Fatalf("refused sign-ins made sessions: %d -> %d", sessionsBefore, got)
	}
	var bound, memberships int
	if err = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_provider_identities), (SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id=ANY($2))`, f.orgA, []uuid.UUID{f.outsider.ID, root.ID}).Scan(&bound, &memberships); err != nil || bound != 0 || memberships != 0 {
		t.Fatalf("the attack bound %d identities and added %d memberships (%v)", bound, memberships, err)
	}

	// Control: a new person of the tenant is signed in, and the session is theirs.
	location, cookie := f.signIn(t, "microsoft", map[string]any{"sub": "p-new", "oid": "o-new", "preferred_username": "new.person@corp.test"})
	if cookie == nil || location.Path != "/" {
		t.Fatalf("a new person of the tenant was not signed in: %s", location)
	}
	stored, _, err := f.store.GetNoTouch(f.ctx, cookie.Value)
	created, lookup := f.q.GetUserByEmail(f.ctx, "new.person@corp.test")
	if err != nil || lookup != nil || stored.UserID != created.ID || stored.AuthMethod != authctx.AuthSSO {
		t.Fatalf("session of the new person: %+v %v %v", stored, err, lookup)
	}

	// D10: deactivated, the same person gets the deactivated refusal and no cookie.
	if _, err = f.pool.Exec(f.ctx, `UPDATE users SET status='deactivated' WHERE id=$1`, created.ID); err != nil {
		t.Fatal(err)
	}
	location, cookie = f.signIn(t, "microsoft", map[string]any{"sub": "p-new", "oid": "o-new", "preferred_username": "new.person@corp.test"})
	if cookie != nil || location.Path != "/login" || location.Query().Get("sso_error") != "account_deactivated" {
		t.Fatalf("deactivated account: landed on %s, session cookie %v", location, cookie != nil)
	}
	var recorded int
	if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_logs WHERE action='auth.sign_in_failed' AND target_id=$1 AND metadata->>'reason'='account_deactivated'`, created.ID.String()).Scan(&recorded); err != nil || recorded == 0 {
		t.Fatalf("the refusal is not in the sign-in history (%d, %v)", recorded, err)
	}
}

// sessionCount is every key in the session store: a sign-in that made a session adds some.
func (f *ssoSEC1Fixture) sessionCount(t *testing.T) int {
	t.Helper()
	n, err := f.store.Client().DBSize(f.ctx).Result()
	if err != nil {
		t.Fatal(err)
	}
	return int(n)
}

// D5, D7: a member who has a password links Google while signed in, then signs in with it. The
// configuration carries the domain list.
func TestSSOSEC1MemberLinksGoogleThenSignsIn(t *testing.T) {
	f := newSSOSEC1Fixture(t)
	domain := strings.SplitN(f.memberA.Email, "@", 2)[1]
	listed := []string{" @" + strings.ToUpper(domain) + " "}
	f.configure(t, "google", &listed)

	// The domain list is stored normalized and returned; Microsoft refuses one.
	view, err := f.server.GetSsoConfig(f.as(t, f.adminA), api.GetSsoConfigRequestObject{OrgId: f.orgA, Provider: "google"})
	if err != nil {
		t.Fatal(err)
	}
	if got := view.(api.GetSsoConfig200JSONResponse).Body.AllowedDomains; got == nil || len(*got) != 1 || (*got)[0] != domain {
		t.Fatalf("stored domain list: %v", got)
	}
	tenant, secret := "t", "s"
	if _, err = f.server.SetSsoConfig(f.as(t, f.adminA), api.SetSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft", Body: &api.SsoConfigRequest{ClientId: "c", ClientSecret: &secret, Enabled: true, TenantId: &tenant, AllowedDomains: &listed}}); apiCode(err) != "invalid_allowed_domains" {
		t.Fatalf("Microsoft accepted a domain list: %v", err)
	}

	// Who may read the link list and start a link.
	if _, err = f.server.ListSsoProviderLinks(f.withBinding(f.ctx, ""), api.ListSsoProviderLinksRequestObject{OrgId: f.orgA}); apiCode(err) != "unauthenticated" {
		t.Fatalf("link list without sign-in: %v", err)
	}
	if _, err = f.server.ListSsoProviderLinks(f.as(t, f.outsider), api.ListSsoProviderLinksRequestObject{OrgId: f.orgA}); err == nil {
		t.Fatal("a person of another organization read the link list")
	}
	if _, err = f.server.LinkSsoProvider(f.as(t, f.outsider), api.LinkSsoProviderRequestObject{OrgId: f.orgA, Provider: "google"}); err == nil {
		t.Fatal("a person of another organization started a link")
	}
	if _, err = f.server.LinkSsoProvider(f.as(t, f.memberA), api.LinkSsoProviderRequestObject{OrgId: f.orgA, Provider: "microsoft"}); apiCode(err) != "sso_not_configured" {
		t.Fatalf("link of a provider that is not configured: %v", err)
	}
	links := func(u sqlc.User) []api.SsoProviderLink {
		t.Helper()
		response, e := f.server.ListSsoProviderLinks(f.as(t, u), api.ListSsoProviderLinksRequestObject{OrgId: f.orgA})
		if e != nil {
			t.Fatal(e)
		}
		return response.(api.ListSsoProviderLinks200JSONResponse).Items
	}
	if got := links(f.memberA); len(got) != 1 || got[0].Provider != "google" || got[0].Linked {
		t.Fatalf("link list before linking: %+v", got)
	}

	// The member has a password, so Google sign-in is refused until they link.
	google := map[string]any{"sub": "g-member", "email": f.memberA.Email, "email_verified": true}
	if location, cookie := f.signIn(t, "google", google); cookie != nil || location.Query().Get("sso_error") != "sso_link_required" {
		t.Fatalf("before linking: %s", location)
	}
	signedIn := f.as(t, f.memberA)
	start, err := f.server.LinkSsoProvider(signedIn, api.LinkSsoProviderRequestObject{OrgId: f.orgA, Provider: "google"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err = start.VisitLinkSsoProviderResponse(w); err != nil {
		t.Fatal(err)
	}
	var body api.SsoRedirect
	cookie := ssoSEC1Cookie(w, "__Host-tnx_sso_flow")
	if cookie == nil || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatal("link start gave no binding cookie")
	}
	u, _ := url.Parse(body.RedirectUrl)
	b := &ssoSEC1Browser{f: f, binding: cookie.Value, state: u.Query().Get("state"), nonce: u.Query().Get("nonce")}

	// Another signed-in account in the same browser cannot finish it, and does not use it up... the
	// flow is spent by a wrong account, so the member starts again.
	if location, _ := b.callback(t, f.as(t, f.plainA), "google", google); location.Path != "/settings" || location.Query().Get("sso_test") != "sso_test_stale" {
		t.Fatalf("another account finished the link: %s", location)
	}
	start, err = f.server.LinkSsoProvider(signedIn, api.LinkSsoProviderRequestObject{OrgId: f.orgA, Provider: "google"})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	_ = start.VisitLinkSsoProviderResponse(w)
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	u, _ = url.Parse(body.RedirectUrl)
	b = &ssoSEC1Browser{f: f, binding: ssoSEC1Cookie(w, "__Host-tnx_sso_flow").Value, state: u.Query().Get("state"), nonce: u.Query().Get("nonce")}
	location, session := b.callback(t, signedIn, "google", google)
	q := location.Query()
	if location.Path != "/settings" || q.Get("sso_test") != "linked" || q.Get("sso_org") != f.orgA.String() || q.Get("sso_provider") != "google" || session != nil {
		t.Fatalf("link: landed on %s", location)
	}
	if got := links(f.memberA); len(got) != 1 || !got[0].Linked {
		t.Fatalf("link list after linking: %+v", got)
	}
	if got := links(f.plainA); len(got) != 1 || got[0].Linked {
		t.Fatalf("another member reads the first member's link: %+v", got)
	}

	// Now Google signs the member in.
	location, session = f.signIn(t, "google", google)
	if session == nil || location.Path != "/" {
		t.Fatalf("after linking: %s", location)
	}
	stored, _, err := f.store.GetNoTouch(f.ctx, session.Value)
	if err != nil || stored.UserID != f.memberA.ID {
		t.Fatalf("the session is not the member's: %+v %v", stored, err)
	}
	// A Google account outside the listed domain is refused.
	if location, session = f.signIn(t, "google", map[string]any{"sub": "g-x", "email": "someone@gmail.com", "email_verified": true}); session != nil || location.Query().Get("sso_error") != "sso_domain_not_allowed" {
		t.Fatalf("outside the domain list: %s", location)
	}
}
