package http

import (
	"context"
	"errors"
	"net/http/httptest"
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
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/sso"
)

// SSO-UX-1 D15 (test sign-in), D16 (removal) and D18 (a failure after the provider's answer) at the HTTP
// boundary.

type ssoUX1AdminStub struct {
	ssoPort
	result sso.LoginResult
	err    error

	tests, removals      int
	gotOrg, gotActor     uuid.UUID
	gotProvider, binding string
	startErr, removeErr  error
}

func (s *ssoUX1AdminStub) StartTest(_ context.Context, org uuid.UUID, provider string, actor uuid.UUID, binding string) (string, error) {
	s.tests++
	s.gotOrg, s.gotProvider, s.gotActor, s.binding = org, provider, actor, binding
	return "https://idp.example/authorize?state=x", s.startErr
}
func (s *ssoUX1AdminStub) RemoveConfig(_ context.Context, actor, org uuid.UUID, provider string) error {
	s.removals++
	s.gotOrg, s.gotProvider, s.gotActor = org, provider, actor
	return s.removeErr
}
func (s *ssoUX1AdminStub) HandleCallback(_ context.Context, _, code, _, _ string, _ uuid.UUID) (sso.LoginResult, error) {
	if s.err == nil && code == "" {
		return s.result, apierr.BadRequest("sso_consent_denied", "cancelled")
	}
	return s.result, s.err
}

// ssoUX1Browser is a verified person holding role in org, signed in with a browser session over HTTPS.
func ssoUX1Browser(org uuid.UUID, role, method string) (context.Context, uuid.UUID) {
	user := uuid.New()
	ctx := authctx.WithPrincipal(requestTransportTestContext(true), &authctx.Principal{UserID: user, EmailVerified: true, AuthMethod: method, Roles: map[uuid.UUID]string{org: role}})
	return ctx, user
}

// D15: the start. Permission of saving the configuration, the licence gate, a browser session, and the
// same browser-binding cookie a sign-in gets.
func TestSSOUX1TestSsoProviderStart(t *testing.T) {
	org := uuid.New()
	stub := &ssoUX1AdminStub{}
	server := apiServer{sso: stub, licence: ssoUX1Licensed(), appBaseURL: "https://portal.example.test"}
	ctx, user := ssoUX1Browser(org, rbac.RoleOwner, authctx.AuthLocalPassword)
	response, err := server.TestSsoProvider(ctx, api.TestSsoProviderRequestObject{OrgId: org, Provider: "microsoft"})
	if err != nil {
		t.Fatal(err)
	}
	if stub.tests != 1 || stub.gotOrg != org || stub.gotProvider != "microsoft" || stub.gotActor != user || len(stub.binding) < 32 {
		t.Fatalf("the service was asked for org %s provider %q actor %s binding %d chars", stub.gotOrg, stub.gotProvider, stub.gotActor, len(stub.binding))
	}
	w := httptest.NewRecorder()
	if err = response.VisitTestSsoProviderResponse(w); err != nil {
		t.Fatal(err)
	}
	// The same shape as a link start, and the binding goes to the browser as a cookie only.
	if strings.TrimSpace(w.Body.String()) != `{"redirect_url":"https://idp.example/authorize?state=x"}` {
		t.Fatalf("body %s", w.Body.String())
	}
	cookie := ssoSEC1Cookie(w, "__Host-tnx_sso_flow")
	if cookie == nil || cookie.Value != stub.binding || !cookie.HttpOnly || !cookie.Secure || strings.Contains(w.Body.String(), stub.binding) {
		t.Fatalf("binding cookie %+v", cookie)
	}

	// Who may not start one.
	for name, tc := range map[string]struct {
		role, method string
		licence      *licence.Manager
		status       int
		code         string
	}{
		"member":            {rbac.RoleMember, authctx.AuthLocalPassword, ssoUX1Licensed(), 403, "forbidden"},
		"network admin":     {rbac.RoleNetworkAdmin, authctx.AuthLocalPassword, ssoUX1Licensed(), 403, "forbidden"},
		"auditor":           {rbac.RoleAuditor, authctx.AuthSSO, ssoUX1Licensed(), 403, "forbidden"},
		"unlicensed":        {rbac.RoleOwner, authctx.AuthLocalPassword, licence.NewTestManagerWithout("", time.Now().Add(time.Hour), licence.FeatSSO), 403, "edition_required"},
		"an API credential": {rbac.RoleOwner, authctx.AuthBearer, ssoUX1Licensed(), 403, "forbidden"},
	} {
		stub = &ssoUX1AdminStub{}
		server = apiServer{sso: stub, licence: tc.licence, appBaseURL: "https://portal.example.test"}
		ctx, _ = ssoUX1Browser(org, tc.role, tc.method)
		if _, err = server.TestSsoProvider(ctx, api.TestSsoProviderRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, tc.status, tc.code) || stub.tests != 0 {
			t.Errorf("%s: want %d %s and no flow, got %v (flows %d)", name, tc.status, tc.code, err, stub.tests)
		}
	}
	// Signed out, and another organization's owner.
	if _, err = server.TestSsoProvider(requestTransportTestContext(true), api.TestSsoProviderRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 401, "unauthenticated") {
		t.Errorf("signed out: %v", err)
	}
	ctx, _ = ssoUX1Browser(uuid.New(), rbac.RoleOwner, authctx.AuthLocalPassword)
	if _, err = (apiServer{sso: &ssoUX1AdminStub{}, licence: ssoUX1Licensed()}).TestSsoProvider(ctx, api.TestSsoProviderRequestObject{OrgId: org, Provider: "google"}); err == nil {
		t.Error("another organization's owner started a test")
	}
	// The service's refusals reach the administrator under their own codes.
	for _, refusal := range []*apierr.Error{
		apierr.NotFound("sso_not_configured", "SSO is not configured for this provider"),
		apierr.BadRequest("sso_tenant_required", "tenant"),
		apierr.BadRequest("sso_discovery_failed", "could not reach the identity provider"),
	} {
		stub = &ssoUX1AdminStub{startErr: refusal}
		server = apiServer{sso: stub, licence: ssoUX1Licensed(), appBaseURL: "https://portal.example.test"}
		ctx, _ = ssoUX1Browser(org, rbac.RoleAdmin, authctx.AuthSSO)
		if _, err = server.TestSsoProvider(ctx, api.TestSsoProviderRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, refusal.Status, refusal.Code) {
			t.Errorf("want %d %s, got %v", refusal.Status, refusal.Code, err)
		}
	}
}

// D15: the callback of a test returns to Settings with the outcome and makes no session, whatever the
// service says about the person (a result that named an account would still not be signed in).
func TestSSOUX1TestCallbackReturnsToSettingsWithoutASession(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	sessions := session.NewWithClient(rdb, time.Hour, 8*time.Hour)
	org := uuid.New()
	ctx := requestTransportTestContext(true)
	callback := func(stub *ssoUX1AdminStub, params api.SsoCallbackParams) (path string, query map[string]string) {
		t.Helper()
		server := apiServer{sessions: sessions, appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: params})
		if err != nil {
			t.Fatalf("the browser got a raw error: %v", err)
		}
		location := ssoUX1Location(t, response.VisitSsoCallbackResponse)
		query = map[string]string{}
		for key, values := range location.Query() {
			query[key] = values[0]
		}
		return location.Path, query
	}

	// Verified. Even if a result carried an account and an authority, nobody is signed in.
	stub := &ssoUX1AdminStub{result: sso.LoginResult{Test: true, OrgID: org, Provider: "google", PortalURL: "https://portal.example.test", UserID: uuid.New(), AppAuthEpoch: 7}}
	path, query := callback(stub, api.SsoCallbackParams{State: "s", Code: ssoUX1Text("code")})
	if path != "/settings" || len(query) != 5 || query["sso_flow"] != "test" || query["section"] != "authentication" || query["sso_test"] != "verified" || query["sso_org"] != org.String() || query["sso_provider"] != "google" {
		t.Fatalf("verified test landed on %s %v", path, query)
	}
	if keys := mr.Keys(); len(keys) != 0 {
		t.Fatalf("a test wrote to the session store: %v", keys)
	}

	// Every failure code, and nothing else, reaches Settings.
	for code, want := range map[string]string{
		"sso_verification_failed": "sso_verification_failed",
		"idp_email_unverified":    "idp_email_unverified",
		"sso_domain_not_allowed":  "sso_domain_not_allowed",
		"sso_test_stale":          "sso_test_stale",
		"sso_not_configured":      "sso_not_configured",
		"sso_discovery_failed":    "sso_discovery_failed",
		"forbidden":               "forbidden",
		"sso_consent_denied":      "sso_consent_denied",
		"internal_detail":         "sso_failed",
	} {
		stub = &ssoUX1AdminStub{err: apierr.New(403, code, "private detail about bob@corp.example"), result: sso.LoginResult{Test: true, OrgID: org, Provider: "google"}}
		path, query = callback(stub, api.SsoCallbackParams{State: "s", Code: ssoUX1Text("code")})
		if path != "/settings" || query["sso_test"] != want || len(query) != 5 || query["sso_flow"] != "test" {
			t.Errorf("%s: landed on %s %v, want sso_test=%s", code, path, query, want)
		}
		for _, value := range query {
			if strings.Contains(value, "bob") || strings.Contains(value, "private") {
				t.Errorf("%s: the refusal's text is in the address: %v", code, query)
			}
		}
	}
	// The provider's own `error`, as D11.
	for providerErr, want := range map[string]string{"access_denied": "sso_consent_denied", "interaction_required": "sso_provider_refused"} {
		stub = &ssoUX1AdminStub{result: sso.LoginResult{Test: true, OrgID: org, Provider: "google"}}
		if _, query = callback(stub, api.SsoCallbackParams{State: "s", Error: &providerErr, ErrorDescription: ssoUX1Text("user bob@corp.example")}); query["sso_test"] != want || len(query) != 5 || query["sso_flow"] != "test" {
			t.Errorf("provider error %s: %v, want sso_test=%s", providerErr, query, want)
		}
	}
	if keys := mr.Keys(); len(keys) != 0 {
		t.Fatalf("failed tests wrote to the session store: %v", keys)
	}
}

// D16: removing a Google or Microsoft configuration has the permission and the gates of saving it.
func TestSSOUX1RemoveSsoConfigHandler(t *testing.T) {
	org := uuid.New()
	stub := &ssoUX1AdminStub{}
	server := apiServer{sso: stub, licence: ssoUX1Licensed()}
	ctx, user := ssoUX1Browser(org, rbac.RoleAdmin, authctx.AuthLocalPassword)
	if _, err := server.RemoveSsoConfig(ctx, api.RemoveSsoConfigRequestObject{OrgId: org, Provider: "microsoft"}); err != nil {
		t.Fatal(err)
	}
	if stub.removals != 1 || stub.gotOrg != org || stub.gotProvider != "microsoft" || stub.gotActor != user {
		t.Fatalf("the service was asked to remove org %s provider %q as %s", stub.gotOrg, stub.gotProvider, stub.gotActor)
	}
	for _, refusal := range []*apierr.Error{
		apierr.New(409, "sso_enabled", "Disable sign-in before removing it."),
		apierr.NotFound("sso_not_configured", "SSO is not configured for this provider"),
	} {
		stub = &ssoUX1AdminStub{removeErr: refusal}
		_, err := (apiServer{sso: stub, licence: ssoUX1Licensed()}).RemoveSsoConfig(ctx, api.RemoveSsoConfigRequestObject{OrgId: org, Provider: "google"})
		var got *apierr.Error
		if !errors.As(err, &got) || got.Status != refusal.Status || got.Code != refusal.Code || got.Message != refusal.Message {
			t.Errorf("want %d %s, got %v", refusal.Status, refusal.Code, err)
		}
	}
	for _, role := range []string{rbac.RoleMember, rbac.RoleNetworkAdmin, rbac.RoleAuditor, rbac.RoleHelpdesk} {
		stub = &ssoUX1AdminStub{}
		ctx, _ = ssoUX1Browser(org, role, authctx.AuthLocalPassword)
		if _, err := (apiServer{sso: stub, licence: ssoUX1Licensed()}).RemoveSsoConfig(ctx, api.RemoveSsoConfigRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 403, "forbidden") || stub.removals != 0 {
			t.Errorf("%s: want 403 forbidden and no removal, got %v", role, err)
		}
	}
	stub = &ssoUX1AdminStub{}
	ctx, _ = ssoUX1Browser(org, rbac.RoleOwner, authctx.AuthLocalPassword)
	// SSO-UX-1 D21: removal is not licence-gated. Without a licence it reaches the service all the same;
	// only a deployment without the capability answers edition_required.
	if _, err := (apiServer{sso: stub, licence: licence.NewTestManagerWithout("", time.Now().Add(time.Hour), licence.FeatSSO)}).RemoveSsoConfig(ctx, api.RemoveSsoConfigRequestObject{OrgId: org, Provider: "google"}); err != nil || stub.removals != 1 {
		t.Errorf("unlicensed: want the removal to reach the service, got %v (removals %d)", err, stub.removals)
	}
	if _, err := (apiServer{licence: ssoUX1Licensed()}).RemoveSsoConfig(ctx, api.RemoveSsoConfigRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 403, "edition_required") {
		t.Errorf("no capability: %v", err)
	}
	if _, err := server.RemoveSsoConfig(context.Background(), api.RemoveSsoConfigRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 401, "unauthenticated") {
		t.Errorf("signed out: %v", err)
	}
}

// D16: the connection endpoints have the permission of saving a connection, checked before the
// connection is looked at. They are not licence-gated (D21; see ssoux1_d21_test.go for that half, against
// the database); a deployment without the capability answers edition_required.
func TestSSOUX1ConnectionRemovalGates(t *testing.T) {
	org, connection := uuid.New(), uuid.New()
	svc := sso.NewService(nil, nil, nil, nil, "https://portal.example.test", nil)
	for name, tc := range map[string]struct {
		role    string
		licence *licence.Manager
		code    string
	}{
		"member":        {rbac.RoleMember, ssoUX1Licensed(), "forbidden"},
		"network admin": {rbac.RoleNetworkAdmin, ssoUX1Licensed(), "forbidden"},
		"auditor":       {rbac.RoleAuditor, ssoUX1Licensed(), "forbidden"},
	} {
		server := apiServer{sso: &ssoAdapter{svc: svc}, licence: tc.licence}
		ctx, _ := ssoUX1Browser(org, tc.role, authctx.AuthLocalPassword)
		if _, err := server.GetSsoConnectionUsage(ctx, api.GetSsoConnectionUsageRequestObject{OrgId: org, ConnectionId: connection}); !hasCode(err, 403, tc.code) {
			t.Errorf("%s usage: want 403 %s, got %v", name, tc.code, err)
		}
		if _, err := server.RemoveSsoConnection(ctx, api.RemoveSsoConnectionRequestObject{OrgId: org, ConnectionId: connection}); !hasCode(err, 403, tc.code) {
			t.Errorf("%s removal: want 403 %s, got %v", name, tc.code, err)
		}
	}
	owner, _ := ssoUX1Browser(org, rbac.RoleOwner, authctx.AuthLocalPassword)
	if _, err := (apiServer{licence: ssoUX1Licensed()}).RemoveSsoConnection(owner, api.RemoveSsoConnectionRequestObject{OrgId: org, ConnectionId: connection}); !hasCode(err, 403, "edition_required") {
		t.Errorf("no capability, removal: %v", err)
	}
	if _, err := (apiServer{licence: ssoUX1Licensed()}).GetSsoConnectionUsage(owner, api.GetSsoConnectionUsageRequestObject{OrgId: org, ConnectionId: connection}); !hasCode(err, 403, "edition_required") {
		t.Errorf("no capability, usage: %v", err)
	}
	server := apiServer{sso: &ssoAdapter{svc: svc}, licence: ssoUX1Licensed()}
	if _, err := server.RemoveSsoConnection(context.Background(), api.RemoveSsoConnectionRequestObject{OrgId: org, ConnectionId: connection}); !hasCode(err, 401, "unauthenticated") {
		t.Errorf("signed out removal: %v", err)
	}
	if _, err := server.GetSsoConnectionUsage(context.Background(), api.GetSsoConnectionUsageRequestObject{OrgId: org, ConnectionId: connection}); !hasCode(err, 401, "unauthenticated") {
		t.Errorf("signed out usage: %v", err)
	}
	// The exact JSON the console reads.
	w := httptest.NewRecorder()
	if err := (api.GetSsoConnectionUsage200JSONResponse{LinkedPeople: 12, WithoutPassword: 5}).VisitGetSsoConnectionUsageResponse(w); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(w.Body.String()) != `{"linked_people":12,"without_password":5}` {
		t.Fatalf("usage body %s", w.Body.String())
	}
}

type ssoUX1SyncRemoval struct {
	idpSyncPort
	removals    int
	gotOrg      uuid.UUID
	gotProvider string
	err         error
}

func (d *ssoUX1SyncRemoval) RemoveConfig(_ context.Context, org uuid.UUID, provider string) error {
	d.removals++
	d.gotOrg, d.gotProvider = org, provider
	return d.err
}

// D16: removing directory sync has the permission and gate of saving its credential.
func TestSSOUX1RemoveIdpSyncConfigHandler(t *testing.T) {
	org := uuid.New()
	port := &ssoUX1SyncRemoval{}
	if _, err := (apiServer{idpSync: port}).RemoveIdpSyncConfig(principalWithRole(org, rbac.RoleAdmin), api.RemoveIdpSyncConfigRequestObject{OrgId: org, Provider: "okta"}); err != nil {
		t.Fatal(err)
	}
	if port.removals != 1 || port.gotOrg != org || port.gotProvider != "okta" {
		t.Fatalf("the service was asked to remove org %s provider %q", port.gotOrg, port.gotProvider)
	}
	for _, refusal := range []*apierr.Error{
		apierr.New(409, "groups_mapped", "Un-map every group before removing directory sync."),
		apierr.NotFound("idp_sync_not_configured", "directory sync is not configured for this provider"),
	} {
		_, err := (apiServer{idpSync: &ssoUX1SyncRemoval{err: refusal}}).RemoveIdpSyncConfig(principalWithRole(org, rbac.RoleOwner), api.RemoveIdpSyncConfigRequestObject{OrgId: org, Provider: "google"})
		var got *apierr.Error
		if !errors.As(err, &got) || got.Status != refusal.Status || got.Code != refusal.Code || got.Message != refusal.Message {
			t.Errorf("want %d %s, got %v", refusal.Status, refusal.Code, err)
		}
	}
	for _, role := range []string{rbac.RoleMember, rbac.RoleNetworkAdmin, rbac.RoleAuditor, rbac.RoleOperator} {
		port = &ssoUX1SyncRemoval{}
		if _, err := (apiServer{idpSync: port}).RemoveIdpSyncConfig(principalWithRole(org, role), api.RemoveIdpSyncConfigRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 403, "forbidden") || port.removals != 0 {
			t.Errorf("%s: want 403 forbidden and no removal, got %v", role, err)
		}
	}
	if _, err := (apiServer{}).RemoveIdpSyncConfig(principalWithRole(org, rbac.RoleOwner), api.RemoveIdpSyncConfigRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 403, "edition_required") {
		t.Errorf("no capability: %v", err)
	}
	if _, err := (apiServer{idpSync: port}).RemoveIdpSyncConfig(context.Background(), api.RemoveIdpSyncConfigRequestObject{OrgId: org, Provider: "google"}); !hasCode(err, 401, "unauthenticated") {
		t.Errorf("signed out: %v", err)
	}
}

// ── D18 ──────────────────────────────────────────────────────────────────────────────────────────────

// ssoUX1FailingAudit is a sign-in audit store that cannot write.
type ssoUX1FailingAudit struct{}

func (ssoUX1FailingAudit) InsertAccountAuditLog(context.Context, sqlc.InsertAccountAuditLogParams) (int64, error) {
	return 0, errors.New("pq: connection refused to audit-db.internal")
}

// D18: the provider's answer was verified and the person admitted, and then the session cannot be made.
// The browser is on the callback address: it goes to the sign-in page with sso_unavailable, with no
// session cookie and no session in the store, instead of being shown a JSON error.
func TestSSOUX1CallbackFailureAfterAdmissionReturnsToSignIn(t *testing.T) {
	ctx := requestTransportTestContext(true)
	user, connection := uuid.New(), uuid.New()
	for name, tc := range map[string]struct {
		epoch int64
		audit interface {
			InsertAccountAuditLog(context.Context, sqlc.InsertAccountAuditLogParams) (int64, error)
		}
		storeDown   bool
		wantSession bool
	}{
		"authority unavailable":      {epoch: 0, audit: signInAuditSink{}},
		"sign-in cannot be recorded": {epoch: 3, audit: ssoUX1FailingAudit{}},
		"session store unavailable":  {epoch: 3, audit: signInAuditSink{}, storeDown: true},
		"nothing fails":              {epoch: 3, audit: signInAuditSink{}, wantSession: true},
	} {
		for _, flow := range []string{"provider", "connection"} {
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			sessions := session.NewWithClient(rdb, time.Hour, 8*time.Hour)
			if tc.storeDown {
				mr.SetError("LOADING the session store is restarting")
			}
			server := apiServer{sessions: sessions, appBaseURL: "https://portal.example.test", accountAudit: tc.audit}
			w := httptest.NewRecorder()
			if flow == "provider" {
				server.sso = &ssoUX1AdminStub{result: sso.LoginResult{UserID: user, AppAuthEpoch: tc.epoch, Next: "/devices"}}
				response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s", Code: ssoUX1Text("code")}})
				if err != nil {
					t.Fatalf("%s, %s: the browser got a raw error: %v", name, flow, err)
				}
				if err = response.VisitSsoCallbackResponse(w); err != nil {
					t.Fatal(err)
				}
			} else {
				response, err := server.completeSSOConnectionResponse(ctx, sso.ConnectionResult{UserID: user, AppAuthEpoch: tc.epoch, ConnectionID: connection, Next: "/devices"}, nil)
				if err != nil {
					t.Fatalf("%s, %s: the browser got a raw error: %v", name, flow, err)
				}
				if err = response.VisitSsoConnectionCallbackResponse(w); err != nil {
					t.Fatal(err)
				}
			}
			location := w.Header().Get("Location")
			cookie := ssoSEC1Cookie(w, "__Host-tunnex_session")
			if tc.wantSession {
				if w.Code != 302 || location != "https://portal.example.test/devices" || cookie == nil || cookie.Value == "" {
					t.Fatalf("%s, %s: a good sign-in landed on %s (cookie %v)", name, flow, location, cookie)
				}
				_ = rdb.Close()
				continue
			}
			want := "https://portal.example.test/login?next=%2Fdevices&sso_error=sso_unavailable"
			if flow == "connection" {
				want = "https://portal.example.test/login?connection=" + connection.String() + "&next=%2Fdevices&sso_error=sso_unavailable"
			}
			if w.Code != 302 || location != want {
				t.Errorf("%s, %s: landed on %d %s, want %s", name, flow, w.Code, location, want)
			}
			if cookie != nil && cookie.MaxAge >= 0 && cookie.Value != "" {
				t.Errorf("%s, %s: a session cookie was set: %+v", name, flow, cookie)
			}
			if strings.Contains(location, "audit-db") || strings.Contains(location, "LOADING") {
				t.Errorf("%s, %s: the cause is in the address: %s", name, flow, location)
			}
			// Nothing is left in the session store.
			mr.SetError("")
			if keys := mr.Keys(); len(keys) != 0 {
				t.Errorf("%s, %s: the session store holds %v", name, flow, keys)
			}
			_ = rdb.Close()
		}
	}
	// Both callbacks pass the code they set.
	if ssoErrorCode(apierr.New(503, "sso_unavailable", "x")) != "sso_unavailable" || connectionErrorCode(apierr.New(503, "sso_unavailable", "x")) != "sso_unavailable" {
		t.Fatal("sso_unavailable is not on both allowlists")
	}
}

// ssoUX1FlowStub answers as the service does for a flow of a known mode: sso_provider_refused or
// sso_consent_denied without a code, by the provider's error it was handed.
type ssoUX1FlowStub struct {
	ssoPort
	result        sso.LoginResult
	err           error
	providerError string
}

func (s *ssoUX1FlowStub) HandleCallback(ctx context.Context, _, code, _, _ string, _ uuid.UUID) (sso.LoginResult, error) {
	s.providerError = sso.ProviderError(ctx)
	if s.err != nil {
		return s.result, s.err
	}
	if code == "" {
		if s.providerError != "" && s.providerError != "access_denied" {
			return s.result, apierr.New(403, "sso_provider_refused", "the identity provider refused this sign-in")
		}
		return s.result, apierr.BadRequest("sso_consent_denied", "cancelled")
	}
	return s.result, nil
}

// D15 follow-up: the return address of a TEST carries sso_flow=test, on success and on every failure,
// so Settings can tell it from a link. A LINK keeps exactly the address it had.
func TestSSOUX1TestReturnAddressCarriesItsFlow(t *testing.T) {
	org := uuid.New()
	ctx := requestTransportTestContext(true)
	land := func(result sso.LoginResult, err error, params api.SsoCallbackParams) (string, string) {
		t.Helper()
		stub := &ssoUX1FlowStub{result: result, err: err}
		server := apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		response, callErr := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: params})
		if callErr != nil {
			t.Fatalf("the browser got a raw error: %v", callErr)
		}
		w := httptest.NewRecorder()
		if e := response.VisitSsoCallbackResponse(w); e != nil {
			t.Fatal(e)
		}
		return w.Header().Get("Location"), stub.providerError
	}
	withCode := api.SsoCallbackParams{State: "s", Code: ssoUX1Text("code")}
	test := sso.LoginResult{Test: true, OrgID: org, Provider: "google"}
	link := sso.LoginResult{Link: true, OrgID: org, Provider: "google"}
	base := "https://portal.example.test/settings?section=authentication"
	tail := "&sso_org=" + org.String() + "&sso_provider=google&sso_test="

	// A test: success, a failed exchange, a stale session, and the provider's own refusal.
	for name, tc := range map[string]struct {
		err    error
		params api.SsoCallbackParams
		want   string
	}{
		"verified":         {nil, withCode, "verified"},
		"failed exchange":  {apierr.New(401, "sso_verification_failed", "x"), withCode, "sso_verification_failed"},
		"stale session":    {apierr.New(409, "sso_test_stale", "x"), withCode, "sso_test_stale"},
		"unlisted failure": {errors.New("pq: connection refused"), withCode, "sso_failed"},
		"provider refused": {nil, api.SsoCallbackParams{State: "s", Error: ssoUX1Text("interaction_required")}, "sso_provider_refused"},
		"cancelled":        {nil, api.SsoCallbackParams{State: "s", Error: ssoUX1Text("access_denied")}, "sso_consent_denied"},
	} {
		location, _ := land(test, tc.err, tc.params)
		if want := base + "&sso_flow=test" + tail + tc.want; location != want {
			t.Errorf("test, %s:\n got %s\nwant %s", name, location, want)
		}
	}
	// A link: the address it has always had, with no new parameter.
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"linked":        {nil, "linked"},
		"not the email": {apierr.New(409, "sso_link_required", "x"), "sso_link_required"},
		"stale session": {apierr.New(409, "sso_test_stale", "x"), "sso_test_stale"},
	} {
		location, _ := land(link, tc.err, withCode)
		if want := base + tail + tc.want; location != want || strings.Contains(location, "sso_flow") {
			t.Errorf("link, %s:\n got %s\nwant %s", name, location, want)
		}
	}
	// A state whose mode is not known (unknown, used, another browser) stays the sign-in page's.
	location, _ := land(sso.LoginResult{}, apierr.BadRequest("invalid_state", "x"), api.SsoCallbackParams{State: "s", Error: ssoUX1Text("server_error")})
	if location != "https://portal.example.test/login?sso_error=invalid_state" {
		t.Errorf("unknown state landed on %s", location)
	}
	// The provider's error reaches the service, which decides the code after it has verified the state.
	if _, handed := land(test, nil, api.SsoCallbackParams{State: "s", Error: ssoUX1Text("  server_error ")}); handed != "server_error" {
		t.Errorf("the service was handed provider error %q", handed)
	}
	if _, handed := land(test, nil, withCode); handed != "" {
		t.Errorf("a callback without an error handed the service %q", handed)
	}
}
