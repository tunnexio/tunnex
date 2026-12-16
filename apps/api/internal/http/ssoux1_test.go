package http

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/idpsyncspec"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/sso"
)

// SSO-UX-1 at the HTTP boundary: saving a sign-in provider without its secret (D6), choosing a directory
// group from a list (D10), and what the sign-in page is told when a sign-in does not complete (D11).

type ssoUX1Stub struct {
	ssoPort
	result sso.LoginResult
	err    error

	gotCode      string
	callbacks    int
	gotSecret    string
	gotClientID  string
	gotTenant    string
	setConfigErr error
	setConfigs   int
}

// HandleCallback answers as the service does: a flow that came back without a code is "cancelled".
func (s *ssoUX1Stub) HandleCallback(_ context.Context, _, code, _, _ string, _ uuid.UUID) (sso.LoginResult, error) {
	s.callbacks++
	s.gotCode = code
	if s.err != nil {
		return s.result, s.err
	}
	if code == "" {
		return s.result, apierr.BadRequest("sso_consent_denied", "sign-in was cancelled or the provider did not return an authorization code")
	}
	return s.result, nil
}

func (s *ssoUX1Stub) SetConfig(_ context.Context, _, _ uuid.UUID, _, clientID, clientSecret, tenantID string, _ bool, _ []string) error {
	s.setConfigs++
	s.gotClientID, s.gotSecret, s.gotTenant = clientID, clientSecret, tenantID
	return s.setConfigErr
}

// ViewConfig: nothing is stored, so with a lapsed licence there is nothing a save could merely disable.
func (s *ssoUX1Stub) ViewConfig(context.Context, uuid.UUID, string) (SSOConfigView, error) {
	return SSOConfigView{}, apierr.NotFound("sso_not_configured", "SSO is not configured for this provider")
}

func ssoUX1Text(v string) *string { return &v }

func ssoUX1Licensed() *licence.Manager {
	return licence.NewTestManager("starter", time.Now().Add(time.Hour))
}

// D6: the secret is optional in the request. Left out or empty, the service is told "no secret" and
// decides (keep the stored one, or refuse a first save); the handler invents nothing.
func TestSSOUX1SetSsoConfigSecretIsOptional(t *testing.T) {
	org := uuid.New()
	ctx := principalWithRole(org, rbac.RoleOwner)
	for name, secret := range map[string]*string{"omitted": nil, "empty": ssoUX1Text("")} {
		stub := &ssoUX1Stub{}
		s := apiServer{sso: stub, licence: ssoUX1Licensed()}
		_, err := s.SetSsoConfig(ctx, api.SetSsoConfigRequestObject{OrgId: org, Provider: "microsoft", Body: &api.SetSsoConfigJSONRequestBody{
			ClientId: "client", ClientSecret: secret, TenantId: ssoUX1Text("tenant"), Enabled: false,
		}})
		if err != nil {
			t.Fatalf("%s secret: %v", name, err)
		}
		if stub.setConfigs != 1 || stub.gotSecret != "" || stub.gotClientID != "client" || stub.gotTenant != "tenant" {
			t.Fatalf("%s secret: the service got secret %q client %q tenant %q", name, stub.gotSecret, stub.gotClientID, stub.gotTenant)
		}
	}

	stub := &ssoUX1Stub{}
	s := apiServer{sso: stub, licence: ssoUX1Licensed()}
	if _, err := s.SetSsoConfig(ctx, api.SetSsoConfigRequestObject{OrgId: org, Provider: "google", Body: &api.SetSsoConfigJSONRequestBody{
		ClientId: "client", ClientSecret: ssoUX1Text("a-new-secret"), Enabled: true,
	}}); err != nil || stub.gotSecret != "a-new-secret" {
		t.Fatalf("a typed secret must reach the service: got %q err=%v", stub.gotSecret, err)
	}

	// The service's refusals reach the administrator under their own codes.
	for _, refusal := range []string{"sso_secret_required", "sso_tenant_required"} {
		stub = &ssoUX1Stub{setConfigErr: apierr.BadRequest(refusal, "refused")}
		s = apiServer{sso: stub, licence: ssoUX1Licensed()}
		_, err := s.SetSsoConfig(ctx, api.SetSsoConfigRequestObject{OrgId: org, Provider: "microsoft", Body: &api.SetSsoConfigJSONRequestBody{ClientId: "client", Enabled: true}})
		if !hasCode(err, 400, refusal) {
			t.Fatalf("want 400 %s, got %v", refusal, err)
		}
	}
}

// D6 does not move the permission or the licence gate: whoever may save may already replace the secret.
func TestSSOUX1SetSsoConfigGatesAreUnchanged(t *testing.T) {
	org := uuid.New()
	body := &api.SetSsoConfigJSONRequestBody{ClientId: "client", Enabled: false}
	for _, role := range []string{rbac.RoleMember, rbac.RoleNetworkAdmin, rbac.RoleAuditor} {
		stub := &ssoUX1Stub{}
		s := apiServer{sso: stub, licence: ssoUX1Licensed()}
		_, err := s.SetSsoConfig(principalWithRole(org, role), api.SetSsoConfigRequestObject{OrgId: org, Provider: "google", Body: body})
		if !hasCode(err, 403, "forbidden") || stub.setConfigs != 0 {
			t.Errorf("%s: want 403 forbidden and no save, got %v (saves %d)", role, err, stub.setConfigs)
		}
	}
	stub := &ssoUX1Stub{}
	s := apiServer{sso: stub, licence: licence.NewTestManagerWithout("", time.Now().Add(time.Hour), licence.FeatSSO)}
	_, err := s.SetSsoConfig(principalWithRole(org, rbac.RoleOwner), api.SetSsoConfigRequestObject{OrgId: org, Provider: "google", Body: body})
	if !hasCode(err, 403, "edition_required") || stub.setConfigs != 0 {
		t.Fatalf("unlicensed: want 403 edition_required and no save, got %v", err)
	}
}

func ssoUX1Location(t *testing.T, visit func(http.ResponseWriter) error) *url.URL {
	t.Helper()
	w := httptest.NewRecorder()
	if err := visit(w); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusFound {
		t.Fatalf("status %d, want a redirect", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "tunnex_session") {
			t.Fatalf("a refused sign-in got a session cookie %q", c.Name)
		}
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return location
}

// D11: the Google and Microsoft callback reads the provider's `error`. access_denied is a cancellation,
// as before; anything else is the provider refusing. A code that arrives with an error is not exchanged.
func TestSSOUX1CallbackReadsTheProviderError(t *testing.T) {
	ctx := requestTransportTestContext(true)
	const secretDescription = "AADSTS50105: user bob@corp.example is not assigned to a role for the application"
	for _, tc := range []struct {
		name        string
		providerErr *string
		code        *string
		want        string
	}{
		{"no error, no code", nil, nil, "sso_consent_denied"},
		{"empty error", ssoUX1Text(""), nil, "sso_consent_denied"},
		{"access_denied", ssoUX1Text("access_denied"), nil, "sso_consent_denied"},
		{"access_denied with a code", ssoUX1Text("access_denied"), ssoUX1Text("code"), "sso_consent_denied"},
		{"interaction_required", ssoUX1Text("interaction_required"), nil, "sso_provider_refused"},
		{"server_error", ssoUX1Text("server_error"), nil, "sso_provider_refused"},
		{"unknown error with a code", ssoUX1Text("invalid_request"), ssoUX1Text("code"), "sso_provider_refused"},
		{"error of spaces", ssoUX1Text("   "), nil, "sso_consent_denied"},
	} {
		stub := &ssoUX1Stub{result: sso.LoginResult{Next: "/devices"}}
		server := apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "microsoft", Params: api.SsoCallbackParams{
			State: "s", Code: tc.code, Error: tc.providerErr, ErrorDescription: ssoUX1Text(secretDescription),
		}})
		if err != nil {
			t.Fatalf("%s: the browser got a raw error: %v", tc.name, err)
		}
		location := ssoUX1Location(t, response.VisitSsoCallbackResponse)
		if location.Path != "/login" || location.Query().Get("sso_error") != tc.want || location.Query().Get("next") != "/devices" {
			t.Errorf("%s: landed on %s, want sso_error=%s", tc.name, location, tc.want)
		}
		if stub.callbacks != 1 || stub.gotCode != "" {
			t.Errorf("%s: the flow must be consumed once and no code exchanged, got %d calls with code %q", tc.name, stub.callbacks, stub.gotCode)
		}
		if raw := location.String(); strings.Contains(raw, "AADSTS") || strings.Contains(raw, "bob") || (tc.providerErr != nil && *tc.providerErr != "" && strings.TrimSpace(*tc.providerErr) != "" && strings.Contains(raw, strings.TrimSpace(*tc.providerErr))) {
			t.Errorf("%s: the provider's words are in the address: %s", tc.name, raw)
		}
	}

	// The provider's error decides nothing for a flow the service does not accept: the answer stays the
	// service's, so `error=` cannot be used to learn anything about a state that is not this browser's.
	stub := &ssoUX1Stub{err: apierr.BadRequest("invalid_state", "finish sign-in in the browser where you started it")}
	server := apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
	response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s", Error: ssoUX1Text("server_error")}})
	if err != nil {
		t.Fatal(err)
	}
	if location := ssoUX1Location(t, response.VisitSsoCallbackResponse); location.Query().Get("sso_error") != "invalid_state" {
		t.Fatalf("an unknown flow with a provider error landed on %s", location)
	}

	// A link flow returns to Settings with the same two outcomes.
	for providerErr, want := range map[string]string{"access_denied": "sso_consent_denied", "consent_required": "sso_provider_refused"} {
		org := uuid.New()
		stub = &ssoUX1Stub{result: sso.LoginResult{Link: true, OrgID: org, Provider: "google"}}
		server = apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		response, err = server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s", Error: &providerErr}})
		if err != nil {
			t.Fatal(err)
		}
		location := ssoUX1Location(t, response.VisitSsoCallbackResponse)
		if location.Path != "/settings" || location.Query().Get("sso_test") != want || location.Query().Get("sso_org") != org.String() {
			t.Errorf("link flow with %s landed on %s, want sso_test=%s", providerErr, location, want)
		}
	}
}

// D11: every code the sign-in page has a sentence for reaches it from the Google and Microsoft callback.
func TestSSOUX1CallbackPassesTheNewCodes(t *testing.T) {
	ctx := requestTransportTestContext(true)
	for code, want := range map[string]string{
		// New in SSO-UX-1.
		"sso_provider_refused":    "sso_provider_refused",
		"sso_verification_failed": "sso_verification_failed",
		"sso_not_configured":      "sso_not_configured",
		"sso_test_stale":          "sso_test_stale",
		"sso_discovery_failed":    "sso_discovery_failed",
		// Allowed before, and still.
		"edition_required":        "edition_required",
		"idp_email_unverified":    "idp_email_unverified",
		"account_deactivated":     "account_deactivated",
		"sso_link_required":       "sso_link_required",
		"sso_membership_required": "sso_membership_required",
		"sso_domain_not_allowed":  "sso_domain_not_allowed",
		"unverified_local_exists": "unverified_local_exists",
		"invalid_state":           "invalid_state",
		"sso_consent_denied":      "sso_consent_denied",
		// Anything else is still the generic failure, and its text is still not forwarded.
		"sso_tenant_required": "sso_failed",
		"internal_detail":     "sso_failed",
	} {
		stub := &ssoUX1Stub{err: apierr.New(403, code, "private detail"), result: sso.LoginResult{Next: "/devices"}}
		server := apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}, sso: stub}
		response, err := server.SsoCallback(ctx, api.SsoCallbackRequestObject{Provider: "google", Params: api.SsoCallbackParams{State: "s", Code: ssoUX1Text("code")}})
		if err != nil {
			t.Fatalf("%s: the browser got a raw error: %v", code, err)
		}
		location := ssoUX1Location(t, response.VisitSsoCallbackResponse)
		if location.Path != "/login" || location.Query().Get("sso_error") != want {
			t.Errorf("%s: landed on %s, want sso_error=%s", code, location, want)
		}
		if strings.Contains(location.String(), "private") {
			t.Errorf("%s: error text in the address", code)
		}
	}
	// An error that is not a typed refusal says nothing.
	if got := ssoErrorCode(errors.New("pq: relation users")); got != "sso_failed" {
		t.Fatalf("untyped error mapped to %q", got)
	}
}

// D11: the same codes from the connections callback (Okta and OpenID Connect), to the sign-in page for a
// sign-in and to Settings for a test or a link.
func TestSSOUX1ConnectionCallbackPassesTheNewCodes(t *testing.T) {
	ctx := requestTransportTestContext(true)
	server := apiServer{sessions: ssoSEC1Sessions(t), appBaseURL: "https://portal.example.test", accountAudit: signInAuditSink{}}
	connection := uuid.New()
	for code, want := range map[string]string{
		// New in SSO-UX-1.
		"sso_provider_refused": "sso_provider_refused",
		"sso_not_configured":   "sso_not_configured",
		"edition_required":     "edition_required",
		"idp_email_unverified": "idp_email_unverified",
		// Allowed before, and still.
		"sso_verification_failed":       "sso_verification_failed",
		"sso_test_stale":                "sso_test_stale",
		"sso_discovery_failed":          "sso_discovery_failed",
		"account_deactivated":           "account_deactivated",
		"directory_membership_required": "directory_membership_required",
		"directory_identity_conflict":   "directory_identity_conflict",
		"invalid_state":                 "invalid_state",
		"sso_link_required":             "sso_link_required",
		"sso_consent_denied":            "sso_consent_denied",
		"forbidden":                     "forbidden",
		"internal_detail":               "sso_failed",
	} {
		refusal := apierr.New(403, code, "private detail")
		response, err := server.completeSSOConnectionResponse(ctx, sso.ConnectionResult{ConnectionID: connection, Next: "/devices"}, refusal)
		if err != nil {
			t.Fatalf("%s: the browser got a raw error: %v", code, err)
		}
		location := ssoUX1Location(t, response.VisitSsoConnectionCallbackResponse)
		if location.Path != "/login" || location.Query().Get("sso_error") != want || location.Query().Get("connection") != connection.String() || location.Query().Get("next") != "/devices" {
			t.Errorf("%s: sign-in landed on %s, want sso_error=%s", code, location, want)
		}
		if strings.Contains(location.String(), "private") {
			t.Errorf("%s: error text in the address", code)
		}
		response, err = server.completeSSOConnectionResponse(ctx, sso.ConnectionResult{ConnectionID: connection, Test: true, OrgID: uuid.New()}, refusal)
		if err != nil {
			t.Fatal(err)
		}
		if location = ssoUX1Location(t, response.VisitSsoConnectionCallbackResponse); location.Path != "/settings" || location.Query().Get("sso_test") != want {
			t.Errorf("%s: a test landed on %s, want sso_test=%s", code, location, want)
		}
	}
}

// ssoUX1ConnectionFlow stores a browser-bound connection flow the way StartConnection does and returns
// its state and the binding the browser holds.
func ssoUX1ConnectionFlow(t *testing.T, rdb *redis.Client, mode string, connection, org uuid.UUID) (state, binding string) {
	t.Helper()
	binding = strings.Repeat("b", 40)
	hash := sha256.Sum256([]byte(binding))
	raw, err := json.Marshal(map[string]any{
		"Next": "/devices", "PortalURL": "https://portal.example.test", "BrowserHash": hash,
		"ConnectionID": connection, "OrgID": org, "Actor": uuid.Nil, "Revision": 1,
		"Nonce": "n", "Verifier": "v", "Mode": mode, "Link": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	state = uuid.NewString()
	if err = rdb.Set(context.Background(), "ssoconnection:"+state, raw, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	return state, binding
}

// D11: the connections callback reads the provider's `error` the same way, against the real service and
// a real stored flow, and uses the flow up.
func TestSSOUX1ConnectionCallbackReadsTheProviderError(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	svc := sso.NewService(nil, nil, sso.NewFlowStore(rdb, time.Minute), nil, "https://portal.example.test", nil)
	server := apiServer{sso: &ssoAdapter{svc: svc}, appBaseURL: "https://portal.example.test"}
	connection, org := uuid.New(), uuid.New()
	for _, tc := range []struct {
		name        string
		providerErr *string
		code        *string
		want        string
	}{
		{"no error, no code", nil, nil, "sso_consent_denied"},
		{"access_denied", ssoUX1Text("access_denied"), nil, "sso_consent_denied"},
		{"access_denied with a code", ssoUX1Text("access_denied"), ssoUX1Text("code"), "sso_consent_denied"},
		{"user not assigned", ssoUX1Text("user_not_assigned"), nil, "sso_provider_refused"},
		{"server_error with a code", ssoUX1Text("server_error"), ssoUX1Text("code"), "sso_provider_refused"},
	} {
		state, binding := ssoUX1ConnectionFlow(t, rdb, "login", connection, org)
		response, err := server.SsoConnectionCallback(context.Background(), api.SsoConnectionCallbackRequestObject{Params: api.SsoConnectionCallbackParams{
			State: state, Code: tc.code, Error: tc.providerErr, TnxOidcFlow: &binding,
			ErrorDescription: ssoUX1Text("The user bob@corp.example is not assigned to the client application."),
		}})
		if err != nil {
			t.Fatalf("%s: the browser got a raw error: %v", tc.name, err)
		}
		location := ssoUX1Location(t, response.VisitSsoConnectionCallbackResponse)
		if location.Path != "/login" || location.Query().Get("sso_error") != tc.want || location.Query().Get("connection") != connection.String() {
			t.Errorf("%s: landed on %s, want sso_error=%s", tc.name, location, tc.want)
		}
		if strings.Contains(location.String(), "bob") || strings.Contains(location.String(), "assigned") {
			t.Errorf("%s: the provider's words are in the address: %s", tc.name, location)
		}
		if mr.Exists("ssoconnection:" + state) {
			t.Errorf("%s: the flow can be replayed", tc.name)
		}
	}

	// A test of a connection returns to Settings with the same outcome.
	state, binding := ssoUX1ConnectionFlow(t, rdb, "test", connection, org)
	response, err := server.SsoConnectionCallback(context.Background(), api.SsoConnectionCallbackRequestObject{Params: api.SsoConnectionCallbackParams{State: state, Error: ssoUX1Text("unauthorized_client"), TnxOidcFlow: &binding}})
	if err != nil {
		t.Fatal(err)
	}
	if location := ssoUX1Location(t, response.VisitSsoConnectionCallbackResponse); location.Path != "/settings" || location.Query().Get("sso_test") != "sso_provider_refused" {
		t.Fatalf("a refused test landed on %s", location)
	}

	// Another browser's callback learns nothing from `error=` and does not use the flow up.
	state, _ = ssoUX1ConnectionFlow(t, rdb, "login", connection, org)
	other := strings.Repeat("x", 40)
	response, err = server.SsoConnectionCallback(context.Background(), api.SsoConnectionCallbackRequestObject{Params: api.SsoConnectionCallbackParams{State: state, Error: ssoUX1Text("server_error"), TnxOidcFlow: &other}})
	if err != nil {
		t.Fatal(err)
	}
	if location := ssoUX1Location(t, response.VisitSsoConnectionCallbackResponse); location.Query().Get("sso_error") != "invalid_state" {
		t.Fatalf("another browser landed on %s", location)
	}
	if !mr.Exists("ssoconnection:" + state) {
		t.Fatal("another browser used up the flow")
	}
}

// D11: what the provider said goes to the server log only, without control characters and bounded.
func TestSSOUX1ProviderTextIsBoundedForTheLog(t *testing.T) {
	got := providerLogText("line one\r\nforged=entry\x00\x1b[31m "+strings.Repeat("x", 5000), 300)
	if strings.ContainsAny(got, "\r\n\x00\x1b") {
		t.Fatalf("control characters reached the log: %q", got)
	}
	if len([]rune(got)) > 300 {
		t.Fatalf("log text is %d runes, want at most 300", len([]rune(got)))
	}
	if providerLogText("  access_denied  ", 200) != "access_denied" {
		t.Fatal("log text is not trimmed")
	}
}

// ── D10: the directory's groups ──────────────────────────────────────────────────────────────────────

type ssoUX1Directory struct {
	idpSyncPort
	groups      []idpsyncspec.DirectoryGroup
	err         error
	calls       int
	gotOrg      uuid.UUID
	gotProvider string
	gotQuery    string
}

func (d *ssoUX1Directory) DirectoryGroups(_ context.Context, orgID uuid.UUID, provider, q string) ([]idpsyncspec.DirectoryGroup, error) {
	d.calls++
	d.gotOrg, d.gotProvider, d.gotQuery = orgID, provider, q
	return d.groups, d.err
}

func TestSSOUX1ListDirectoryGroups(t *testing.T) {
	org := uuid.New()
	ctx := principalWithRole(org, rbac.RoleAdmin)
	directory := &ssoUX1Directory{groups: []idpsyncspec.DirectoryGroup{
		{ID: "11111111-aaaa", Name: "Engineering", Mapped: true},
		{ID: "22222222-bbbb", Name: "Finance"},
	}}
	s := apiServer{idpSync: directory, sessions: ssoSEC1Sessions(t)}
	q := "Eng"
	response, err := s.ListIdpDirectoryGroups(ctx, api.ListIdpDirectoryGroupsRequestObject{OrgId: org, Provider: "microsoft", Params: api.ListIdpDirectoryGroupsParams{Q: &q}})
	if err != nil {
		t.Fatal(err)
	}
	if directory.gotOrg != org || directory.gotProvider != "microsoft" || directory.gotQuery != "Eng" {
		t.Fatalf("the service was asked for org %s provider %q q %q", directory.gotOrg, directory.gotProvider, directory.gotQuery)
	}
	w := httptest.NewRecorder()
	if err = response.VisitListIdpDirectoryGroupsResponse(w); err != nil {
		t.Fatal(err)
	}
	// The exact JSON the console reads.
	want := `{"groups":[{"id":"11111111-aaaa","mapped":true,"name":"Engineering"},{"id":"22222222-bbbb","mapped":false,"name":"Finance"}]}`
	if got := strings.TrimSpace(w.Body.String()); got != want {
		t.Fatalf("body\n got %s\nwant %s", got, want)
	}

	// No q is the whole list; an empty directory is an empty array, not null.
	directory = &ssoUX1Directory{}
	s = apiServer{idpSync: directory, sessions: ssoSEC1Sessions(t)}
	if response, err = s.ListIdpDirectoryGroups(ctx, api.ListIdpDirectoryGroupsRequestObject{OrgId: org, Provider: "okta"}); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	_ = response.VisitListIdpDirectoryGroupsResponse(w)
	if directory.gotQuery != "" || strings.TrimSpace(w.Body.String()) != `{"groups":[]}` {
		t.Fatalf("empty directory: q %q body %s", directory.gotQuery, w.Body.String())
	}
}

// D10: the permission and the edition gate of mapping a group, in the same order.
func TestSSOUX1ListDirectoryGroupsGates(t *testing.T) {
	org := uuid.New()
	request := api.ListIdpDirectoryGroupsRequestObject{OrgId: org, Provider: "microsoft"}
	// Signed out: 401 before anything else.
	if _, err := (apiServer{}).ListIdpDirectoryGroups(context.Background(), request); !hasCode(err, 401, "unauthenticated") {
		t.Errorf("signed out: want 401 unauthenticated, got %v", err)
	}
	// policy:manage is owner and admin. Nobody else reads the directory, and the service is not asked.
	for _, role := range []string{rbac.RoleMember, rbac.RoleNetworkAdmin, rbac.RoleAuditor, rbac.RoleOperator} {
		directory := &ssoUX1Directory{}
		_, err := (apiServer{idpSync: directory}).ListIdpDirectoryGroups(principalWithRole(org, role), request)
		if !hasCode(err, 403, "forbidden") || directory.calls != 0 {
			t.Errorf("%s: want 403 forbidden and no directory read, got %v (reads %d)", role, err, directory.calls)
		}
	}
	// Another organization's administrator is not this organization's.
	directory := &ssoUX1Directory{}
	if _, err := (apiServer{idpSync: directory}).ListIdpDirectoryGroups(principalWithRole(uuid.New(), rbac.RoleOwner), request); err == nil || directory.calls != 0 {
		t.Errorf("another organization's owner read the directory: %v", err)
	}
	// No directory-sync capability: the edition refusal, after the permission check.
	if _, err := (apiServer{}).ListIdpDirectoryGroups(principalWithRole(org, rbac.RoleOwner), request); !hasCode(err, 403, "edition_required") {
		t.Errorf("no capability: want 403 edition_required, got %v", err)
	}
	if _, err := (apiServer{}).ListIdpDirectoryGroups(principalWithRole(org, rbac.RoleMember), request); !hasCode(err, 403, "forbidden") {
		t.Errorf("no capability and no permission: want 403 forbidden first, got %v", err)
	}
}

// D10: the service's refusals reach the console unchanged: not configured, and a directory that refuses
// or cannot be reached, with the sentence for the administrator as the message.
func TestSSOUX1ListDirectoryGroupsRefusals(t *testing.T) {
	org := uuid.New()
	ctx := principalWithRole(org, rbac.RoleOwner)
	for _, refusal := range []*apierr.Error{
		apierr.NotFound("idp_sync_not_configured", "directory sync is not configured for this provider"),
		apierr.New(502, "directory_unavailable", "Microsoft Entra refused the client ID or secret."),
		apierr.BadRequest("invalid_request", "q is at most 100 characters"),
	} {
		s := apiServer{idpSync: &ssoUX1Directory{err: refusal}, sessions: ssoSEC1Sessions(t)}
		_, err := s.ListIdpDirectoryGroups(ctx, api.ListIdpDirectoryGroupsRequestObject{OrgId: org, Provider: "microsoft"})
		var got *apierr.Error
		if !errors.As(err, &got) || got.Status != refusal.Status || got.Code != refusal.Code || got.Message != refusal.Message {
			t.Errorf("want %d %s %q, got %v", refusal.Status, refusal.Code, refusal.Message, err)
		}
	}
}

// Review fix: listing a directory's groups has a budget of 30 a minute per organization and provider,
// counted in Redis. Past it the answer is 429 rate_limited with Retry-After, the directory is not asked,
// and the budget comes back when the minute is over.
func TestSSOUX1ListDirectoryGroupsIsRateLimited(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	org := uuid.New()
	ctx := principalWithRole(org, rbac.RoleOwner)
	directory := &ssoUX1Directory{}
	s := apiServer{idpSync: directory, sessions: session.NewWithClient(rdb, time.Hour, 8*time.Hour)}
	request := api.ListIdpDirectoryGroupsRequestObject{OrgId: org, Provider: "microsoft"}
	for i := 0; i < session.DirectoryListingLimit; i++ {
		if _, err := s.ListIdpDirectoryGroups(ctx, request); err != nil {
			t.Fatalf("listing %d: %v", i+1, err)
		}
	}
	_, err := s.ListIdpDirectoryGroups(ctx, request)
	var refused *apierr.Error
	if !errors.As(err, &refused) || refused.Status != 429 || refused.Code != "rate_limited" || refused.Message != "Too many searches. Wait a moment and try again." {
		t.Fatalf("listing past the budget: %v", err)
	}
	if refused.RetryAfter < 1 || refused.RetryAfter > 60 {
		t.Fatalf("Retry-After is %d seconds", refused.RetryAfter)
	}
	if directory.calls != session.DirectoryListingLimit {
		t.Fatalf("the directory was asked %d times, want %d", directory.calls, session.DirectoryListingLimit)
	}
	// The header the console reads.
	w := httptest.NewRecorder()
	apierr.Write(w, httptest.NewRequest("GET", "/", nil), err)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("written as %d with Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	// Another provider and another organization are not affected.
	if _, err = s.ListIdpDirectoryGroups(ctx, api.ListIdpDirectoryGroupsRequestObject{OrgId: org, Provider: "okta"}); err != nil {
		t.Fatalf("another provider was limited: %v", err)
	}
	other := uuid.New()
	if _, err = s.ListIdpDirectoryGroups(principalWithRole(other, rbac.RoleOwner), api.ListIdpDirectoryGroupsRequestObject{OrgId: other, Provider: "microsoft"}); err != nil {
		t.Fatalf("another organization was limited: %v", err)
	}
	// A caller without the permission is refused before the budget and does not spend it.
	mr.FastForward(session.DirectoryListingWindow + time.Second)
	for i := 0; i < session.DirectoryListingLimit+5; i++ {
		if _, err = s.ListIdpDirectoryGroups(principalWithRole(org, rbac.RoleMember), request); !hasCode(err, 403, "forbidden") {
			t.Fatalf("a member: %v", err)
		}
	}
	// The minute is over: the budget is back.
	if _, err = s.ListIdpDirectoryGroups(ctx, request); err != nil {
		t.Fatalf("after the window: %v", err)
	}

	// The budget cannot be checked: the listing is refused, not let through unlimited.
	mr.Close()
	before := directory.calls
	if _, err = s.ListIdpDirectoryGroups(ctx, request); !hasCode(err, 503, "directory_search_unavailable") || directory.calls != before {
		t.Fatalf("limiter down: %v (directory reads %d)", err, directory.calls-before)
	}
	if _, err = (apiServer{idpSync: directory}).ListIdpDirectoryGroups(ctx, request); !hasCode(err, 503, "directory_search_unavailable") || directory.calls != before {
		t.Fatalf("no limiter wired: %v", err)
	}
}

// Review fix: the health and the "Sync now" answer carry credential_check_failed, always present.
func TestSSOUX1HealthCarriesCredentialCheckFailed(t *testing.T) {
	for _, failed := range []bool{true, false} {
		raw, err := json.Marshal(toAPIIdpSyncHealth(idpsyncspec.HealthView{Provider: "microsoft", SyncHealth: "degraded", CredentialCheckFailed: failed}))
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if got, present := body["credential_check_failed"]; !present || got != failed {
			t.Fatalf("credential_check_failed is %v (present %v), want %v: %s", got, present, failed, raw)
		}
	}
}
