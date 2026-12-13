package idpsync

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// SSO-UX-1 D9 and D10 for the three directory clients, against local HTTP servers: the credential check
// (a token and one page of groups), the sentence each failure becomes, and the list of groups.

// ssoUX1Sensitive is in every refusing response body. It must never be in an error's text.
const ssoUX1Sensitive = "AADSTS7000215 trace 4f1c tenant contoso.example"

func ssoUX1Reason(t *testing.T, err error, want string) {
	t.Helper()
	var de *DirectoryError
	if !errors.As(err, &de) {
		t.Fatalf("want a DirectoryError %q, got %v", want, err)
	}
	if de.Reason != want || de.Error() != want {
		t.Fatalf("reason %q (text %q), want %q", de.Reason, de.Error(), want)
	}
	if strings.Contains(de.Error(), "AADSTS") || strings.Contains(de.Error(), "contoso") {
		t.Fatalf("the directory's answer is in the error text: %q", de.Error())
	}
}

// ── Microsoft Entra ──────────────────────────────────────────────────────────────────────────────────

type ssoUX1Graph struct {
	server      *httptest.Server
	tokenStatus int
	groupStatus int
	groupsBody  string
	groupURLs   []*url.URL
	rawQueries  []string
	tokens      int
}

func newSSOUX1Graph(t *testing.T) *ssoUX1Graph {
	t.Helper()
	g := &ssoUX1Graph{tokenStatus: 200, groupStatus: 200, groupsBody: `{"value":[]}`}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			g.tokens++
			if g.tokenStatus != 200 {
				w.WriteHeader(g.tokenStatus)
				_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"` + ssoUX1Sensitive + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
			return
		}
		if r.URL.Path != "/v1.0/groups" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected Graph request %s %s", r.Method, r.URL)
			w.WriteHeader(500)
			return
		}
		g.groupURLs = append(g.groupURLs, r.URL)
		g.rawQueries = append(g.rawQueries, r.URL.RawQuery)
		if g.groupStatus != 200 {
			w.WriteHeader(g.groupStatus)
			_, _ = w.Write([]byte(`{"error":{"code":"Authorization_RequestDenied","message":"` + ssoUX1Sensitive + `"}}`))
			return
		}
		_, _ = w.Write([]byte(g.groupsBody))
	}))
	t.Cleanup(g.server.Close)
	return g
}

func (g *ssoUX1Graph) provider() *EntraProvider {
	p := NewEntraProvider("tenant-1", "client", "secret", g.server.Client())
	p.graphBase, p.loginBase = g.server.URL, g.server.URL
	return p
}

func TestSSOUX1EntraCredentialCheck(t *testing.T) {
	g := newSSOUX1Graph(t)
	if err := g.provider().CheckCredential(context.Background()); err != nil {
		t.Fatalf("a working credential: %v", err)
	}
	// One token, and one page of one group: $select and $top=1, nothing else.
	if g.tokens != 1 || len(g.groupURLs) != 1 {
		t.Fatalf("the check made %d token and %d group requests", g.tokens, len(g.groupURLs))
	}
	q := g.groupURLs[0].Query()
	if q.Get("$select") != "id,displayName" || q.Get("$top") != "1" || q.Has("$filter") {
		t.Fatalf("check request query %q", g.rawQueries[0])
	}

	for _, tc := range []struct {
		name                     string
		tokenStatus, groupStatus int
		want                     string
	}{
		{"wrong secret", 401, 200, ReasonEntraRefused},
		{"unknown client or tenant", 400, 200, ReasonEntraRefused},
		{"token endpoint down", 503, 200, ReasonDirectoryUnreachable},
		{"token throttled", 429, 200, ReasonDirectoryUnreachable},
		{"no application permission", 200, 403, ReasonEntraNoPermission},
		{"token not accepted by Graph", 200, 401, ReasonEntraNoPermission},
		{"Graph down", 200, 500, ReasonDirectoryUnreachable},
		{"Graph throttled", 200, 429, ReasonDirectoryUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newSSOUX1Graph(t)
			g.tokenStatus, g.groupStatus = tc.tokenStatus, tc.groupStatus
			err := g.provider().CheckCredential(context.Background())
			ssoUX1Reason(t, err, tc.want)
			// What the directory answered is kept for the server log.
			var de *DirectoryError
			errors.As(err, &de)
			if !strings.Contains(de.Detail, "AADSTS7000215") {
				t.Fatalf("the directory's answer is not kept for the log: %q", de.Detail)
			}
		})
	}

	// A directory that cannot be reached at all.
	g = newSSOUX1Graph(t)
	p := g.provider()
	g.server.Close()
	ssoUX1Reason(t, p.CheckCredential(context.Background()), ReasonDirectoryUnreachable)
	_, err := p.ListGroups(context.Background(), "")
	ssoUX1Reason(t, err, ReasonDirectoryUnreachable)
}

func TestSSOUX1EntraListGroups(t *testing.T) {
	g := newSSOUX1Graph(t)
	g.groupsBody = `{"value":[{"id":"g-2","displayName":"Finance"},{"id":"g-1","displayName":"Engineering"},{"id":"","displayName":"no id"},{"id":"g-3","displayName":""}]}`
	groups, err := g.provider().ListGroups(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	// A group with no name is listed under its ID; one with no ID cannot be mapped and is left out.
	want := []DirectoryGroup{{ID: "g-2", Name: "Finance"}, {ID: "g-1", Name: "Engineering"}, {ID: "g-3", Name: "g-3"}}
	if len(groups) != len(want) {
		t.Fatalf("groups %+v", groups)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("group %d is %+v, want %+v", i, groups[i], want[i])
		}
	}
	q := g.groupURLs[0].Query()
	if q.Get("$select") != "id,displayName" || q.Get("$top") != "100" || q.Has("$filter") {
		t.Fatalf("list request query %q", g.rawQueries[0])
	}
}

// D10: the prefix is an OData string literal. A single quote in it is doubled, and the whole filter is
// percent-encoded, so a name cannot end the literal or add a query parameter.
func TestSSOUX1EntraListGroupsEscapesThePrefix(t *testing.T) {
	for prefix, wantFilter := range map[string]string{
		"Eng":                        "startswith(displayName,'Eng')",
		"O'Brien's team":             "startswith(displayName,'O''Brien''s team')",
		"') or startswith(mail,'a":   "startswith(displayName,''') or startswith(mail,''a')",
		"a&$top=999&$select=members": "startswith(displayName,'a&$top=999&$select=members')",
		"R&D #1 +50%":                "startswith(displayName,'R&D #1 +50%')",
		"Ünïcode 部門":                 "startswith(displayName,'Ünïcode 部門')",
	} {
		g := newSSOUX1Graph(t)
		if _, err := g.provider().ListGroups(context.Background(), prefix); err != nil {
			t.Fatalf("%q: %v", prefix, err)
		}
		q := g.groupURLs[0].Query()
		if got := q.Get("$filter"); got != wantFilter {
			t.Errorf("%q: $filter is %q, want %q", prefix, got, wantFilter)
		}
		// The prefix added no parameter and changed none.
		if len(q) != 3 || q.Get("$top") != "100" || q.Get("$select") != "id,displayName" {
			t.Errorf("%q: query parameters %v", prefix, q)
		}
		raw := g.rawQueries[0]
		if strings.ContainsAny(raw, "' #") || strings.Contains(raw, "+") {
			t.Errorf("%q: the raw query is not percent-encoded: %s", prefix, raw)
		}
	}
}

func TestSSOUX1EntraListGroupsFailure(t *testing.T) {
	g := newSSOUX1Graph(t)
	g.groupStatus = 403
	_, err := g.provider().ListGroups(context.Background(), "Eng")
	ssoUX1Reason(t, err, ReasonEntraNoPermission)
	g = newSSOUX1Graph(t)
	g.tokenStatus = 401
	_, err = g.provider().ListGroups(context.Background(), "")
	ssoUX1Reason(t, err, ReasonEntraRefused)
	g = newSSOUX1Graph(t)
	g.groupsBody = `not json`
	_, err = g.provider().ListGroups(context.Background(), "")
	ssoUX1Reason(t, err, ReasonDirectoryUnreachable)
}

// ── Google Workspace ─────────────────────────────────────────────────────────────────────────────────

type ssoUX1Google struct {
	server      *httptest.Server
	tokenStatus int
	groupStatus int
	tokenBody   string // the refusing token answer; a default when empty
	groupBody   string // the refusing groups answer; a default when empty
	groupsBody  string
	groupURLs   []*url.URL
	tokens      int
}

func newSSOUX1Google(t *testing.T) *ssoUX1Google {
	t.Helper()
	g := &ssoUX1Google{tokenStatus: 200, groupStatus: 200, groupsBody: `{}`}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			g.tokens++
			if g.tokenStatus != 200 {
				w.WriteHeader(g.tokenStatus)
				if g.tokenBody != "" {
					_, _ = w.Write([]byte(g.tokenBody))
					return
				}
				_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"` + ssoUX1Sensitive + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.URL.Path != "/admin/directory/v1/groups" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected Google request %s %s", r.Method, r.URL)
			w.WriteHeader(500)
			return
		}
		g.groupURLs = append(g.groupURLs, r.URL)
		if g.groupStatus != 200 {
			w.WriteHeader(g.groupStatus)
			if g.groupBody != "" {
				_, _ = w.Write([]byte(g.groupBody))
				return
			}
			_, _ = w.Write([]byte(`{"error":{"message":"` + ssoUX1Sensitive + `"}}`))
			return
		}
		_, _ = w.Write([]byte(g.groupsBody))
	}))
	t.Cleanup(g.server.Close)
	return g
}

func ssoUX1ServiceAccount(t *testing.T, tokenURI string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "sync@project.iam.gserviceaccount.com", "private_key_id": "kid",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": tokenURI,
	})
	return string(raw)
}

func (g *ssoUX1Google) provider(t *testing.T) *GoogleWorkspaceProvider {
	t.Helper()
	p, err := NewGoogleWorkspaceProvider(ssoUX1ServiceAccount(t, g.server.URL+"/token"), "admin@example.com", g.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	p.adminBase = g.server.URL + "/admin/directory/v1"
	return p
}

func TestSSOUX1GoogleCredentialCheck(t *testing.T) {
	g := newSSOUX1Google(t)
	if err := g.provider(t).CheckCredential(context.Background()); err != nil {
		t.Fatalf("a working delegation: %v", err)
	}
	if g.tokens != 1 || len(g.groupURLs) != 1 {
		t.Fatalf("the check made %d token and %d group requests", g.tokens, len(g.groupURLs))
	}
	q := g.groupURLs[0].Query()
	if q.Get("customer") != "my_customer" || q.Get("maxResults") != "1" || q.Has("query") {
		t.Fatalf("check request query %q", g.groupURLs[0].RawQuery)
	}

	for _, tc := range []struct {
		name                     string
		tokenStatus, groupStatus int
		want                     string
	}{
		{"client ID not authorised for the scopes", 401, 200, ReasonGoogleDelegationRefused},
		{"invalid grant", 400, 200, ReasonGoogleDelegationRefused},
		{"token endpoint down", 503, 200, ReasonDirectoryUnreachable},
		{"administrator may not read groups", 200, 403, ReasonGoogleDelegationRefused},
		{"token not accepted", 200, 401, ReasonGoogleDelegationRefused},
		{"Admin SDK down", 200, 500, ReasonDirectoryUnreachable},
		{"Admin SDK throttled", 200, 429, ReasonDirectoryUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newSSOUX1Google(t)
			g.tokenStatus, g.groupStatus = tc.tokenStatus, tc.groupStatus
			ssoUX1Reason(t, g.provider(t).CheckCredential(context.Background()), tc.want)
		})
	}

	g = newSSOUX1Google(t)
	p := g.provider(t)
	g.server.Close()
	ssoUX1Reason(t, p.CheckCredential(context.Background()), ReasonDirectoryUnreachable)
}

// D9: service-account JSON that cannot be read is named when the client is built, before any request.
func TestSSOUX1GoogleUnreadableServiceAccount(t *testing.T) {
	valid := ssoUX1ServiceAccount(t, "https://oauth2.googleapis.com/token")
	var fields map[string]string
	_ = json.Unmarshal([]byte(valid), &fields)
	withKey := func(key string) string {
		copyOf := map[string]string{}
		for k, v := range fields {
			copyOf[k] = v
		}
		copyOf["private_key"] = key
		raw, _ := json.Marshal(copyOf)
		return string(raw)
	}
	for name, raw := range map[string]string{
		"not JSON":              "-----BEGIN PRIVATE KEY-----",
		"an OAuth client file":  `{"web":{"client_id":"x","client_secret":"y"}}`,
		"no private key":        `{"type":"service_account","client_email":"a@b.iam.gserviceaccount.com"}`,
		"private key not a PEM": withKey("not a key"),
		"private key truncated": withKey("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"),
	} {
		_, err := NewGoogleWorkspaceProvider(raw, "admin@example.com", nil)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		ssoUX1Reason(t, err, ReasonGoogleServiceAccountUnreadable)
	}
	if _, err := NewGoogleWorkspaceProvider(valid, "admin@example.com", nil); err != nil {
		t.Fatalf("a valid service account: %v", err)
	}
	// The administrator to act as is not part of the JSON and keeps its own message.
	_, err := NewGoogleWorkspaceProvider(valid, "not-an-email", nil)
	var de *DirectoryError
	if err == nil || errors.As(err, &de) {
		t.Fatalf("an invalid delegated administrator: %v", err)
	}
}

func TestSSOUX1GoogleListGroups(t *testing.T) {
	g := newSSOUX1Google(t)
	g.groupsBody = `{"groups":[
		{"id":"01abc","email":"eng@example.com","name":"Engineering"},
		{"id":"02def","email":"noname@example.com","name":""},
		{"id":"03ghi","email":"blank@example.com","name":"   "},
		{"id":"","email":"noid@example.com","name":"No ID"}
	]}`
	groups, err := g.provider(t).ListGroups(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	// The ID is the group's ID, never its email. A group without a name is listed under its email.
	want := []DirectoryGroup{{ID: "01abc", Name: "Engineering"}, {ID: "02def", Name: "noname@example.com"}, {ID: "03ghi", Name: "blank@example.com"}}
	if len(groups) != len(want) {
		t.Fatalf("groups %+v", groups)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("group %d is %+v, want %+v", i, groups[i], want[i])
		}
	}
	q := g.groupURLs[0].Query()
	if q.Get("customer") != "my_customer" || q.Get("maxResults") != "100" || q.Has("query") {
		t.Fatalf("list request query %q", g.groupURLs[0].RawQuery)
	}
}

// D10: Google's search takes `name:<prefix>*`. Only the leading letters and digits of the prefix are
// sent, which need no quoting in that language; the whole prefix is then applied to the answer here, so
// a space, a quote or an operator in a name can neither break the search nor widen it.
func TestSSOUX1GoogleListGroupsPrefix(t *testing.T) {
	body := `{"groups":[
		{"id":"1","email":"a@example.com","name":"Sales team EMEA"},
		{"id":"2","email":"b@example.com","name":"Salesforce admins"},
		{"id":"3","email":"c@example.com","name":"sales TEAM apac"},
		{"id":"4","email":"d@example.com","name":"O'Brien's team"}
	]}`
	for _, tc := range []struct {
		prefix, wantQuery string
		wantIDs           []string
	}{
		{"Sales", "name:Sales*", []string{"1", "2", "3"}},
		{"Sales team", "name:Sales*", []string{"1", "3"}},
		{"sales-ops_2.x", "name:sales*", nil},
		{"O'Brien", "name:O*", []string{"4"}},
		{"'quoted", "", nil},
		{"a* OR email:x", "name:a*", nil},
	} {
		g := newSSOUX1Google(t)
		g.groupsBody = body
		groups, err := g.provider(t).ListGroups(context.Background(), tc.prefix)
		if err != nil {
			t.Fatalf("%q: %v", tc.prefix, err)
		}
		q := g.groupURLs[0].Query()
		if got := q.Get("query"); got != tc.wantQuery {
			t.Errorf("%q: query is %q, want %q", tc.prefix, got, tc.wantQuery)
		}
		if q.Get("customer") != "my_customer" || q.Get("maxResults") != "100" {
			t.Errorf("%q: query parameters %v", tc.prefix, q)
		}
		var ids []string
		for _, group := range groups {
			ids = append(ids, group.ID)
		}
		if strings.Join(ids, ",") != strings.Join(tc.wantIDs, ",") {
			t.Errorf("%q: listed %v, want %v", tc.prefix, ids, tc.wantIDs)
		}
	}
}

func TestSSOUX1GoogleListGroupsFailure(t *testing.T) {
	g := newSSOUX1Google(t)
	g.groupStatus = 403
	_, err := g.provider(t).ListGroups(context.Background(), "x")
	ssoUX1Reason(t, err, ReasonGoogleDelegationRefused)
	g = newSSOUX1Google(t)
	g.tokenStatus = 401
	_, err = g.provider(t).ListGroups(context.Background(), "")
	ssoUX1Reason(t, err, ReasonGoogleDelegationRefused)
}

// ── Okta ─────────────────────────────────────────────────────────────────────────────────────────────

type ssoUX1Okta struct {
	server      *httptest.Server
	tokenStatus int
	groupStatus int
	tokenBody   string // the refusing token answer; a default when empty
	groupBody   string // the refusing groups answer; a default when empty
	groupsBody  string
	groupURLs   []*url.URL
	tokens      int
}

func newSSOUX1Okta(t *testing.T) *ssoUX1Okta {
	t.Helper()
	o := &ssoUX1Okta{tokenStatus: 200, groupStatus: 200, groupsBody: `[]`}
	o.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/v1/token" {
			o.tokens++
			if o.tokenStatus != 200 {
				w.WriteHeader(o.tokenStatus)
				if o.tokenBody != "" {
					_, _ = w.Write([]byte(o.tokenBody))
					return
				}
				_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"` + ssoUX1Sensitive + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.URL.Path != "/api/v1/groups" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected Okta request %s %s", r.Method, r.URL)
			w.WriteHeader(500)
			return
		}
		o.groupURLs = append(o.groupURLs, r.URL)
		if o.groupStatus != 200 {
			w.WriteHeader(o.groupStatus)
			if o.groupBody != "" {
				_, _ = w.Write([]byte(o.groupBody))
				return
			}
			_, _ = w.Write([]byte(`{"errorCode":"E0000006","errorSummary":"` + ssoUX1Sensitive + `"}`))
			return
		}
		_, _ = w.Write([]byte(o.groupsBody))
	}))
	t.Cleanup(o.server.Close)
	return o
}

// provider builds the client around the local server. NewOktaProvider accepts only a public HTTPS
// origin, so the struct is filled directly, as okta_http_test.go does; the key is a real one.
func (o *ssoUX1Okta) provider(t *testing.T) *OktaProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &OktaProvider{origin: o.server.URL, clientID: "service-app", key: oktaTestJWK(key), http: o.server.Client(), now: time.Now}
}

func oktaTestJWK(key *rsa.PrivateKey) jose.JSONWebKey {
	return jose.JSONWebKey{Key: key, KeyID: "test-key", Algorithm: "RS256", Use: "sig"}
}

func TestSSOUX1OktaCredentialCheck(t *testing.T) {
	o := newSSOUX1Okta(t)
	if err := o.provider(t).CheckCredential(context.Background()); err != nil {
		t.Fatalf("a working credential: %v", err)
	}
	if o.tokens != 1 || len(o.groupURLs) != 1 {
		t.Fatalf("the check made %d token and %d group requests", o.tokens, len(o.groupURLs))
	}
	if q := o.groupURLs[0].Query(); q.Get("limit") != "1" || q.Has("q") || len(q) != 1 {
		t.Fatalf("check request query %q", o.groupURLs[0].RawQuery)
	}

	for _, tc := range []struct {
		name                     string
		tokenStatus, groupStatus int
		want                     string
	}{
		{"unknown client or key", 401, 200, ReasonOktaRefused},
		{"assertion refused", 400, 200, ReasonOktaRefused},
		{"token endpoint down", 502, 200, ReasonDirectoryUnreachable},
		{"token throttled", 429, 200, ReasonDirectoryUnreachable},
		{"no administrator role", 200, 403, ReasonOktaNoAdminRole},
		{"token not accepted", 200, 401, ReasonOktaRefused},
		{"Okta down", 200, 500, ReasonDirectoryUnreachable},
		{"Okta throttled", 200, 429, ReasonDirectoryUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newSSOUX1Okta(t)
			o.tokenStatus, o.groupStatus = tc.tokenStatus, tc.groupStatus
			ssoUX1Reason(t, o.provider(t).CheckCredential(context.Background()), tc.want)
		})
	}

	o = newSSOUX1Okta(t)
	p := o.provider(t)
	o.server.Close()
	ssoUX1Reason(t, p.CheckCredential(context.Background()), ReasonDirectoryUnreachable)
}

func TestSSOUX1OktaListGroups(t *testing.T) {
	o := newSSOUX1Okta(t)
	o.groupsBody = `[
		{"id":"00g1abc","profile":{"name":"Engineering"}},
		{"id":"00g2def","profile":{"name":""}},
		{"id":"not a valid id!","profile":{"name":"Broken"}}
	]`
	groups, err := o.provider(t).ListGroups(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	// name is profile.name; a group Okta gives no name is listed under its ID; an ID the sync would
	// refuse cannot be mapped and is left out.
	if len(groups) != 2 || groups[0] != (DirectoryGroup{ID: "00g1abc", Name: "Engineering"}) || groups[1] != (DirectoryGroup{ID: "00g2def", Name: "00g2def"}) {
		t.Fatalf("groups %+v", groups)
	}
	if q := o.groupURLs[0].Query(); q.Get("limit") != "100" || q.Has("q") {
		t.Fatalf("list request query %q", o.groupURLs[0].RawQuery)
	}

	// The prefix is one percent-encoded parameter: it adds none and changes none.
	for _, prefix := range []string{"Eng", "R&D team", "a&limit=10000&search=x", "O'Brien #1"} {
		o = newSSOUX1Okta(t)
		if _, err = o.provider(t).ListGroups(context.Background(), prefix); err != nil {
			t.Fatalf("%q: %v", prefix, err)
		}
		q := o.groupURLs[0].Query()
		if q.Get("q") != prefix || q.Get("limit") != "100" || len(q) != 2 {
			t.Errorf("%q: query parameters %v", prefix, q)
		}
	}

	o = newSSOUX1Okta(t)
	o.groupStatus = 403
	_, err = o.provider(t).ListGroups(context.Background(), "")
	ssoUX1Reason(t, err, ReasonOktaNoAdminRole)
	o = newSSOUX1Okta(t)
	o.groupsBody = `{"not":"a list"}`
	_, err = o.provider(t).ListGroups(context.Background(), "")
	ssoUX1Reason(t, err, ReasonDirectoryUnreachable)
}

// ── the file-backed directory used by the box walk ───────────────────────────────────────────────────

func TestSSOUX1FileDirectoryCheckAndGroups(t *testing.T) {
	d := NewFileDirectory(writeDir(t, `{"groups":{"grp-eng":[],"grp-finance":[],"Grp-Field":[]}}`))
	if err := d.CheckCredential(context.Background()); err != nil {
		t.Fatalf("a readable file: %v", err)
	}
	groups, err := d.ListGroups(context.Background(), "grp-f")
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || groups[0] != (DirectoryGroup{ID: "Grp-Field", Name: "Grp-Field"}) || groups[1] != (DirectoryGroup{ID: "grp-finance", Name: "grp-finance"}) {
		t.Fatalf("groups %+v", groups)
	}
	missing := NewFileDirectory(t.TempDir() + "/absent.json")
	if err = missing.CheckCredential(context.Background()); err == nil {
		t.Fatal("a missing file passed the check")
	}
	if _, err = missing.ListGroups(context.Background(), ""); err == nil {
		t.Fatal("a missing file listed groups")
	}
}

// Review fix, pinned for all three clients: 404 and 410 from the groups read of a check or a listing are
// a directory failure, never ErrGroupGone.
func TestSSOUX1NotFoundFromTheGroupsReadIsNotGroupGone(t *testing.T) {
	for _, status := range []int{404, 410} {
		entra := newSSOUX1Graph(t)
		entra.groupStatus = status
		google := newSSOUX1Google(t)
		google.groupStatus = status
		okta := newSSOUX1Okta(t)
		okta.groupStatus = status
		for name, p := range map[string]DirectoryProvider{"entra": entra.provider(), "google": google.provider(t), "okta": okta.provider(t)} {
			err := p.CheckCredential(context.Background())
			if errors.Is(err, ErrGroupGone) {
				t.Fatalf("%s %d: the check answered group gone", name, status)
			}
			ssoUX1Reason(t, err, ReasonDirectoryUnreachable)
			_, err = p.ListGroups(context.Background(), "")
			if errors.Is(err, ErrGroupGone) {
				t.Fatalf("%s %d: the listing answered group gone", name, status)
			}
			ssoUX1Reason(t, err, ReasonDirectoryUnreachable)
		}
	}
}

// ssoUX1Hung is a server that accepts requests on the paths in hang and never answers them until the
// test ends; every other path is answered by next.
func ssoUX1Hung(t *testing.T, hang func(*http.Request) bool, next http.HandlerFunc) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang(r) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		next(w, r)
	}))
	t.Cleanup(func() { close(release); server.Close() })
	return server
}

// Review fix: every request of a check and of a listing, the token request included, ends with the
// caller's context. A directory that accepts the connection and never answers cannot hold a request.
func TestSSOUX1DirectoryRequestsHonourTheContext(t *testing.T) {
	token := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
	}
	isToken := func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/token") }
	for _, step := range []struct {
		name string
		hang func(*http.Request) bool
	}{
		{"token request hangs", isToken},
		{"groups read hangs", func(r *http.Request) bool { return !isToken(r) }},
	} {
		server := ssoUX1Hung(t, step.hang, token)
		entra := NewEntraProvider("tenant-1", "client", "secret", server.Client())
		entra.graphBase, entra.loginBase = server.URL, server.URL
		google, err := NewGoogleWorkspaceProvider(ssoUX1ServiceAccount(t, server.URL+"/token"), "admin@example.com", server.Client())
		if err != nil {
			t.Fatal(err)
		}
		google.adminBase = server.URL + "/admin/directory/v1"
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		okta := &OktaProvider{origin: server.URL, clientID: "service-app", key: oktaTestJWK(key), http: server.Client(), now: time.Now}
		for name, p := range map[string]DirectoryProvider{"entra": entra, "google": google, "okta": okta} {
			for call, run := range map[string]func(context.Context) error{
				"check":   p.CheckCredential,
				"listing": func(ctx context.Context) error { _, e := p.ListGroups(ctx, "Eng"); return e },
			} {
				ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				started := time.Now()
				err := run(ctx)
				took := time.Since(started)
				cancel()
				if took > 5*time.Second {
					t.Fatalf("%s, %s %s: held for %v after the context ended", step.name, name, call, took)
				}
				ssoUX1Reason(t, err, ReasonDirectoryUnreachable)
			}
		}
	}
}
