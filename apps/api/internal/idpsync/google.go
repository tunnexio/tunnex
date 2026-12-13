package idpsync

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
)

const (
	adminDirectoryGroupsScope = "https://www.googleapis.com/auth/admin.directory.group.readonly"
	adminDirectoryUsersScope  = "https://www.googleapis.com/auth/admin.directory.user.readonly"
)

type googleServiceAccount struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	TokenURI     string `json:"token_uri"`
	PrivateKeyID string `json:"private_key_id"`
}

// GoogleWorkspaceProvider uses service-account Domain-Wide Delegation only. It never
// accepts interactive OAuth or refresh tokens and never logs the credential material.
type GoogleWorkspaceProvider struct {
	creds     googleServiceAccount
	admin     string
	http      httpDoer
	adminBase string
	// The delegated token is fetched with the caller's context and kept until it expires.
	jwt   *jwt.Config
	mu    sync.Mutex
	token *oauth2.Token
	// memberPageCeiling overrides googleMemberPageCeiling (tests).
	memberPageCeiling int
}

func NewGoogleWorkspaceProvider(serviceAccountJSON, delegatedAdminEmail string, doer httpDoer) (*GoogleWorkspaceProvider, error) {
	// SSO-UX-1 D9: JSON that is not a service-account key is named here, before any request, under its
	// own sentence. The detail says which part is wrong and never quotes the JSON.
	var creds googleServiceAccount
	if err := json.Unmarshal([]byte(serviceAccountJSON), &creds); err != nil {
		return nil, &DirectoryError{Reason: ReasonGoogleServiceAccountUnreadable, Detail: "google service-account JSON is invalid"}
	}
	if creds.Type != "service_account" || creds.ClientEmail == "" || creds.PrivateKey == "" {
		return nil, &DirectoryError{Reason: ReasonGoogleServiceAccountUnreadable, Detail: "google service-account JSON must contain a service account client_email and private_key"}
	}
	if !readablePrivateKey(creds.PrivateKey) {
		return nil, &DirectoryError{Reason: ReasonGoogleServiceAccountUnreadable, Detail: "google service-account private_key is not an RSA key in PEM"}
	}
	if !strings.Contains(delegatedAdminEmail, "@") {
		return nil, fmt.Errorf("delegated admin email is invalid")
	}
	key := &jwt.Config{Email: creds.ClientEmail, PrivateKey: []byte(creds.PrivateKey), PrivateKeyID: creds.PrivateKeyID, TokenURL: creds.TokenURI, Scopes: []string{adminDirectoryGroupsScope, adminDirectoryUsersScope}, Subject: delegatedAdminEmail}
	if key.TokenURL == "" {
		key.TokenURL = "https://oauth2.googleapis.com/token"
	}
	if doer == nil {
		doer = http.DefaultClient
	}
	return &GoogleWorkspaceProvider{creds: creds, admin: delegatedAdminEmail, http: doer, adminBase: "https://admin.googleapis.com/admin/directory/v1", jwt: key}, nil
}

// readablePrivateKey reports whether key is what the token request will be able to sign with: an RSA
// private key in PEM, PKCS #8 or PKCS #1. Checked when the client is built so that a key that cannot be
// parsed is "the JSON could not be read" and not a failed request.
func readablePrivateKey(key string) bool {
	block, _ := pem.Decode([]byte(key))
	if block == nil {
		return false
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		_, ok := parsed.(*rsa.PrivateKey)
		return ok
	}
	_, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	return err == nil
}

// googleTokenError is a failed token request as an upstreamError. Google answers a delegation it does not
// accept (the client ID is not authorised for the scopes, the administrator does not exist) with a 4xx;
// anything that is not an answer is the network.
func googleTokenError(err error) error {
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) && retrieve.Response != nil {
		return &upstreamError{msg: fmt.Sprintf("google token: status %d", retrieve.Response.StatusCode), token: true, status: retrieve.Response.StatusCode, body: boundedText(string(retrieve.Body)), cause: err}
	}
	return &upstreamError{msg: "google token: request failed", token: true, cause: err}
}

func boundedText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2048 {
		s = s[:2048]
	}
	return s
}

// contextDoer sends the token request through the provider's HTTP client with the caller's context.
// The oauth2 JWT flow posts the assertion without a context of its own, so without this a token
// endpoint that never answers would hold a check or a listing past its deadline.
type contextDoer struct {
	ctx  context.Context
	doer httpDoer
}

func (c contextDoer) RoundTrip(r *http.Request) (*http.Response, error) {
	return c.doer.Do(r.WithContext(c.ctx))
}

// accessToken returns the delegated token, fetching a new one when none is held or it has expired. The
// lock is not held across the request; two callers may both fetch, which is harmless.
func (g *GoogleWorkspaceProvider) accessToken(ctx context.Context) (*oauth2.Token, error) {
	g.mu.Lock()
	held := g.token
	g.mu.Unlock()
	if held.Valid() {
		return held, nil
	}
	client := &http.Client{Transport: contextDoer{ctx: ctx, doer: g.http}}
	fresh, err := g.jwt.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, client)).Token()
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.token = fresh
	g.mu.Unlock()
	return fresh, nil
}

func (g *GoogleWorkspaceProvider) get(ctx context.Context, path string) (*http.Response, error) {
	tok, err := g.accessToken(ctx)
	if err != nil {
		return nil, googleTokenError(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.adminBase+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Accept", "application/json")
	return g.http.Do(req)
}

// --- credential check and group listing (SSO-UX-1 D9, D10) ---

// googleQueryPrefix is the part of a name prefix that is sent to Google's group search. That search has
// its own syntax (quotes for a value with spaces, operators, field names), so only the leading letters
// and digits are sent, as `name:<run>*`; groupsPage applies the whole prefix to the answer. An empty
// result means "send no query".
func googleQueryPrefix(prefix string) string {
	end := 0
	for i, r := range prefix {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			break
		}
		end = i + utf8.RuneLen(r)
	}
	return prefix[:end]
}

// groupsPage reads one page of the customer's groups: at most max of them, and only those whose name
// starts with prefix when one is given. A group without a name is listed under its email address; the
// ID is always the group's ID.
func (g *GoogleWorkspaceProvider) groupsPage(ctx context.Context, max int, prefix string) ([]DirectoryGroup, error) {
	query := url.Values{"customer": {"my_customer"}, "maxResults": {strconv.Itoa(max)}}
	if run := googleQueryPrefix(prefix); run != "" {
		query.Set("query", "name:"+run+"*")
	}
	resp, err := g.get(ctx, "/groups?"+query.Encode())
	if err != nil {
		var up *upstreamError
		if errors.As(err, &up) {
			return nil, err
		}
		return nil, &upstreamError{msg: "google list groups: request failed", cause: err}
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, &upstreamError{msg: fmt.Sprintf("google list groups: status %d", resp.StatusCode), status: resp.StatusCode, body: upstreamBody(resp.Body)}
	}
	var page struct {
		Groups []struct {
			ID    string `json:"id"`
			Email string `json:"email"`
			Name  string `json:"name"`
		} `json:"groups"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&page); err != nil {
		return nil, &upstreamError{msg: "google list groups: unreadable answer", cause: err}
	}
	want := strings.ToLower(prefix)
	out := make([]DirectoryGroup, 0, len(page.Groups))
	for _, group := range page.Groups {
		if group.ID == "" {
			continue // cannot be mapped
		}
		name := strings.TrimSpace(group.Name)
		if name == "" {
			name = strings.TrimSpace(group.Email)
		}
		if name == "" {
			name = group.ID
		}
		if want != "" && !strings.HasPrefix(strings.ToLower(name), want) {
			continue
		}
		out = append(out, DirectoryGroup{ID: group.ID, Name: name})
	}
	return out, nil
}

// directoryError chooses the sentence for a refusal by Google's documented codes, and only where they
// tell the causes apart:
//
//	token request, any refusal (unauthorized_client, invalid_grant, …)    the delegation
//	groups read, 403, reason accessNotConfigured or SERVICE_DISABLED       the Admin SDK API is off
//	groups read, 403, reason forbidden                                     the user is not an administrator
//	groups read, any other 401 or 403                                      the delegation
//
// The two token codes share a sentence on purpose: unauthorized_client is the client ID not authorised
// for the scopes and invalid_grant is usually the delegated address, but invalid_grant is also what a
// revoked key answers, so the sentence names both places to look and does not pretend to know which.
func (g *GoogleWorkspaceProvider) directoryError(err error) error {
	return classifyDirectoryErrorByCode(err,
		func([]string) string { return ReasonGoogleDelegationRefused },
		func(status int, codes []string) string {
			switch {
			case status != http.StatusForbidden:
			case hasCode(codes, "accessNotConfigured", "SERVICE_DISABLED"):
				return ReasonGoogleAdminSDKDisabled
			case hasCode(codes, "forbidden"):
				return ReasonGoogleNotAdministrator
			}
			return ReasonGoogleDelegationRefused
		})
}

// CheckCredential obtains a delegated token and reads one group.
func (g *GoogleWorkspaceProvider) CheckCredential(ctx context.Context) error {
	if _, err := g.groupsPage(ctx, 1, ""); err != nil {
		return g.directoryError(err)
	}
	return nil
}

// ListGroups returns up to MaxDirectoryGroups groups of the customer whose name starts with prefix.
func (g *GoogleWorkspaceProvider) ListGroups(ctx context.Context, prefix string) ([]DirectoryGroup, error) {
	groups, err := g.groupsPage(ctx, MaxDirectoryGroups, prefix)
	if err != nil {
		return nil, g.directoryError(err)
	}
	return groups, nil
}

// googleMemberPageCeiling is how many pages of one group's members are read: 500 pages of 200 is
// 100,000 members. A listing that goes on past it is not trusted and fails; it is never cut short.
const googleMemberPageCeiling = 500

// ListGroupMembers reads every page of the group's members (SSO-UX-1 D17) and returns them as one set.
//
// ⛔ ALL PAGES OR NOTHING. The reconciler removes whoever is not in the set it is given, so a set that
// stops at the first page removes everyone after it. Every page is followed by its nextPageToken until
// there is none. A page that fails, a token that repeats and a listing longer than the ceiling all fail
// the whole read as a transient error (membership kept), and nothing of the pages already read is
// returned. Only a 404 on the FIRST page means the group is gone; on a later page it is a failed read.
func (g *GoogleWorkspaceProvider) ListGroupMembers(ctx context.Context, groupID string) ([]DirectoryMember, error) {
	ceiling := g.memberPageCeiling
	if ceiling <= 0 {
		ceiling = googleMemberPageCeiling
	}
	out := []DirectoryMember{}
	seen := map[string]bool{}
	token := ""
	for page := 0; ; page++ {
		if page >= ceiling {
			slog.WarnContext(ctx, "idp_sync_google_member_pages_exceeded", slog.Int("pages", page), slog.Int("members_read", len(out)))
			return nil, fmt.Errorf("google list group members: more than %d pages; the read was stopped and membership is kept", ceiling)
		}
		query := url.Values{"includeDerivedMembership": {"true"}, "roles": {"MEMBER"}, "maxResults": {"200"}}
		if token != "" {
			query.Set("pageToken", token)
		}
		members, next, err := g.membersPage(ctx, groupID, query, page == 0)
		if err != nil {
			return nil, err
		}
		out = append(out, members...)
		if next == "" {
			return out, nil
		}
		if seen[next] {
			return nil, errors.New("google list group members: the page token repeated; the read was stopped and membership is kept")
		}
		seen[next] = true
		token = next
	}
}

// membersPage reads one page of a group's members and the token of the next page, empty on the last.
func (g *GoogleWorkspaceProvider) membersPage(ctx context.Context, groupID string, query url.Values, first bool) ([]DirectoryMember, string, error) {
	resp, err := g.get(ctx, "/groups/"+url.PathEscape(groupID)+"/members?"+query.Encode())
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode == http.StatusNotFound && first {
		return nil, "", ErrGroupGone
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("google list group members: status %d", resp.StatusCode)
	}
	var page struct {
		Members       []struct{ ID, Email, Status string } `json:"members"`
		NextPageToken string                               `json:"nextPageToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, "", err
	}
	out := make([]DirectoryMember, 0, len(page.Members))
	for _, m := range page.Members {
		st := StatusActive
		if strings.EqualFold(m.Status, "SUSPENDED") {
			st = StatusDisabled
		}
		out = append(out, DirectoryMember{ExternalID: m.ID, Email: strings.ToLower(m.Email), Status: st})
	}
	return out, page.NextPageToken, nil
}

func (g *GoogleWorkspaceProvider) ResolveUserStatus(ctx context.Context, externalID string) (UserStatus, error) {
	resp, err := g.get(ctx, "/users/"+url.PathEscape(externalID)+"?projection=basic")
	if err != nil {
		return StatusActive, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return StatusGone, nil
	}
	if resp.StatusCode != http.StatusOK {
		return StatusActive, fmt.Errorf("google resolve user: status %d", resp.StatusCode)
	}
	var u struct {
		Suspended bool `json:"suspended"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&u); err != nil {
		return StatusActive, err
	}
	if u.Suspended {
		return StatusDisabled, nil
	}
	return StatusActive, nil
}
