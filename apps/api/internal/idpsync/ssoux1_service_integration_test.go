package idpsync_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/idpsync"
	"github.com/tunnexio/tunnex/apps/api/internal/idpsyncspec"
)

// SSO-UX-1 D9 and D10 through the service and a real database.

// ssoUX1Provider is a directory whose answers the test sets. It shares its state through pointers so
// the factory can hand out a fresh value per reconcile, as the real factory does.
type ssoUX1Provider struct {
	state *ssoUX1ProviderState
}

type ssoUX1ProviderState struct {
	checkErr   error
	membersErr error
	groupsHang bool
	members    []idpsync.DirectoryMember
	groups     []idpsync.DirectoryGroup
	groupsErr  error
	checks     int
	memberRead int
	prefixes   []string
}

func (p ssoUX1Provider) CheckCredential(context.Context) error {
	p.state.checks++
	return p.state.checkErr
}
func (p ssoUX1Provider) ListGroups(ctx context.Context, prefix string) ([]idpsync.DirectoryGroup, error) {
	p.state.prefixes = append(p.state.prefixes, prefix)
	if p.state.groupsHang {
		<-ctx.Done() // a directory that never answers
		return nil, ctx.Err()
	}
	return p.state.groups, p.state.groupsErr
}
func (p ssoUX1Provider) ListGroupMembers(context.Context, string) ([]idpsync.DirectoryMember, error) {
	p.state.memberRead++
	return p.state.members, p.state.membersErr
}
func (p ssoUX1Provider) ResolveUserStatus(context.Context, string) (idpsync.UserStatus, error) {
	return idpsync.StatusGone, nil
}

func ssoUX1Service(t *testing.T, pool *pgxpool.Pool) (*idpsync.Service, *ssoUX1ProviderState, uuid.UUID) {
	t.Helper()
	org := uuid.New()
	exec(t, pool, `INSERT INTO organizations (id,name,slug) VALUES ($1,'o',$2)`, org, "ux1-"+org.String()[:13])
	state := &ssoUX1ProviderState{}
	svc := newService(t, pool)
	svc.SetProviderFactory(func(sqlc.IdpSyncConfig, string) (idpsync.DirectoryProvider, error) {
		return ssoUX1Provider{state: state}, nil
	})
	mustConfig(t, svc, context.Background(), org)
	return svc, state, org
}

// D1 is a change in the console only. What the server says about a credential that was just saved and
// has never been polled is what it said before: not ok, the first tier, no time and no error.
func TestSSOUX1NeverPolledConfigHealthIsUnchanged(t *testing.T) {
	pool := testPool(t)
	svc, state, org := ssoUX1Service(t, pool)
	h, err := svc.Health(context.Background(), org, "microsoft")
	if err != nil {
		t.Fatal(err)
	}
	if h.LastSyncOk || h.SyncHealth != "degraded" || h.LastSyncAt != nil || h.LastSyncError != "" || !h.Enabled || h.ClientID != "cid" {
		t.Fatalf("never-polled health changed: %+v", h)
	}
	// Saving a credential contacts no directory; the console runs "Sync now" itself (D9).
	if state.checks != 0 {
		t.Fatalf("saving the credential ran %d checks", state.checks)
	}
}

// D9: "Sync now" with no mapped group checks the credential and says what is wrong with it.
func TestSSOUX1TriggerWithNoMappedGroupChecksTheCredential(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, state, org := ssoUX1Service(t, pool)

	for _, reason := range []string{
		idpsync.ReasonEntraRefused, idpsync.ReasonEntraNoPermission, idpsync.ReasonGoogleDelegationRefused,
		idpsync.ReasonOktaRefused, idpsync.ReasonDirectoryUnreachable,
	} {
		state.checkErr = &idpsync.DirectoryError{Reason: reason, Detail: "status 401: AADSTS7000215 tenant contoso.example"}
		h, err := svc.Trigger(ctx, org, "microsoft")
		if err != nil {
			t.Fatalf("%q: Sync now must answer with the health, got %v", reason, err)
		}
		if h.LastSyncOk || h.LastSyncError != reason || h.LastSyncAt != nil || h.SyncHealth != "degraded" {
			t.Fatalf("%q: health %+v", reason, h)
		}
		if strings.Contains(h.LastSyncError, "AADSTS") || strings.Contains(h.LastSyncError, "contoso") {
			t.Fatalf("the directory's answer reached the health view: %q", h.LastSyncError)
		}
	}
	if state.checks != 5 || state.memberRead != 0 {
		t.Fatalf("checks %d, group reads %d", state.checks, state.memberRead)
	}

	// The credential is corrected: the next sync is a good one and the reason is gone.
	state.checkErr = nil
	h, err := svc.Trigger(ctx, org, "microsoft")
	if err != nil || !h.LastSyncOk || h.LastSyncError != "" || h.LastSyncAt == nil || h.SyncHealth != "ok" {
		t.Fatalf("after correcting the credential: %+v err=%v", h, err)
	}
}

// D9: service-account JSON that cannot be read is found when the client is built, and recorded under
// its own sentence, without a request to Google.
func TestSSOUX1UnreadableGoogleServiceAccountIsRecorded(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	org := uuid.New()
	exec(t, pool, `INSERT INTO organizations (id,name,slug) VALUES ($1,'o',$2)`, org, "ux1-"+org.String()[:13])
	svc := newService(t, pool) // the real factory
	if _, err := svc.UpsertConfig(ctx, org, "google", idpsyncspec.ConfigInput{
		ServiceAccountJSON: `{"type":"authorized_user","refresh_token":"x"}`, DelegatedAdminEmail: "admin@example.com", Enabled: true,
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	h, err := svc.Trigger(ctx, org, "google")
	if err != nil {
		t.Fatal(err)
	}
	if h.LastSyncOk || h.LastSyncError != idpsync.ReasonGoogleServiceAccountUnreadable || h.LastSyncAt != nil {
		t.Fatalf("health %+v", h)
	}
	_, err = svc.DirectoryGroups(ctx, org, "google", "")
	if !hasCode(err, 502, "directory_unavailable") || errMessage(err) != idpsync.ReasonGoogleServiceAccountUnreadable {
		t.Fatalf("listing groups with unreadable JSON: %v", err)
	}
}

func errMessage(err error) string {
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return ae.Message
	}
	return ""
}

// ⛔ D9, with real rows: a credential that stops working keeps every member. The directory behind it
// would list nobody and call everybody gone; it is never asked.
func TestSSOUX1FailedCheckKeepsMembership(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, state, org := ssoUX1Service(t, pool)
	user := uuid.New()
	email := user.String()[:13] + "@t.io"
	exec(t, pool, `INSERT INTO users (id,email,name) VALUES ($1,$2,'u')`, user, email)
	exec(t, pool, `INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$2,'member')`, org, user)
	g, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering"})
	if err != nil {
		t.Fatal(err)
	}
	state.members = []idpsync.DirectoryMember{{ExternalID: "ext-1", Email: email, Status: idpsync.StatusActive}}
	first, err := svc.Trigger(ctx, org, "microsoft")
	if err != nil || !first.LastSyncOk || first.LastSyncAt == nil {
		t.Fatalf("first sync: %+v err=%v", first, err)
	}
	members := func() int {
		var n int
		if e := pool.QueryRow(ctx, `SELECT count(*) FROM group_members WHERE org_id=$1 AND group_id=$2 AND user_id=$3`, org, g.ID, user).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	if members() != 1 {
		t.Fatal("the first sync did not add the member")
	}

	state.members = nil
	state.memberRead = 0
	state.checkErr = &idpsync.DirectoryError{Reason: idpsync.ReasonEntraRefused, Detail: "status 401"}
	after, err := svc.Trigger(ctx, org, "microsoft")
	if err != nil {
		t.Fatal(err)
	}
	if members() != 1 {
		t.Fatal("⛔ a failed credential check removed a member")
	}
	if state.memberRead != 0 {
		t.Fatalf("the group was read %d times after a failed check", state.memberRead)
	}
	var revoked bool
	if err = pool.QueryRow(ctx, `SELECT access_revoked_at IS NOT NULL FROM memberships WHERE org_id=$1 AND user_id=$2`, org, user).Scan(&revoked); err != nil || revoked {
		t.Fatalf("⛔ a failed credential check revoked organization access (err %v)", err)
	}
	// A failed sync with the clock frozen at the last good one.
	if after.LastSyncOk || after.LastSyncError != idpsync.ReasonEntraRefused || after.LastSyncAt == nil || !after.LastSyncAt.Equal(*first.LastSyncAt) {
		t.Fatalf("health after the failed check: %+v (first sync at %v)", after, first.LastSyncAt)
	}
}

// D10: up to 100 groups, sorted by name, each marked when this organization has already mapped it.
func TestSSOUX1DirectoryGroups(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, state, org := ssoUX1Service(t, pool)
	state.groups = []idpsync.DirectoryGroup{
		{ID: "g-fin", Name: "finance"},
		{ID: "g-eng", Name: "Engineering"},
		{ID: "g-ops", Name: "Operations"},
		{ID: "g-eng-2", Name: "Engineering"},
	}
	if _, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "g-ops", Name: "Ops"}); err != nil {
		t.Fatal(err)
	}
	// Another organization mapping g-fin, and this one mapping g-eng for another provider, mark nothing here.
	other := uuid.New()
	exec(t, pool, `INSERT INTO organizations (id,name,slug) VALUES ($1,'o',$2)`, other, "ux1-"+other.String()[:13])
	exec(t, pool, `INSERT INTO user_groups (org_id,name,origin,idp_provider,idp_group_id) VALUES ($1,'theirs','idp_sync','microsoft','g-fin')`, other)
	exec(t, pool, `INSERT INTO user_groups (org_id,name,origin,idp_provider,idp_group_id) VALUES ($1,'google one','idp_sync','google','g-eng')`, org)

	groups, err := svc.DirectoryGroups(ctx, org, "microsoft", "  Eng ")
	if err != nil {
		t.Fatal(err)
	}
	if len(state.prefixes) != 1 || state.prefixes[0] != "Eng" {
		t.Fatalf("the directory was asked for %q, want the trimmed prefix", state.prefixes)
	}
	want := []idpsyncspec.DirectoryGroup{
		{ID: "g-eng", Name: "Engineering"},
		{ID: "g-eng-2", Name: "Engineering"},
		{ID: "g-fin", Name: "finance"},
		{ID: "g-ops", Name: "Operations", Mapped: true},
	}
	if len(groups) != len(want) {
		t.Fatalf("groups %+v", groups)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("group %d is %+v, want %+v", i, groups[i], want[i])
		}
	}
	// Reading the list is not a sync: nothing is recorded on the health.
	if h, e := svc.Health(ctx, org, "microsoft"); e != nil || h.LastSyncAt != nil || h.LastSyncError != "" {
		t.Fatalf("listing groups changed the health: %+v err=%v", h, e)
	}

	// Never more than 100, the first hundred by name.
	state.groups = nil
	for i := 149; i >= 0; i-- {
		state.groups = append(state.groups, idpsync.DirectoryGroup{ID: fmt.Sprintf("id-%03d", i), Name: fmt.Sprintf("Group %03d", i)})
	}
	groups, err = svc.DirectoryGroups(ctx, org, "microsoft", "")
	if err != nil || len(groups) != 100 || groups[0].Name != "Group 000" || groups[99].Name != "Group 099" {
		t.Fatalf("a large directory: %d groups, err=%v", len(groups), err)
	}

	// An empty directory is an empty list.
	state.groups = nil
	if groups, err = svc.DirectoryGroups(ctx, org, "microsoft", ""); err != nil || groups == nil || len(groups) != 0 {
		t.Fatalf("an empty directory: %#v err=%v", groups, err)
	}
}

func TestSSOUX1DirectoryGroupsRefusals(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, state, org := ssoUX1Service(t, pool)

	// A provider with no credential in this organization.
	if _, err := svc.DirectoryGroups(ctx, org, "okta", ""); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("not configured: want 404 idp_sync_not_configured, got %v", err)
	}
	if _, err := svc.DirectoryGroups(ctx, uuid.New(), "microsoft", ""); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("another organization: want 404 idp_sync_not_configured, got %v", err)
	}
	if _, err := svc.DirectoryGroups(ctx, org, "oidc", ""); !hasCode(err, 400, "provider_not_supported") {
		t.Fatalf("unknown provider: want 400 provider_not_supported, got %v", err)
	}
	// The prefix: at most 100 characters, and no control characters.
	if _, err := svc.DirectoryGroups(ctx, org, "microsoft", strings.Repeat("é", 101)); !hasCode(err, 400, "invalid_request") {
		t.Fatalf("a long prefix: want 400 invalid_request, got %v", err)
	}
	if _, err := svc.DirectoryGroups(ctx, org, "microsoft", "a\x00b"); !hasCode(err, 400, "invalid_request") {
		t.Fatalf("a control character: want 400 invalid_request, got %v", err)
	}
	if _, err := svc.DirectoryGroups(ctx, org, "microsoft", strings.Repeat("é", 100)); err != nil {
		t.Fatalf("a prefix of exactly 100 characters: %v", err)
	}
	checksBefore := len(state.prefixes)

	// The directory refuses or cannot be reached: 502, with the sentence and nothing else.
	for _, reason := range []string{idpsync.ReasonEntraRefused, idpsync.ReasonEntraNoPermission, idpsync.ReasonDirectoryUnreachable} {
		state.groupsErr = &idpsync.DirectoryError{Reason: reason, Detail: "status 403: AADSTS7000215 tenant contoso.example"}
		_, err := svc.DirectoryGroups(ctx, org, "microsoft", "")
		if !hasCode(err, 502, "directory_unavailable") || errMessage(err) != reason {
			t.Fatalf("%q: want 502 directory_unavailable with the sentence, got %v", reason, err)
		}
	}
	// Any other failure of the directory client is the general sentence; its text is not forwarded.
	state.groupsErr = errors.New("x509: certificate for graph.contoso.example")
	_, err := svc.DirectoryGroups(ctx, org, "microsoft", "")
	if !hasCode(err, 502, "directory_unavailable") || errMessage(err) != idpsync.ReasonDirectoryUnreachable {
		t.Fatalf("untyped failure: got %v", err)
	}
	if len(state.prefixes) != checksBefore+4 {
		t.Fatalf("the directory was asked %d times", len(state.prefixes)-checksBefore)
	}
	// A failed listing is not a failed sync.
	if h, e := svc.Health(ctx, org, "microsoft"); e != nil || h.LastSyncError != "" {
		t.Fatalf("a failed listing was recorded on the health: %+v err=%v", h, e)
	}
}

// Review fix: one listing is bounded. A directory that accepts the request and never answers is cut off,
// and the console is told so in the listing's own sentence.
func TestSSOUX1DirectoryGroupsIsBoundedInTime(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, state, org := ssoUX1Service(t, pool)
	state.groupsHang = true
	svc.SetDirectoryListTimeout(100 * time.Millisecond)
	started := time.Now()
	_, err := svc.DirectoryGroups(ctx, org, "microsoft", "Eng")
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("a hung directory held the request for %v", took)
	}
	if !hasCode(err, 502, "directory_unavailable") || errMessage(err) != idpsync.ReasonDirectoryListTimeout {
		t.Fatalf("want 502 directory_unavailable with the timeout sentence, got %v", err)
	}
	if idpsync.ReasonDirectoryListTimeout != "The directory did not answer in time. Try again." {
		t.Fatalf("timeout sentence is %q", idpsync.ReasonDirectoryListTimeout)
	}
	// The caller going away is not the directory being slow: no timeout sentence is invented for it.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = svc.DirectoryGroups(gone, org, "microsoft", ""); err == nil || errMessage(err) == idpsync.ReasonDirectoryListTimeout {
		t.Fatalf("a cancelled request: %v", err)
	}
	// A directory that answers is not affected by the bound.
	state.groupsHang = false
	state.groups = []idpsync.DirectoryGroup{{ID: "g-1", Name: "Engineering"}}
	if groups, e := svc.DirectoryGroups(ctx, org, "microsoft", ""); e != nil || len(groups) != 1 {
		t.Fatalf("after the directory answers again: %v %v", groups, e)
	}
}

// Review fix: the health says when the most recent sync stopped at the credential check, so the console
// does not have to compare sentences. Every other failed sync, and every good one, is false.
func TestSSOUX1HealthNamesACredentialCheckFailure(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, state, org := ssoUX1Service(t, pool)

	never, err := svc.Health(ctx, org, "microsoft")
	if err != nil || never.CredentialCheckFailed {
		t.Fatalf("never synced: %+v err=%v", never, err)
	}
	if _, err = svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering"}); err != nil {
		t.Fatal(err)
	}
	for _, reason := range idpsync.CredentialCheckReasons {
		state.checkErr = &idpsync.DirectoryError{Reason: reason, Detail: "status 401"}
		h, e := svc.Trigger(ctx, org, "microsoft")
		if e != nil || h.LastSyncOk || !h.CredentialCheckFailed || h.LastSyncError != reason {
			t.Fatalf("%q: health %+v err=%v", reason, h, e)
		}
		// The same answer when the health is read later.
		if h, e = svc.Health(ctx, org, "microsoft"); e != nil || !h.CredentialCheckFailed {
			t.Fatalf("%q read back: %+v err=%v", reason, h, e)
		}
	}

	// The check passes and reading the members fails: a failed sync, not a failed credential check.
	state.checkErr = nil
	state.membersErr = errors.New("entra list group members: status 503")
	h, err := svc.Trigger(ctx, org, "microsoft")
	if err != nil || h.LastSyncOk || h.CredentialCheckFailed || h.LastSyncError == "" {
		t.Fatalf("members read failure: %+v err=%v", h, err)
	}
	// The mapped group is gone upstream: also not a credential check.
	state.membersErr = idpsync.ErrGroupGone
	h, err = svc.Trigger(ctx, org, "microsoft")
	if err != nil || h.LastSyncOk || h.CredentialCheckFailed || !strings.Contains(h.LastSyncError, "no longer exist upstream") {
		t.Fatalf("group gone: %+v err=%v", h, err)
	}
	// A good sync.
	state.membersErr = nil
	h, err = svc.Trigger(ctx, org, "microsoft")
	if err != nil || !h.LastSyncOk || h.CredentialCheckFailed {
		t.Fatalf("good sync: %+v err=%v", h, err)
	}
}
