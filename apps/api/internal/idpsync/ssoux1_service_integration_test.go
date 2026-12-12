package idpsync_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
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

// SSO-UX-1 D16: directory sync is removed when no group is mapped. The configuration and the sealed
// credential go; nothing else does.
func TestSSOUX1RemoveDirectorySync(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, _, org := ssoUX1Service(t, pool)

	if err := svc.RemoveConfig(ctx, org, "google"); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("removing what is not configured: %v", err)
	}
	if err := svc.RemoveConfig(ctx, uuid.New(), "microsoft"); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("removing in another organization: %v", err)
	}
	if err := svc.RemoveConfig(ctx, org, "oidc"); !hasCode(err, 400, "provider_not_supported") {
		t.Fatalf("unknown provider: %v", err)
	}
	// A group is mapped: refused, and the configuration is still there.
	g, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering"})
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.RemoveConfig(ctx, org, "microsoft"); !hasCode(err, 409, "groups_mapped") || errMessage(err) != "Un-map every group before removing directory sync." {
		t.Fatalf("removing with a mapped group: %v", err)
	}
	if _, err = svc.Health(ctx, org, "microsoft"); err != nil {
		t.Fatalf("a refused removal deleted the configuration: %v", err)
	}
	// A group mapped for another provider, and another organization's group, do not hold this one.
	other := uuid.New()
	exec(t, pool, `INSERT INTO organizations (id,name,slug) VALUES ($1,'o',$2)`, other, "ux1-"+other.String()[:13])
	exec(t, pool, `INSERT INTO user_groups (org_id,name,origin,idp_provider,idp_group_id) VALUES ($1,'theirs','idp_sync','microsoft','g-x')`, other)
	exec(t, pool, `INSERT INTO user_groups (org_id,name,origin,idp_provider,idp_group_id) VALUES ($1,'google one','idp_sync','google','g-y')`, org)
	exec(t, pool, `INSERT INTO idp_sync_configs(org_id,provider,client_id,secret_sealed,enabled) VALUES($1,'microsoft','theirs','sealed',true)`, other)
	if err = svc.UnmapGroup(ctx, org, "microsoft", g.ID); err != nil {
		t.Fatal(err)
	}

	if err = svc.RemoveConfig(ctx, org, "microsoft"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	var rows int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM idp_sync_configs WHERE org_id=$1`, org).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("the configuration row is still there (%d, %v)", rows, err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM idp_sync_configs WHERE org_id=$1`, other).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("another organization's configuration was removed (%d, %v)", rows, err)
	}
	var clientID, provider string
	if err = pool.QueryRow(ctx, `SELECT metadata->>'client_id', metadata->>'provider' FROM audit_logs WHERE org_id=$1 AND action='idp_sync.config_removed'`, org).Scan(&clientID, &provider); err != nil || clientID != "cid" || provider != "microsoft" {
		t.Fatalf("audit row: client %q provider %q err %v", clientID, provider, err)
	}
	// Gone: health, sync, listing and mapping all answer "not configured"; a new save starts again.
	if _, err = svc.Health(ctx, org, "microsoft"); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("health after removal: %v", err)
	}
	if _, err = svc.Trigger(ctx, org, "microsoft"); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("sync after removal: %v", err)
	}
	if _, err = svc.DirectoryGroups(ctx, org, "microsoft", ""); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("listing after removal: %v", err)
	}
	if _, err = svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering again"}); !hasCode(err, 400, "idp_sync_not_configured") {
		t.Fatalf("mapping after removal: %v", err)
	}
	if err = svc.RemoveConfig(ctx, org, "microsoft"); !hasCode(err, 404, "idp_sync_not_configured") {
		t.Fatalf("removing twice: %v", err)
	}
	mustConfig(t, svc, ctx, org)
	if h, e := svc.Health(ctx, org, "microsoft"); e != nil || h.LastSyncAt != nil || h.LastSyncError != "" {
		t.Fatalf("a new configuration carries the old health: %+v %v", h, e)
	}
}

// SSO-UX-1 D16 for Okta: the configuration row is what binds the directory to its sign-in connection.
// Removing it releases the binding and touches nobody: the people directory sync imported keep their
// account, their membership and their link to the connection.
func TestSSOUX1RemoveOktaDirectorySyncReleasesTheBindingAndKeepsPeople(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	org, connection, user, group := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(t, pool, `INSERT INTO organizations(id,name,slug) VALUES($1,'Okta',$2)`, org, "ux1-okta-"+org.String()[:13])
	exec(t, pool, `INSERT INTO sso_connections(id,org_id,name,provider,issuer_url,client_id,client_secret_sealed,enabled,revision,tested_revision) VALUES($1,$2,'Workforce','okta','https://company.okta.com','sso-client','test',false,1,1)`, connection, org)
	exec(t, pool, `INSERT INTO idp_sync_configs(org_id,provider,client_id,secret_sealed,enabled,okta_org_url,sso_connection_id) VALUES($1,'okta','directory-client','test',true,'https://company.okta.com',$2)`, org, connection)
	exec(t, pool, `INSERT INTO user_groups(id,org_id,name,origin,idp_provider,idp_group_id) VALUES($1,$2,'Engineering','idp_sync','okta','00gEngineering')`, group, org)
	exec(t, pool, `INSERT INTO users (id,email,name) VALUES ($1,$2,'Imported')`, user, user.String()[:13]+"@t.io")
	exec(t, pool, `INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$2,'member')`, org, user)
	exec(t, pool, `INSERT INTO sso_connection_identities(connection_id,issuer_url,subject,user_id,directory_imported) VALUES($1,'https://company.okta.com','00uImported',$2,true)`, connection, user)
	svc := newService(t, pool)
	bound := func() (n int) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM idp_sync_configs WHERE sso_connection_id=$1`, connection).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The connection cannot be deleted while the directory is bound to it (the database refuses too).
	if _, err := pool.Exec(ctx, `DELETE FROM sso_connections WHERE id=$1`, connection); err == nil {
		t.Fatal("the bound connection was deleted")
	}
	if err := svc.RemoveConfig(ctx, org, "okta"); !hasCode(err, 409, "groups_mapped") || bound() != 1 {
		t.Fatalf("removing Okta sync with a mapped group: %v", err)
	}
	if err := svc.UnmapGroup(ctx, org, "okta", group); err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveConfig(ctx, org, "okta"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if bound() != 0 {
		t.Fatal("the directory is still bound to the connection")
	}
	// The imported person is untouched.
	var status string
	var revoked, imported bool
	if err := pool.QueryRow(ctx, `SELECT u.status, m.access_revoked_at IS NOT NULL, i.directory_imported
		FROM users u JOIN memberships m ON m.user_id=u.id AND m.org_id=$1
		JOIN sso_connection_identities i ON i.user_id=u.id AND i.connection_id=$2 WHERE u.id=$3`, org, connection, user).Scan(&status, &revoked, &imported); err != nil {
		t.Fatalf("the imported person, membership or link is gone: %v", err)
	}
	if status != "active" || revoked || !imported {
		t.Fatalf("the imported person changed: status %s revoked %v imported %v", status, revoked, imported)
	}
	// Released: the connection is free to be removed now.
	if _, err := pool.Exec(ctx, `DELETE FROM sso_connections WHERE id=$1`, connection); err != nil {
		t.Fatalf("the connection is still held after the binding was released: %v", err)
	}
}

// Round-two review: a group can never be mapped to a configuration that is being removed. The two
// operations exclude each other on the configuration row, so exactly one of them wins, in either order,
// and "a directory-managed group with no configuration" never exists.
func TestSSOUX1MapAndRemoveNeverLeaveAGroupWithoutConfiguration(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc := newService(t, pool)
	const rounds = 60
	mapWon, removeWon := 0, 0
	for i := 0; i < rounds; i++ {
		org := uuid.New()
		exec(t, pool, `INSERT INTO organizations (id,name,slug) VALUES ($1,'o',$2)`, org, "ux1-race-"+org.String()[:13])
		mustConfig(t, svc, ctx, org)
		// Half the rounds bind an existing empty manual group, half create a new one.
		in := idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering"}
		if i%2 == 1 {
			manual := uuid.New()
			exec(t, pool, `INSERT INTO user_groups (id,org_id,name,origin) VALUES ($1,$2,'eng','manual')`, manual, org)
			in = idpsyncspec.MapInput{IdpGroupID: "grp-eng", GroupID: &manual}
		}
		var mapErr, removeErr error
		start := make(chan struct{})
		done := make(chan struct{}, 2)
		// A third of the rounds start both at once (a real race); a third give mapping a head start and
		// a third give removal one, so both orders are exercised whatever the scheduler does.
		mapDelay, removeDelay := time.Duration(0), time.Duration(0)
		switch i % 3 {
		case 1:
			removeDelay = 3 * time.Millisecond
		case 2:
			mapDelay = 3 * time.Millisecond
		}
		go func() {
			<-start
			time.Sleep(mapDelay)
			_, mapErr = svc.MapGroup(ctx, org, "microsoft", in)
			done <- struct{}{}
		}()
		go func() {
			<-start
			time.Sleep(removeDelay)
			removeErr = svc.RemoveConfig(ctx, org, "microsoft")
			done <- struct{}{}
		}()
		close(start)
		<-done
		<-done

		var configs, mapped int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM idp_sync_configs WHERE org_id=$1 AND provider='microsoft'),
			(SELECT count(*) FROM user_groups WHERE org_id=$1 AND origin='idp_sync' AND idp_provider='microsoft')`, org).Scan(&configs, &mapped); err != nil {
			t.Fatal(err)
		}
		if mapped > 0 && configs == 0 {
			t.Fatalf("round %d: ⛔ a mapped group without a configuration (map: %v, remove: %v)", i, mapErr, removeErr)
		}
		// Exactly one wins, and the loser is told why.
		switch {
		case mapErr == nil && hasCode(removeErr, 409, "groups_mapped") && mapped == 1 && configs == 1:
			mapWon++
		case removeErr == nil && hasCode(mapErr, 400, "idp_sync_not_configured") && mapped == 0 && configs == 0:
			removeWon++
		default:
			t.Fatalf("round %d: map %v, remove %v, configurations %d, mapped groups %d", i, mapErr, removeErr, configs, mapped)
		}
	}
	t.Logf("%d rounds: mapping won %d, removal won %d", rounds, mapWon, removeWon)
	if mapWon == 0 || removeWon == 0 {
		t.Fatalf("only one order was exercised (mapping won %d, removal won %d)", mapWon, removeWon)
	}
}

// The plain order: after a removal nothing can be mapped, by creating a group or by binding one, and
// nothing is left behind by the refusal.
func TestSSOUX1MapAfterRemoveIsRefused(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	svc, _, org := ssoUX1Service(t, pool)
	manual := uuid.New()
	exec(t, pool, `INSERT INTO user_groups (id,org_id,name,origin) VALUES ($1,$2,'eng','manual')`, manual, org)
	if err := svc.RemoveConfig(ctx, org, "microsoft"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering"}); !hasCode(err, 400, "idp_sync_not_configured") {
		t.Fatalf("creating a mapped group after removal: %v", err)
	}
	if _, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", GroupID: &manual}); !hasCode(err, 400, "idp_sync_not_configured") {
		t.Fatalf("binding a group after removal: %v", err)
	}
	var mapped int
	var origin string
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_groups WHERE org_id=$1 AND origin='idp_sync'`, org).Scan(&mapped); err != nil || mapped != 0 {
		t.Fatalf("%d mapped groups after refused mappings (%v)", mapped, err)
	}
	if err := pool.QueryRow(ctx, `SELECT origin FROM user_groups WHERE id=$1`, manual).Scan(&origin); err != nil || origin != "manual" {
		t.Fatalf("the manual group became %q (%v)", origin, err)
	}
	// A configuration of another provider does not make this one mappable.
	if _, err := svc.UpsertConfig(ctx, org, "google", idpsyncspec.ConfigInput{ServiceAccountJSON: `{"type":"service_account"}`, DelegatedAdminEmail: "admin@example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Engineering"}); !hasCode(err, 400, "idp_sync_not_configured") {
		t.Fatalf("mapping to a removed provider while another is configured: %v", err)
	}
}

// Mapping a directory group decides who gets a group's access, so it is in the audit log: one
// idp_sync.group_mapped row per mapping, written with the mapping, for a new group and for a bound one.
// A refused mapping writes none.
func TestSSOUX1MapGroupIsAudited(t *testing.T) {
	pool := testPool(t)
	svc, _, org := ssoUX1Service(t, pool)
	actor := uuid.New()
	exec(t, pool, `INSERT INTO users (id,email,name) VALUES ($1,$2,'Admin')`, actor, actor.String()[:13]+"@t.io")
	ctx := authctx.WithPrincipal(context.Background(), &authctx.Principal{UserID: actor})
	type row struct {
		Actor      uuid.UUID
		TargetType string
		TargetID   string
		Details    map[string]any
	}
	mapped := func() []row {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT actor_user_id, target_type, target_id, metadata FROM audit_logs WHERE org_id=$1 AND action='idp_sync.group_mapped' ORDER BY id`, org)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var r row
			var raw []byte
			if err = rows.Scan(&r.Actor, &r.TargetType, &r.TargetID, &raw); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(raw, &r.Details); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	check := func(r row, group sqlc.UserGroup, idpGroup, name string, created bool) {
		t.Helper()
		if r.Actor != actor || r.TargetType != "user_group" || r.TargetID != group.ID.String() {
			t.Fatalf("audit row actor %s target %s/%s, want %s user_group/%s", r.Actor, r.TargetType, r.TargetID, actor, group.ID)
		}
		want := map[string]any{"provider": "microsoft", "idp_group_id": idpGroup, "group_id": group.ID.String(), "group_name": name, "created": created}
		if len(r.Details) != len(want) {
			t.Fatalf("details %v, want %v", r.Details, want)
		}
		for key, value := range want {
			if r.Details[key] != value {
				t.Fatalf("details[%s] is %v, want %v (%v)", key, r.Details[key], value, r.Details)
			}
		}
	}

	// A new Tunnex group.
	created, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: " Engineering "})
	if err != nil {
		t.Fatal(err)
	}
	rows := mapped()
	if len(rows) != 1 {
		t.Fatalf("%d audit rows after creating a mapped group, want 1", len(rows))
	}
	check(rows[0], created, "grp-eng", "Engineering", true)

	// An existing empty manual group.
	manual := uuid.New()
	exec(t, pool, `INSERT INTO user_groups (id,org_id,name,origin) VALUES ($1,$2,'Finance','manual')`, manual, org)
	bound, err := svc.MapGroup(ctx, org, "microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-fin", GroupID: &manual})
	if err != nil {
		t.Fatal(err)
	}
	if rows = mapped(); len(rows) != 2 {
		t.Fatalf("%d audit rows after binding a group, want 2", len(rows))
	}
	check(rows[1], bound, "grp-fin", "Finance", false)

	// Refused mappings write nothing: the same directory group again, a group that is already synced,
	// a group with members, an unknown group, and a provider with no credential.
	populated, member := uuid.New(), uuid.New()
	exec(t, pool, `INSERT INTO user_groups (id,org_id,name,origin) VALUES ($1,$2,'Sales','manual')`, populated, org)
	exec(t, pool, `INSERT INTO users (id,email,name) VALUES ($1,$2,'u')`, member, member.String()[:13]+"@t.io")
	exec(t, pool, `INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$2,'member')`, org, member)
	exec(t, pool, `INSERT INTO group_members (org_id,group_id,user_id,origin) VALUES ($1,$2,$3,'manual')`, org, populated, member)
	unknown := uuid.New()
	for name, tc := range map[string]struct {
		provider string
		in       idpsyncspec.MapInput
	}{
		"duplicate directory group": {"microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-eng", Name: "Again"}},
		"already synced":            {"microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-x", GroupID: &manual}},
		"not empty":                 {"microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-y", GroupID: &populated}},
		"unknown group":             {"microsoft", idpsyncspec.MapInput{IdpGroupID: "grp-z", GroupID: &unknown}},
		"not configured":            {"google", idpsyncspec.MapInput{IdpGroupID: "grp-g", Name: "G"}},
		"no directory group ID":     {"microsoft", idpsyncspec.MapInput{IdpGroupID: " ", Name: "Blank"}},
	} {
		if _, err = svc.MapGroup(ctx, org, tc.provider, tc.in); err == nil {
			t.Fatalf("%s: the mapping was accepted", name)
		}
	}
	var all int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1 AND action='idp_sync.group_mapped'`, org).Scan(&all); err != nil || all != 2 {
		t.Fatalf("%d audit rows after refused mappings, want still 2 (%v)", all, err)
	}
}
