package idpsync

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// SSO-UX-1 D9 in the reconciler: the credential is checked first on every sync, also when no group is
// mapped, and a failed check is a failed sync that changes no membership.

func ssoUX1Reconcile(p DirectoryProvider, s *fakeStore, d *fakeDeprov) error {
	r := NewReconciler(p, s, d, func() time.Time { return time.Unix(1700000000, 0) })
	return r.ReconcileConfig(context.Background(), org, "microsoft")
}

// The finding of 2026-12-12: with no group mapped a sync never contacted the directory, so a wrong
// credential read as healthy. Now the check runs, and each reason is recorded as its sentence.
func TestSSOUX1CheckRunsWithNoMappedGroupAndRecordsItsSentence(t *testing.T) {
	for _, reason := range []string{
		ReasonEntraRefused,
		ReasonEntraNoPermission,
		ReasonGoogleServiceAccountUnreadable,
		ReasonGoogleDelegationRefused,
		ReasonOktaRefused,
		ReasonDirectoryUnreachable,
	} {
		s := baseStore()
		s.groups = nil // nothing is mapped yet
		p := &fakeProvider{checkErr: &DirectoryError{Reason: reason, Detail: "status 401: tenant contoso.example trace 4f1c"}}
		err := ssoUX1Reconcile(p, s, &fakeDeprov{})
		if p.checks != 1 {
			t.Fatalf("%q: the check ran %d times with no mapped group, want 1", reason, p.checks)
		}
		var de *DirectoryError
		if !errors.As(err, &de) || de.Reason != reason {
			t.Fatalf("%q: the reconcile returned %v", reason, err)
		}
		// Recorded as a failed sync, clock frozen, with the sentence and nothing of the directory's answer.
		if len(s.records) != 1 {
			t.Fatalf("%q: %d results recorded, want 1", reason, len(s.records))
		}
		if got := s.records[0]; got.ok || got.advance || got.errMsg != reason {
			t.Fatalf("%q: recorded %+v, want ok=false advance=false and the sentence", reason, got)
		}
	}
}

func TestSSOUX1PassingCheckWithNoMappedGroupIsAGoodSync(t *testing.T) {
	s := baseStore()
	s.groups = nil
	p := &fakeProvider{}
	if err := ssoUX1Reconcile(p, s, &fakeDeprov{}); err != nil {
		t.Fatal(err)
	}
	if p.checks != 1 || p.lists != 0 {
		t.Fatalf("checks %d group reads %d, want 1 and 0", p.checks, p.lists)
	}
	if len(s.records) != 1 || !s.records[0].ok || !s.records[0].advance || s.records[0].errMsg != "" {
		t.Fatalf("recorded %+v, want one good sync", s.records)
	}
}

// ⛔ A failed check is the transient case, never "group gone". Membership is kept, nobody is removed or
// deprovisioned, no group is even read, and the clock does not advance.
func TestSSOUX1FailedCheckIsFailStatic(t *testing.T) {
	for name, checkErr := range map[string]error{
		"refused credential": &DirectoryError{Reason: ReasonEntraRefused, Detail: "status 401"},
		"missing permission": &DirectoryError{Reason: ReasonEntraNoPermission, Detail: "status 403"},
		"unreachable":        &DirectoryError{Reason: ReasonDirectoryUnreachable, Detail: "dial tcp: timeout"},
		// A check that fails with something else still fails static, under the general sentence, and its
		// own text is not recorded.
		"untyped failure": errors.New("x509: certificate signed by unknown authority for graph.contoso.example"),
		// A provider must never answer a credential check with "group gone"; if one did, it is still a
		// failed check and nothing is emptied.
		"a check answering group gone": ErrGroupGone,
	} {
		s := baseStore()
		s.current[grp] = []uuid.UUID{uAli, uBob}
		s.ext = map[uuid.UUID]string{uAli: "x1", uBob: "x2"}
		// The directory would list nobody and resolve everybody as gone, if it were asked.
		p := &fakeProvider{checkErr: checkErr, members: []DirectoryMember{}, resolve: map[string]UserStatus{"x1": StatusGone, "x2": StatusGone}}
		d := &fakeDeprov{}
		err := ssoUX1Reconcile(p, s, d)
		if err == nil {
			t.Fatalf("%s: a failed check returned no error", name)
		}
		if p.lists != 0 {
			t.Errorf("%s: %d groups were read after a failed check", name, p.lists)
		}
		if len(s.added) != 0 || len(s.removed) != 0 || len(d.attempted) != 0 || s.pushes != 0 {
			t.Errorf("%s: membership changed: added %v removed %v deprovisioned %v pushes %d", name, s.added, s.removed, d.attempted, s.pushes)
		}
		if len(s.records) != 1 || s.records[0].ok || s.records[0].advance {
			t.Fatalf("%s: recorded %+v, want one failed sync with the clock frozen", name, s.records)
		}
		var de *DirectoryError
		if errors.As(checkErr, &de) {
			if s.records[0].errMsg != de.Reason {
				t.Errorf("%s: recorded %q, want %q", name, s.records[0].errMsg, de.Reason)
			}
		} else if s.records[0].errMsg != ReasonDirectoryUnreachable {
			t.Errorf("%s: recorded %q, want the general sentence", name, s.records[0].errMsg)
		}
		var returned *DirectoryError
		if !errors.As(err, &returned) {
			t.Errorf("%s: the reconcile returned %v, want a DirectoryError the service can log", name, err)
		}
	}
}

// The check comes before the groups, and a passing check changes nothing about a sync.
func TestSSOUX1PassingCheckThenTheSyncAsBefore(t *testing.T) {
	s := baseStore()
	s.current[grp] = []uuid.UUID{uBob}
	s.ext = map[uuid.UUID]string{uBob: "x2"}
	p := &fakeProvider{members: []DirectoryMember{{ExternalID: "x1", Email: "alice@acme.com", Status: StatusActive}}}
	if err := ssoUX1Reconcile(p, s, &fakeDeprov{}); err != nil {
		t.Fatal(err)
	}
	if p.checks != 1 || p.lists != 1 || len(s.added) != 1 || len(s.removed) != 1 {
		t.Fatalf("checks %d reads %d added %v removed %v", p.checks, p.lists, s.added, s.removed)
	}
	if len(s.records) != 1 || !s.records[0].ok || !s.records[0].advance {
		t.Fatalf("recorded %+v", s.records)
	}
}

// The six sentences are the decision paper's, letter for letter: the console shows them as they are.
func TestSSOUX1ReasonSentences(t *testing.T) {
	for got, want := range map[string]string{
		ReasonEntraRefused:                   "Microsoft Entra refused the client ID or secret.",
		ReasonEntraNoPermission:              "The application has no permission to read groups. Grant GroupMember.Read.All and User.Read.All (Application) and admin consent.",
		ReasonGoogleServiceAccountUnreadable: "The service-account JSON could not be read.",
		ReasonGoogleDelegationRefused:        "Google refused the delegation. Authorise the service account's client ID for the two read-only scopes, and check the delegated administrator's address.",
		ReasonGoogleNotAdministrator:         "The delegated user may not read groups. Use a Workspace administrator.",
		ReasonGoogleAdminSDKDisabled:         "The Admin SDK API is not enabled in the service account's Google Cloud project.",
		ReasonOktaRefused:                    "Okta refused the client ID or key. Check the client ID, and that this key is registered on the application under Public key / Private key.",
		ReasonOktaScopesNotGranted:           "The Okta application has not been granted okta.users.read and okta.groups.read. Grant both under Okta API Scopes.",
		ReasonOktaNoAdminRole:                "The Okta application has no administrator role that can read users and groups. Assign it a read-only administrator role.",
		ReasonOktaDPoPRequired:               "The Okta application requires DPoP, which directory sync does not use. Turn off Require Demonstrating Proof of Possession on the application.",
		ReasonDirectoryUnreachable:           "The directory could not be reached. It is tried again at the next sync.",
	} {
		if got != want {
			t.Errorf("sentence %q, want %q", got, want)
		}
	}
}

// Review fix: the sentences a failed credential check can record are one exported set. The health's
// credential_check_failed is derived from it, so what is recorded must always be a member.
func TestSSOUX1CredentialCheckReasonsAreOneSet(t *testing.T) {
	want := []string{
		ReasonEntraRefused, ReasonEntraNoPermission,
		ReasonGoogleServiceAccountUnreadable, ReasonGoogleDelegationRefused, ReasonGoogleNotAdministrator, ReasonGoogleAdminSDKDisabled,
		ReasonOktaRefused, ReasonOktaScopesNotGranted, ReasonOktaNoAdminRole, ReasonOktaDPoPRequired,
		ReasonDirectoryUnreachable,
	}
	if len(CredentialCheckReasons) != len(want) {
		t.Fatalf("CredentialCheckReasons has %d sentences, want %d", len(CredentialCheckReasons), len(want))
	}
	for _, reason := range want {
		if !IsCredentialCheckReason(reason) {
			t.Errorf("%q is not a credential-check reason", reason)
		}
	}
	// The listing's timeout sentence is never recorded on a sync, and neither is anything else.
	for _, other := range []string{ReasonDirectoryListTimeout, "", "mapped idp group(s) no longer exist upstream: g-1", "list members of idp group g-1: status 503", "credential decrypt failed"} {
		if IsCredentialCheckReason(other) {
			t.Errorf("%q counts as a credential-check reason", other)
		}
	}
	// A check that fails with a sentence outside the set is recorded under the general one.
	for _, stray := range []string{ReasonDirectoryListTimeout, "some new sentence", ""} {
		s := baseStore()
		p := &fakeProvider{checkErr: &DirectoryError{Reason: stray, Detail: "x"}}
		_ = ssoUX1Reconcile(p, s, &fakeDeprov{})
		if len(s.records) != 1 || s.records[0].errMsg != ReasonDirectoryUnreachable || s.records[0].ok || s.records[0].advance {
			t.Fatalf("stray reason %q recorded as %+v", stray, s.records)
		}
	}
}

// Review fix: the check itself is bounded. A directory that never answers is "could not be reached",
// membership is kept, and the sync does not wait for the caller's own deadline.
func TestSSOUX1HungCredentialCheckIsCutOff(t *testing.T) {
	s := baseStore()
	s.current[grp] = []uuid.UUID{uAli}
	s.ext = map[uuid.UUID]string{uAli: "x1"}
	p := &fakeProvider{checkHangs: true}
	r := NewReconciler(p, s, &fakeDeprov{}, func() time.Time { return time.Unix(1700000000, 0) })
	r.checkTimeout = 50 * time.Millisecond
	started := time.Now()
	err := r.ReconcileConfig(context.Background(), org, "microsoft")
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("a hung check held the sync for %v", took)
	}
	var de *DirectoryError
	if !errors.As(err, &de) || de.Reason != ReasonDirectoryUnreachable {
		t.Fatalf("want the general sentence, got %v", err)
	}
	if p.lists != 0 || len(s.removed) != 0 || len(s.records) != 1 || s.records[0].ok || s.records[0].advance || s.records[0].errMsg != ReasonDirectoryUnreachable {
		t.Fatalf("after a hung check: reads %d removed %v records %+v", p.lists, s.removed, s.records)
	}
}

// Review fix, pinned: the groups read of the CHECK answering 404 or 410 says nothing about any mapped
// group. With the real Entra client against a local server, nobody is removed and the clock is frozen.
func TestSSOUX1NotFoundAtTheCheckIsNeverGroupGone(t *testing.T) {
	for _, status := range []int{404, 410} {
		g := newSSOUX1Graph(t)
		g.groupStatus = status
		s := baseStore()
		s.current[grp] = []uuid.UUID{uAli, uBob}
		s.ext = map[uuid.UUID]string{uAli: "x1", uBob: "x2"}
		d := &fakeDeprov{}
		err := ssoUX1Reconcile(g.provider(), s, d)
		if err == nil || errors.Is(err, ErrGroupGone) {
			t.Fatalf("%d at the check: returned %v", status, err)
		}
		var de *DirectoryError
		if !errors.As(err, &de) || de.Reason != ReasonDirectoryUnreachable {
			t.Fatalf("%d at the check: want the general sentence, got %v", status, err)
		}
		if len(s.removed) != 0 || len(d.attempted) != 0 || s.pushes != 0 {
			t.Fatalf("%d at the check: removed %v deprovisioned %v", status, s.removed, d.attempted)
		}
		if len(s.records) != 1 || s.records[0].ok || s.records[0].advance || s.records[0].errMsg != ReasonDirectoryUnreachable {
			t.Fatalf("%d at the check: recorded %+v", status, s.records)
		}
		// Only the check's own request was made: no group's members were asked for.
		if len(g.groupURLs) != 1 {
			t.Fatalf("%d at the check: %d Graph reads", status, len(g.groupURLs))
		}
	}
}
