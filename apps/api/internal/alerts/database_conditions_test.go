package alerts

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeDatabaseStore struct {
	target  uuid.UUID
	firing  []uuid.UUID
	claims  int
	claimed bool
}

func (f *fakeDatabaseStore) BackupAlertOrganization(context.Context) (uuid.UUID, bool, error) {
	return f.target, f.target != uuid.Nil, nil
}

func (f *fakeDatabaseStore) OrganizationsWithFiringAlerts(context.Context, []EventKey) ([]uuid.UUID, error) {
	return f.firing, nil
}

func (f *fakeDatabaseStore) ClaimDatabaseOutage(context.Context, time.Time, time.Time) (bool, error) {
	f.claims++
	return f.claimed, nil
}

func TestDatabaseKeysAreInTheCatalogue(t *testing.T) {
	for _, key := range []EventKey{EventDatabaseTransactionPooling, EventDatabaseUnreachable} {
		if !knownKey(key) {
			t.Fatalf("%s is not a known key", key)
		}
	}
}

// BYODB-UX-1 D4: the pause opens once, in the organization that receives backup alerts, and resolves by
// itself, wherever it is open, when a persistent session is confirmed again.
func TestTransactionPoolingAlertOpensOnceAndResolves(t *testing.T) {
	org := uuid.New()
	store := &fakeDatabaseStore{target: org}
	publisher := &orgRecorder{active: map[uuid.UUID][]Event{}}
	d := NewDatabaseAlerts(store, publisher)
	if err := d.TransactionPooling(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(publisher.published) != 1 {
		t.Fatalf("published %+v", publisher.published)
	}
	e := publisher.published[0]
	if e.Key != EventDatabaseTransactionPooling || e.State != EventStateFiring || e.OrgID != org || e.Severity != SeverityCritical ||
		e.Resource == nil || e.Resource.Type != "control_plane" || e.Resource.ID != "database" ||
		!strings.HasPrefix(e.Subject, "Scheduled work is paused: the database connection uses transaction pooling.") ||
		e.Fields["what_to_do"] == "" {
		t.Fatalf("%+v", e)
	}
	// Already open: nothing more, however often leadership is refused.
	store.firing = []uuid.UUID{org}
	publisher.active[org] = []Event{e}
	if err := d.TransactionPooling(context.Background(), true); err != nil || len(publisher.published) != 1 {
		t.Fatalf("opened twice: %v %+v", err, publisher.published)
	}
	if err := d.TransactionPooling(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(publisher.published) != 2 {
		t.Fatalf("published %+v", publisher.published)
	}
	r := publisher.published[1]
	if r.State != EventStateResolved || r.Key != EventDatabaseTransactionPooling || r.DedupKey != e.DedupKey || !strings.HasPrefix(r.Subject, "Resolved:") ||
		!strings.Contains(r.Subject, "Scheduled work runs again") {
		t.Fatalf("%+v", r)
	}
	// Nothing open, nothing to resolve.
	store.firing = nil
	publisher.active = map[uuid.UUID][]Event{}
	if err := d.TransactionPooling(context.Background(), false); err != nil || len(publisher.published) != 2 {
		t.Fatalf("resolved nothing: %v %+v", err, publisher.published)
	}
	// No receiving organization: nothing, and no error.
	none := NewDatabaseAlerts(&fakeDatabaseStore{}, &orgRecorder{active: map[uuid.UUID][]Event{}})
	if err := none.TransactionPooling(context.Background(), true); err != nil {
		t.Fatal(err)
	}
}

// BYODB-UX-1 D6: an outage is recorded on recovery, once across replicas, open and resolved, with how
// long it lasted.
func TestDatabaseOutageRecordedOnRecovery(t *testing.T) {
	org := uuid.New()
	store := &fakeDatabaseStore{target: org, claimed: true}
	publisher := &orgRecorder{active: map[uuid.UUID][]Event{}}
	d := NewDatabaseAlerts(store, publisher)
	from := time.Date(2026, 12, 15, 10, 1, 0, 0, time.UTC)
	to := from.Add(4*time.Minute + 12*time.Second)
	if err := d.Outage(context.Background(), from, to); err != nil {
		t.Fatal(err)
	}
	if len(publisher.published) != 2 {
		t.Fatalf("published %+v", publisher.published)
	}
	open, closed := publisher.published[0], publisher.published[1]
	if open.State != EventStateFiring || closed.State != EventStateResolved || open.DedupKey != closed.DedupKey ||
		open.Key != EventDatabaseUnreachable || open.OrgID != org || open.Resource == nil || open.Resource.ID != "database" {
		t.Fatalf("%+v %+v", open, closed)
	}
	for _, e := range []Event{open, closed} {
		if !strings.Contains(e.Subject, "4m 12s") || !strings.Contains(e.Subject, "10:01") || e.Fields["unreachable_seconds"] != "252" {
			t.Fatalf("duration missing: %+v", e)
		}
	}
	// Another replica already recorded it: nothing.
	store.claimed = false
	if err := d.Outage(context.Background(), from, to); err != nil || len(publisher.published) != 2 {
		t.Fatalf("recorded twice: %v %+v", err, publisher.published)
	}
	if store.claims != 2 {
		t.Fatalf("claims = %d", store.claims)
	}
}

func TestOutageDurationWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		45 * time.Second:                             "45s",
		4*time.Minute + 12*time.Second:               "4m 12s",
		2*time.Hour + 5*time.Minute + 9*time.Second:  "2h 5m",
		26*time.Hour + 5*time.Minute + 9*time.Second: "26h 5m",
	} {
		if got := durationWords(d); got != want {
			t.Fatalf("%s: %q, want %q", d, got, want)
		}
	}
}
