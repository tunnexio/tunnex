package alerts

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
)

var backupNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

type fakeBackupStore struct {
	targets   []uuid.UUID
	firing    []uuid.UUID
	settings  map[string]string
	settingEr error
	recorded  []sqlc.RecordBackupRestoreParams
	upserts   int
	orgErr    error
}

func (f *fakeBackupStore) BackupAlertOrganization(context.Context) (uuid.UUID, bool, error) {
	if f.orgErr != nil || len(f.targets) == 0 {
		return uuid.Nil, false, f.orgErr
	}
	return f.targets[0], true, nil
}

func (f *fakeBackupStore) OrganizationsWithFiringAlerts(context.Context, []EventKey) ([]uuid.UUID, error) {
	return f.firing, nil
}

func (f *fakeBackupStore) GetSystemSetting(_ context.Context, key string) (string, error) {
	if f.settingEr != nil {
		return "", f.settingEr
	}
	if v, ok := f.settings[key]; ok {
		return v, nil
	}
	return "", pgx.ErrNoRows
}

func (f *fakeBackupStore) UpsertSystemSetting(_ context.Context, arg sqlc.UpsertSystemSettingParams) error {
	if f.settings == nil {
		f.settings = map[string]string{}
	}
	f.settings[arg.Key] = arg.Value
	f.upserts++
	return nil
}

func (f *fakeBackupStore) RecordBackupRestore(_ context.Context, arg sqlc.RecordBackupRestoreParams) (int64, error) {
	f.recorded = append(f.recorded, arg)
	return 1, nil
}

// An index that has been written: the alerts look only at an index with updated_at.
func writtenIndex(mod func(*hostupgrade.Backups)) func() (hostupgrade.Backups, error) {
	return func() (hostupgrade.Backups, error) {
		b := hostupgrade.Backups{State: hostupgrade.BackupStateIdle, Timer: "on", UpdatedAt: backupNow.Add(-time.Hour), LastSuccessAt: backupNow.Add(-2 * time.Hour)}
		if mod != nil {
			mod(&b)
		}
		return b, nil
	}
}

func backupSource(store *fakeBackupStore, read func() (hostupgrade.Backups, error)) *BackupHealthSource {
	s := NewBackupHealthSource(read, store)
	s.now = func() time.Time { return backupNow }
	return s
}

// A store whose baseline is old, as on a server that has been watched for weeks.
func watchedStore(targets ...uuid.UUID) *fakeBackupStore {
	return &fakeBackupStore{targets: targets, settings: map[string]string{backupAlertBaselineKey: "daily|2026-10-01T00:00:00Z"}}
}

func keysOf(events []Event) []EventKey {
	out := make([]EventKey, 0, len(events))
	for _, e := range events {
		out = append(out, e.Key)
	}
	return out
}

func onlyEvent(t *testing.T, snaps []ProductHealthSnapshot, key EventKey) Event {
	t.Helper()
	if len(snaps) != 1 || len(snaps[0].Events) != 1 || snaps[0].Events[0].Key != key {
		var got [][]EventKey
		for _, s := range snaps {
			got = append(got, keysOf(s.Events))
		}
		t.Fatalf("want one %s, got %v", key, got)
	}
	return snaps[0].Events[0]
}

func TestBackupKeysAreInTheCatalogue(t *testing.T) {
	for _, key := range append(BackupConditionKeys(), EventBackupRestored) {
		if !knownKey(key) {
			t.Fatalf("%s is not a known key", key)
		}
	}
	if !knownResourceType("control_plane") {
		t.Fatal("control_plane is not a known resource type")
	}
	for _, key := range BackupConditionKeys() {
		if key == EventBackupRestored {
			t.Fatal("the one-off restore signal must not be reconciled by the condition scanner")
		}
	}
}

// BKP-UX-3 D10: no evidence, no alert. No bridge, an index never written, and
// an index that cannot be read produce nothing to fire and nothing to resolve.
func TestBackupSourceNeedsEvidence(t *testing.T) {
	org := uuid.New()
	store := watchedStore(org)
	store.firing = []uuid.UUID{org}
	snaps, err := backupSource(store, func() (hostupgrade.Backups, error) { return hostupgrade.Backups{}, hostupgrade.ErrUnavailable }).Snapshots(context.Background())
	if err != nil || len(snaps) != 0 {
		t.Fatalf("no bridge: %v, %v", snaps, err)
	}
	snaps, err = backupSource(store, func() (hostupgrade.Backups, error) {
		return hostupgrade.Backups{State: hostupgrade.BackupStateIdle}, nil
	}).Snapshots(context.Background())
	if err != nil || len(snaps) != 0 {
		t.Fatalf("index never written: %v, %v", snaps, err)
	}
	snaps, err = backupSource(store, func() (hostupgrade.Backups, error) { return hostupgrade.Backups{}, hostupgrade.ErrInvalid }).Snapshots(context.Background())
	if err == nil || len(snaps) != 0 {
		t.Fatalf("unreadable index: %v, %v", snaps, err)
	}
	if store.upserts != 0 {
		t.Fatal("a source without evidence wrote a baseline")
	}
	// The scanner then resolves nothing: the firing alert stays.
	publisher := &orgRecorder{active: map[uuid.UUID][]Event{org: {{OrgID: org, Key: EventBackupFailed, DedupKey: backupFailedDedup}}}}
	scanner := NewScopedProductConditionScanner(backupSource(store, func() (hostupgrade.Backups, error) { return hostupgrade.Backups{}, hostupgrade.ErrInvalid }), publisher, BackupConditionKeys())
	if err := scanner.RunOnce(context.Background()); err == nil || len(publisher.published) != 0 {
		t.Fatalf("unreadable index: err=%v published=%v", err, publisher.published)
	}
}

func TestBackupFailedAlert(t *testing.T) {
	org := uuid.New()
	for reason, todo := range map[string]string{
		"backup_failed":              "journalctl -u tunnex-backup -u tunnex-upgrade-runner -n 200",
		"database_unreachable":       "journalctl -u tunnex-backup",
		"backup_verification_failed": "journalctl",
		"backup_empty":               "journalctl",
		"disk_space_low":             "Free disk space",
	} {
		snaps, err := backupSource(watchedStore(org), writtenIndex(func(b *hostupgrade.Backups) {
			b.State, b.ReasonCode = hostupgrade.BackupStateFailed, reason
		})).Snapshots(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		e := onlyEvent(t, snaps, EventBackupFailed)
		if e.OrgID != org || e.Severity != SeverityWarning || e.DedupKey != backupFailedDedup || e.Resource == nil || e.Resource.Type != "control_plane" {
			t.Fatalf("%s: %+v", reason, e)
		}
		if !strings.HasPrefix(e.Subject, "The last backup failed: ") || !strings.Contains(e.Subject, todo) || !strings.Contains(e.Fields["what_to_do"], todo) {
			t.Fatalf("%s: subject %q", reason, e.Subject)
		}
		if e.Fields["reason_code"] != reason {
			t.Fatalf("%s: fields %+v", reason, e.Fields)
		}
	}
	// A backup refused because an upgrade was running is not a failure.
	snaps, err := backupSource(watchedStore(org), writtenIndex(func(b *hostupgrade.Backups) {
		b.State, b.ReasonCode = hostupgrade.BackupStateFailed, "upgrade_running"
	})).Snapshots(context.Background())
	if err != nil || len(snaps) != 1 || len(snaps[0].Events) != 0 {
		t.Fatalf("upgrade_running: %+v %v", snaps, err)
	}
}

func TestBackupOverdueAlert(t *testing.T) {
	org := uuid.New()
	for _, tc := range []struct {
		schedule string
		age      time.Duration
		fires    bool
	}{
		{"daily", 35 * time.Hour, false}, {"daily", 37 * time.Hour, true},
		{"weekly", 8 * 24 * time.Hour, false}, {"weekly", 9*24*time.Hour + time.Minute, true},
		{"monthly", 32 * 24 * time.Hour, false}, {"monthly", 33*24*time.Hour + time.Minute, true},
		{"off", 400 * 24 * time.Hour, false},
	} {
		store := watchedStore(org)
		store.settings["backup_schedule"] = tc.schedule + ":7"
		store.settings[backupAlertBaselineKey] = tc.schedule + "|2026-01-01T00:00:00Z"
		snaps, err := backupSource(store, writtenIndex(func(b *hostupgrade.Backups) { b.LastSuccessAt = backupNow.Add(-tc.age) })).Snapshots(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got := keysOf(snaps[0].Events)
		if tc.fires != (len(got) == 1 && got[0] == EventBackupOverdue) || (!tc.fires && len(got) != 0) {
			t.Fatalf("%s after %s: %v", tc.schedule, tc.age, got)
		}
		if tc.fires {
			e := snaps[0].Events[0]
			if e.Severity != SeverityCritical || !strings.Contains(e.Subject, "scheduled "+tc.schedule) || !strings.Contains(e.Subject, "Settings, Backups") {
				t.Fatalf("%s: %+v", tc.schedule, e)
			}
		}
	}
	// Never succeeded: overdue only once the evaluator has watched for longer than the grace.
	store := watchedStore(org)
	snaps, _ := backupSource(store, writtenIndex(func(b *hostupgrade.Backups) { b.LastSuccessAt = time.Time{} })).Snapshots(context.Background())
	onlyEvent(t, snaps, EventBackupOverdue)
}

// The clock starts no earlier than when this schedule was first seen: a new
// install, an upgraded one and a schedule turned on today are not overdue.
func TestBackupOverdueBaseline(t *testing.T) {
	org := uuid.New()
	store := &fakeBackupStore{targets: []uuid.UUID{org}, settings: map[string]string{"backup_schedule": "off:7"}}
	stale := writtenIndex(func(b *hostupgrade.Backups) { b.LastSuccessAt = backupNow.Add(-90 * 24 * time.Hour) })
	if snaps, err := backupSource(store, stale).Snapshots(context.Background()); err != nil || len(snaps[0].Events) != 0 {
		t.Fatalf("schedule off: %+v %v", snaps, err)
	}
	if store.settings[backupAlertBaselineKey] != "off|2026-12-13T12:00:00Z" {
		t.Fatalf("baseline = %q", store.settings[backupAlertBaselineKey])
	}
	// Turned on now: the baseline moves, and nothing is overdue for 36 hours.
	store.settings["backup_schedule"] = "daily:7"
	src := backupSource(store, stale)
	if snaps, err := src.Snapshots(context.Background()); err != nil || len(snaps[0].Events) != 0 {
		t.Fatalf("schedule just turned on: %+v %v", snaps, err)
	}
	if store.settings[backupAlertBaselineKey] != "daily|2026-12-13T12:00:00Z" {
		t.Fatalf("baseline = %q", store.settings[backupAlertBaselineKey])
	}
	writes := store.upserts
	src.now = func() time.Time { return backupNow.Add(35 * time.Hour) }
	if snaps, _ := src.Snapshots(context.Background()); len(snaps[0].Events) != 0 {
		t.Fatal("overdue before the grace ended")
	}
	if store.upserts != writes {
		t.Fatal("an unchanged schedule rewrote the baseline")
	}
	src.now = func() time.Time { return backupNow.Add(37 * time.Hour) }
	snaps, _ := src.Snapshots(context.Background())
	onlyEvent(t, snaps, EventBackupOverdue)
	// A stored baseline that is not understood is replaced, not trusted.
	store.settings[backupAlertBaselineKey] = "daily|yesterday"
	src.now = func() time.Time { return backupNow.Add(40 * time.Hour) }
	if snaps, _ := src.Snapshots(context.Background()); len(snaps[0].Events) != 0 {
		t.Fatal("a garbage baseline made the server overdue")
	}
}

func TestBackupScheduleNotRunningAlert(t *testing.T) {
	org := uuid.New()
	for timer, todo := range map[string]string{"off": "sudo systemctl enable --now tunnex-backup.timer", "unavailable": "sudo ./upgrade.sh --install-backup-units"} {
		snaps, err := backupSource(watchedStore(org), writtenIndex(func(b *hostupgrade.Backups) { b.Timer = timer })).Snapshots(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		e := onlyEvent(t, snaps, EventBackupScheduleNotRunning)
		if e.Severity != SeverityWarning || !strings.Contains(e.Subject, todo) || e.Fields["timer"] != timer {
			t.Fatalf("%s: %+v", timer, e)
		}
	}
	// Schedule off: a disabled timer is the operator's choice. An index that does not say: nothing.
	store := watchedStore(org)
	store.settings["backup_schedule"] = "off:7"
	for _, s := range []*fakeBackupStore{store, watchedStore(org)} {
		timer := "off"
		if s != store {
			timer = ""
		}
		snaps, _ := backupSource(s, writtenIndex(func(b *hostupgrade.Backups) { b.Timer = timer })).Snapshots(context.Background())
		if len(snaps[0].Events) != 0 {
			t.Fatalf("timer %q: %v", timer, keysOf(snaps[0].Events))
		}
	}
}

func TestRestoreTestFailedAlert(t *testing.T) {
	org := uuid.New()
	failed := writtenIndex(func(b *hostupgrade.Backups) {
		b.RestoreTest = hostupgrade.RestoreTestRecord{At: backupNow.Add(-time.Hour), Result: "failed", Reason: "schema_mismatch", Dump: "tunnex-20261213T030000Z-scheduled.dump"}
	})
	snaps, err := backupSource(watchedStore(org), failed).Snapshots(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e := onlyEvent(t, snaps, EventBackupRestoreTestFailed)
	if e.Severity != SeverityCritical || !strings.Contains(e.Subject, "tunnex-20261213T030000Z-scheduled.dump") ||
		!strings.Contains(e.Subject, "./upgrade.sh --restore-test") || e.Fields["reason_code"] != "schema_mismatch" {
		t.Fatalf("%+v", e)
	}
	// A skip after the failure keeps it; a pass clears it; the setting off clears it.
	skipped := writtenIndex(func(b *hostupgrade.Backups) {
		b.RestoreTest = hostupgrade.RestoreTestRecord{At: backupNow.Add(-time.Hour), Result: "failed", Reason: "restore_failed", SkippedAt: backupNow, SkipReason: "upgrade_running"}
	})
	snaps, _ = backupSource(watchedStore(org), skipped).Snapshots(context.Background())
	onlyEvent(t, snaps, EventBackupRestoreTestFailed)
	passed := writtenIndex(func(b *hostupgrade.Backups) {
		b.RestoreTest = hostupgrade.RestoreTestRecord{At: backupNow, Result: "passed"}
	})
	if snaps, _ := backupSource(watchedStore(org), passed).Snapshots(context.Background()); len(snaps[0].Events) != 0 {
		t.Fatal("a passed test alerted")
	}
	off := watchedStore(org)
	off.settings["backup_restore_test"] = "off"
	if snaps, _ := backupSource(off, failed).Snapshots(context.Background()); len(snaps[0].Events) != 0 {
		t.Fatal("a failed test alerted with the restore test turned off")
	}
}

// BKP-UX-3 D9 (review R2): the alerts go to one organization; one that had
// them before is closed with a neutral sentence, never a claimed recovery.
func TestBackupAlertsGoToOneOrganization(t *testing.T) {
	home, former := uuid.New(), uuid.New()
	store := watchedStore(home)
	store.firing = []uuid.UUID{home, former}
	failing := writtenIndex(func(b *hostupgrade.Backups) { b.State, b.ReasonCode = hostupgrade.BackupStateFailed, "backup_failed" })
	publisher := &orgRecorder{active: map[uuid.UUID][]Event{
		former: {{OrgID: former, Key: EventBackupFailed, Severity: SeverityWarning, DedupKey: backupFailedDedup, Subject: "The last backup failed: x", Resource: backupResource()}},
	}}
	scanner := NewScopedProductConditionScanner(backupSource(store, failing), publisher, BackupConditionKeys())
	if err := scanner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var homeFiring, formerResolved bool
	for _, e := range publisher.published {
		switch {
		case e.OrgID == home && e.State == EventStateFiring && e.Key == EventBackupFailed:
			homeFiring = true
		case e.OrgID == former && e.State == EventStateResolved:
			formerResolved = e.Subject == "Resolved: No longer reported here: backup alerts now go to another organization."
		case e.OrgID == former:
			t.Fatalf("the former organization got %+v", e)
		}
	}
	if !homeFiring || !formerResolved {
		t.Fatalf("published %+v", publisher.published)
	}
	// No receiving organization: nothing is recorded.
	if snaps, err := backupSource(watchedStore(), failing).Snapshots(context.Background()); err != nil || len(snaps) != 0 {
		t.Fatalf("no organization: %+v %v", snaps, err)
	}
	// The organization cannot be read: an error, nothing inferred.
	broken := watchedStore(home)
	broken.orgErr = errors.New("db down")
	if snaps, err := backupSource(broken, failing).Snapshots(context.Background()); err == nil || len(snaps) != 0 {
		t.Fatalf("unreadable organization: %+v %v", snaps, err)
	}
}

// Review R3: a recovery is claimed only when the index proves it; a condition
// that merely stopped applying says so; a backup running after a failure keeps it.
func TestBackupResolutionSubject(t *testing.T) {
	org := uuid.New()
	firing := func(key EventKey, dedup string) Event {
		return backupEvent(org, key, SeverityWarning, dedup, "Something happened.", "Do this.", nil)
	}
	for _, tc := range []struct {
		name  string
		event Event
		mod   func(*hostupgrade.Backups)
		store func(*fakeBackupStore)
		want  string
	}{
		{"failed, then a success", firing(EventBackupFailed, backupFailedDedup), func(b *hostupgrade.Backups) { b.LastFailureAt = backupNow.Add(-3 * time.Hour) }, nil, "Resolved: Backups are succeeding again."},
		{"failed, state reset without a success", firing(EventBackupFailed, backupFailedDedup), func(b *hostupgrade.Backups) { b.LastFailureAt = backupNow }, nil, "Resolved: No longer reported."},
		{"failed, a backup running", firing(EventBackupFailed, backupFailedDedup), func(b *hostupgrade.Backups) { b.State = hostupgrade.BackupStateRunning }, nil, ""},
		{"failed, an upgrade refusal", firing(EventBackupFailed, backupFailedDedup), func(b *hostupgrade.Backups) { b.State, b.ReasonCode = hostupgrade.BackupStateFailed, "upgrade_running" }, nil, ""},
		{"overdue, a recent success", firing(EventBackupOverdue, backupOverdueDedup), nil, nil, "Resolved: A backup succeeded; backups are on time again."},
		{"overdue, schedule off", firing(EventBackupOverdue, backupOverdueDedup), func(b *hostupgrade.Backups) { b.LastSuccessAt = backupNow.Add(-900 * time.Hour) },
			func(s *fakeBackupStore) { s.settings["backup_schedule"] = "off:7" }, "Resolved: No longer reported: scheduled backups are off."},
		{"overdue, schedule changed", firing(EventBackupOverdue, backupOverdueDedup), func(b *hostupgrade.Backups) { b.LastSuccessAt = backupNow.Add(-300 * time.Hour) },
			func(s *fakeBackupStore) { s.settings["backup_schedule"] = "weekly:7" }, "Resolved: No longer reported: the backup schedule changed."},
		{"timer on again", firing(EventBackupScheduleNotRunning, backupScheduleNotRunningDedup), nil, nil, "Resolved: The backup timer runs on the server again."},
		{"timer, schedule off", firing(EventBackupScheduleNotRunning, backupScheduleNotRunningDedup), func(b *hostupgrade.Backups) { b.Timer = "off" },
			func(s *fakeBackupStore) { s.settings["backup_schedule"] = "off:7" }, "Resolved: No longer reported: scheduled backups are off."},
		{"restore test passed", firing(EventBackupRestoreTestFailed, backupRestoreTestFailedDedup), func(b *hostupgrade.Backups) {
			b.RestoreTest = hostupgrade.RestoreTestRecord{At: backupNow, Result: "passed"}
		}, nil, "Resolved: A restore test passed."},
		{"restore test off", firing(EventBackupRestoreTestFailed, backupRestoreTestFailedDedup), func(b *hostupgrade.Backups) {
			b.RestoreTest = hostupgrade.RestoreTestRecord{At: backupNow, Result: "failed", Reason: "restore_failed"}
		}, func(s *fakeBackupStore) { s.settings["backup_restore_test"] = "off" }, "Resolved: No longer reported: the restore test is turned off."},
	} {
		store := watchedStore(org)
		if tc.store != nil {
			tc.store(store)
		}
		publisher := &orgRecorder{active: map[uuid.UUID][]Event{org: {tc.event}}}
		if err := NewScopedProductConditionScanner(backupSource(store, writtenIndex(tc.mod)), publisher, BackupConditionKeys()).RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		var resolved []string
		for _, e := range publisher.published {
			if e.State == EventStateResolved {
				resolved = append(resolved, e.Subject)
			}
		}
		if tc.want == "" && len(resolved) != 0 || tc.want != "" && (len(resolved) != 1 || resolved[0] != tc.want) {
			t.Fatalf("%s: resolved %q", tc.name, resolved)
		}
	}
}

func TestBackupAlertsCarryNoPathOrSecret(t *testing.T) {
	org := uuid.New()
	snaps, err := backupSource(watchedStore(org), writtenIndex(func(b *hostupgrade.Backups) {
		b.Directory = "/opt/secret-dir/backups"
		b.State, b.ReasonCode, b.Timer = hostupgrade.BackupStateFailed, "backup_failed", "off"
		b.LastSuccessAt = time.Time{}
		b.RestoreTest = hostupgrade.RestoreTestRecord{At: backupNow, Result: "failed", Reason: "wrong_master_key"}
	})).Snapshots(context.Background())
	if err != nil || len(snaps[0].Events) != 4 {
		t.Fatalf("%+v %v", snaps, err)
	}
	for _, e := range snaps[0].Events {
		all := e.Subject
		for _, v := range e.Fields {
			all += v
		}
		if strings.Contains(all, "secret-dir") || len(e.Subject) > 500 || e.Validate() != nil {
			t.Fatalf("%s: %q %v", e.Key, all, e.Validate())
		}
	}
}

// BKP-UX-3 D10: a restore is announced once per organization, for 24 hours,
// and recorded in the audit log by the same statement BKP-UX-1 uses.
func TestBackupRestoreNotifier(t *testing.T) {
	org := uuid.New()
	at := backupNow.Add(-2 * time.Hour)
	store := watchedStore(org)
	read := writtenIndex(func(b *hostupgrade.Backups) {
		b.LastRestoreAt, b.LastRestoreDump = at, "tunnex-20261209T100000Z-manual.dump"
	})
	publisher := &orgRecorder{active: map[uuid.UUID][]Event{}}
	n := NewBackupRestoreNotifier(read, store, publisher)
	n.now = func() time.Time { return backupNow }
	if err := n.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(publisher.published) != 1 {
		t.Fatalf("published %+v", publisher.published)
	}
	e := publisher.published[0]
	if e.Key != EventBackupRestored || e.Severity != SeverityInfo || e.ActiveUntil == nil || !e.ActiveUntil.Equal(at.Add(24*time.Hour)) ||
		!strings.Contains(e.Subject, "tunnex-20261209T100000Z-manual.dump") || !strings.Contains(e.Subject, "2026-12-13 10:00 UTC") ||
		e.DedupKey != "deployment:backup:restored:2026-12-13T10:00:00Z" {
		t.Fatalf("%+v", e)
	}
	if len(store.recorded) != 1 || store.recorded[0].RestoredAt != "2026-12-13T10:00:00Z" || store.recorded[0].Dump != "tunnex-20261209T100000Z-manual.dump" {
		t.Fatalf("recorded %+v", store.recorded)
	}
	// Already announced: nothing more, however often the tick runs.
	publisher.active[org] = []Event{e}
	if err := n.RunOnce(context.Background()); err != nil || len(publisher.published) != 1 {
		t.Fatalf("announced twice: %v %+v", err, publisher.published)
	}
	// After 24 hours: not announced to an organization that never saw it.
	late := uuid.New()
	store.targets = []uuid.UUID{late}
	n.now = func() time.Time { return at.Add(24 * time.Hour) }
	if err := n.RunOnce(context.Background()); err != nil || len(publisher.published) != 1 {
		t.Fatalf("announced late: %v %+v", err, publisher.published)
	}
	// No restore, no bridge, no index: nothing at all.
	for _, r := range []func() (hostupgrade.Backups, error){
		writtenIndex(nil),
		func() (hostupgrade.Backups, error) { return hostupgrade.Backups{}, hostupgrade.ErrUnavailable },
		func() (hostupgrade.Backups, error) { return hostupgrade.Backups{LastRestoreAt: at}, nil },
	} {
		s := watchedStore(org)
		n := NewBackupRestoreNotifier(r, s, &orgRecorder{active: map[uuid.UUID][]Event{}})
		if err := n.RunOnce(context.Background()); err != nil || len(s.recorded) != 0 {
			t.Fatalf("recorded without a restore: %v %+v", err, s.recorded)
		}
	}
}

type orgRecorder struct {
	active    map[uuid.UUID][]Event
	published []Event
}

func (p *orgRecorder) Publish(_ context.Context, event Event) error {
	p.published = append(p.published, event.normalized())
	return event.Validate()
}

func (p *orgRecorder) ListFiringOccurrences(_ context.Context, org uuid.UUID, keys []EventKey) ([]Event, error) {
	var out []Event
	for _, e := range p.active[org] {
		for _, k := range keys {
			if e.Key == k {
				out = append(out, e)
			}
		}
	}
	return out, nil
}
