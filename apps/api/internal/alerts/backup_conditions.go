package alerts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
)

// BKP-UX-3 D9, D10. The host's backup index becomes alert conditions. Backups
// belong to the deployment, and alerts belong to an organization: the alerts
// are recorded in ONE organization, the one chosen in Settings, Backups, or by
// default the oldest organization a deployment administrator owns (the one
// created at first setup). Nothing fires and nothing resolves without
// evidence: no bridge, an index never written, or an unreadable index.

const (
	EventBackupFailed             EventKey = "backup.failed"
	EventBackupOverdue            EventKey = "backup.overdue"
	EventBackupScheduleNotRunning EventKey = "backup.schedule_not_running"
	EventBackupRestoreTestFailed  EventKey = "backup.restore_test_failed"
	// EventBackupRestored is a one-off signal: announced once per restore and
	// organization, it ends by itself 24 hours after the restore.
	EventBackupRestored EventKey = "backup.restored"

	backupFailedDedup             = "deployment:backup:failed"
	backupOverdueDedup            = "deployment:backup:overdue"
	backupScheduleNotRunningDedup = "deployment:backup:schedule_not_running"
	backupRestoreTestFailedDedup  = "deployment:backup:restore_test_failed"
	backupRestoredDedupPrefix     = "deployment:backup:restored:"

	// backupAlertBaselineKey holds `<schedule>|<RFC 3339>`: when this evaluator
	// first saw the current schedule with a readable index. The overdue clock
	// never starts before it.
	backupAlertBaselineKey = "backup_alert_baseline"

	backupRestoredFor = 24 * time.Hour
	backupJournal     = "journalctl -u tunnex-backup -u tunnex-upgrade-runner -n 200"
)

var backupConditionKeys = []EventKey{EventBackupFailed, EventBackupOverdue, EventBackupScheduleNotRunning, EventBackupRestoreTestFailed}

// BackupConditionKeys are the persistent backup conditions the product scanner
// reconciles. The one-off restore signal is not among them.
func BackupConditionKeys() []EventKey { return append([]EventKey(nil), backupConditionKeys...) }

// backupOverdueAfter is the schedule's interval plus its grace.
var backupOverdueAfter = map[string]time.Duration{
	backupschedule.Daily:   36 * time.Hour,
	backupschedule.Weekly:  9 * 24 * time.Hour,
	backupschedule.Monthly: 33 * 24 * time.Hour,
}

var backupOverdueWords = map[string]string{
	backupschedule.Daily:   "36 hours",
	backupschedule.Weekly:  "9 days",
	backupschedule.Monthly: "33 days",
}

// BKP-UX-3 D10 (review R3): how a condition that no longer holds is announced.
// A recovery is claimed only when the index proves it; otherwise the sentence
// says only that the condition is no longer reported, and why when known.
const (
	backupResolvedSucceeding     = "Backups are succeeding again."
	backupResolvedOnTime         = "A backup succeeded; backups are on time again."
	backupResolvedTimerRuns      = "The backup timer runs on the server again."
	backupResolvedTestPassed     = "A restore test passed."
	backupNoLongerReported       = "No longer reported."
	backupNoLongerScheduleOff    = "No longer reported: scheduled backups are off."
	backupNoLongerScheduleChange = "No longer reported: the backup schedule changed."
	backupNoLongerTestOff        = "No longer reported: the restore test is turned off."
	backupNoLongerHere           = "No longer reported here: backup alerts now go to another organization."
)

func backupResource() *ResourceRef {
	return &ResourceRef{Type: "control_plane", ID: "backups", Name: "Backups"}
}

// BackupAlertStore is what the backup alerts read and write in the database.
type BackupAlertStore interface {
	// BackupAlertOrganization is the one organization that receives backup
	// alerts; ok is false when there is none (no deployment administrator owns one).
	BackupAlertOrganization(context.Context) (uuid.UUID, bool, error)
	OrganizationsWithFiringAlerts(context.Context, []EventKey) ([]uuid.UUID, error)
	GetSystemSetting(context.Context, string) (string, error)
	UpsertSystemSetting(context.Context, sqlc.UpsertSystemSettingParams) error
	RecordBackupRestore(context.Context, sqlc.RecordBackupRestoreParams) (int64, error)
}

// BackupIndexFunc reads the host's index without side effects
// (hostupgrade.Service.BackupIndex).
type BackupIndexFunc func() (hostupgrade.Backups, error)

var errBackupIndexUnreadable = errors.New("backup alerts: the host's backup index cannot be read")

// readWrittenIndex returns the index, or ok=false when there is no evidence to
// judge by: no bridge, or an index the host never wrote.
func readWrittenIndex(read BackupIndexFunc) (hostupgrade.Backups, bool, error) {
	if read == nil {
		return hostupgrade.Backups{}, false, nil
	}
	index, err := read()
	if errors.Is(err, hostupgrade.ErrUnavailable) {
		return hostupgrade.Backups{}, false, nil
	}
	if err != nil {
		// Never the file's content or path.
		return hostupgrade.Backups{}, false, errBackupIndexUnreadable
	}
	return index, !index.UpdatedAt.IsZero(), nil
}

// BackupHealthSource feeds the four persistent backup conditions to a
// ProductConditionScanner scoped to BackupConditionKeys.
type BackupHealthSource struct {
	read  BackupIndexFunc
	store BackupAlertStore
	now   func() time.Time
}

func NewBackupHealthSource(read BackupIndexFunc, store BackupAlertStore) *BackupHealthSource {
	return &BackupHealthSource{read: read, store: store, now: time.Now}
}

func (s *BackupHealthSource) Snapshots(ctx context.Context) ([]ProductHealthSnapshot, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("backup alert source is not configured")
	}
	index, ok, err := readWrittenIndex(s.read)
	if err != nil || !ok {
		return nil, err
	}
	schedule, err := backupschedule.Read(ctx, s.store)
	if err != nil {
		return nil, err
	}
	restoreTest, err := backupschedule.ReadRestoreTest(ctx, s.store)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	baseline, err := s.baseline(ctx, schedule.Schedule, now)
	if err != nil {
		return nil, err
	}
	events := backupConditionEvents(index, schedule.Schedule, restoreTest, baseline, now)
	resolved, retain := backupResolutions(index, schedule.Schedule, restoreTest, now)
	target, ok, err := s.store.BackupAlertOrganization(ctx)
	if err != nil {
		return nil, err
	}
	firing, err := s.store.OrganizationsWithFiringAlerts(ctx, backupConditionKeys)
	if err != nil {
		return nil, err
	}
	out := make([]ProductHealthSnapshot, 0, 1+len(firing))
	if ok {
		orgEvents := make([]Event, 0, len(events))
		for _, e := range events {
			e.OrgID = target
			orgEvents = append(orgEvents, e)
		}
		out = append(out, ProductHealthSnapshot{OrgID: target, Events: orgEvents, RetainDedupKeys: retain, ResolvedSubjects: resolved})
	}
	// An organization that no longer receives backup alerts: what it had is
	// closed with a neutral sentence, and it gets no more.
	elsewhere := map[string]string{}
	for _, key := range []string{backupFailedDedup, backupOverdueDedup, backupScheduleNotRunningDedup, backupRestoreTestFailedDedup} {
		elsewhere[key] = backupNoLongerHere
	}
	for _, org := range firing {
		if !ok || org != target {
			out = append(out, ProductHealthSnapshot{OrgID: org, ResolvedSubjects: elsewhere})
		}
	}
	return out, nil
}

// backupResolutions says, for each condition that might be resolved now, the
// sentence to resolve it with, and which conditions must neither fire nor
// resolve (a backup running after a failure has not yet shown anything).
func backupResolutions(index hostupgrade.Backups, schedule, restoreTest string, now time.Time) (map[string]string, []string) {
	resolved := map[string]string{}
	var retain []string
	switch {
	case index.State == hostupgrade.BackupStateRunning,
		index.State == hostupgrade.BackupStateFailed && index.ReasonCode == "upgrade_running":
		retain = append(retain, backupFailedDedup)
	case index.State == hostupgrade.BackupStateIdle && !index.LastSuccessAt.IsZero() && index.LastSuccessAt.After(index.LastFailureAt):
		resolved[backupFailedDedup] = backupResolvedSucceeding
	default:
		resolved[backupFailedDedup] = backupNoLongerReported
	}
	limit, scheduled := backupOverdueAfter[schedule]
	switch {
	case !scheduled:
		resolved[backupOverdueDedup] = backupNoLongerScheduleOff
		resolved[backupScheduleNotRunningDedup] = backupNoLongerScheduleOff
	default:
		if !index.LastSuccessAt.IsZero() && now.Sub(index.LastSuccessAt) <= limit {
			resolved[backupOverdueDedup] = backupResolvedOnTime
		} else {
			resolved[backupOverdueDedup] = backupNoLongerScheduleChange
		}
		if index.Timer == hostupgrade.BackupTimerOn {
			resolved[backupScheduleNotRunningDedup] = backupResolvedTimerRuns
		} else {
			resolved[backupScheduleNotRunningDedup] = backupNoLongerReported
		}
	}
	switch {
	case restoreTest == backupschedule.RestoreTestOff:
		resolved[backupRestoreTestFailedDedup] = backupNoLongerTestOff
	case index.RestoreTest.Result == hostupgrade.RestoreTestPassed:
		resolved[backupRestoreTestFailedDedup] = backupResolvedTestPassed
	default:
		resolved[backupRestoreTestFailedDedup] = backupNoLongerReported
	}
	return resolved, retain
}

// baseline returns when the current schedule was first seen, recording now
// when the stored value is for another schedule, missing or not understood.
func (s *BackupHealthSource) baseline(ctx context.Context, schedule string, now time.Time) (time.Time, error) {
	stored, err := s.store.GetSystemSetting(ctx, backupAlertBaselineKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, err
	}
	if err == nil {
		if sched, at, ok := strings.Cut(stored, "|"); ok && sched == schedule {
			if t, perr := time.Parse(time.RFC3339, at); perr == nil && !t.After(now) {
				return t.UTC(), nil
			}
		}
	}
	value := schedule + "|" + now.Format(time.RFC3339)
	if err := s.store.UpsertSystemSetting(ctx, sqlc.UpsertSystemSettingParams{Key: backupAlertBaselineKey, Value: value}); err != nil {
		return time.Time{}, err
	}
	return now, nil
}

// backupConditionEvents is the pure judgement: the index, the saved settings
// and the clock in, the conditions that hold out (without an organization).
func backupConditionEvents(index hostupgrade.Backups, schedule, restoreTest string, baseline, now time.Time) []Event {
	var events []Event
	if index.State == hostupgrade.BackupStateFailed && index.ReasonCode != "upgrade_running" {
		happened := "The last backup failed: " + backupFailureWords(index.ReasonCode) + "."
		todo := "Read the backup log on the server (" + backupJournal + "), fix the cause, then take a backup in Settings, Backups."
		if index.ReasonCode == "disk_space_low" {
			todo = "Free disk space in the backups directory on the server, or keep fewer scheduled backups (Settings, Backups), then take a backup there."
		}
		events = append(events, backupEvent(uuid.Nil, EventBackupFailed, SeverityWarning, backupFailedDedup, happened, todo,
			map[string]string{"reason_code": index.ReasonCode}))
	}
	if limit, scheduled := backupOverdueAfter[schedule]; scheduled {
		since := baseline
		if index.LastSuccessAt.After(since) {
			since = index.LastSuccessAt
		}
		if now.Sub(since) > limit {
			happened := "No backup has succeeded in the last " + backupOverdueWords[schedule] + ", although backups are scheduled " + schedule + "."
			fields := map[string]string{"schedule": schedule}
			if !index.LastSuccessAt.IsZero() {
				fields["last_success_at"] = index.LastSuccessAt.UTC().Format(time.RFC3339)
			}
			events = append(events, backupEvent(uuid.Nil, EventBackupOverdue, SeverityCritical, backupOverdueDedup, happened,
				"Open Settings, Backups to see why, and take a backup now.", fields))
		}
		if index.Timer == hostupgrade.BackupTimerOff || index.Timer == hostupgrade.BackupTimerUnavailable {
			happened := "Backups are scheduled " + schedule + ", but the backup timer on the server is turned off, so no scheduled backup runs."
			todo := "Turn it on, on the server: sudo systemctl enable --now tunnex-backup.timer. This alert clears after the next scheduled run."
			if index.Timer == hostupgrade.BackupTimerUnavailable {
				happened = "Backups are scheduled " + schedule + ", but this server has no backup timer, so no scheduled backup runs."
				todo = "Install it, on the server, from the installation directory: sudo ./upgrade.sh --install-backup-units. " +
					"If you take backups with your own scheduler instead, have it run ./upgrade.sh --backup (not --scheduled) and set the schedule to Off in Settings, Backups."
			}
			events = append(events, backupEvent(uuid.Nil, EventBackupScheduleNotRunning, SeverityWarning, backupScheduleNotRunningDedup,
				happened, todo, map[string]string{"schedule": schedule, "timer": index.Timer}))
		}
	}
	if restoreTest != backupschedule.RestoreTestOff && index.RestoreTest.Result == hostupgrade.RestoreTestFailed {
		rt := index.RestoreTest
		which := "the newest backup"
		if rt.Dump != "" {
			which = "backup " + rt.Dump
		}
		happened := "The restore test of " + which + " failed: " + restoreTestFailureWords(rt.Reason) + "."
		fields := map[string]string{"reason_code": rt.Reason, "tested_at": rt.At.UTC().Format(time.RFC3339)}
		if rt.Dump != "" {
			fields["dump"] = rt.Dump
		}
		events = append(events, backupEvent(uuid.Nil, EventBackupRestoreTestFailed, SeverityCritical, backupRestoreTestFailedDedup,
			happened, restoreTestToDo(rt.Reason), fields))
	}
	return events
}

// backupEvent builds one backup alert. The subject says what happened and
// what to do (chat channels show only the subject); the fields repeat both for
// webhooks and the console.
func backupEvent(org uuid.UUID, key EventKey, severity Severity, dedup, happened, todo string, extra map[string]string) Event {
	fields := map[string]string{"what_happened": happened, "what_to_do": todo}
	for k, v := range extra {
		fields[k] = v
	}
	return Event{OrgID: org, Key: key, Severity: severity, DedupKey: dedup, Subject: happened + " " + todo,
		Fields: fields, State: EventStateFiring, Resource: backupResource()}
}

func backupFailureWords(reason string) string {
	switch reason {
	case "backup_empty":
		return "the database dump was empty"
	case "backup_verification_failed":
		return "the backup was created and did not verify"
	case "disk_space_low":
		return "there is not enough free disk space where backups are kept"
	case "database_unreachable":
		return "the database could not be reached"
	default:
		return "the database dump could not be created"
	}
}

func restoreTestFailureWords(reason string) string {
	switch reason {
	case "backup_damaged":
		return "the backup file does not match the checksum recorded when it was taken"
	case "wrong_master_key":
		return "this server's master key is not the one the backup was taken with"
	case "manifest_refused":
		return "the backup's manifest was refused"
	case "schema_mismatch":
		return "the restored database does not have the schema version the backup recorded"
	case "sanity_check_failed":
		return "core tables are missing from the restored database"
	case "cleanup_failed":
		return "the temporary test database could not be removed afterwards"
	case "database_unreachable":
		return "the database could not be reached"
	default:
		return "the backup could not be restored into a temporary database"
	}
}

func restoreTestToDo(reason string) string {
	switch reason {
	case "wrong_master_key":
		return "Put back the master key this server had when the backup was taken, or take a new backup now; then run ./upgrade.sh --restore-test on the server."
	case "cleanup_failed":
		return "Run ./upgrade.sh --restore-test on the server: it removes the leftover test database first."
	default:
		return "Take a new backup in Settings, Backups, then run ./upgrade.sh --restore-test on the server to see the detail."
	}
}

// BackupRestoreNotifier announces a database restore (BKP-UX-3 D10) and writes
// its audit row (BKP-UX-1 D14) from the leader's tick, so neither waits for
// someone to open Settings.
type BackupRestoreNotifier struct {
	read      BackupIndexFunc
	store     BackupAlertStore
	publisher LifecyclePublisher
	now       func() time.Time
}

func NewBackupRestoreNotifier(read BackupIndexFunc, store BackupAlertStore, publisher LifecyclePublisher) *BackupRestoreNotifier {
	return &BackupRestoreNotifier{read: read, store: store, publisher: publisher, now: time.Now}
}

func (n *BackupRestoreNotifier) RunOnce(ctx context.Context) error {
	if n == nil || n.store == nil || n.publisher == nil {
		return fmt.Errorf("backup restore notifier is not configured")
	}
	index, ok, err := readWrittenIndex(n.read)
	if err != nil || !ok || index.LastRestoreAt.IsZero() {
		return err
	}
	at := index.LastRestoreAt.UTC()
	restoredAt := at.Format(time.RFC3339)
	// One statement, written once across replicas and restarts.
	if _, err := n.store.RecordBackupRestore(ctx, sqlc.RecordBackupRestoreParams{RestoredAt: restoredAt, Dump: index.LastRestoreDump}); err != nil {
		return fmt.Errorf("record backup restore: %w", err)
	}
	until := at.Add(backupRestoredFor)
	if !n.now().UTC().Before(until) {
		return nil
	}
	target, ok, err := n.store.BackupAlertOrganization(ctx)
	if err != nil || !ok {
		return err
	}
	targets := []uuid.UUID{target}
	from := "a backup"
	if index.LastRestoreDump != "" {
		from = index.LastRestoreDump
	}
	happened := "The database was restored from " + from + " on " + at.Format("2006-01-02 15:04") + " UTC."
	todo := "Everyone signs in again. Check that gateways reconnect, and that the restore was intended (Audit log: Database restored from a backup)."
	dedup := backupRestoredDedupPrefix + restoredAt
	var failures []error
	for _, org := range targets {
		firing, err := n.publisher.ListFiringOccurrences(ctx, org, []EventKey{EventBackupRestored})
		if err != nil {
			failures = append(failures, organizationFailure(org, err))
			continue
		}
		announced := false
		for _, e := range firing {
			announced = announced || e.DedupKey == dedup
		}
		if announced {
			continue
		}
		fields := map[string]string{"restored_at": restoredAt}
		if index.LastRestoreDump != "" {
			fields["dump"] = index.LastRestoreDump
		}
		event := backupEvent(org, EventBackupRestored, SeverityInfo, dedup, happened, todo, fields)
		event.ActiveUntil = &until
		if err := n.publisher.Publish(ctx, event); err != nil {
			failures = append(failures, organizationFailure(org, err))
		}
	}
	return errors.Join(failures...)
}

// PostgresBackupAlertStore is the database side of the backup alerts.
type PostgresBackupAlertStore struct {
	*sqlc.Queries
	pool *pgxpool.Pool
}

func NewPostgresBackupAlertStore(pool *pgxpool.Pool) *PostgresBackupAlertStore {
	return &PostgresBackupAlertStore{Queries: sqlc.New(pool), pool: pool}
}

// BackupAlertOrganization is the organization saved in Settings, Backups when
// it still exists, otherwise the oldest live organization an active deployment
// administrator owns (BKP-UX-3 D9).
func (s *PostgresBackupAlertStore) BackupAlertOrganization(ctx context.Context) (uuid.UUID, bool, error) {
	id, _, ok, err := BackupAlertOrganization(ctx, s.Queries)
	return id, ok, err
}

// BackupOrganizationQueries are the reads that decide the receiving organization.
type BackupOrganizationQueries interface {
	GetSystemSetting(context.Context, string) (string, error)
	GetOrganizationByID(context.Context, uuid.UUID) (sqlc.Organization, error)
	DefaultBackupAlertOrganization(context.Context) (sqlc.DefaultBackupAlertOrganizationRow, error)
}

// BackupAlertOrganizationKey is the system_settings row of the saved choice.
const BackupAlertOrganizationKey = "backup_alert_org"

// BackupAlertOrganization returns the receiving organization and its name.
func BackupAlertOrganization(ctx context.Context, q BackupOrganizationQueries) (uuid.UUID, string, bool, error) {
	saved, err := q.GetSystemSetting(ctx, BackupAlertOrganizationKey)
	switch {
	case err == nil:
		if id, perr := uuid.Parse(saved); perr == nil {
			org, oerr := q.GetOrganizationByID(ctx, id)
			if oerr == nil {
				return org.ID, org.Name, true, nil
			}
			if !errors.Is(oerr, pgx.ErrNoRows) {
				return uuid.Nil, "", false, oerr
			}
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return uuid.Nil, "", false, err
	}
	row, err := q.DefaultBackupAlertOrganization(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", false, nil
	}
	if err != nil {
		return uuid.Nil, "", false, err
	}
	return row.ID, row.Name, true, nil
}

// OrganizationsWithFiringAlerts lists the organizations with a firing alert of
// one of the keys.
func (s *PostgresBackupAlertStore) OrganizationsWithFiringAlerts(ctx context.Context, keys []EventKey) ([]uuid.UUID, error) {
	values := make([]string, len(keys))
	for i, key := range keys {
		values[i] = string(key)
	}
	return s.orgIDs(ctx, `SELECT DISTINCT org_id FROM alert_occurrences WHERE state='firing' AND event_key = ANY($1::text[]) ORDER BY org_id`, values)
}

func (s *PostgresBackupAlertStore) orgIDs(ctx context.Context, query string, args ...any) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
