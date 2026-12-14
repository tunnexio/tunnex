package alerts

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/internal/dbpooling"
)

// BYODB-UX-1 D4, D6. The deployment's database, as alerts. Like the backup
// alerts (BKP-UX-3) they belong to the deployment and are recorded in ONE
// organization: the one that receives backup alerts.
//
// Neither can wait for the leader's condition tick. Transaction pooling is
// exactly the state in which no replica leads, and an outage is noticed by
// whichever replica lost the database. So the replica that has the evidence
// publishes. While scheduled work is paused, delivery (also leader-only) is
// paused too: the alert is in the Alerts list, and notifications go out once
// a leader runs again.

const (
	EventDatabaseTransactionPooling EventKey = "database.transaction_pooling"
	// EventDatabaseUnreachable is recorded on recovery, open and resolved at
	// once: nothing can be written while the database is down.
	EventDatabaseUnreachable EventKey = "database.unreachable"

	databaseTransactionPoolingDedup = "deployment:database:transaction_pooling"
	databaseUnreachableDedupPrefix  = "deployment:database:unreachable:"

	databaseOutageSettingKey = "database_outage_last"
	// databaseOutageLockKey serializes replicas claiming one outage.
	databaseOutageLockKey int64 = 0x54554E4E58440001 // "TUNNXD" + slot 1
	// databaseOutageSlack: two replicas notice the same outage a ping apart.
	databaseOutageSlack = 2 * time.Minute
)

const (
	databaseTransactionPoolingSubject = "Scheduled work is paused: the database connection uses transaction pooling."
	databaseTransactionPoolingResolve = "Scheduled work runs again: the database connection is a persistent session."
)

func databaseResource() *ResourceRef {
	return &ResourceRef{Type: "control_plane", ID: "database", Name: "Database"}
}

// DatabaseAlertStore is what the database alerts read and write.
type DatabaseAlertStore interface {
	BackupAlertOrganization(context.Context) (uuid.UUID, bool, error)
	OrganizationsWithFiringAlerts(context.Context, []EventKey) ([]uuid.UUID, error)
	// ClaimDatabaseOutage returns true for the first replica to record an
	// outage overlapping [from, to]; every other replica gets false.
	ClaimDatabaseOutage(ctx context.Context, from, to time.Time) (bool, error)
}

// DatabaseAlerts publishes the two database signals.
type DatabaseAlerts struct {
	store     DatabaseAlertStore
	publisher LifecyclePublisher
}

func NewDatabaseAlerts(store DatabaseAlertStore, publisher LifecyclePublisher) *DatabaseAlerts {
	return &DatabaseAlerts{store: store, publisher: publisher}
}

// TransactionPooling opens the pause alert (active) or resolves it wherever it
// is open (not active). Callers report active only when leadership was refused
// for transaction pooling, and not active only when a persistent session was
// confirmed: a failed probe is no evidence either way.
func (d *DatabaseAlerts) TransactionPooling(ctx context.Context, active bool) error {
	if d == nil || d.store == nil || d.publisher == nil {
		return fmt.Errorf("database alerts are not configured")
	}
	keys := []EventKey{EventDatabaseTransactionPooling}
	firing, err := d.store.OrganizationsWithFiringAlerts(ctx, keys)
	if err != nil {
		return err
	}
	if active {
		target, ok, err := d.store.BackupAlertOrganization(ctx)
		if err != nil || !ok {
			return err
		}
		for _, org := range firing {
			if org == target {
				return nil
			}
		}
		fields := map[string]string{"what_happened": dbpooling.Reason, "what_to_do": dbpooling.Fix}
		return d.publisher.Publish(ctx, Event{OrgID: target, Key: EventDatabaseTransactionPooling, Severity: SeverityCritical,
			DedupKey: databaseTransactionPoolingDedup, Subject: databaseTransactionPoolingSubject + " " + dbpooling.Fix,
			Fields: fields, State: EventStateFiring, Resource: databaseResource()})
	}
	var failures []error
	for _, org := range firing {
		open, err := d.publisher.ListFiringOccurrences(ctx, org, keys)
		if err != nil {
			failures = append(failures, organizationFailure(org, err))
			continue
		}
		for _, e := range open {
			e.State = EventStateResolved
			e.Subject = resolvedSubject(databaseTransactionPoolingResolve)
			if e.Fields == nil {
				e.Fields = map[string]string{}
			}
			e.Fields["resolution"] = "persistent session confirmed"
			if err := d.publisher.Publish(ctx, e); err != nil {
				failures = append(failures, organizationFailure(org, err))
			}
		}
	}
	return errors.Join(failures...)
}

// Outage records that the database was unreachable from `from` until `to`:
// opened and resolved at once, by the first replica to claim it.
func (d *DatabaseAlerts) Outage(ctx context.Context, from, to time.Time) error {
	if d == nil || d.store == nil || d.publisher == nil {
		return fmt.Errorf("database alerts are not configured")
	}
	from, to = from.UTC().Truncate(time.Second), to.UTC().Truncate(time.Second)
	if !to.After(from) {
		return nil
	}
	claimed, err := d.store.ClaimDatabaseOutage(ctx, from, to)
	if err != nil || !claimed {
		return err
	}
	target, ok, err := d.store.BackupAlertOrganization(ctx)
	if err != nil || !ok {
		return err
	}
	lasted := durationWords(to.Sub(from))
	window := "from " + from.Format("2006-01-02 15:04:05") + " to " + to.Format("15:04:05") + " UTC"
	happened := "The control plane could not reach its database for " + lasted + " (" + window + "). Sign-ins, console changes and scheduled work that needed it failed during that time; running tunnels were not affected."
	todo := "If this was not planned maintenance, check the database server's health and the network between the control plane and the database."
	fields := map[string]string{"what_happened": happened, "what_to_do": todo,
		"unreachable_from": from.Format(time.RFC3339), "unreachable_until": to.Format(time.RFC3339),
		"unreachable_seconds": strconv.FormatInt(int64(to.Sub(from)/time.Second), 10)}
	event := Event{OrgID: target, Key: EventDatabaseUnreachable, Severity: SeverityWarning,
		DedupKey: databaseUnreachableDedupPrefix + from.Format(time.RFC3339), Subject: happened + " " + todo,
		Fields: fields, State: EventStateFiring, Resource: databaseResource()}
	if err := d.publisher.Publish(ctx, event); err != nil {
		return err
	}
	resolved := event
	resolved.State = EventStateResolved
	resolved.Subject = resolvedSubject("The database is reachable again after " + lasted + " (" + window + ").")
	resolved.Fields = map[string]string{}
	for k, v := range fields {
		resolved.Fields[k] = v
	}
	resolved.Fields["resolution"] = "database reachable again"
	return d.publisher.Publish(ctx, resolved)
}

// durationWords: "45s", "4m 12s", "2h 5m".
func durationWords(d time.Duration) string {
	d = d.Truncate(time.Second)
	h, m, s := int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second)
	switch {
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm %ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

// ClaimDatabaseOutage records the outage window unless one overlapping it
// (within a slack of two minutes) is already recorded. A transaction-scoped
// advisory lock serializes replicas recovering at the same moment.
func (s *PostgresBackupAlertStore) ClaimDatabaseOutage(ctx context.Context, from, to time.Time) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", databaseOutageLockKey); err != nil {
		return false, err
	}
	var stored string
	err = tx.QueryRow(ctx, "SELECT value FROM system_settings WHERE key = $1", databaseOutageSettingKey).Scan(&stored)
	switch {
	case err == nil:
		if prevFrom, prevTo, ok := parseOutageWindow(stored); ok &&
			!prevTo.Add(databaseOutageSlack).Before(from) && !to.Add(databaseOutageSlack).Before(prevFrom) {
			return false, nil
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return false, err
	}
	value := from.UTC().Format(time.RFC3339) + "|" + to.UTC().Format(time.RFC3339)
	if _, err := tx.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, databaseOutageSettingKey, value); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func parseOutageWindow(value string) (time.Time, time.Time, bool) {
	a, b, ok := strings.Cut(value, "|")
	from, ferr := time.Parse(time.RFC3339, a)
	to, terr := time.Parse(time.RFC3339, b)
	return from, to, ok && ferr == nil && terr == nil
}
