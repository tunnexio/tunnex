package hostupgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func backupBridge(t *testing.T) (*Service, string, string) {
	t.Helper()
	root := t.TempDir()
	requests, status := filepath.Join(root, "requests"), filepath.Join(root, "status")
	for _, dir := range []string{requests, status} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := New(filepath.Join(requests, "request"), filepath.Join(status, "status"), func(context.Context, uuid.UUID, uuid.UUID, Target) error { return nil })
	return svc, requests, status
}

func writeIndex(t *testing.T, statusDir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(statusDir, "backups"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const sampleIndex = `dir=/opt/tunnex/backups
timer=on
schedule=weekly
keep=30
state=idle
reason_code=
updated_at=2026-12-13T10:00:00Z
last_success_at=2026-12-13T10:00:00Z
last_failure_at=2026-12-12T10:00:00Z
last_failure_reason=disk_space_low
last_restore_at=2026-12-10T08:00:00Z
last_restore_dump=tunnex-20261209T100000Z-manual.dump
item=tunnex-20261213T100000Z-scheduled.dump|scheduled|2026-12-13T10:00:00Z|18234511|verified
item=tunnex-20261212T090000Z-manual.dump|manual|2026-12-12T09:00:00Z|18000000|verified
item=tunnex-20261211T090000Z-12345678-1234-1234-1234-123456789abc.dump|pre_upgrade|2026-12-11T09:00:00Z|17000000|unverified
`

// BKP-UX-1 D11: the paths are siblings of the upgrade bridge's files, so an
// install needs no new configuration.
func TestBackupPathsAreSiblingsOfTheUpgradeBridge(t *testing.T) {
	svc := New("/var/lib/tunnex/upgrade/requests/request", "/var/lib/tunnex/upgrade/status/status", nil)
	if got := svc.backupIndexPath(); got != "/var/lib/tunnex/upgrade/status/backups" {
		t.Fatalf("index path = %q", got)
	}
	if got := svc.backupRequestPath(); got != "/var/lib/tunnex/upgrade/requests/backup-request" {
		t.Fatalf("request path = %q", got)
	}
}

func TestBackupsReadsTheHostIndex(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, sampleIndex)
	got, err := svc.Backups()
	if err != nil {
		t.Fatal(err)
	}
	if got.Directory != "/opt/tunnex/backups" || got.Timer != "on" || got.State != "idle" || got.ReasonCode != "" {
		t.Fatalf("header = %+v", got)
	}
	if !got.LastSuccessAt.Equal(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)) ||
		!got.LastFailureAt.Equal(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)) || got.LastFailureReason != "disk_space_low" {
		t.Fatalf("times = %+v", got)
	}
	if !got.UpdatedAt.Equal(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)) || got.LastRestoreDump != "tunnex-20261209T100000Z-manual.dump" ||
		!got.LastRestoreAt.Equal(time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("updated/restore = %+v", got)
	}
	if len(got.Items) != 3 {
		t.Fatalf("items = %+v", got.Items)
	}
	first := got.Items[0]
	if first.Name != "tunnex-20261213T100000Z-scheduled.dump" || first.Kind != "scheduled" || first.SizeBytes != 18234511 || !first.Verified ||
		!first.TakenAt.Equal(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("first item = %+v", first)
	}
	if got.Items[1].Kind != "manual" || got.Items[2].Kind != "pre_upgrade" || got.Items[2].Verified {
		t.Fatalf("kinds = %+v", got.Items)
	}
}

func TestBackupsWithoutBridgeOrIndex(t *testing.T) {
	if _, err := New("", "", nil).Backups(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no bridge = %v", err)
	}
	var missing *Service
	if _, err := missing.Backups(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil service = %v", err)
	}
	svc, _, _ := backupBridge(t)
	got, err := svc.Backups()
	if err != nil || got.State != "idle" || len(got.Items) != 0 || got.Directory != "" || got.Timer != "" {
		t.Fatalf("missing index = %+v, %v", got, err)
	}
}

// The index is host-written, but it is still parsed as untrusted input: a bad
// line is dropped, never echoed, and never an error.
func TestBackupsDropsMalformedLines(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, strings.Join([]string{
		"no equals sign",
		"unknown_key=value",
		"dir=relative/backups",
		"dir=/opt/tunnex/../etc",
		"dir=/opt/tunnex/back ups",
		"dir=/srv/backups",
		"dir=/ignored/second",
		"timer=daily",
		"timer=ON",
		"schedule=daily",
		"keep=7",
		"state=exploded",
		"reason_code=disk_space_low",
		"last_success_at=yesterday",
		"last_failure_at=2026-12-12T10:00:00Z",
		"last_failure_reason=<script>",
		"updated_at=now",
		"last_restore_at=2026-12-10T08:00:00Z",
		"last_restore_dump=/opt/tunnex/backups/tunnex-a.dump",
		"bridge=maybe",
		"item=tunnex-a.dump|scheduled|2026-12-13T10:00:00Z|10|verified",
		"item=../../etc/passwd|scheduled|2026-12-13T10:00:00Z|10|verified",
		"item=/opt/tunnex/backups/tunnex-b.dump|manual|2026-12-13T10:00:00Z|10|verified",
		"item=tunnex-c.dump|weekly|2026-12-13T10:00:00Z|10|verified",
		"item=tunnex-d.dump|manual|not-a-time|10|verified",
		"item=tunnex-e.dump|manual|2026-12-13T10:00:00Z|-5|verified",
		"item=tunnex-f.dump|manual|2026-12-13T10:00:00Z|10",
		"item=tunnex-g.dump|manual|2026-12-13T10:00:00Z|10|verified|extra",
		"item=tunnex-h.txt|manual|2026-12-13T10:00:00Z|10|verified",
		"item=tunnex-i.dump|manual|2026-12-13T10:00:00Z|10|$(reboot)",
		"item=tunnex-j.dump|12345678-1234-1234-1234-123456789abc|2026-12-13T10:00:00Z|10|failed",
		"item=tunnex-k-prerestore.dump|pre_restore|2026-12-13T10:00:00Z|10|verified",
		"",
	}, "\n"))
	got, err := svc.Backups()
	if err != nil {
		t.Fatal(err)
	}
	if got.Directory != "/srv/backups" || got.Timer != "" || got.State != "idle" || got.ReasonCode != "" {
		t.Fatalf("header = %+v", got)
	}
	// A restore whose dump name is not a file name is still a restore.
	if !got.UpdatedAt.IsZero() || got.LastRestoreAt.IsZero() || got.LastRestoreDump != "" || got.Bridge != "" || !got.Requestable() {
		t.Fatalf("updated/restore = %+v", got)
	}
	if !got.LastSuccessAt.IsZero() || got.LastFailureAt.IsZero() || got.LastFailureReason != "backup_failed" {
		t.Fatalf("times = %+v", got)
	}
	if len(got.Items) != 3 || got.Items[0].Name != "tunnex-a.dump" || got.Items[1].Name != "tunnex-j.dump" ||
		got.Items[1].Kind != "pre_upgrade" || got.Items[1].Verified || got.Items[2].Kind != "pre_restore" {
		t.Fatalf("items = %+v", got.Items)
	}
}

func TestBackupsFailedStateNamesAKnownReason(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, "state=failed\nreason_code=backup_empty\n")
	if got, err := svc.Backups(); err != nil || got.State != "failed" || got.ReasonCode != "backup_empty" {
		t.Fatalf("known reason = %+v, %v", got, err)
	}
	writeIndex(t, status, "state=failed\nreason_code=something_new\n")
	if got, err := svc.Backups(); err != nil || got.State != "failed" || got.ReasonCode != "backup_failed" {
		t.Fatalf("unknown reason = %+v, %v", got, err)
	}
	writeIndex(t, status, "state=failed\n")
	if got, err := svc.Backups(); err != nil || got.ReasonCode != "backup_failed" {
		t.Fatalf("missing reason = %+v, %v", got, err)
	}
}

func TestBackupsKeepsAtMostTwentyItems(t *testing.T) {
	svc, _, status := backupBridge(t)
	var b strings.Builder
	for i := 0; i < 30; i++ {
		b.WriteString("item=tunnex-" + string(rune('a'+i%26)) + strings.Repeat("x", i/26) + ".dump|scheduled|2026-12-13T10:00:00Z|10|verified\n")
	}
	writeIndex(t, status, b.String())
	got, err := svc.Backups()
	if err != nil || len(got.Items) != MaxBackupItems || got.Items[0].Name != "tunnex-a.dump" {
		t.Fatalf("items = %d, %v", len(got.Items), err)
	}
}

func TestBackupsRefusesAnOversizedOrUnreadableIndex(t *testing.T) {
	svc, _, status := backupBridge(t)
	secret := "item=SECRET-CONTENT"
	writeIndex(t, status, strings.Repeat(secret+"\n", maxBackupIndexBytes/len(secret)+2))
	_, err := svc.Backups()
	if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("oversized index = %v", err)
	}
	if err := os.Remove(filepath.Join(status, "backups")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(status, "backups"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Backups(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("directory in place of the index = %v", err)
	}
}

func TestRequestBackupWritesOnlyTheThreeFields(t *testing.T) {
	svc, requests, _ := backupBridge(t)
	actor := uuid.New()
	requestPath := filepath.Join(requests, "backup-request")
	var auditedID uuid.UUID
	svc.WithBackupAudit(func(_ context.Context, gotActor, requestID uuid.UUID) error {
		if gotActor != actor || requestID == uuid.Nil {
			t.Fatalf("audit attribution: %s %s", gotActor, requestID)
		}
		// Audited only once it is the published request: a request that lost
		// the race to another one never reaches the audit log.
		if _, err := os.Stat(requestPath); err != nil {
			t.Fatal("a request was audited before it was published")
		}
		auditedID = requestID
		return nil
	})
	svc.now = func() time.Time { return time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC) }
	id, err := svc.RequestBackup(context.Background(), actor)
	if err != nil || id == uuid.Nil || id != auditedID {
		t.Fatalf("request = %s, %v (audited %s)", id, err, auditedID)
	}
	body, err := os.ReadFile(requestPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "request_id=" + id.String() + "\nrequested_by=" + actor.String() + "\ncreated_at=2026-12-13T01:02:03Z\n"
	if string(body) != want {
		t.Fatalf("request file = %q, want %q", body, want)
	}
	entries, err := os.ReadDir(requests)
	if err != nil || len(entries) != 1 {
		t.Fatalf("requests directory = %v, %v", entries, err)
	}
	// The pending request shows as a running backup, and a second one is refused
	// without touching the first.
	if got, err := svc.Backups(); err != nil || got.State != "running" {
		t.Fatalf("pending request state = %+v, %v", got, err)
	}
	if _, err := svc.RequestBackup(context.Background(), actor); !errors.Is(err, ErrBackupRunning) {
		t.Fatalf("second request = %v", err)
	}
	if again, _ := os.ReadFile(requestPath); string(again) != want {
		t.Fatal("a pending request was overwritten")
	}
}

func TestRequestBackupRefusals(t *testing.T) {
	ctx := context.Background()
	actor := uuid.New()
	audit := func(context.Context, uuid.UUID, uuid.UUID) error { return nil }
	noRequest := func(t *testing.T, requests string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(requests, "backup-request")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a refused backup wrote a request")
		}
	}
	t.Run("no bridge", func(t *testing.T) {
		if _, err := New("", "", nil).WithBackupAudit(audit).RequestBackup(ctx, actor); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no actor", func(t *testing.T) {
		svc, requests, _ := backupBridge(t)
		if _, err := svc.WithBackupAudit(audit).RequestBackup(ctx, uuid.Nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("got %v", err)
		}
		noRequest(t, requests)
	})
	t.Run("no audit recorder", func(t *testing.T) {
		svc, requests, _ := backupBridge(t)
		if _, err := svc.RequestBackup(ctx, actor); err == nil {
			t.Fatal("a backup was requested without an audit recorder")
		}
		noRequest(t, requests)
	})
	t.Run("audit fails", func(t *testing.T) {
		svc, requests, _ := backupBridge(t)
		svc.WithBackupAudit(func(context.Context, uuid.UUID, uuid.UUID) error { return errors.New("database unavailable") })
		if _, err := svc.RequestBackup(ctx, actor); err == nil || !strings.Contains(err.Error(), "audit host backup request") {
			t.Fatalf("got %v", err)
		}
		noRequest(t, requests)
		if left, _ := filepath.Glob(filepath.Join(requests, "*")); len(left) != 0 {
			t.Fatalf("staging files left behind: %v", left)
		}
	})
	t.Run("host reports a running backup", func(t *testing.T) {
		svc, requests, status := backupBridge(t)
		writeIndex(t, status, "state=running\n")
		if _, err := svc.WithBackupAudit(audit).RequestBackup(ctx, actor); !errors.Is(err, ErrBackupRunning) {
			t.Fatalf("got %v", err)
		}
		noRequest(t, requests)
	})
	// Whether a backup can be requested is the bridge, not the timer.
	t.Run("timer unavailable does not refuse", func(t *testing.T) {
		svc, _, status := backupBridge(t)
		writeIndex(t, status, "timer=unavailable\nstate=idle\n")
		if _, err := svc.WithBackupAudit(audit).RequestBackup(ctx, actor); err != nil {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("upgrade requested", func(t *testing.T) {
		svc, requests, _ := backupBridge(t)
		if _, _, err := svc.Request(ctx, actor, Target{SourceSHA: strings.Repeat("a", 40), Version: "v9", Sequence: 9}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.WithBackupAudit(audit).RequestBackup(ctx, actor); !errors.Is(err, ErrUpgradeRunning) {
			t.Fatalf("got %v", err)
		}
		noRequest(t, requests)
	})
	for _, state := range []string{"verifying", "backing_up", "preflight", "pulling", "restarting", "health_check"} {
		t.Run("upgrade "+state, func(t *testing.T) {
			svc, requests, status := backupBridge(t)
			body := "request_id=12345678-1234-1234-1234-123456789abc\nstate=" + state + "\ntarget_source_sha=" + strings.Repeat("a", 40) +
				"\ntarget_version=v9\nbackup_dump=\nbackup_manifest=\nreason_code=\nupdated_at=2026-12-13T10:00:00Z\n"
			if err := os.WriteFile(filepath.Join(status, "status"), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.WithBackupAudit(audit).RequestBackup(ctx, actor); !errors.Is(err, ErrUpgradeRunning) {
				t.Fatalf("got %v", err)
			}
			noRequest(t, requests)
		})
	}
	for _, state := range []string{"healthy", "failed"} {
		t.Run("finished upgrade "+state, func(t *testing.T) {
			svc, _, status := backupBridge(t)
			body := "request_id=12345678-1234-1234-1234-123456789abc\nstate=" + state + "\ntarget_source_sha=" + strings.Repeat("a", 40) +
				"\ntarget_version=v9\nbackup_dump=\nbackup_manifest=\nreason_code=\nupdated_at=2026-12-13T10:00:00Z\n"
			if err := os.WriteFile(filepath.Join(status, "status"), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.WithBackupAudit(audit).RequestBackup(ctx, actor); err != nil {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// A request the host never picked up must not block the console forever, and a
// young one must never be removed.
func TestStaleBackupRequestIsRemoved(t *testing.T) {
	ctx := context.Background()
	audit := func(context.Context, uuid.UUID, uuid.UUID) error { return nil }
	start := time.Now()
	pending := func(t *testing.T, requests string) bool {
		t.Helper()
		_, err := os.Stat(filepath.Join(requests, "backup-request"))
		return err == nil
	}
	t.Run("young request stays", func(t *testing.T) {
		svc, requests, _ := backupBridge(t)
		svc.WithBackupAudit(audit)
		if _, err := svc.RequestBackup(ctx, uuid.New()); err != nil {
			t.Fatal(err)
		}
		svc.now = func() time.Time { return start.Add(14 * time.Minute) }
		if got, err := svc.Backups(); err != nil || got.State != "running" || !pending(t, requests) {
			t.Fatalf("14 minutes: %+v, %v", got, err)
		}
		if _, err := svc.RequestBackup(ctx, uuid.New()); !errors.Is(err, ErrBackupRunning) {
			t.Fatalf("second request = %v", err)
		}
	})
	t.Run("old request with an idle index is removed", func(t *testing.T) {
		svc, requests, status := backupBridge(t)
		svc.WithBackupAudit(audit)
		writeIndex(t, status, "state=failed\nreason_code=disk_space_low\n")
		if _, err := svc.RequestBackup(ctx, uuid.New()); err != nil {
			t.Fatal(err)
		}
		svc.now = func() time.Time { return start.Add(16 * time.Minute) }
		got, err := svc.Backups()
		if err != nil || got.State != "failed" || got.ReasonCode != "disk_space_low" || pending(t, requests) {
			t.Fatalf("16 minutes: %+v, %v, pending=%v", got, err, pending(t, requests))
		}
		// The next request is accepted.
		if _, err := svc.RequestBackup(ctx, uuid.New()); err != nil {
			t.Fatalf("request after the stale one: %v", err)
		}
	})
	t.Run("old request while the host is running stays", func(t *testing.T) {
		svc, requests, status := backupBridge(t)
		svc.WithBackupAudit(audit)
		if _, err := svc.RequestBackup(ctx, uuid.New()); err != nil {
			t.Fatal(err)
		}
		writeIndex(t, status, "state=running\n")
		svc.now = func() time.Time { return start.Add(2 * time.Hour) }
		if got, err := svc.Backups(); err != nil || got.State != "running" || !pending(t, requests) {
			t.Fatalf("running: %+v, %v", got, err)
		}
	})
}

// The index exactly as the host writes it: every key, in its order, with the
// empty values it uses before a scheduled run or a restore has happened.
func TestBackupsReadsTheHostIndexAsWritten(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, strings.Join([]string{
		"dir=", "timer=unavailable", "schedule=", "keep=7", "state=idle", "reason_code=", "updated_at=2026-12-13T10:00:00Z",
		"last_success_at=", "last_failure_at=", "last_failure_reason=", "last_restore_at=", "last_restore_dump=",
		"item=tunnex-20261213T100000Z-prerestore.dump|pre_restore|2026-12-13T10:00:00Z|1|unverified",
		"item=tunnex-20261212T100000Z-manual.dump|manual|2026-12-12T10:00:00Z|2|verified", "",
	}, "\n"))
	got, err := svc.Backups()
	if err != nil {
		t.Fatal(err)
	}
	if got.Directory != "" || got.Timer != "unavailable" || got.State != "idle" || got.UpdatedAt.IsZero() ||
		!got.LastSuccessAt.IsZero() || !got.LastFailureAt.IsZero() || !got.LastRestoreAt.IsZero() || len(got.Items) != 2 ||
		got.Items[0].Kind != "pre_restore" || got.Items[0].Verified || !got.Items[1].Verified {
		t.Fatalf("index = %+v", got)
	}
}

// BKP-UX-1: an upgrade whose first backup is refused for space fails with
// disk_space_low. The upgrade status passes the host's reason through.
func TestUpgradeStatusCarriesDiskSpaceLow(t *testing.T) {
	svc, _, status := backupBridge(t)
	body := "request_id=12345678-1234-1234-1234-123456789abc\nstate=failed\ntarget_source_sha=" + strings.Repeat("a", 40) +
		"\ntarget_version=v9\nbackup_dump=\nbackup_manifest=\nreason_code=disk_space_low\nupdated_at=2026-12-13T10:00:00Z\n"
	if err := os.WriteFile(filepath.Join(status, "status"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := svc.Status(); err != nil || got.State != "failed" || got.ReasonCode != "disk_space_low" {
		t.Fatalf("status = %+v, %v", got, err)
	}
}

// A1: the host writes the restored dump's name with any suffix, or leaves it
// empty when the name does not fit its alphabet.
func TestBackupsRestoreRecordWithAnyOrNoDumpName(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, "last_restore_at=2026-12-10T08:00:00Z\nlast_restore_dump=old-backup.pgdump\n")
	if got, err := svc.Backups(); err != nil || got.LastRestoreAt.IsZero() || got.LastRestoreDump != "old-backup.pgdump" {
		t.Fatalf("other suffix = %+v, %v", got, err)
	}
	writeIndex(t, status, "last_restore_at=2026-12-10T08:00:00Z\nlast_restore_dump=\n")
	if got, err := svc.Backups(); err != nil || got.LastRestoreAt.IsZero() || got.LastRestoreDump != "" {
		t.Fatalf("empty name = %+v, %v", got, err)
	}
	writeIndex(t, status, "last_restore_dump=a.dump\n")
	if got, err := svc.Backups(); err != nil || !got.LastRestoreAt.IsZero() || got.LastRestoreDump != "" {
		t.Fatalf("name without a time = %+v, %v", got, err)
	}
}

// A2: a dump that runs refreshes updated_at. A running state that stopped
// being refreshed is a dead backup: it reads as failed and no longer blocks.
func TestDeadRunningBackupStopsBlocking(t *testing.T) {
	ctx := context.Background()
	audit := func(context.Context, uuid.UUID, uuid.UUID) error { return nil }
	svc, _, status := backupBridge(t)
	svc.WithBackupAudit(audit)
	at := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }
	writeIndex(t, status, "state=running\nupdated_at="+at(14*time.Minute)+"\n")
	if got, err := svc.Backups(); err != nil || got.State != "running" {
		t.Fatalf("fresh running = %+v, %v", got, err)
	}
	if _, err := svc.RequestBackup(ctx, uuid.New()); !errors.Is(err, ErrBackupRunning) {
		t.Fatalf("request during a live backup = %v", err)
	}
	writeIndex(t, status, "state=running\nupdated_at="+at(16*time.Minute)+"\n")
	if got, err := svc.Backups(); err != nil || got.State != "failed" || got.ReasonCode != "backup_failed" {
		t.Fatalf("dead running = %+v, %v", got, err)
	}
	if _, err := svc.RequestBackup(ctx, uuid.New()); err != nil {
		t.Fatalf("request after a dead backup = %v", err)
	}
	// An index that never said when it was written keeps its word.
	writeIndex(t, status, "state=running\n")
	if got, err := svc.Backups(); err != nil || got.State != "running" {
		t.Fatalf("running without a time = %+v, %v", got, err)
	}
}

// A3: the host says whether its request unit is installed and enabled.
func TestBridgeKeyDecidesWhetherARequestIsTaken(t *testing.T) {
	ctx := context.Background()
	audit := func(context.Context, uuid.UUID, uuid.UUID) error { return nil }
	for value, want := range map[string]bool{"on": true, "off": false, "unavailable": false, "": true} {
		svc, requests, status := backupBridge(t)
		svc.WithBackupAudit(audit)
		writeIndex(t, status, "bridge="+value+"\nstate=idle\n")
		got, err := svc.Backups()
		if err != nil || got.Requestable() != want {
			t.Fatalf("bridge=%q requestable = %v, %v", value, got.Requestable(), err)
		}
		_, err = svc.RequestBackup(ctx, uuid.New())
		if want && err != nil {
			t.Fatalf("bridge=%q refused: %v", value, err)
		}
		if !want {
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("bridge=%q = %v", value, err)
			}
			if left, _ := filepath.Glob(filepath.Join(requests, "*")); len(left) != 0 {
				t.Fatalf("bridge=%q wrote %v", value, left)
			}
		}
	}
}

// A5: staging files a crashed request left behind are removed after fifteen
// minutes, and never sooner.
func TestStaleStagingFilesAreRemoved(t *testing.T) {
	svc, requests, _ := backupBridge(t)
	old := filepath.Join(requests, "backup-request.pending.11111111-1111-1111-1111-111111111111")
	young := filepath.Join(requests, "backup-request.pending.22222222-2222-2222-2222-222222222222")
	other := filepath.Join(requests, "request.pending.33333333-3333-3333-3333-333333333333")
	for _, name := range []string{old, young, other} {
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-16 * time.Minute)
	for _, name := range []string{old, other} {
		if err := os.Chtimes(name, past, past); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.Backups(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an old staging file was left behind")
	}
	for _, name := range []string{young, other} {
		if _, err := os.Stat(name); err != nil {
			t.Fatalf("%s was removed", filepath.Base(name))
		}
	}
}

// A5: when the audit row cannot be written, the published request is withdrawn.
func TestRequestBackupWithdrawnWhenAuditFails(t *testing.T) {
	svc, requests, _ := backupBridge(t)
	svc.WithBackupAudit(func(context.Context, uuid.UUID, uuid.UUID) error { return errors.New("database unavailable") })
	if _, err := svc.RequestBackup(context.Background(), uuid.New()); err == nil {
		t.Fatal("an unaudited request was accepted")
	}
	if left, _ := filepath.Glob(filepath.Join(requests, "*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}
