package hostupgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const restoreTestLines = `restore_test_at=2026-12-13T03:10:00Z
restore_test_result=passed
restore_test_reason=
restore_test_dump=tunnex-20261213T030000Z-scheduled.dump
restore_test_seconds=42
restore_test_skipped_at=
restore_test_skip_reason=
`

// BKP-UX-3 D6: the restore test's keys are read from the same index; an index
// without them (every host before this story) reads as no test recorded.
func TestRestoreTestKeysAreRead(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, sampleIndex+restoreTestLines)
	got, err := svc.Backups()
	if err != nil {
		t.Fatal(err)
	}
	want := RestoreTestRecord{At: time.Date(2026, 12, 13, 3, 10, 0, 0, time.UTC), Result: RestoreTestPassed,
		Dump: "tunnex-20261213T030000Z-scheduled.dump", Seconds: 42, HasSeconds: true}
	if got.RestoreTest != want {
		t.Fatalf("restore test = %+v", got.RestoreTest)
	}
	// The BKP-UX-1 fields are unchanged by the new keys.
	if len(got.Items) != 3 || got.Directory != "/opt/tunnex/backups" || got.LastRestoreDump != "tunnex-20261209T100000Z-manual.dump" {
		t.Fatalf("index = %+v", got)
	}
	writeIndex(t, status, sampleIndex)
	got, err = svc.Backups()
	if err != nil || got.RestoreTest != (RestoreTestRecord{}) {
		t.Fatalf("no keys = %+v, %v", got.RestoreTest, err)
	}
}

func TestRestoreTestFailureAndSkip(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, sampleIndex+`restore_test_at=2026-12-06T03:10:00Z
restore_test_result=failed
restore_test_reason=schema_mismatch
restore_test_dump=tunnex-20261206T030000Z-scheduled.dump
restore_test_seconds=9
restore_test_skipped_at=2026-12-13T03:00:00Z
restore_test_skip_reason=upgrade_running
`)
	got, err := svc.Backups()
	if err != nil {
		t.Fatal(err)
	}
	rt := got.RestoreTest
	if rt.Result != RestoreTestFailed || rt.Reason != "schema_mismatch" || rt.SkipReason != "upgrade_running" ||
		!rt.SkippedAt.Equal(time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("restore test = %+v", rt)
	}
}

// The keys are untrusted: a value outside the closed sets, a path, a bad time
// or a duration out of range is dropped, never passed on.
func TestRestoreTestKeysAreSanitized(t *testing.T) {
	svc, _, status := backupBridge(t)
	cases := map[string]struct {
		lines string
		check func(RestoreTestRecord) bool
	}{
		"no time, no record": {"restore_test_result=passed\nrestore_test_dump=tunnex-x.dump\n",
			func(r RestoreTestRecord) bool { return r == RestoreTestRecord{} }},
		"unknown result, no record": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=maybe\n",
			func(r RestoreTestRecord) bool { return r == RestoreTestRecord{} }},
		"unknown failure reason": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=failed\nrestore_test_reason=rm_-rf\n",
			func(r RestoreTestRecord) bool { return r.Result == RestoreTestFailed && r.Reason == "restore_failed" }},
		"no failure reason": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=failed\n",
			func(r RestoreTestRecord) bool { return r.Reason == "restore_failed" }},
		"a reason on a pass is dropped": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_reason=restore_failed\n",
			func(r RestoreTestRecord) bool { return r.Result == RestoreTestPassed && r.Reason == "" }},
		"a path is not a dump name": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_dump=/etc/passwd.dump\n",
			func(r RestoreTestRecord) bool { return r.Result == RestoreTestPassed && r.Dump == "" }},
		"a hidden name is not a dump name": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_dump=.x.dump\n",
			func(r RestoreTestRecord) bool { return r.Dump == "" }},
		"a bad time": {"restore_test_at=yesterday\nrestore_test_result=passed\n",
			func(r RestoreTestRecord) bool { return r == RestoreTestRecord{} }},
		"duration out of range": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_seconds=86401\n",
			func(r RestoreTestRecord) bool { return !r.HasSeconds && r.Seconds == 0 }},
		"negative duration": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_seconds=-1\n",
			func(r RestoreTestRecord) bool { return !r.HasSeconds }},
		"unknown skip reason": {"restore_test_skipped_at=2026-12-13T03:00:00Z\nrestore_test_skip_reason=because\n",
			func(r RestoreTestRecord) bool { return r.SkippedAt.IsZero() && r.SkipReason == "" }},
		"a skip only": {"restore_test_skipped_at=2026-12-13T03:00:00Z\nrestore_test_skip_reason=external_database\n",
			func(r RestoreTestRecord) bool { return r.At.IsZero() && r.SkipReason == "external_database" }},
		"a skip older than the test is dropped": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_skipped_at=2026-12-12T03:00:00Z\nrestore_test_skip_reason=disk_space_low\n",
			func(r RestoreTestRecord) bool { return r.Result == RestoreTestPassed && r.SkippedAt.IsZero() }},
		"the first of a repeated key wins": {"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_result=failed\n",
			func(r RestoreTestRecord) bool { return r.Result == RestoreTestPassed }},
	}
	for name, tc := range cases {
		writeIndex(t, status, sampleIndex+tc.lines)
		got, err := svc.Backups()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !tc.check(got.RestoreTest) {
			t.Fatalf("%s: %+v", name, got.RestoreTest)
		}
	}
}

// BKP-UX-3 D13 and D10: the read the metric and the alerts use has no side
// effects. A pending request is left alone (the API's Backups() reads it as
// running); a dead run is still reported failed.
func TestBackupIndexReadsWithoutSideEffects(t *testing.T) {
	svc, requests, status := backupBridge(t)
	writeIndex(t, status, strings.Replace(sampleIndex, "state=idle", "state=running", 1))
	request := filepath.Join(requests, "backup-request")
	if err := os.WriteFile(request, []byte("request_id=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	staging := request + ".pending.old"
	if err := os.WriteFile(staging, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for _, name := range []string{request, staging} {
		if err := os.Chtimes(name, old, old); err != nil {
			t.Fatal(err)
		}
	}
	svc.now = func() time.Time { return time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC) }
	got, err := svc.BackupIndex()
	if err != nil {
		t.Fatal(err)
	}
	if got.State != BackupStateFailed || got.ReasonCode != "backup_failed" {
		t.Fatalf("a run that stopped writing an hour ago = %s/%s", got.State, got.ReasonCode)
	}
	for _, name := range []string{request, staging} {
		if _, err := os.Stat(name); err != nil {
			t.Fatalf("the read removed %s: %v", filepath.Base(name), err)
		}
	}
	// No bridge: unavailable. An unreadable index: invalid, never echoed.
	if _, err := New("", "", nil).BackupIndex(); err != ErrUnavailable {
		t.Fatalf("no bridge = %v", err)
	}
	writeIndex(t, status, strings.Repeat("x", maxBackupIndexBytes+1))
	if _, err := svc.BackupIndex(); err != ErrInvalid {
		t.Fatalf("oversized index = %v", err)
	}
	// A missing index: written never, which the alerts tell apart by UpdatedAt.
	if err := os.Remove(filepath.Join(status, "backups")); err != nil {
		t.Fatal(err)
	}
	got, err = svc.BackupIndex()
	if err != nil || !got.UpdatedAt.IsZero() || got.State != BackupStateIdle {
		t.Fatalf("missing index = %+v, %v", got, err)
	}
}
