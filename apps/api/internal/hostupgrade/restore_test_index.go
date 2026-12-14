package hostupgrade

import (
	"strconv"
	"time"
)

// BKP-UX-3 D6. The host records its last restore test in the same index. These
// keys are new: the BKP-UX-1 parser drops them, and an index without them reads
// as no test recorded.

const (
	RestoreTestPassed = "passed"
	RestoreTestFailed = "failed"

	restoreTestReasonFallback = "restore_failed"
	maxRestoreTestSeconds     = 86400
)

var (
	restoreTestReasons = map[string]bool{"backup_damaged": true, "wrong_master_key": true, "manifest_refused": true,
		"restore_failed": true, "schema_mismatch": true, "sanity_check_failed": true, "cleanup_failed": true,
		"database_unreachable": true}
	restoreTestSkipReasons = map[string]bool{"no_backup": true, "external_database": true, "disk_space_low": true,
		"upgrade_running": true, "backup_running": true, "restore_running": true, "api_unavailable": true,
		"identifiers_refused": true}
)

// RestoreTestRecord is the last completed restore test and the last skip newer
// than it. Zero values mean the host did not say.
type RestoreTestRecord struct {
	At         time.Time
	Result     string
	Reason     string
	Dump       string
	Seconds    int
	HasSeconds bool
	SkippedAt  time.Time
	SkipReason string
}

// accept reads one restore-test key. It reports whether the key is one of
// them and its value was taken; the caller keeps the first accepted value.
func (r *RestoreTestRecord) accept(key, value string) bool {
	switch key {
	case "restore_test_at":
		at, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return false
		}
		r.At = at.UTC()
	case "restore_test_result":
		if value != RestoreTestPassed && value != RestoreTestFailed {
			return false
		}
		r.Result = value
	case "restore_test_reason":
		r.Reason = value
	case "restore_test_dump":
		if !backupDumpName(value) {
			return false
		}
		r.Dump = value
	case "restore_test_seconds":
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 || n > maxRestoreTestSeconds {
			return false
		}
		r.Seconds, r.HasSeconds = n, true
	case "restore_test_skipped_at":
		at, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return false
		}
		r.SkippedAt = at.UTC()
	case "restore_test_skip_reason":
		if !restoreTestSkipReasons[value] {
			return false
		}
		r.SkipReason = value
	default:
		return false
	}
	return true
}

// normalized drops a half-recorded test or skip and closes the reason sets.
func (r RestoreTestRecord) normalized() RestoreTestRecord {
	out := RestoreTestRecord{}
	if !r.At.IsZero() && r.Result != "" {
		out.At, out.Result, out.Dump, out.Seconds, out.HasSeconds = r.At, r.Result, r.Dump, r.Seconds, r.HasSeconds
		if r.Result == RestoreTestFailed {
			out.Reason = restoreTestReasonFallback
			if restoreTestReasons[r.Reason] {
				out.Reason = r.Reason
			}
		}
	}
	// A skip is reported only when it is newer than the last test.
	if !r.SkippedAt.IsZero() && r.SkipReason != "" && (out.At.IsZero() || r.SkippedAt.After(out.At)) {
		out.SkippedAt, out.SkipReason = r.SkippedAt, r.SkipReason
	}
	return out
}

// BackupIndex reads the host's index for the alerts and the metric. Unlike
// Backups it has no side effects: a pending request and stale staging files are
// left to the API's own reads. A run that stopped writing for fifteen minutes
// is still reported failed, as Backups does.
func (s *Service) BackupIndex() (Backups, error) {
	if !s.Available() {
		return Backups{}, ErrUnavailable
	}
	index, err := readBackupIndex(s.backupIndexPath())
	if err != nil {
		return Backups{}, err
	}
	if index.State == BackupStateRunning && !index.UpdatedAt.IsZero() && s.now().Sub(index.UpdatedAt) > staleBackupRequestAfter {
		index.State, index.ReasonCode = BackupStateFailed, backupReasonFallback
	}
	return index, nil
}
