package backupschedule

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// BKP-UX-3 D5: how often the server proves that its newest verified backup
// restores, by restoring it into a scratch database. The console writes it, the
// host's daily run reads it through `backupctl restore-test-setting`.
const (
	RestoreTestOff     = "off"
	RestoreTestWeekly  = "weekly"
	RestoreTestMonthly = "monthly"

	// RestoreTestKey is its row in system_settings. Its own row: the schedule's
	// value has a strict form older host scripts parse.
	RestoreTestKey = "backup_restore_test"

	// RestoreTestAuditAction is the deployment audit action of a changed setting.
	RestoreTestAuditAction = "control_plane.backup_restore_test_updated"
)

func ValidRestoreTest(value string) bool {
	switch value {
	case RestoreTestOff, RestoreTestWeekly, RestoreTestMonthly:
		return true
	}
	return false
}

// DefaultRestoreTest is the setting of an install that never saved one: on
// (weekly) while scheduled backups are on, off when they are off.
func DefaultRestoreTest(schedule string) string {
	if schedule == Off {
		return RestoreTestOff
	}
	return RestoreTestWeekly
}

// ReadRestoreTest returns the effective setting. A database error is returned
// as it is; a missing or unreadable value is the default.
func ReadRestoreTest(ctx context.Context, q Reader) (string, error) {
	value, err := q.GetSystemSetting(ctx, RestoreTestKey)
	switch {
	case err == nil && ValidRestoreTest(value):
		return value, nil
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return "", err
	}
	schedule, err := Read(ctx, q)
	if err != nil {
		return "", err
	}
	return DefaultRestoreTest(schedule.Schedule), nil
}
