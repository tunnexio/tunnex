package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"
)

var errRestoreTestSettingUnreadable = errors.New("backupctl could not read the restore test setting from the database. " +
	"Check that the database is running and reachable from the API container.")

// writeRestoreTestSetting prints the effective restore-test setting for the
// host's daily run (BKP-UX-3 D5): exactly `restore_test=<off|weekly|monthly>`.
// On refusal nothing is written to out, and the host tests weekly.
func writeRestoreTestSetting(ctx context.Context, databaseURL string, out io.Writer) error {
	if strings.TrimSpace(databaseURL) == "" {
		return errRestoreTestSettingUnreadable
	}
	ctx, cancel := context.WithTimeout(ctx, manifestDatabaseTimeout)
	defer cancel()
	pool, err := dbconn.NewPool(ctx, databaseURL)
	if err != nil {
		return errRestoreTestSettingUnreadable
	}
	defer pool.Close()
	setting, err := backupschedule.ReadRestoreTest(ctx, sqlc.New(pool))
	if err != nil {
		return errRestoreTestSettingUnreadable
	}
	if _, err := fmt.Fprintf(out, "restore_test=%s\n", setting); err != nil {
		return fmt.Errorf("write restore test setting: %w", err)
	}
	return nil
}
