package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// BKP-UX-3 D5: the host's daily run asks whether a restore test is wanted. An
// unreadable database is exit 1 with nothing on stdout; the host then tests
// weekly. The answer never carries the database address.
func TestRestoreTestSettingRefusesAnUnreachableDatabase(t *testing.T) {
	var out bytes.Buffer
	dsn := "postgres://tunnex:s3cret-password@127.0.0.1:1/tunnex?sslmode=disable&connect_timeout=2"
	err := writeRestoreTestSetting(context.Background(), dsn, &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("setting printed without a readable database: %v, %q", err, out.String())
	}
	if !strings.Contains(err.Error(), "could not read the restore test setting") ||
		strings.Contains(err.Error(), "s3cret-password") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("refusal = %v", err)
	}
	out.Reset()
	if err = writeRestoreTestSetting(context.Background(), "", &out); err == nil || out.Len() != 0 {
		t.Fatalf("setting printed without a database address: %v", err)
	}
}

// Exactly one line, so an older host script that reads `backupctl schedule`
// is never handed a third line.
func TestRestoreTestSettingPrintsExactlyOneLine(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	dsn := pool.Config().ConnString()
	want := func(text string) {
		t.Helper()
		var out bytes.Buffer
		if err := writeRestoreTestSetting(ctx, dsn, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != text {
			t.Fatalf("output = %q, want %q", out.String(), text)
		}
	}
	want("restore_test=weekly\n")
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO system_settings (key, value) VALUES ('backup_schedule', 'off:7')`)
	want("restore_test=off\n")
	exec(`INSERT INTO system_settings (key, value) VALUES ('backup_restore_test', 'monthly')`)
	want("restore_test=monthly\n")
	exec(`UPDATE system_settings SET value='weekly; reboot' WHERE key='backup_restore_test'`)
	want("restore_test=off\n")
	// The schedule's own output is unchanged by the new row.
	var schedule bytes.Buffer
	if err := writeSchedule(ctx, dsn, &schedule); err != nil || schedule.String() != "schedule=off\nkeep=7\n" {
		t.Fatalf("schedule = %q, %v", schedule.String(), err)
	}
}
