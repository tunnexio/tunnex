package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// BKP-UX-1 D9: the host's daily run asks for the setting. When the database
// cannot be read it gets exit 1 and nothing on stdout, and takes the backup.
func TestScheduleRefusesAnUnreachableDatabase(t *testing.T) {
	var out bytes.Buffer
	dsn := "postgres://tunnex:s3cret-password@127.0.0.1:1/tunnex?sslmode=disable&connect_timeout=2"
	err := writeSchedule(context.Background(), dsn, &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("schedule printed without a readable database: %v, %q", err, out.String())
	}
	if !strings.Contains(err.Error(), "could not read the backup schedule") ||
		strings.Contains(err.Error(), "s3cret-password") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("refusal = %v", err)
	}
	out.Reset()
	if err = writeSchedule(context.Background(), "", &out); err == nil || out.Len() != 0 {
		t.Fatalf("schedule printed without a database address: %v", err)
	}
}

func TestSchedulePrintsExactlyTwoLines(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	dsn := pool.Config().ConnString()
	want := func(text string) {
		t.Helper()
		var out bytes.Buffer
		if err := writeSchedule(ctx, dsn, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != text {
			t.Fatalf("output = %q, want %q", out.String(), text)
		}
	}
	// No row: an install that never saved the setting is daily, keep 7.
	want("schedule=daily\nkeep=7\n")
	if _, err := pool.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ('backup_schedule', 'monthly:30')`); err != nil {
		t.Fatal(err)
	}
	want("schedule=monthly\nkeep=30\n")
	if _, err := pool.Exec(ctx, `UPDATE system_settings SET value='off:1' WHERE key='backup_schedule'`); err != nil {
		t.Fatal(err)
	}
	want("schedule=off\nkeep=1\n")
	// A stored value that is not understood never reaches the host's shell.
	if _, err := pool.Exec(ctx, `UPDATE system_settings SET value='daily:7; reboot' WHERE key='backup_schedule'`); err != nil {
		t.Fatal(err)
	}
	want("schedule=daily\nkeep=7\n")
	if _, err := pool.Exec(ctx, `DROP TABLE system_settings`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeSchedule(ctx, dsn, &out); err == nil || out.Len() != 0 {
		t.Fatalf("schedule printed from an unreadable table: %v, %q", err, out.String())
	}
}
