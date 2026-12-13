package backupschedule

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// keyedReader answers per key, so the restore-test setting and the schedule it
// defaults from can be stored independently.
type keyedReader map[string]any

func (k keyedReader) GetSystemSetting(_ context.Context, key string) (string, error) {
	switch v := k[key].(type) {
	case string:
		return v, nil
	case error:
		return "", v
	default:
		return "", pgx.ErrNoRows
	}
}

func TestRestoreTestValues(t *testing.T) {
	for _, ok := range []string{RestoreTestOff, RestoreTestWeekly, RestoreTestMonthly} {
		if !ValidRestoreTest(ok) {
			t.Fatalf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "daily", "Weekly", "weekly ", "on", "monthly:1"} {
		if ValidRestoreTest(bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// BKP-UX-3 D5: with no row the test is weekly while the schedule is on, and off
// when the schedule is off. A saved value wins either way; a value that is not
// understood is no row.
func TestReadRestoreTestDefaultsFromTheSchedule(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		r    keyedReader
		want string
	}{
		"nothing saved":              {keyedReader{}, RestoreTestWeekly},
		"schedule off, nothing else": {keyedReader{SettingKey: "off:7"}, RestoreTestOff},
		"schedule weekly":            {keyedReader{SettingKey: "weekly:4"}, RestoreTestWeekly},
		"saved monthly":              {keyedReader{RestoreTestKey: "monthly"}, RestoreTestMonthly},
		"saved off, schedule daily":  {keyedReader{RestoreTestKey: "off", SettingKey: "daily:7"}, RestoreTestOff},
		"saved weekly, schedule off": {keyedReader{RestoreTestKey: "weekly", SettingKey: "off:7"}, RestoreTestWeekly},
		"garbage, schedule off":      {keyedReader{RestoreTestKey: "hourly", SettingKey: "off:7"}, RestoreTestOff},
		"garbage, nothing else":      {keyedReader{RestoreTestKey: "weekly;DROP"}, RestoreTestWeekly},
	} {
		got, err := ReadRestoreTest(ctx, tc.r)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %q, %v; want %q", name, got, err, tc.want)
		}
	}
	// A database that cannot be read is an error, not a default.
	if _, err := ReadRestoreTest(ctx, keyedReader{RestoreTestKey: errors.New("connection refused")}); err == nil {
		t.Fatal("an unreadable restore-test row read as a default")
	}
	if _, err := ReadRestoreTest(ctx, keyedReader{SettingKey: errors.New("connection refused")}); err == nil {
		t.Fatal("an unreadable schedule row read as a default")
	}
}
