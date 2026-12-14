package backupschedule

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

type fakeReader struct {
	value string
	err   error
}

func (f fakeReader) GetSystemSetting(context.Context, string) (string, error) { return f.value, f.err }

func TestDefaultIsDailyKeepSeven(t *testing.T) {
	if got := Default(); got.Schedule != Daily || got.Keep != 7 || !got.Valid() {
		t.Fatalf("default = %+v", got)
	}
}

func TestValid(t *testing.T) {
	for _, s := range []string{Off, Daily, Weekly, Monthly} {
		for _, keep := range []int{MinKeep, 7, MaxKeep} {
			if !(Setting{Schedule: s, Keep: keep}).Valid() {
				t.Fatalf("%s/%d refused", s, keep)
			}
		}
	}
	for _, bad := range []Setting{{"hourly", 7}, {"", 7}, {"Daily", 7}, {Daily, 0}, {Daily, -1}, {Daily, MaxKeep + 1}, {"unavailable", 7}} {
		if bad.Valid() {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestEncodeParseRoundTrip(t *testing.T) {
	for _, want := range []Setting{{Off, 1}, {Daily, 7}, {Weekly, 12}, {Monthly, 90}} {
		got, ok := Parse(want.Encode())
		if !ok || got != want {
			t.Fatalf("%+v -> %q -> %+v (%v)", want, want.Encode(), got, ok)
		}
	}
	for _, bad := range []string{"", "daily", "daily:", ":7", "daily:0", "daily:91", "daily:7:1", "hourly:7", "daily:seven", "daily: 7", "daily:+7", "daily:07"} {
		if got, ok := Parse(bad); ok {
			t.Fatalf("%q parsed as %+v", bad, got)
		}
	}
}

// An install that never saved the setting, and one whose stored value is not
// understood, read as daily/7: the failure that matters is having no backup.
func TestReadFallsBackToTheDefault(t *testing.T) {
	ctx := context.Background()
	if got, err := Read(ctx, fakeReader{err: pgx.ErrNoRows}); err != nil || got != Default() {
		t.Fatalf("no row = %+v, %v", got, err)
	}
	if got, err := Read(ctx, fakeReader{value: "garbage"}); err != nil || got != Default() {
		t.Fatalf("garbage = %+v, %v", got, err)
	}
	if got, err := Read(ctx, fakeReader{value: "weekly:4"}); err != nil || got != (Setting{Weekly, 4}) {
		t.Fatalf("stored = %+v, %v", got, err)
	}
	// A database that cannot be read is an error, not a default.
	if _, err := Read(ctx, fakeReader{err: errors.New("connection refused")}); err == nil {
		t.Fatal("an unreadable database read as the default")
	}
}
