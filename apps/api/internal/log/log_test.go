package log

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func TestSafeTextBoundsAndRemovesDisplayControls(t *testing.T) {
	for _, input := range []string{"ok\r\nforged\tentry\x1b[0m", "a\u2028b\u2029c\u202ed", strings.Repeat("界", 3000), string([]byte{0xff, '\n'})} {
		got := SafeText(input)
		if len(got) > 2048 || !utf8.ValidString(got) {
			t.Fatalf("invalid bounded UTF-8 log value: %d bytes", len(got))
		}
		for _, r := range got {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
				t.Fatalf("display control survived: %q", got)
			}
		}
	}
	if got := SafeText("GET /sites?name=Mumbai"); got != "GET /sites?name=Mumbai" {
		t.Fatalf("ordinary diagnostic changed: %q", got)
	}
}

// BYODB-UX-1 D7: whatever a call site writes, a database connection error never reaches the log with the
// database's user, name or host; other errors are unchanged.
func TestServerLoggerRedactsDatabaseConnectionErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, connErr := pgx.Connect(ctx, "postgres://secret_user:pw@127.0.0.1:1/secret_db?sslmode=disable&connect_timeout=1")
	if connErr == nil {
		t.Skip("something listens on port 1")
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: RedactDatabaseErrors}))
	logger.Error("tick_failed", slog.String("error", fmt.Errorf("list due: %w", connErr).Error()), slog.Any("cause", connErr),
		slog.Group("g", slog.String("error", connErr.Error())), slog.String("other", "webhook dial tcp 10.0.0.9:443: refused"))
	out := buf.String()
	if strings.Contains(out, "secret") || strings.Contains(out, "127.0.0.1") {
		t.Fatalf("leaked: %s", out)
	}
	if !strings.Contains(out, "database_connection_failed") || !strings.Contains(out, "webhook dial tcp 10.0.0.9:443") {
		t.Fatalf("redaction too wide or missing: %s", out)
	}
}
