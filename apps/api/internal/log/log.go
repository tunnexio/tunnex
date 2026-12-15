// Package log provides structured logging (slog) and HTTP middleware that
// stamps every request with a correlation ID and emits a structured access log.
//
// This is a cross-cutting concern established in S0.1 so that every later story
// gets request-scoped, correlated logs for free — never retrofitted.
package log

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/tunnexio/tunnex/apps/api/internal/dbcheck"
)

// New builds a JSON slog.Logger at the given level ("debug"|"info"|"warn"|"error").
func New(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl, ReplaceAttr: RedactDatabaseErrors})
	return slog.New(handler)
}

// RedactDatabaseErrors is the server logger's last line of defence for BYODB-UX-1 D7: any logged value
// that carries a database connection error (whose text names the database user, database and host) is
// replaced with the redacted code, whatever the call site wrote. Other values are unchanged.
func RedactDatabaseErrors(_ []string, a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		if redacted, ok := dbcheck.RedactLogText(v.String()); ok {
			return slog.String(a.Key, redacted)
		}
	case slog.KindAny:
		if err, ok := v.Any().(error); ok && dbcheck.IsConnectionError(err) {
			return slog.String(a.Key, dbcheck.SafeError(err))
		}
	}
	return a
}

// Requests returns middleware that logs one structured line per request,
// including the chi request ID, method, path, status, and duration.
//
// It relies on chi's middleware.RequestID running earlier in the chain so that
// middleware.GetReqID(ctx) is populated.
func Requests(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

			reqID := middleware.GetReqID(r.Context())
			// Surface the correlation ID to clients for support/debugging.
			if reqID != "" {
				ww.Header().Set("X-Request-ID", reqID)
			}

			next.ServeHTTP(ww, r)

			logger.LogAttrs(r.Context(), slog.LevelInfo, "http_request",
				slog.String("request_id", SafeText(reqID)),
				slog.String("method", SafeText(r.Method)),
				slog.String("path", SafeText(r.URL.Path)),
				slog.Int("status", ww.Status()),
				slog.Int("bytes", ww.BytesWritten()),
				slog.Duration("duration", time.Since(start)),
				slog.String("remote", SafeText(r.RemoteAddr)),
			)
		})
	}
}

// FromContext is a placeholder for request-scoped logger retrieval used by later
// stories; for now it returns the default logger.
func FromContext(_ context.Context) *slog.Logger { return slog.Default() }

// SafeText bounds request-derived log values and removes display controls even
// when a caller supplies a non-JSON handler. Explicit CR/LF replacements also
// let static analyzers verify the single-line guarantee.
func SafeText(value string) string {
	var out strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if out.Len()+utf8.RuneLen(r) > 2048 {
			break
		}
		out.WriteRune(r)
	}
	return strings.ReplaceAll(strings.ReplaceAll(out.String(), "\n", " "), "\r", " ")
}
