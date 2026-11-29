package apierr

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSafeLogTextIsBoundedAndSingleLine(t *testing.T) {
	got := safeLogText("first\r\nsecond\tthird")
	if strings.ContainsAny(got, "\r\n\t") || got != "first  second third" {
		t.Fatalf("safeLogText=%q", got)
	}
	if got := safeLogText(strings.Repeat("x", 4096)); len(got) > 2048 {
		t.Fatalf("safeLogText length=%d", len(got))
	}
}

func TestWriteSendsRetryAfterOnlyWhenSet(t *testing.T) {
	limited := New(http.StatusTooManyRequests, "limited", "try later")
	limited.RetryAfter = 17
	for _, c := range []struct {
		err  *Error
		want string
	}{{limited, "17"}, {New(http.StatusTooManyRequests, "limited", "try later"), ""}} {
		w := httptest.NewRecorder()
		Write(w, httptest.NewRequest(http.MethodPost, "/", nil), c.err)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != c.want {
			t.Fatalf("status=%d Retry-After=%q want %q", w.Code, w.Header().Get("Retry-After"), c.want)
		}
	}
}
