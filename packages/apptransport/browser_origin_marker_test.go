package apptransport

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// SMOKE-FIX-1 F15: the connector's own refusals are marked for the public proxy and are not bare text.
func TestConnectorErrorsAreMarked(t *testing.T) {
	w := httptest.NewRecorder()
	connectorError(w, http.StatusBadGateway, ProxyErrorOriginUnreachable, "This application isn&#39;t responding")
	if w.Code != 502 || w.Header().Get(ProxyErrorHeader) != ProxyErrorOriginUnreachable || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("code=%d headers=%v", w.Code, w.Header())
	}
	if strings.Contains(w.Body.String(), "Application unavailable") {
		t.Fatal("bare wording kept")
	}
}
