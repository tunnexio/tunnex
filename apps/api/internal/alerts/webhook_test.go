package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/alerts/safedial"
	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

type opener string

func (o opener) Open(_ string) ([]byte, error) { return []byte(o), nil }

type timeoutMailer struct{}

func (timeoutMailer) Send(context.Context, mail.Message) error { return context.DeadlineExceeded }
func (timeoutMailer) Kind() string                             { return "timeout-test" }

func TestWebhookSenderUsesSealedEndpointAndJSON(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request=%s content-type=%q", request.Method, request.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(request.Body)
		if string(body) != `{"event":"agent.offline"}` {
			t.Errorf("body=%q", body)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)
	sender := NewWebhookSender(opener(server.URL))
	status, err := sender.Send(context.Background(), sqlc.AlertDestination{ID: uuid.New(), EndpointSealed: []byte("sealed"), AllowPrivate: true}, []byte(`{"event":"agent.offline"}`))
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("send status=%d err=%v", status, err)
	}
}

func TestProviderTransportPayloadsKeepSecretsOutOfPayloadExceptProviderContract(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"key":"agent.offline","severity":"critical","dedup_key":"agent:42","subject":"Agent 42 is offline"}`)
	tests := []struct {
		kind          string
		secret        string
		wantURL       string
		wantHeader    string
		wantBodyField string
	}{
		{kind: "slack", secret: "https://hooks.example/slack", wantURL: "https://hooks.example/slack", wantBodyField: "text"},
		{kind: "discord", secret: "https://hooks.example/discord", wantURL: "https://hooks.example/discord", wantBodyField: "content"},
		{kind: "google_chat", secret: "https://hooks.example/chat", wantURL: "https://hooks.example/chat", wantBodyField: "cardsV2"},
		{kind: "teams", secret: "https://hooks.example/teams", wantURL: "https://hooks.example/teams", wantBodyField: "attachments"},
		{kind: "pagerduty", secret: "routing-key", wantURL: "https://events.pagerduty.com/v2/enqueue", wantBodyField: "routing_key"},
		{kind: "opsgenie", secret: "api-key", wantURL: "https://api.opsgenie.com/v2/alerts", wantHeader: "GenieKey api-key", wantBodyField: "alias"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.kind, func(t *testing.T) {
			t.Parallel()
			url, body, headers, err := transportRequest(tt.kind, tt.secret, payload, "cp.example.com", "https://cp.example.com")
			if err != nil || url != tt.wantURL {
				t.Fatalf("url=%q err=%v", url, err)
			}
			if tt.wantHeader != "" && headers["Authorization"] != tt.wantHeader {
				t.Fatalf("authorization=%q", headers["Authorization"])
			}
			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			if _, ok := decoded[tt.wantBodyField]; !ok {
				t.Fatalf("body=%s missing %q", body, tt.wantBodyField)
			}
		})
	}
}

func TestDestinationHostUsesProviderSpecificWriteOnlyCredentials(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   DestinationInput
		want string
	}{
		{name: "webhook", in: DestinationInput{Kind: "webhook", Endpoint: "https://hooks.example/alert"}, want: "hooks.example"},
		{name: "pagerduty", in: DestinationInput{Kind: "pagerduty", Endpoint: "routing-key"}, want: "events.pagerduty.com"},
		{name: "opsgenie", in: DestinationInput{Kind: "opsgenie", Endpoint: "api-key"}, want: "api.opsgenie.com"},
		{name: "email", in: DestinationInput{Kind: "email", Endpoint: "ops@example.test"}, want: "example.test"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := destinationHost(tt.in)
			if err != nil || got != tt.want {
				t.Fatalf("host=%q err=%v", got, err)
			}
		})
	}
	if _, err := destinationHost(DestinationInput{Kind: "email", Endpoint: "ops@example.test", AllowPrivate: true}); !errors.Is(err, ErrInvalidDestination) {
		t.Fatalf("private email target error=%v, want invalid destination", err)
	}
}

func TestWebhookSenderRefusesPlainHTTPWithoutPrivateOptIn(t *testing.T) {
	t.Parallel()
	sender := NewWebhookSender(opener("http://hooks.example/alert"))
	_, err := sender.Send(context.Background(), sqlc.AlertDestination{EndpointSealed: []byte("sealed")}, []byte(`{}`))
	if testFailureCode(err, 0) != "blocked" || err.Error() != "alert delivery blocked" {
		t.Fatalf("plain HTTP error=%v, want stable blocked failure", err)
	}
}

func TestWebhookSenderNeverReturnsSecretURLOnNetworkFailure(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	secretURL := server.URL + "/secret-token"
	server.Close()
	sender := NewWebhookSender(opener(secretURL))
	_, err := sender.Send(context.Background(), sqlc.AlertDestination{EndpointSealed: []byte("sealed"), AllowPrivate: true}, []byte(`{}`))
	if err == nil || err.Error() != "alert delivery network" {
		t.Fatalf("network error=%v, want stable network failure", err)
	}
	if strings.Contains(err.Error(), secretURL) || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("network error disclosed endpoint: %v", err)
	}
}

func TestDeliveryTimeoutsKeepTheirStableClassification(t *testing.T) {
	t.Parallel()
	dnsTimeout := errors.Join(safedial.ErrDestinationDNS, context.DeadlineExceeded)
	if got := deliveryFailureCode(dnsTimeout, 0); got != "timeout" {
		t.Fatalf("DNS timeout classified as %q, want timeout", got)
	}
	sender := NewWebhookSender(opener("ops@example.test"), timeoutMailer{})
	_, err := sender.Send(context.Background(), sqlc.AlertDestination{Kind: "email", EndpointSealed: []byte("sealed")}, []byte(`{}`))
	if err == nil || err.Error() != "alert delivery timeout" {
		t.Fatalf("email timeout error=%v, want stable timeout", err)
	}
}

// SMOKE-FIX-1 F13: an alert mail names the condition in words, the organization, the server and the time,
// links to the console, and never shows the signal key.
func TestAlertEmailIsBrandedAndPlain(t *testing.T) {
	observed := time.Date(2026, 12, 16, 15, 44, 0, 0, time.UTC)
	payload, _ := json.Marshal(Event{Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "gateway:x:offline", Subject: "Gateway gw-b is not reporting", Resource: &ResourceRef{Type: "gateway", ID: "x", Name: "gw-b"}, OrgName: "Acme", ObservedAt: &observed})
	msg := alertEmail("ops@acme.com", payload, "smoke.tunnex.app", "https://smoke.tunnex.app")
	if msg.Subject != "[Critical] Gateway gw-b is offline · smoke.tunnex.app" {
		t.Fatalf("subject = %q", msg.Subject)
	}
	for _, want := range []string{"Organization: Acme", "Since: 2026-12-16 15:44 UTC", "https://smoke.tunnex.app/alerts"} {
		if !strings.Contains(msg.Text, want) {
			t.Fatalf("text lacks %q:\n%s", want, msg.Text)
		}
	}
	if strings.Contains(msg.Text, "gateway.offline") || strings.Contains(msg.HTML, "gateway.offline") || msg.HTML == "" {
		t.Fatal("signal key shown or no HTML part")
	}
	resolvedPayload, _ := json.Marshal(Event{Key: EventGatewayOffline, Severity: SeverityCritical, State: EventStateResolved, Subject: "Resolved: Gateway gw-b is not reporting", Resource: &ResourceRef{Type: "gateway", Name: "gw-b"}})
	resolved := alertEmail("ops@acme.com", resolvedPayload, "smoke.tunnex.app", "")
	if !strings.HasPrefix(resolved.Subject, "[Resolved] Gateway gw-b is back online") || strings.Contains(resolved.Text, "Open in console") {
		t.Fatalf("resolved mail = %q", resolved.Subject)
	}
}

// The destination test mail says it is a test, not "the agent has not reported".
func TestAlertEmailForDestinationTest(t *testing.T) {
	msg := alertEmail("ops@acme.com", []byte(`{"key":"agent.offline","severity":"info","dedup_key":"tunnex.alert.test","subject":"Tunnex alert destination test"}`), "cp.example.com", "")
	if !strings.Contains(msg.Subject, "Test alert from Tunnex") || strings.Contains(msg.Text, "has not reported") {
		t.Fatalf("test mail = %q\n%s", msg.Subject, msg.Text)
	}
}
