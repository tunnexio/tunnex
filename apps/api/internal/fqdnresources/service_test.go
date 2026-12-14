package fqdnresources

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

func intPtr(v int) *int { return &v }

func TestValidRejectsHalfPortRanges(t *testing.T) {
	for _, in := range []Input{
		{Name: "api", FQDN: "api.example.test", Protocol: "tcp", PortLow: intPtr(443)},
		{Name: "api", FQDN: "api.example.test", Protocol: "udp", PortHigh: intPtr(53)},
	} {
		if err := valid(&in); err == nil {
			t.Fatalf("half port range %+v was accepted", in)
		}
	}
	if err := valid(&Input{Name: "api", FQDN: "api.example.test", Protocol: "tcp", PortLow: intPtr(443), PortHigh: intPtr(443)}); err != nil {
		t.Fatalf("complete TCP port range rejected: %v", err)
	}
}

func TestMutationTokenCanonicalizesPorts(t *testing.T) {
	current := Resource{ID: uuid.New(), UpdatedAt: time.Date(2026, 8, 28, 0, 0, 0, 0, time.UTC)}
	impact := Impact{ReferencingRuleIDs: []uuid.UUID{uuid.New()}}
	aLow, aHigh := 443, 8443
	bLow, bHigh := 443, 8443
	a := Input{FQDN: "api.example.test", Protocol: "tcp", PortLow: &aLow, PortHigh: &aHigh}
	b := Input{FQDN: "api.example.test", Protocol: "tcp", PortLow: &bLow, PortHigh: &bHigh}
	if got, want := mutationToken(current, a, impact), mutationToken(current, b, impact); got != want {
		t.Fatalf("equal dereferenced ports produced distinct tokens: %q != %q", got, want)
	}
	changed := 8444
	b.PortHigh = &changed
	if mutationToken(current, a, impact) == mutationToken(current, b, impact) {
		t.Fatal("changed port did not change token")
	}
	b.PortLow, b.PortHigh = nil, nil
	if mutationToken(current, a, impact) == mutationToken(current, b, impact) {
		t.Fatal("nil ports did not change token")
	}
}

func TestValidApplicationPathRequiresClosedPorts(t *testing.T) {
	base := Input{Name: "app", FQDN: "app.office.test", Protocol: "tcp", PortLow: intPtr(443), PortHigh: intPtr(443), Context: &Context{SiteID: uuid.New(), GatewayID: uuid.New()}, ApplicationIPsecPath: &ApplicationIPsecPath{ConnectionID: uuid.New(), ConfigurationRevision: 1}}
	if err := valid(&base); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"any", "tcp", "udp"} {
		bad := base
		bad.Protocol = proto
		bad.PortLow = nil
		bad.PortHigh = nil
		if err := valid(&bad); err == nil {
			t.Fatal("unbounded application service accepted", proto)
		}
	}
}

// FQDN-UX-1 D14: the server limits are the console limits (name 100, label
// 60), counted in characters, not bytes.
func TestValidNameAndLabelLimitsMatchConsole(t *testing.T) {
	label := func(s string) *string { return &s }
	ok := []Input{
		{Name: strings.Repeat("a", 100), FQDN: "api.example.test", Protocol: "any"},
		{Name: strings.Repeat("é", 100), FQDN: "api.example.test", Protocol: "any", Label: label(strings.Repeat("é", 60))},
	}
	for _, in := range ok {
		if err := valid(&in); err != nil {
			t.Fatalf("within limits refused: %v", err)
		}
	}
	bad := []Input{
		{Name: strings.Repeat("a", 101), FQDN: "api.example.test", Protocol: "any"},
		{Name: "api", FQDN: "api.example.test", Protocol: "any", Label: label(strings.Repeat("a", 61))},
	}
	for _, in := range bad {
		if err := valid(&in); err == nil {
			t.Fatalf("over the limit accepted: name=%d label=%v", len(in.Name), in.Label != nil)
		}
	}
}

// FQDN-UX-1 D8: no driver text reaches the console, whatever the constraint.
func TestWriteErrNeverEchoesDatabaseText(t *testing.T) {
	cases := map[string]*pgconn.PgError{
		"fqdn_resource_hostname_in_use":     {Code: "23505", ConstraintName: "fqdn_resources_org_fqdn_live_key", Message: "duplicate key value violates unique constraint"},
		"fqdn_resource_name_in_use":         {Code: "23505", ConstraintName: "fqdn_resources_org_name_live_key", Message: "duplicate key"},
		"fqdn_resource_answer_limit":        {Code: "P0001", Message: "FQDN answer generation exceeds the 32-address limit"},
		"fqdn_resolver_gateway_not_in_site": {Code: "P0001", Message: "FQDN resolver context must be an active gateway bound to the selected site in this organization"},
		"fqdn_resource_conflict":            {Code: "23514", ConstraintName: "some_future_check", Message: "new row violates check constraint"},
	}
	for want, pg := range cases {
		err := writeErr(pg)
		var e *apierr.Error
		if !errors.As(err, &e) || e.Code != want {
			t.Fatalf("%s: got %v", want, err)
		}
		if strings.Contains(e.Message, pg.Message) || strings.Contains(e.Message, "constraint") || strings.Contains(e.Message, "duplicate key") {
			t.Fatalf("%s leaks database text: %q", want, e.Message)
		}
	}
	plain := errors.New("connection reset")
	if writeErr(plain) != plain {
		t.Fatal("non-database errors must pass through unchanged")
	}
}
