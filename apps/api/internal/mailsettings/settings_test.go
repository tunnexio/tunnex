package mailsettings

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

func TestCandidateKeepsSecretAndRefusesDestinationChange(t *testing.T) {
	current := mail.Config{Host: "smtp.example.test", Port: "587", From: "sender@example.com", Username: "sender", Password: "private-marker"}
	in := Update{Revision: 0, Enabled: true, Host: current.Host, Port: 587, From: current.From, Username: current.Username, PasswordAction: "keep"}
	next, err := prepare(current, in)
	if err != nil || next.Password != current.Password {
		t.Fatal("unchanged destination did not preserve password", err)
	}
	in.Host = "different.example.test"
	if _, err = prepare(current, in); err == nil {
		t.Fatal("existing password followed changed destination")
	}
	in.PasswordAction = "replace"
	in.Password = "new-marker"
	if next, err = prepare(current, in); err != nil || next.Password != in.Password {
		t.Fatal("explicit replacement failed", err)
	}
}

func TestViewNeverReturnsSecrets(t *testing.T) {
	view := viewOf(mail.Config{Host: "smtp.example.test", Password: "private-marker"}, 3)
	raw, err := json.Marshal(view)
	if err != nil || strings.Contains(string(raw), "private-marker") || strings.Contains(string(raw), `"password":`) {
		t.Fatal("secret leaked")
	}
	if !view.PasswordConfigured || view.Source != "server" || view.Revision != 3 {
		t.Fatal("missing safe metadata")
	}
}

func TestInvalidSMTPDoesNotBecomeSavedConfiguration(t *testing.T) {
	valid := Update{Enabled: true, Host: "smtp.example.test", Port: 587, From: "sender@example.com", PasswordAction: "clear"}
	for _, modify := range []func(*Update){
		func(v *Update) { v.Host = "smtp.example.test/path" },
		func(v *Update) { v.From = "bad\r\nBCC: other@example.test" },
		func(v *Update) { v.Port = 0 },
		func(v *Update) { v.Port = 465 },
		func(v *Update) { v.PasswordAction = "unknown" },
		func(v *Update) { v.Username = "user\nname" },
	} {
		in := valid
		modify(&in)
		if _, err := prepare(mail.Config{}, in); err == nil {
			t.Fatal("invalid candidate accepted")
		}
	}
}

// SMOKE-FIX-1 F9: the old installation default and other reserved domains are refused with a reason; an
// empty sender falls back to an email-address username.
func TestSenderMustBeOnARealDomain(t *testing.T) {
	base := Update{Enabled: true, Host: "smtp.example.com", Port: 587, PasswordAction: "clear"}
	for _, from := range []string{"no-reply@tunnex.local", "a@b.test", "x@host.invalid", "x@localhost", "x@[10.0.0.1]", "x@10.0.0.1"} {
		in := base
		in.From = from
		if _, err := prepare(mail.Config{}, in); err == nil || !strings.Contains(err.Error(), "real domain") {
			t.Fatalf("sender %q accepted or unexplained: %v", from, err)
		}
	}
	in := base
	in.Username = "ops@acme.com"
	cfg, err := prepare(mail.Config{}, in)
	if err != nil || mail.SenderAddress(cfg) != "ops@acme.com" {
		t.Fatalf("empty sender did not fall back to the username: %v %q", err, mail.SenderAddress(cfg))
	}
	in.Username = "apikey"
	if _, err := prepare(mail.Config{}, in); err == nil {
		t.Fatal("no sender and a non-address username accepted")
	}
}
