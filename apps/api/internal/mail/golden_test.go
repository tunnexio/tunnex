package mail

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gomail "github.com/wneessen/go-mail"
)

var updateGolden = flag.Bool("update", false, "rewrite the email golden files")

// SMOKE-FIX-1 F13: every product mail, rendered from fixed inputs, compared byte for byte with a reviewed
// file. Run `go test ./internal/mail -run TestEmailGolden -update` after an intended change and review the
// diff: the files are what recipients see.
func TestEmailGolden(t *testing.T) {
	since := time.Date(2026, 12, 16, 15, 44, 0, 0, time.UTC)
	alert := AlertEmail{
		To: "ops@acme.com", Severity: "critical", Title: "Gateway gw-b is offline",
		Detail:   "The gateway has not reported to the control plane for 2 minutes. Devices and networks that use it cannot connect through it.",
		Resource: "Gateway gw-b", Organization: "Acme <Ops>", Server: "smoke.tunnex.app",
		ConsoleURL: "https://smoke.tunnex.app/alerts", Since: since,
	}
	// ALERT-UX-2 D2/D3: a resolved mail says what is true now and how long the condition lasted.
	resolved := alert
	resolved.Resolved = true
	resolved.Title = "Gateway gw-b is back online"
	resolved.Detail = "The gateway is reporting to the control plane again."
	resolved.Started = since
	resolved.Since = since.Add(73 * time.Second)
	resolved.StateWord = "Offline"
	resolved.ConsoleURL = "https://smoke.tunnex.app/alerts?view=history"
	unknownStart := resolved
	unknownStart.Started = time.Time{}
	local := alert
	local.ConsoleURL = ""
	cases := map[string]Message{
		"alert_firing":            AlertMessage(alert),
		"alert_resolved":          AlertMessage(resolved),
		"alert_no_link":           AlertMessage(local),
		"alert_resolved_no_start": AlertMessage(unknownStart),
		"smtp_test":               SMTPTestMessage("ops@acme.com"),
		"invite":                  InviteMessage("new@acme.com", acceptURL, "Acme"),
		"invite_resend":           ResendInviteMessage("new@acme.com", acceptURL, "Acme"),
		"password_reset":          PasswordResetMessage("a@acme.com", "https://vpn.acme.com/reset?token=T"),
		"verify_email":            VerifyEmailMessage("a@acme.com", "https://vpn.acme.com/verify?token=T"),
		"mfa_reset":               MFAResetMessage("a@acme.com"),
		"account_exists":          AccountExistsMessage("a@acme.com", "https://vpn.acme.com/reset?token=T"),
		"bootstrap_admin":         BootstrapAdminMessage("admin@acme.com", "ONE-TIME-PASSWORD"),
	}
	for name, msg := range cases {
		got := fmt.Sprintf("Subject: %s\n\n--- text ---\n%s\n\n--- html ---\n%s\n", msg.Subject, msg.Text, msg.HTML)
		path := filepath.Join("testdata", name+".golden")
		if *updateGolden {
			if err := os.MkdirAll("testdata", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", name, err)
		}
		if string(want) != got {
			t.Errorf("%s differs from %s; run with -update and review the diff", name, path)
		}
		if !strings.Contains(msg.HTML, "Tunnex · Connect everything. Trust nothing.") || !strings.Contains(msg.HTML, "cid:tunnex-logo") {
			t.Errorf("%s does not use the branded layout", name)
		}
	}
}

func TestAlertMailSubjectAndEscaping(t *testing.T) {
	msg := AlertMessage(AlertEmail{Severity: "critical", Title: "Gateway gw-b\r\nBcc: x@y is offline", Organization: "<script>", Server: "cp.example.com"})
	if msg.Subject != "[Critical] Gateway gw-b  Bcc: x@y is offline · cp.example.com" {
		t.Fatalf("subject = %q", msg.Subject)
	}
	if strings.Contains(msg.HTML, "<script>") || strings.Contains(msg.Text, "gateway.offline") {
		t.Fatal("unescaped value or signal key in the mail")
	}
	if strings.Contains(msg.HTML, "Open in console") {
		t.Fatal("button without a console address")
	}
}

func TestAlertWindow(t *testing.T) {
	at := func(s string) time.Time { v, _ := time.Parse("2006-01-02 15:04:05", s); return v }
	for _, tc := range []struct{ start, end, want string }{
		{"2026-12-16 19:12:10", "2026-12-16 19:13:20", "Offline 19:12 → 19:13 UTC (1 min)"},
		{"2026-12-16 19:12:10", "2026-12-16 19:12:40", "Offline 19:12 → 19:12 UTC (under 1 min)"},
		{"2026-12-16 23:58:00", "2026-12-17 00:03:00", "Offline 2026-12-16 23:58 → 2026-12-17 00:03 UTC (5 min)"},
		{"2026-12-16 10:00:00", "2026-12-16 12:05:00", "Offline 10:00 → 12:05 UTC (2 h 5 min)"},
		{"2026-12-13 10:00:00", "2026-12-16 14:00:00", "Offline 2026-12-13 10:00 → 2026-12-16 14:00 UTC (3 d 4 h)"},
	} {
		if got := AlertWindow("Offline", at(tc.start), at(tc.end)); got != tc.want {
			t.Errorf("%s → %s = %q, want %q", tc.start, tc.end, got, tc.want)
		}
	}
	if AlertWindow("Offline", time.Time{}, at("2026-12-16 19:13:00")) != "" {
		t.Fatal("an unknown start must not produce a duration")
	}
	rows := AlertFacts(AlertEmail{Severity: "critical", Resolved: true, Since: at("2026-12-16 19:13:00")})
	if rows[0] != [2]string{"Status", "Resolved (was Critical)"} || rows[1] != [2]string{"Resolved at", "2026-12-16 19:13 UTC"} {
		t.Fatalf("rows = %v", rows)
	}
}

func TestClassifyFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want FailureCategory
	}{
		{&gomail.SendError{Reason: gomail.ErrSMTPMailFrom}, FailureSender},
		{fmt.Errorf("smtp send to x: %w", &gomail.SendError{Reason: gomail.ErrSMTPRcptTo}), FailureRecipient},
		{&gomail.SendError{Reason: gomail.ErrSMTPData}, FailureRefused},
		{errors.New("smtp send to x: SMTP AUTH failed: 535 bad credentials for user@acme.com"), FailureAuth},
		{errors.New("STARTTLS mode set to: \"TLSMandatory\", but target host does not support STARTTLS"), FailureTLS},
		{errors.New("dial failed: dial tcp: lookup smtp.nowhere: no such host"), FailureConnection},
		{errors.New("dial tcp 1.2.3.4:587: i/o timeout"), FailureTimeout},
		{errors.New("something else"), FailureUnknown},
	} {
		got, _ := ClassifyFailure(tc.err)
		if got != tc.want {
			t.Errorf("%v: got %s want %s", tc.err, got, tc.want)
		}
		if msg := FailureMessage(got, ""); strings.Contains(msg, "user@acme.com") || strings.Contains(msg, "535") || !strings.HasSuffix(msg, "Saved settings were not changed.") {
			t.Errorf("message leaks or lacks the footer: %q", msg)
		}
	}
}

func TestSenderAddressAndDomain(t *testing.T) {
	if SenderAddress(Config{Username: "ops@acme.com"}) != "ops@acme.com" || SenderAddress(Config{Username: "apikey"}) != "" || SenderAddress(Config{From: "a@b.com", Username: "c@d.com"}) != "a@b.com" {
		t.Fatal("sender fallback")
	}
	for addr, ok := range map[string]bool{"no-reply@tunnex.local": false, "a@acme.com": true, "a@mail.acme.co.uk": true, "a@b.test": false, "a@host.internal": false, "a@1.2.3.4": false} {
		if (SenderDomainProblem(addr) == "") != ok {
			t.Errorf("%s: ok=%v", addr, ok)
		}
	}
}
