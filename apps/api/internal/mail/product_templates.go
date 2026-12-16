package mail

import (
	"strings"
	"time"
	"unicode"
)

// SMOKE-FIX-1 F13: the two product mails that were still one bare line (alerts and the SMTP test) now use
// the same branded shell as every other product mail, with a plaintext twin.

// AlertEmail is what an alert mail says. Every string is data and is escaped on the HTML side.
type AlertEmail struct {
	To string
	// Severity is critical, warning or info; Resolved marks the mail that says the condition ended.
	Severity string
	Resolved bool
	// Title is the condition in plain English ("Gateway gw-b is offline"); Detail explains it.
	Title        string
	Detail       string
	Resource     string
	Organization string
	// Server is the control plane's host name; ConsoleURL is the deep link, empty when the server
	// address is local and a link would point at the recipient's own machine.
	Server     string
	ConsoleURL string
	Since      time.Time
}

// SeverityWord is the severity as a person reads it.
func SeverityWord(severity string) string {
	switch severity {
	case "critical":
		return "Critical"
	case "warning":
		return "Warning"
	case "info":
		return "Information"
	default:
		return "Alert"
	}
}

// oneLine removes control characters (a header must never carry a line break) and trims the result.
func oneLine(v string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v))
}

// AlertMessage renders one alert or its resolution.
func AlertMessage(in AlertEmail) Message {
	tag := SeverityWord(in.Severity)
	if in.Resolved {
		tag = "Resolved"
	}
	title := oneLine(in.Title)
	if title == "" {
		title = "Tunnex alert"
	}
	subject := "[" + tag + "] " + title
	if server := oneLine(in.Server); server != "" {
		subject += " · " + server
	}
	since := ""
	if !in.Since.IsZero() {
		since = in.Since.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	sinceLabel := "Since"
	if in.Resolved {
		sinceLabel = "Resolved at"
	}
	rows := [][2]string{
		{"Severity", SeverityWord(in.Severity)},
		{"Resource", in.Resource},
		{"Organization", in.Organization},
		{"Server", in.Server},
		{sinceLabel, since},
	}
	intro := "Tunnex raised this alert."
	if in.Resolved {
		intro = "This condition has ended. No action is needed."
	}
	var text []string
	text = append(text, title, "", intro)
	if in.Detail != "" {
		text = append(text, in.Detail)
	}
	text = append(text, "")
	for _, row := range rows {
		if strings.TrimSpace(row[1]) != "" {
			text = append(text, row[0]+": "+row[1])
		}
	}
	body := heading(escapeHTML(title)) + paragraph(escapeHTML(intro))
	if in.Detail != "" {
		body += paragraph(escapeHTML(in.Detail))
	}
	body += facts(rows)
	if in.ConsoleURL != "" {
		text = append(text, "", "Open in console:", in.ConsoleURL)
		body += button(in.ConsoleURL, "Open in console") + muted("Or paste this into your browser:<br>"+escapeHTML(in.ConsoleURL))
	}
	text = append(text, "", "You receive this because an alert routing policy in Tunnex sends this alert to this address.")
	body += muted("You receive this because an alert routing policy in Tunnex sends this alert to this address.")
	return Message{
		To:      in.To,
		Subject: subject,
		Text:    strings.Join(text, "\n"),
		HTML:    renderShell(body, shellOptions{Title: subject, Preheader: title}),
	}
}

// SMTPTestMessage is the mail sent by Settings → Email delivery → Send test.
func SMTPTestMessage(to string) Message {
	const title = "Email delivery works"
	const line = "Your SMTP server accepted this test, requested from Tunnex Server Settings."
	const note = "This test does not change your saved email settings."
	return Message{
		To:      to,
		Subject: "Tunnex email delivery test",
		Text:    strings.Join([]string{title, "", line, note}, "\n"),
		HTML: renderShell(heading(title)+paragraph(line)+muted(note),
			shellOptions{Title: "Tunnex email delivery test", Preheader: line}),
	}
}
