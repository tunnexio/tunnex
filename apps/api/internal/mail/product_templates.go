package mail

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

// SMOKE-FIX-1 F13: the two product mails that were still one bare line (alerts and the SMTP test) now use
// the same branded shell as every other product mail, with a plaintext twin.

// AlertEmail is what an alert mail says. Every string is data and is escaped on the HTML side.
type AlertEmail struct {
	To string
	// Severity is critical, warning or info; Resolved marks the mail that says the condition ended
	// (ALERT-UX-2 D2): its title and detail then say what is true now, not what went wrong.
	Severity string
	Resolved bool
	// Title is the condition in plain English ("Gateway gw-b is offline", resolved "Gateway gw-b is back
	// online"); Detail explains it (resolved: what is true now, without "No action is needed.").
	Title        string
	Detail       string
	Resource     string
	Organization string
	// Server is the control plane's host name; ConsoleURL is the deep link, empty when the server
	// address is local and a link would point at the recipient's own machine.
	Server     string
	ConsoleURL string
	// Since is when a firing condition was observed, or when a resolved one ended.
	Since time.Time
	// Started is when a resolved condition was first observed (zero when unknown) and StateWord names
	// what it was ("Offline"); together they make the duration row (ALERT-UX-2 D3).
	Started   time.Time
	StateWord string
	// Test marks the destination test: no status colour, no "No action" line added.
	Test bool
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

// AlertStatus is the status line every channel shows: "Critical", or "Resolved (was Critical)".
func AlertStatus(severity string, resolved bool) string {
	if resolved {
		return "Resolved (was " + SeverityWord(severity) + ")"
	}
	return SeverityWord(severity)
}

// AlertColor is the status colour every channel uses: red, amber, blue, and green once resolved.
func AlertColor(severity string, resolved bool) string {
	switch {
	case resolved:
		return "#12B76A"
	case severity == "critical":
		return "#D92D20"
	case severity == "warning":
		return "#F79009"
	default:
		return "#2E90FA"
	}
}

// AlertTime is one instant as alerts show it: "2026-12-16 15:44 UTC".
func AlertTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

// AlertWindow is the duration row of a resolved alert (ALERT-UX-2 D3): "Offline 19:12 → 19:13 UTC
// (1 min)", with both dates when the two times fall on different UTC days. Empty when the start is not
// known: a made-up zero duration is never shown.
func AlertWindow(word string, start, end time.Time) string {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return ""
	}
	start, end = start.UTC(), end.UTC()
	from, to := start.Format("15:04"), end.Format("15:04")
	if start.Format("2006-01-02") != end.Format("2006-01-02") {
		from, to = start.Format("2006-01-02 15:04"), end.Format("2006-01-02 15:04")
	}
	out := from + " → " + to + " UTC (" + DurationWords(end.Sub(start)) + ")"
	if word = oneLine(word); word != "" {
		out = word + " " + out
	}
	return out
}

// DurationWords: "under 1 min", "1 min", "47 min", "2 h 5 min", "3 d 4 h".
func DurationWords(d time.Duration) string {
	if d < time.Minute {
		return "under 1 min"
	}
	minutes := int(d / time.Minute)
	days, hours, mins := minutes/(24*60), minutes%(24*60)/60, minutes%60
	switch {
	case days > 0:
		if hours == 0 {
			return fmt.Sprintf("%d d", days)
		}
		return fmt.Sprintf("%d d %d h", days, hours)
	case hours > 0:
		if mins == 0 {
			return fmt.Sprintf("%d h", hours)
		}
		return fmt.Sprintf("%d h %d min", hours, mins)
	default:
		return fmt.Sprintf("%d min", mins)
	}
}

// AlertFacts are the label/value rows every channel lists, in order; empty values are dropped.
func AlertFacts(in AlertEmail) [][2]string {
	var when [2]string
	switch {
	case in.Test:
	case in.Resolved:
		if window := AlertWindow(in.StateWord, in.Started, in.Since); window != "" {
			when = [2]string{"Duration", window}
		} else {
			when = [2]string{"Resolved at", AlertTime(in.Since)}
		}
	default:
		when = [2]string{"Since", AlertTime(in.Since)}
	}
	status := AlertStatus(in.Severity, in.Resolved)
	if in.Test {
		status = "Test"
	}
	var out [][2]string
	for _, row := range [][2]string{
		{"Status", status},
		when,
		{"Resource", in.Resource},
		{"Organization", in.Organization},
		{"Server", in.Server},
	} {
		if row[0] != "" && strings.TrimSpace(row[1]) != "" {
			out = append(out, [2]string{row[0], oneLine(row[1])})
		}
	}
	return out
}

// AlertBody is the sentence under the title: a resolved alert says what is true now and that nothing
// needs doing.
func AlertBody(in AlertEmail) string {
	detail := strings.TrimSpace(in.Detail)
	if !in.Resolved {
		return detail
	}
	if detail == "" {
		return "No action is needed."
	}
	if !strings.HasSuffix(detail, ".") {
		detail += "."
	}
	return detail + " No action is needed."
}

// AlertHeadline is the one-line form: "[Critical] Gateway gw-b is offline", "[Resolved] Gateway gw-b is
// back online".
func AlertHeadline(in AlertEmail) string {
	tag := SeverityWord(in.Severity)
	if in.Resolved {
		tag = "Resolved"
	}
	if in.Test {
		tag = "Test"
	}
	title := oneLine(in.Title)
	if title == "" {
		title = "Tunnex alert"
	}
	return "[" + tag + "] " + title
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

// OneLine is oneLine for the chat renderers.
func OneLine(v string) string { return oneLine(v) }

// AlertMessage renders one alert or its resolution.
func AlertMessage(in AlertEmail) Message {
	title := oneLine(in.Title)
	if title == "" {
		title = "Tunnex alert"
	}
	subject := AlertHeadline(in)
	if server := oneLine(in.Server); server != "" {
		subject += " · " + server
	}
	rows := AlertFacts(in)
	statusWord := SeverityWord(in.Severity)
	if in.Resolved {
		statusWord = "Resolved"
	}
	var text []string
	text = append(text, title, "")
	body := ""
	if !in.Test {
		text = append(text, statusWord)
		body += statusLine(AlertColor(in.Severity, in.Resolved), statusWord)
	}
	body += heading(escapeHTML(title))
	if !in.Resolved && !in.Test {
		text = append(text, "Tunnex raised this alert.")
		body += paragraph("Tunnex raised this alert.")
	}
	if sentence := AlertBody(in); sentence != "" {
		text = append(text, sentence)
		body += paragraph(escapeHTML(sentence))
	}
	text = append(text, "")
	for _, row := range rows {
		text = append(text, row[0]+": "+row[1])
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
