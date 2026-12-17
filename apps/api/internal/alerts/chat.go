package alerts

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

// ALERT-UX-2 D4: native messages for each chat and incident platform, all rendered from one alertView.
// Every value from data (a resource, organization or server name, a producer sentence) is escaped for its
// target format; no signal key, resource ID, dedup key or secret is ever part of a visible text.

const openInConsole = "Open in console"

// zeroWidthSpace breaks a formatting character's meaning without showing anything.
const zeroWidthSpace = "​"

func (v alertView) title() string    { return mail.OneLine(v.Title) }
func (v alertView) body() string     { return mail.OneLine(mail.AlertBody(v.AlertEmail)) }
func (v alertView) headline() string { return mail.AlertHeadline(v.AlertEmail) }
func (v alertView) facts() [][2]string {
	return mail.AlertFacts(v.AlertEmail)
}
func (v alertView) colorHex() string { return mail.AlertColor(string(v.severity), v.Resolved) }
func (v alertView) colorInt() int {
	n, _ := strconv.ParseInt(strings.TrimPrefix(v.colorHex(), "#"), 16, 32)
	return int(n)
}

// statusWord is the short state shown with the colour: Critical, Warning, Information, Resolved, Test.
func (v alertView) statusWord() string {
	switch {
	case v.Test:
		return "Test"
	case v.Resolved:
		return "Resolved"
	default:
		return mail.SeverityWord(string(v.severity))
	}
}

// footer is "Tunnex · cp.example.com".
func (v alertView) footer() string {
	if server := mail.OneLine(v.Server); server != "" {
		return "Tunnex · " + server
	}
	return "Tunnex"
}

// when is the time a message is stamped with: the end of a resolved condition, or when it was observed.
func (v alertView) when() time.Time { return v.Since }

// fitEscaped returns the longest prefix of raw whose escaped form, plus "…" when cut, is at most limit
// characters. Cutting the raw value before escaping means a cut never splits an escape sequence.
func fitEscaped(raw string, limit int, escape func(string) string) string {
	if escaped := escape(raw); utf8.RuneCountInString(escaped) <= limit {
		return escaped
	}
	runes := []rune(raw)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if utf8.RuneCountInString(escape(string(runes[:mid])))+1 <= limit {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return escape(strings.TrimSpace(string(runes[:lo]))) + "…"
}

func plain(v string) string { return mail.OneLine(v) }

// slackEscape: Slack's three control characters, and a zero-width space after each formatting character
// so a name cannot make text bold, italic, struck or code.
func slackEscape(v string) string {
	v = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(mail.OneLine(v))
	return strings.NewReplacer("*", "*"+zeroWidthSpace, "_", "_"+zeroWidthSpace, "~", "~"+zeroWidthSpace, "`", "`"+zeroWidthSpace).Replace(v)
}

// discordEscape backslash-escapes Discord markdown: emphasis, code, spoilers, mention syntax and masked
// links anywhere, list/heading/quote markers at the start. Mentions are stopped by allowed_mentions too.
func discordEscape(v string) string {
	v = mail.OneLine(v)
	var b strings.Builder
	for i, r := range v {
		if strings.ContainsRune("\\*_~`|<[]", r) || (i == 0 && strings.ContainsRune("-#>", r)) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// teamsEscape neutralises Adaptive Card markdown with zero-width spaces (Teams does not reliably honour
// backslash escapes, which would then show) and breaks "{{" so a name cannot call a card function.
func teamsEscape(v string) string {
	v = mail.OneLine(v)
	v = strings.NewReplacer("*", "*"+zeroWidthSpace, "_", "_"+zeroWidthSpace, "[", "["+zeroWidthSpace,
		"]", "]"+zeroWidthSpace, "`", "`"+zeroWidthSpace, "{{", "{"+zeroWidthSpace+"{").Replace(v)
	// A leading "-", "+", "#", ">" or "1." would start a list, heading or quote.
	if v != "" && (strings.ContainsRune("-+#>", rune(v[0])) || (v[0] >= '0' && v[0] <= '9')) {
		v = zeroWidthSpace + v
	}
	return v
}

// htmlEscape is for Google Chat's decoratedText and textParagraph, which interpret a small set of HTML.
func htmlEscape(v string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(mail.OneLine(v))
}

func slackMessage(v alertView) map[string]any {
	// Header and sentence are top-level blocks; the facts ride in one attachment, which is what gives the
	// message its colour bar. Top-level text is then only the notification fallback.
	blocks := []any{
		map[string]any{"type": "header", "text": map[string]any{"type": "plain_text", "emoji": false,
			"text": fitEscaped(v.title(), 150, plain)}},
	}
	if body := v.body(); body != "" {
		blocks = append(blocks, map[string]any{"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": fitEscaped(body, 3000, slackEscape)}})
	}
	fields := []any{}
	for _, row := range v.facts() {
		if len(fields) == 10 {
			break
		}
		fields = append(fields, map[string]any{"type": "mrkdwn",
			"text": "*" + row[0] + "*\n" + fitEscaped(row[1], 1900, slackEscape)})
	}
	card := []any{}
	if len(fields) > 0 {
		card = append(card, map[string]any{"type": "section", "fields": fields})
	}
	card = append(card, map[string]any{"type": "context", "elements": []any{
		map[string]any{"type": "mrkdwn", "text": fitEscaped(v.footer(), 2900, slackEscape)},
	}})
	if v.ConsoleURL != "" {
		card = append(card, map[string]any{"type": "actions", "elements": []any{
			map[string]any{"type": "button", "text": map[string]any{"type": "plain_text", "text": openInConsole},
				"url": v.ConsoleURL},
		}})
	}
	fallback := v.headline()
	if org := plain(v.Organization); org != "" {
		fallback += " · " + org
	}
	return map[string]any{
		"text":   fitEscaped(fallback, 3000, slackEscape),
		"blocks": blocks,
		"attachments": []any{map[string]any{
			"color": v.colorHex(), "blocks": card,
		}},
	}
}

func discordMessage(v alertView) map[string]any {
	fields := []any{}
	for _, row := range v.facts() {
		fields = append(fields, map[string]any{"name": row[0], "value": fitEscaped(row[1], 256, discordEscape), "inline": true})
	}
	embed := map[string]any{
		"title":  fitEscaped(v.title(), 256, discordEscape),
		"color":  v.colorInt(),
		"fields": fields,
		"footer": map[string]any{"text": fitEscaped(v.footer(), 256, plain)},
	}
	if body := v.body(); body != "" {
		embed["description"] = fitEscaped(body, 2000, discordEscape)
	}
	if v.ConsoleURL != "" {
		embed["url"] = v.ConsoleURL
	}
	if at := v.when(); !at.IsZero() {
		embed["timestamp"] = at.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		// Without it Discord shows the webhook's default name ("Captain Hook"). No avatar_url: it would need
		// a hosted image, which alerts never fetch (ALERT-UX-2 D5).
		"username": "Tunnex",
		"content":  fitEscaped(v.headline(), 300, discordEscape),
		"embeds":   []any{embed},
		// The one setting that stops @everyone, @here, role and user pings from any value.
		"allowed_mentions": map[string]any{"parse": []string{}},
	}
}

func teamsMessage(v alertView) map[string]any {
	color := "Accent"
	switch {
	case v.Test:
		color = "Default"
	case v.Resolved:
		color = "Good"
	case v.severity == SeverityCritical:
		color = "Attention"
	case v.severity == SeverityWarning:
		color = "Warning"
	}
	body := []any{
		map[string]any{"type": "TextBlock", "text": "● " + v.statusWord(), "color": color, "weight": "Bolder", "size": "Small", "wrap": true},
		map[string]any{"type": "TextBlock", "text": fitEscaped(v.title(), 300, teamsEscape), "weight": "Bolder", "size": "Large", "wrap": true},
	}
	if sentence := v.body(); sentence != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": fitEscaped(sentence, 2000, teamsEscape), "wrap": true})
	}
	facts := []any{}
	for _, row := range v.facts() {
		facts = append(facts, map[string]any{"title": row[0], "value": fitEscaped(row[1], 500, teamsEscape)})
	}
	if len(facts) > 0 {
		body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard", "version": "1.4",
		"msteams": map[string]any{"width": "Full"},
		"body":    body,
	}
	if v.ConsoleURL != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": openInConsole, "url": v.ConsoleURL}}
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     card,
		}},
	}
}

func googleChatMessage(v alertView) map[string]any {
	widgets := []any{}
	if sentence := v.body(); sentence != "" {
		widgets = append(widgets, map[string]any{"textParagraph": map[string]any{"text": fitEscaped(sentence, 2000, htmlEscape)}})
	}
	for i, row := range v.facts() {
		text := fitEscaped(row[1], 500, htmlEscape)
		if i == 0 && !v.Test {
			text = `<font color="` + v.colorHex() + `">●</font> ` + text
		}
		widgets = append(widgets, map[string]any{"decoratedText": map[string]any{"topLabel": row[0], "text": text}})
	}
	if v.ConsoleURL != "" {
		widgets = append(widgets, map[string]any{"buttonList": map[string]any{"buttons": []any{
			map[string]any{"text": openInConsole, "onClick": map[string]any{"openLink": map[string]any{"url": v.ConsoleURL}}},
		}}})
	}
	subtitle := v.statusWord()
	if org := plain(v.Organization); org != "" {
		subtitle += " · " + org
	}
	return map[string]any{
		// fallbackText is what a notification shows; `text` would print the line again above the card.
		"fallbackText": fitEscaped(v.headline(), 300, plain),
		"cardsV2": []any{map[string]any{
			"cardId": "tunnex-alert",
			"card": map[string]any{
				"header":   map[string]any{"title": fitEscaped(v.title(), 200, plain), "subtitle": fitEscaped(subtitle, 200, plain)},
				"sections": []any{map[string]any{"widgets": widgets}},
			},
		}},
	}
}

// incidentDetails is the fields map PagerDuty and Opsgenie show: the sentence and the facts, as plain text.
func incidentDetails(v alertView) map[string]string {
	details := map[string]string{}
	if sentence := v.body(); sentence != "" {
		details["Details"] = fitEscaped(sentence, 2000, plain)
	}
	for _, row := range v.facts() {
		details[row[0]] = fitEscaped(row[1], 500, plain)
	}
	return details
}

// incidentSummary is "Gateway gw-b is offline · Acme".
func incidentSummary(v alertView, limit int) string {
	summary := v.title()
	if org := plain(v.Organization); org != "" {
		summary += " · " + org
	}
	return fitEscaped(summary, limit, plain)
}

func pagerDutyTrigger(v alertView, routingKey, dedupKey string) map[string]any {
	source := plain(v.Server)
	if source == "" {
		source = "tunnex"
	}
	event := map[string]any{
		"routing_key": routingKey, "event_action": "trigger", "dedup_key": dedupKey,
		"client": "Tunnex",
		"payload": map[string]any{
			"summary": incidentSummary(v, 1024), "source": fitEscaped(source, 255, plain),
			"severity": pagerDutySeverityOf(v.severity), "custom_details": incidentDetails(v),
		},
	}
	if v.ConsoleURL != "" {
		event["client_url"] = v.ConsoleURL
		event["links"] = []any{map[string]any{"href": v.ConsoleURL, "text": openInConsole}}
	}
	if at := v.when(); !at.IsZero() {
		event["payload"].(map[string]any)["timestamp"] = at.UTC().Format(time.RFC3339)
	}
	return event
}

func opsgenieCreate(v alertView, alias string) map[string]any {
	lines := []string{}
	if sentence := v.body(); sentence != "" {
		lines = append(lines, sentence, "")
	}
	for _, row := range v.facts() {
		lines = append(lines, row[0]+": "+row[1])
	}
	if v.ConsoleURL != "" {
		lines = append(lines, "", openInConsole+": "+v.ConsoleURL)
	}
	alert := map[string]any{
		"message": fitEscaped(v.title(), 130, plain), "alias": alias,
		"description": fitEscaped(strings.Join(lines, "\n"), 15000, func(s string) string { return s }),
		"priority":    opsgeniePriorityOf(v.severity), "source": "tunnex", "details": incidentDetails(v),
	}
	if resource := plain(v.Resource); resource != "" {
		alert["entity"] = fitEscaped(resource, 512, plain)
	}
	return alert
}

// opsgenieCloseNote is the note on the close request: what is true now.
func opsgenieCloseNote(v alertView) string {
	note := v.title()
	if sentence := v.body(); sentence != "" {
		note += ". " + sentence
	}
	return fitEscaped(note, 25000, plain)
}
