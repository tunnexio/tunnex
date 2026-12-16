package alerts

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

var updateRenderGolden = flag.Bool("update", false, "rewrite the alert channel golden files")

// ALERT-UX-2 D2: a key without words for both of its states cannot ship.
func TestEveryConditionKeyHasTriggerAndResolvedText(t *testing.T) {
	copies := map[string]conditionCopy{"site.link_down/no_gateway_online": siteNoGatewayCopy, "site.link_down/cannot_reach": siteCannotReachCopy}
	for _, key := range Keys() {
		c, ok := conditionCatalogue[key]
		if !ok {
			t.Errorf("%s has no entry in conditionCatalogue", key)
			continue
		}
		copies[string(key)] = c
	}
	for key, c := range copies {
		if c.title == "" || c.resolvedTitle == "" || c.resolvedSentence == "" || c.word == "" {
			t.Errorf("%s lacks a trigger title, resolved title, resolved sentence or duration word: %+v", key, c)
		}
		if c.title == c.resolvedTitle {
			t.Errorf("%s says the same thing when it fires and when it ends", key)
		}
		for _, text := range []string{c.title, c.sentence, c.resolvedTitle, c.resolvedSentence, c.neutralTitle} {
			if strings.Contains(text, ".") && strings.Contains(text, string(key)) {
				t.Errorf("%s shows its signal key: %q", key, text)
			}
		}
	}
	for key := range conditionCatalogue {
		if !knownKey(key) {
			t.Errorf("conditionCatalogue lists %s, which is not in Keys()", key)
		}
	}
	// Rendered with a resource, every key's both states read without placeholders or the key.
	for _, key := range Keys() {
		for _, state := range []EventState{EventStateFiring, EventStateResolved} {
			event := Event{Key: key, Severity: SeverityWarning, State: state, DedupKey: "x", Subject: "Something happened",
				Resource: &ResourceRef{Type: "gateway", ID: "id-1", Name: "edge"}, Fields: map[string]string{"tunnel_slot": "1"}}
			title, sentence := conditionWords(event)
			if title == "" || strings.ContainsAny(title, "{}") || strings.Contains(title+sentence, string(key)) {
				t.Errorf("%s %s: title %q sentence %q", key, state, title, sentence)
			}
			if state == EventStateResolved && sentence == "" {
				t.Errorf("%s resolved has no sentence", key)
			}
		}
	}
}

func goldenTime(s string) *time.Time {
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &v
}

type renderCase struct {
	name  string
	event Event
}

func renderCases() []renderCase {
	org := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	gateway := Event{OrgID: org, Key: EventGatewayOffline, Severity: SeverityCritical, State: EventStateFiring,
		DedupKey: "gateway:9f1c:offline", Subject: "Gateway gw-b is not reporting",
		Fields:   map[string]string{"gateway_id": "9f1c", "gateway_name": "gw-b", "threshold_seconds": "120"},
		Resource: &ResourceRef{Type: "gateway", ID: "9f1c", Name: "gw-b"}, OrgName: "Acme",
		ObservedAt: goldenTime("2026-12-16T19:12:05Z")}
	gatewayResolved := gateway
	gatewayResolved.State, gatewayResolved.Subject = EventStateResolved, "Resolved: Gateway gw-b is not reporting"
	gatewayResolved.ObservedAt, gatewayResolved.FirstObservedAt = goldenTime("2026-12-16T19:13:40Z"), goldenTime("2026-12-16T19:12:05Z")

	site := Event{OrgID: org, Key: EventSiteLinkDown, Severity: SeverityCritical, State: EventStateFiring,
		DedupKey: "site:77aa:link-down", Subject: "Site Mumbai has no gateway online",
		Fields:   map[string]string{"site_id": "77aa", "site_name": "Mumbai", "health_kind": "no_gateway_online"},
		Resource: &ResourceRef{Type: "site", ID: "77aa", Name: "Mumbai"}, OrgName: "Acme",
		ObservedAt: goldenTime("2026-12-16T23:58:00Z")}
	siteResolved := site
	siteResolved.State, siteResolved.Subject = EventStateResolved, "Resolved: Site Mumbai has no gateway online"
	siteResolved.ObservedAt, siteResolved.FirstObservedAt = goldenTime("2026-12-17T01:03:00Z"), goldenTime("2026-12-16T23:58:00Z")

	remoteTrigger := Event{OrgID: org, Key: EventSiteLinkDown, Severity: SeverityWarning, State: EventStateFiring,
		DedupKey: "site:88bb:remote-link-down", Subject: "Site Pune cannot reach Mumbai: no gateway is online there",
		Fields:   map[string]string{"site_id": "88bb", "site_name": "Pune", "health_kind": "site_link_down", "unreachable_sites": "Mumbai"},
		Resource: &ResourceRef{Type: "site", ID: "88bb", Name: "Pune"}, OrgName: "Acme",
		ObservedAt: goldenTime("2026-12-16T23:58:00Z")}
	remote := Event{OrgID: org, Key: EventSiteLinkDown, Severity: SeverityWarning, State: EventStateResolved,
		DedupKey: "site:88bb:remote-link-down", Subject: "Resolved: Site Pune cannot reach Mumbai: no gateway is online there",
		Fields:   map[string]string{"site_id": "88bb", "site_name": "Pune", "health_kind": "site_link_down", "unreachable_sites": "Mumbai"},
		Resource: &ResourceRef{Type: "site", ID: "88bb", Name: "Pune"}, OrgName: "Acme",
		ObservedAt: goldenTime("2026-12-17T01:03:00Z"), FirstObservedAt: goldenTime("2026-12-16T23:58:00Z")}

	backupNeutral := Event{OrgID: org, Key: EventBackupOverdue, Severity: SeverityCritical, State: EventStateResolved,
		DedupKey: backupOverdueDedup, Subject: "Resolved: " + backupNoLongerScheduleOff,
		Fields: map[string]string{"resolution": "condition no longer observed"}, Resource: backupResource(), OrgName: "Acme",
		ObservedAt: goldenTime("2026-12-17T08:00:00Z"), FirstObservedAt: goldenTime("2026-12-15T07:30:00Z")}

	return []renderCase{
		{"gateway_offline_trigger", gateway},
		{"gateway_offline_resolved", gatewayResolved},
		{"site_no_gateway_trigger", site},
		{"site_no_gateway_resolved", siteResolved},
		{"site_remote_trigger", remoteTrigger},
		{"site_remote_resolved", remote},
		{"backup_overdue_closed", backupNeutral},
	}
}

// ALERT-UX-2 D4: every channel, for trigger and resolved, compared with a reviewed file. Run
// `go test ./internal/alerts -run TestChannelGolden -update` after an intended change and review the diff.
func TestChannelGolden(t *testing.T) {
	for _, tc := range renderCases() {
		payload, err := json.Marshal(tc.event)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"slack", "discord", "teams", "google_chat", "pagerduty", "opsgenie", "email"} {
			var got []byte
			if kind == "email" {
				msg := alertEmail("ops@acme.com", payload, "cp.acme.com", "https://cp.acme.com")
				got = []byte("Subject: " + msg.Subject + "\n\n" + msg.Text + "\n")
			} else {
				target, body, _, err := transportRequest(kind, "SECRET-KEY", payload, "cp.acme.com", "https://cp.acme.com")
				if err != nil {
					t.Fatal(err)
				}
				var pretty bytes.Buffer
				if err := json.Indent(&pretty, body, "", "  "); err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(target, "https://api.") || strings.HasPrefix(target, "https://events.") {
					got = []byte("POST " + target + "\n" + pretty.String() + "\n")
				} else {
					got = append(pretty.Bytes(), '\n')
				}
			}
			leaks := []string{string(tc.event.Key), "11111111-2222"}
			if tc.event.Resource.Type != "control_plane" { // "backups", "database" are words, not IDs
				leaks = append(leaks, tc.event.Resource.ID)
			}
			for _, leak := range leaks {
				if kind != "pagerduty" && kind != "opsgenie" && bytes.Contains(got, []byte(leak)) {
					t.Errorf("%s %s shows %q", tc.name, kind, leak)
				}
			}
			path := filepath.Join("testdata", "channels", tc.name+"."+kind+".golden")
			if *updateRenderGolden {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%s: %v (run with -update)", path, err)
			}
			if !bytes.Equal(want, got) {
				t.Errorf("%s differs; run with -update and review the diff\n%s", path, got)
			}
		}
	}
}

func decodeTransport(t *testing.T, kind string, event Event, console string) map[string]any {
	t.Helper()
	payload, _ := json.Marshal(event)
	_, body, _, err := transportRequest(kind, "secret", payload, "cp.acme.com", console)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// ALERT-UX-2 D4: names are data. None can format, mention, link or break a message on any platform.
func TestChannelEscaping(t *testing.T) {
	hostile := "<!everyone> & *bold* _it_ `code` @everyone [x](http://evil) {{DATE(now)}}\nline2"
	event := Event{Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "gateway:1:offline", Subject: "x",
		Resource: &ResourceRef{Type: "gateway", ID: "1", Name: hostile}, OrgName: "Org <b>&</b> @here",
		ObservedAt: goldenTime("2026-12-16T19:12:05Z")}

	raw := func(kind string) string {
		payload, _ := json.Marshal(event)
		_, body, _, err := transportRequest(kind, "secret", payload, "cp.acme.com", "https://cp.acme.com")
		if err != nil {
			t.Fatal(err)
		}
		var decoded any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		// Decoded strings, so JSON escaping does not hide what the platform sees.
		texts := []string{}
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case string:
				texts = append(texts, x)
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(decoded)
		return strings.Join(texts, "\n")
	}

	// Plain-text fields (Slack's header, Google Chat's header and fallback) show text as typed and parse
	// nothing, so only the formatted fields are checked.
	slackBody := decodeTransport(t, "slack", event, "https://cp.acme.com")
	slackFormatted := []string{slackBody["text"].(string)}
	for _, block := range slackBody["blocks"].([]any)[1:] {
		b, _ := json.Marshal(block)
		slackFormatted = append(slackFormatted, string(b))
	}
	for _, a := range slackBody["attachments"].([]any) {
		b, _ := json.Marshal(a)
		slackFormatted = append(slackFormatted, string(b))
	}
	slack := strings.ReplaceAll(strings.Join(slackFormatted, "\n"), `\u0026`, "&")
	slack = strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u200b`, "\u200b").Replace(slack)
	for _, bad := range []string{"<!everyone>", "<b>", "*bold*", "_it_", "`code`"} {
		if strings.Contains(slack, bad) {
			t.Errorf("slack carries %q unescaped", bad)
		}
	}
	if !strings.Contains(slack, "&lt;!everyone&gt; &amp;") {
		t.Errorf("slack did not escape & < >:\n%s", slack)
	}

	discord := decodeTransport(t, "discord", event, "https://cp.acme.com")
	if discord["username"] != "Tunnex" || discord["avatar_url"] != nil {
		t.Fatalf("discord sender = %v %v", discord["username"], discord["avatar_url"])
	}
	mentions, _ := discord["allowed_mentions"].(map[string]any)
	if parse, ok := mentions["parse"].([]any); !ok || len(parse) != 0 {
		t.Fatalf("discord must disable every mention: %v", discord["allowed_mentions"])
	}
	d := strings.NewReplacer(`\<`, "", `\[`, "", `\*`, "", `\_`, "", "\\`", "").Replace(raw("discord"))
	for _, bad := range []string{"*bold*", "_it_", "`code`", "[x](http://evil)", "<!everyone>"} {
		if strings.Contains(d, bad) {
			t.Errorf("discord carries %q unescaped", bad)
		}
	}

	teams := raw("teams")
	for _, bad := range []string{"*bold*", "_it_", "[x]", "{{DATE"} {
		if strings.Contains(teams, bad) {
			t.Errorf("teams carries %q unescaped", bad)
		}
	}

	chatBody := decodeTransport(t, "google_chat", event, "https://cp.acme.com")
	widgets, _ := json.Marshal(chatBody["cardsV2"].([]any)[0].(map[string]any)["card"].(map[string]any)["sections"])
	chat := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(widgets))
	if strings.Contains(chat, "<b>&</b>") || strings.Contains(chat, "<!everyone>") {
		t.Errorf("google chat carries HTML unescaped:\n%s", chat)
	}
	if !strings.Contains(chat, "Org &lt;b&gt;&amp;&lt;/b&gt; @here") {
		t.Errorf("google chat did not HTML-escape the organization:\n%s", chat)
	}

	for _, kind := range []string{"slack", "discord", "teams", "google_chat", "pagerduty", "opsgenie"} {
		if strings.Contains(raw(kind), "\nline2") {
			t.Errorf("%s keeps a newline from a name", kind)
		}
	}
}

// Long values are cut to each platform's limits.
func TestChannelLimits(t *testing.T) {
	long := strings.Repeat("&é<", 2000)
	event := Event{Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "gateway:1:offline", Subject: "x",
		Resource: &ResourceRef{Type: "gateway", ID: "1", Name: long}, OrgName: long}
	runes := func(v any) int { return len([]rune(v.(string))) }

	slack := decodeTransport(t, "slack", event, "")
	header := slack["blocks"].([]any)[0].(map[string]any)["text"].(map[string]any)["text"]
	if runes(header) > 150 || runes(slack["text"]) > 3000 {
		t.Fatalf("slack header %d text %d", runes(header), runes(slack["text"]))
	}
	discord := decodeTransport(t, "discord", event, "")
	embed := discord["embeds"].([]any)[0].(map[string]any)
	total := runes(embed["title"]) + runes(embed["footer"].(map[string]any)["text"])
	if d, ok := embed["description"]; ok {
		total += runes(d)
	}
	for _, f := range embed["fields"].([]any) {
		field := f.(map[string]any)
		if runes(field["value"]) > 1024 {
			t.Fatalf("discord field too long")
		}
		total += runes(field["name"]) + runes(field["value"])
	}
	if runes(embed["title"]) > 256 || total > 6000 || runes(discord["content"]) > 2000 {
		t.Fatalf("discord title %d total %d", runes(embed["title"]), total)
	}
	if strings.HasSuffix(strings.TrimSuffix(embed["title"].(string), "…"), "\\") {
		t.Fatal("a cut split an escape")
	}
	ops := decodeTransport(t, "opsgenie", event, "")
	if runes(ops["message"]) > 130 {
		t.Fatalf("opsgenie message %d", runes(ops["message"]))
	}
	pd := decodeTransport(t, "pagerduty", event, "")
	if runes(pd["payload"].(map[string]any)["summary"]) > 1024 {
		t.Fatal("pagerduty summary too long")
	}
}

// OBS-ALERT-1 D4 stays: resolve and close bodies are exactly what they were; the generic webhook body is
// the stored event, byte for byte; no console link when the server address is local.
func TestIncidentSemanticsAndGenericWebhookUnchanged(t *testing.T) {
	resolved := Event{Key: EventGatewayOffline, Severity: SeverityCritical, State: EventStateResolved, DedupKey: "gateway:9f1c:offline",
		Subject: "Resolved: Gateway gw-b is not reporting", Resource: &ResourceRef{Type: "gateway", ID: "9f1c", Name: "gw-b"}}
	payload, _ := json.Marshal(resolved)
	_, body, _, err := transportRequest("pagerduty", "rk", payload, "cp.acme.com", "https://cp.acme.com")
	if err != nil || string(body) != `{"dedup_key":"gateway:9f1c:offline","event_action":"resolve","routing_key":"rk"}` {
		t.Fatalf("pagerduty resolve = %s %v", body, err)
	}
	target, body, _, err := transportRequest("opsgenie", "key", payload, "cp.acme.com", "https://cp.acme.com")
	if err != nil || target != "https://api.opsgenie.com/v2/alerts/gateway:9f1c:offline/close?identifierType=alias" {
		t.Fatalf("opsgenie close = %s %v", target, err)
	}
	var closeBody map[string]any
	_ = json.Unmarshal(body, &closeBody)
	if closeBody["note"] != "Gateway gw-b is back online. The gateway is reporting to the control plane again. No action is needed." || len(closeBody) != 2 {
		t.Fatalf("opsgenie close body = %s", body)
	}
	for _, kind := range []string{"", "webhook"} {
		_, body, _, err = transportRequest(kind, "https://hooks.example/x", payload, "cp.acme.com", "https://cp.acme.com")
		if err != nil || !bytes.Equal(body, payload) {
			t.Fatalf("generic webhook body changed: %s", body)
		}
	}
	for _, kind := range []string{"slack", "discord", "teams", "google_chat", "pagerduty", "opsgenie"} {
		payload, _ := json.Marshal(Event{Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "g", Subject: "x",
			Resource: &ResourceRef{Type: "gateway", ID: "9f1c", Name: "gw-b"}})
		_, body, _, err := transportRequest(kind, "s", payload, "localhost", "")
		if err != nil || bytes.Contains(body, []byte("Open in console")) || bytes.Contains(body, []byte("http://localhost")) {
			t.Fatalf("%s links a local console: %s", kind, body)
		}
	}
}

// ALERT-UX-2 D3: the duration of a resolved alert.
func TestResolvedDuration(t *testing.T) {
	gateway := Event{Key: EventGatewayOffline, Severity: SeverityCritical, State: EventStateResolved, DedupKey: "g",
		Subject: "Resolved: Gateway gw-b is not reporting", Resource: &ResourceRef{Type: "gateway", ID: "1", Name: "gw-b"},
		ObservedAt: goldenTime("2026-12-16T19:13:40Z"), FirstObservedAt: goldenTime("2026-12-16T19:12:05Z")}
	fact := func(e Event, label string) string {
		payload, _ := json.Marshal(e)
		for _, row := range buildAlertView(payload, "", "").facts() {
			if row[0] == label {
				return row[1]
			}
		}
		return ""
	}
	if got := fact(gateway, "Duration"); got != "Offline 19:12 → 19:13 UTC (1 min)" {
		t.Fatalf("duration = %q", got)
	}
	if got := fact(gateway, "Status"); got != "Resolved (was Critical)" {
		t.Fatalf("status = %q", got)
	}
	gateway.FirstObservedAt = nil
	if fact(gateway, "Duration") != "" || fact(gateway, "Resolved at") != "2026-12-16 19:13 UTC" {
		t.Fatal("an unknown start must show the resolve time, not a duration")
	}
	db := Event{Key: EventDatabaseUnreachable, Severity: SeverityWarning, State: EventStateResolved, DedupKey: "d",
		Subject:  "Resolved: The database is reachable again after 4m 12s (from 2026-12-16 10:00:00 to 10:04:12 UTC).",
		Fields:   map[string]string{"unreachable_from": "2026-12-16T10:00:00Z", "unreachable_until": "2026-12-16T10:04:12Z"},
		Resource: databaseResource(), ObservedAt: goldenTime("2026-12-16T10:05:00Z"), FirstObservedAt: goldenTime("2026-12-16T10:05:00Z")}
	if got := fact(db, "Duration"); got != "Unreachable 10:00 → 10:04 UTC (4 min)" {
		t.Fatalf("database window = %q", got)
	}
}

// BKP-UX-3 D10: a recovery is claimed only when the producer proved it.
func TestResolvedWordsClaimOnlyProvenRecovery(t *testing.T) {
	words := func(subject string) (string, string) {
		return conditionWords(Event{Key: EventBackupFailed, State: EventStateResolved, Subject: subject, Resource: backupResource()})
	}
	if title, sentence := words("Resolved: " + backupResolvedSucceeding); title != "Backups are succeeding again" || sentence != backupResolvedSucceeding {
		t.Fatalf("proven recovery = %q %q", title, sentence)
	}
	if title, sentence := words("Resolved: " + backupNoLongerHere); title != "Backup failure alert closed" || sentence != backupNoLongerHere {
		t.Fatalf("no longer reported = %q %q", title, sentence)
	}
}
