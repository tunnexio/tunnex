package alerts

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

// alertCopy is how one alert key reads in a mail: a title built from the resource and a sentence that
// says what the condition means. Keys not listed here use the event's own subject, which is already a
// plain-English sentence; a signal key is never shown.
var alertCopy = map[EventKey]struct{ title, detail string }{
	EventGatewayOffline:        {"Gateway %s is offline", "The gateway has not reported to the control plane for a few minutes. Devices and networks that use it cannot connect through it until it is back."},
	EventGatewayPolicyDegraded: {"Gateway %s needs attention", "The gateway is running but its access policy or routing is not in the expected state. Open the gateway in the console for the details."},
	EventSiteLinkDown:          {"", "Traffic between sites through Tunnex is affected. Open Alerts in the console to see which gateway is the cause."},
	EventDeviceOffline:         {"Device %s is offline", "The device has not been seen for a while."},
	EventAgentOffline:          {"AI agent %s is offline", "The agent has not reported for a while."},
	EventIPsecTunnelDown:       {"", "An IPsec tunnel to a cloud or office network is down."},
	EventIPsecConnectionDown:   {"", "An IPsec connection to a cloud or office network is down."},
}

func alertEmail(recipient string, payload []byte, server, console string) mail.Message {
	var event Event
	_ = json.Unmarshal(payload, &event)
	resolved := event.State == EventStateResolved
	subject := strings.TrimPrefix(strings.TrimSpace(event.Subject), "Resolved: ")
	title, detail := subject, ""
	resource := ""
	if event.Resource != nil {
		resource = strings.TrimSpace(resourceKind(event.Resource.Type) + " " + event.Resource.Name)
	}
	if event.DedupKey == "tunnex.alert.test" {
		// The destination test from Alerts: say so, never dress it up as a real condition.
		return mail.AlertMessage(mail.AlertEmail{
			To: recipient, Severity: string(event.Severity), Title: "Test alert from Tunnex",
			Detail:       "This is a test sent from Alerts to check this destination. No action is needed.",
			Organization: event.OrgName, Server: server, ConsoleURL: consoleLink(console, false), Since: time.Now(),
		})
	}
	if copy, ok := alertCopy[event.Key]; ok && event.Resource != nil {
		detail = copy.detail
		if copy.title != "" && event.Resource != nil && event.Resource.Name != "" {
			title = fmt.Sprintf(copy.title, event.Resource.Name)
		}
	}
	if title == "" {
		title = "Tunnex alert"
	}
	since := time.Time{}
	if event.ObservedAt != nil {
		since = *event.ObservedAt
	}
	link := consoleLink(console, resolved)
	return mail.AlertMessage(mail.AlertEmail{
		To: recipient, Severity: string(event.Severity), Resolved: resolved, Title: title, Detail: detail,
		Resource: resource, Organization: event.OrgName, Server: server, ConsoleURL: link, Since: since,
	})
}

func resourceKind(kind string) string {
	switch kind {
	case "gateway":
		return "Gateway"
	case "site":
		return "Site"
	case "device":
		return "Device"
	case "agent":
		return "AI agent"
	case "ipsec_connection":
		return "IPsec connection"
	case "kubernetes_cluster":
		return "Kubernetes cluster"
	case "kubernetes_service":
		return "Kubernetes service"
	case "control_plane":
		return "Control plane"
	case "":
		return ""
	default:
		return strings.ToUpper(kind[:1]) + strings.ReplaceAll(kind[1:], "_", " ")
	}
}

func consoleLink(console string, resolved bool) string {
	if console == "" {
		return ""
	}
	if resolved {
		return console + "/alerts?view=history"
	}
	return console + "/alerts"
}
