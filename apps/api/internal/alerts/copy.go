package alerts

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

// ALERT-UX-2 D2: every condition key in words, for both of its states. A signal key is never shown.
//
// Titles may use {name} (the resource name) and {slot} (an IPsec tunnel slot). An empty sentence means
// the producer's own subject is the sentence: it carries facts this table cannot know (a percentage, a
// count, what happened and what to do). producerResolved means the producer says how the condition ended
// (BKP-UX-3 D10): that sentence is the resolved body, and one starting "No longer reported" gets the
// neutral title, because nothing proved a recovery.
type conditionCopy struct {
	title, sentence                 string
	resolvedTitle, resolvedSentence string
	neutralTitle                    string
	word                            string
	producerResolved                bool
}

// noLongerReported starts every producer sentence that ends an alert without proving a recovery.
const noLongerReported = "No longer reported"

var conditionCatalogue = map[EventKey]conditionCopy{
	EventAgentOffline: {
		title: "AI agent {name} is offline", sentence: "The agent has not reported to the control plane for at least a minute.",
		resolvedTitle: "AI agent {name} is back online", resolvedSentence: "The agent is reporting to the control plane again.",
		word: "Offline"},
	EventAgentDenialSpike: {
		title: "AI agent {name} is being denied repeatedly", sentence: "Many requests from the agent were denied within five minutes. Check its access policy, or whether the agent is misbehaving.",
		resolvedTitle: "AI agent {name} is no longer denied repeatedly", resolvedSentence: "Denied requests from the agent are back under the threshold.",
		word: "Denials"},
	EventAgentAccessExpiring: {
		title: "Temporary access for AI agent {name} expires soon", sentence: "Extend or renew the access if the agent still needs it.",
		resolvedTitle: "Expiry warning closed for AI agent {name}", resolvedSentence: "The temporary access was extended, renewed or has ended.",
		word: "Warning"},
	EventAgentRotationFailed: {
		title: "Rotation for AI agent {name} missed its deadline", sentence: "A credential or WireGuard key rotation for the agent did not complete in time.",
		resolvedTitle: "Rotation alert closed for AI agent {name}", resolvedSentence: "The overdue rotation is no longer pending.",
		word: "Overdue"},
	EventAgentConfigurationDrift: {
		title: "AI agent {name} reported a configuration error", sentence: "The agent's last report carried an error applying its managed configuration.",
		resolvedTitle: "AI agent {name} applied its configuration", resolvedSentence: "The agent's latest report carries no configuration error.",
		word: "Error"},
	EventGatewayOffline: {
		title: "Gateway {name} is offline", sentence: "The gateway has not reported to the control plane for a few minutes. Devices and networks that use it cannot connect through it until it is back.",
		resolvedTitle: "Gateway {name} is back online", resolvedSentence: "The gateway is reporting to the control plane again.",
		word: "Offline"},
	EventGatewayPolicyDegraded: {
		title: "Gateway {name} needs attention", sentence: "The gateway is running but its access policy or routing is not in the expected state. Open the gateway in the console for the details.",
		resolvedTitle: "Gateway {name} no longer needs attention", resolvedSentence: "The gateway's policy and routing are no longer reported as degraded.",
		word: "Degraded"},
	// The remote side of a site link; the "no gateway online" side is siteNoGatewayCopy.
	EventSiteLinkDown: {
		title: "Site {name} cannot reach other sites", sentence: "Traffic between sites through Tunnex is affected. Open Alerts in the console to see which gateway is the cause.",
		resolvedTitle: "Site {name} can reach other sites again", resolvedSentence: "The site-to-site link from this site is up again.",
		word: "Down"},
	EventIPsecTunnelDown: {
		title: "IPsec {name} tunnel {slot} is down", sentence: "One tunnel to the cloud or office network is down. Traffic uses the other tunnel if it is up.",
		resolvedTitle: "IPsec {name} tunnel {slot} is up again", resolvedSentence: "The tunnel to the cloud or office network is up again.",
		word: "Down"},
	EventIPsecConnectionDown: {
		title: "IPsec {name} has both tunnels down", sentence: "Traffic to the cloud or office network through this connection has stopped.",
		resolvedTitle: "IPsec {name} has a tunnel up again", resolvedSentence: "At least one tunnel of the connection is up again.",
		word: "Down"},
	EventIPsecStatusUnavailable: {
		title: "IPsec {name} tunnel status is unavailable", sentence: "The gateway has not sent a fresh status for this connection, so Tunnex cannot tell whether its tunnels are up.",
		resolvedTitle: "IPsec {name} tunnel status is available again", resolvedSentence: "The gateway reports the connection's tunnel status again.",
		word: "Unknown"},
	EventDeviceOffline: {
		title: "Device {name} is offline", sentence: "The device has not been seen for a while.",
		resolvedTitle: "Device {name} is back online", resolvedSentence: "The device has been seen again.",
		word: "Offline"},
	EventDevicePostureBlocked: {
		title: "Device {name} is blocked by posture policy", sentence: "The device fails a posture check, so its access is blocked until it complies.",
		resolvedTitle: "Device {name} is no longer blocked", resolvedSentence: "The device's access is no longer blocked by a posture check.",
		word: "Blocked"},
	EventKubernetesConnectorDegraded: {
		title: "Kubernetes connector for {name} needs attention", sentence: "The connector for this cluster is not working as expected, so services in the cluster may not be reachable.",
		resolvedTitle: "Kubernetes connector for {name} is working again", resolvedSentence: "The cluster's connector is no longer reported as degraded.",
		word: "Degraded"},
	EventKubernetesInventoryStale: {
		title: "Kubernetes inventory for {name} is stale", sentence: "The connector has not refreshed the cluster's service list recently, so new or changed services may be missing.",
		resolvedTitle: "Kubernetes inventory for {name} is up to date again", resolvedSentence: "The cluster's service list was refreshed.",
		word: "Stale"},
	EventKubernetesServiceUnavailable: {
		title:         "Kubernetes services in {name} are unavailable",
		resolvedTitle: "Kubernetes services in {name} are available again", resolvedSentence: "Every exposed service in the cluster is available again.",
		word: "Unavailable"},
	// One-off signals (OBS-ALERT-1 D2) close silently; their resolved text exists so the table is
	// complete and no future change can send an empty message.
	EventAgentMCPApprovalPending: {
		title: "A tool call by AI agent {name} is waiting for approval", sentence: "An \"Ask first\" MCP tool call is waiting for someone to approve or deny it.",
		resolvedTitle: "Approval request for AI agent {name} closed", resolvedSentence: "The tool call was answered or its request expired.",
		word: "Waiting"},
	EventAIWorkloadStaticKeyExpiring: {
		title:         "A static API key of workload {name} expires soon",
		resolvedTitle: "Key expiry warning closed for workload {name}", resolvedSentence: "The key was rotated, removed or has expired.",
		word: "Warning"},
	EventAIBudgetThreshold: {
		title:         "{name} is near or over its daily AI cost limit",
		resolvedTitle: "Daily AI cost alert for {name} closed", resolvedSentence: "A new UTC day started, so spend counts from zero again.",
		word: "Over threshold"},
	EventAIPriceUnknown: {
		title:         "{name} used a model without a price",
		resolvedTitle: "Unknown-price alert for {name} closed", resolvedSentence: "A new UTC day started.",
		word: "Unpriced"},
	EventBackupFailed: {
		title: "The latest backup failed", resolvedTitle: "Backups are succeeding again", neutralTitle: "Backup failure alert closed",
		resolvedSentence: "A backup succeeded.", word: "Failing", producerResolved: true},
	EventBackupOverdue: {
		title: "Backups are overdue", resolvedTitle: "Backups are on time again", neutralTitle: "Overdue backup alert closed",
		resolvedSentence: "A backup succeeded; backups are on time again.", word: "Overdue", producerResolved: true},
	EventBackupScheduleNotRunning: {
		title: "The backup schedule is not running", resolvedTitle: "The backup schedule runs again", neutralTitle: "Backup schedule alert closed",
		resolvedSentence: "The backup timer runs on the server again.", word: "Not running", producerResolved: true},
	EventBackupRestoreTestFailed: {
		title: "The restore test failed", resolvedTitle: "The restore test passes again", neutralTitle: "Restore test alert closed",
		resolvedSentence: "A restore test passed.", word: "Failing", producerResolved: true},
	EventBackupRestored: {
		title:         "The database was restored from a backup",
		resolvedTitle: "Restore notice closed", resolvedSentence: "The restore notice has been shown for its full time.",
		word: "Notice", producerResolved: true},
	EventDatabaseTransactionPooling: {
		title: "Scheduled work is paused", resolvedTitle: "Scheduled work runs again", neutralTitle: "Transaction pooling alert closed",
		resolvedSentence: "The database connection is a persistent session.", word: "Paused", producerResolved: true},
	EventDatabaseUnreachable: {
		title: "The database was unreachable", resolvedTitle: "The database is reachable again", neutralTitle: "Database alert closed",
		resolvedSentence: "The database is reachable again.", word: "Unreachable", producerResolved: true},
}

// siteNoGatewayCopy is site.link_down when every gateway of the site is silent.
var siteNoGatewayCopy = conditionCopy{
	title: "Site {name} has no gateway online", sentence: "Every gateway of the site is silent, so the site is cut off from the other sites.",
	resolvedTitle: "Site {name} has a gateway online again", resolvedSentence: "At least one gateway of the site is reporting again.",
	word: "Down",
}

// siteCannotReachCopy is the remote side of site.link_down when the unreachable sites are known
// (ALERT-UX-2 D6): the title names them, in both states.
var siteCannotReachCopy = conditionCopy{
	title: "Site {name} cannot reach {sites}", sentence: "No gateway of {sites} is online, so traffic between the sites stops. This site's own gateway is fine.",
	resolvedTitle: "Site {name} can reach {sites} again", resolvedSentence: "The site-to-site link to {sites} is up again.",
	word: "Down",
}

func copyFor(event Event) (conditionCopy, bool) {
	if event.Key == EventSiteLinkDown && (event.Fields["health_kind"] == "no_gateway_online" || strings.HasSuffix(event.DedupKey, ":link-down")) {
		return siteNoGatewayCopy, true
	}
	if event.Key == EventSiteLinkDown && strings.TrimSpace(event.Fields["unreachable_sites"]) != "" {
		return siteCannotReachCopy, true
	}
	c, ok := conditionCatalogue[event.Key]
	return c, ok
}

// alertTestDedupKey marks the destination test sent from Alerts.
const alertTestDedupKey = "tunnex.alert.test"

// alertView is one alert as every channel renders it (ALERT-UX-2 D1). Strings are raw data; each
// renderer escapes them for its own format.
type alertView struct {
	mail.AlertEmail
	severity Severity
}

// buildAlertView reads a delivery payload. server is the control plane's host, console the linkable
// console address (empty when local).
func buildAlertView(payload []byte, server, console string) alertView {
	var event Event
	_ = json.Unmarshal(payload, &event)
	resolved := event.State == EventStateResolved
	view := alertView{severity: event.Severity, AlertEmail: mail.AlertEmail{
		Severity: string(event.Severity), Resolved: resolved, Organization: event.OrgName, Server: server,
	}}
	if event.DedupKey == alertTestDedupKey {
		// The destination test from Alerts: say so, never dress it up as a real condition.
		view.Test, view.Resolved = true, false
		view.Title = "Test alert from Tunnex"
		view.Detail = "This is a test sent from Alerts to check this destination. No action is needed."
		view.ConsoleURL = consoleLink(console, false)
		return view
	}
	if event.Resource != nil {
		view.Resource = strings.TrimSpace(resourceKind(event.Resource.Type) + " " + event.Resource.Name)
	}
	view.Title, view.Detail = conditionWords(event)
	view.ConsoleURL = consoleLink(console, resolved)
	if event.ObservedAt != nil {
		view.Since = event.ObservedAt.UTC()
	}
	// The database outage is published only at recovery; its firing message is "since" the outage began.
	if !resolved && event.Key == EventDatabaseUnreachable {
		if from, err := time.Parse(time.RFC3339, event.Fields["unreachable_from"]); err == nil {
			view.Since = from.UTC()
		}
	}
	if resolved {
		if c, ok := copyFor(event); ok {
			view.StateWord = c.word
		}
		if event.FirstObservedAt != nil {
			view.Started = event.FirstObservedAt.UTC()
		}
		// The database outage is opened and resolved at once; its own fields hold the real window.
		if event.Key == EventDatabaseUnreachable {
			from, ferr := time.Parse(time.RFC3339, event.Fields["unreachable_from"])
			until, uerr := time.Parse(time.RFC3339, event.Fields["unreachable_until"])
			if ferr == nil && uerr == nil {
				view.Started, view.Since = from.UTC(), until.UTC()
			}
		}
	}
	return view
}

// conditionWords is the title and sentence of one event in its current state.
func conditionWords(event Event) (string, string) {
	subject := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(event.Subject), "Resolved: "))
	c, ok := copyFor(event)
	if !ok {
		if subject == "" {
			subject = "Tunnex alert"
		}
		return subject, ""
	}
	name := ""
	if event.Resource != nil {
		name = strings.TrimSpace(event.Resource.Name)
	}
	fill := func(title string) string {
		if strings.Contains(title, "{name}") && name == "" {
			return ""
		}
		slot := event.Fields["tunnel_slot"]
		if strings.Contains(title, "{slot}") && slot == "" {
			return ""
		}
		sites := strings.TrimSpace(event.Fields["unreachable_sites"])
		return strings.NewReplacer("{name}", name, "{slot}", slot, "{sites}", sites).Replace(title)
	}
	sites := strings.NewReplacer("{sites}", strings.TrimSpace(event.Fields["unreachable_sites"]))
	c.sentence, c.resolvedSentence = sites.Replace(c.sentence), sites.Replace(c.resolvedSentence)
	if event.State != EventStateResolved {
		title, sentence := fill(c.title), c.sentence
		if sentence == "" {
			sentence = subject
		}
		if title == "" {
			title, sentence = subject, c.sentence
		}
		if title == "" {
			title = "Tunnex alert"
		}
		return title, sentence
	}
	title, sentence := fill(c.resolvedTitle), c.resolvedSentence
	if c.producerResolved && subject != "" {
		sentence = subject
		if strings.HasPrefix(subject, noLongerReported) && c.neutralTitle != "" {
			title = c.neutralTitle
		}
	}
	if title == "" {
		title = subject
	}
	if title == "" {
		title = "Tunnex alert"
	}
	return title, sentence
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
	case "ai_workload":
		return "AI workload"
	case "user_group":
		return "User group"
	case "agent_group":
		return "Agent group"
	case "control_plane":
		return ""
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
