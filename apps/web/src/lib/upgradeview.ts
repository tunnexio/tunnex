import type { HostUpgradeGatewayFinding, HostUpgradeStatus, UpgradeCheckResult } from "./api";

// UPG-UX-1: words and ordering for the one-click upgrade. No requests here.

export const ACTIVE_UPGRADE_STATES = new Set(["requested", "verifying", "backing_up", "preflight", "pulling", "restarting", "health_check"]);

export const UPGRADE_STAGES = [
  { state: "verifying", label: "Verify the signed release" },
  { state: "backing_up", label: "Back up the database" },
  { state: "preflight", label: "Run preflight checks" },
  { state: "pulling", label: "Pull the new images" },
  { state: "restarting", label: "Restart the control plane" },
  { state: "health_check", label: "Check health" },
] as const;

export type StageProgress = "done" | "current" | "stopped" | "waiting";

// The stage a stop belongs to, for the reasons that name one (D7).
const STOPPED_STAGE: Record<string, string> = {
  backup_failed: "backing_up",
  backup_verification_failed: "backing_up",
  disk_space_low: "backing_up",
  preflight_failed: "preflight",
  health_check_failed: "health_check",
};

/** D7: each stage as done, in progress, stopped or waiting. */
export function upgradeStageProgress(host: Pick<HostUpgradeStatus, "state" | "reason_code">, unreachable = false): Array<{ state: string; label: string; progress: StageProgress }> {
  const order = UPGRADE_STAGES.map((stage) => stage.state as string);
  // UPG-UX-3 D4: a running upgrade whose API stopped answering is restarting; the last stage read is behind.
  if (unreachable && ACTIVE_UPGRADE_STATES.has(host.state) && order.indexOf(host.state) < order.indexOf("restarting")) {
    return upgradeStageProgress({ state: "restarting" });
  }
  if (host.state === "healthy") return UPGRADE_STAGES.map((stage) => ({ ...stage, progress: "done" as const }));
  const stoppedAt = host.state === "failed" ? order.indexOf(STOPPED_STAGE[host.reason_code ?? ""] ?? "") : -1;
  const at = host.state === "failed" ? stoppedAt : order.indexOf(host.state);
  return UPGRADE_STAGES.map((stage, index) => ({
    ...stage,
    progress: at < 0 ? "waiting" : index < at ? "done" : index > at ? "waiting" : host.state === "failed" ? "stopped" : "current",
  }));
}

export const UPGRADE_JOURNAL_COMMAND = "journalctl -u tunnex-upgrade-runner -n 200";

/** D2: why an upgrade stopped, in words. "Nothing was changed" only where the stop is before images are replaced. */
export function upgradeStopMessage(reason: string | undefined): string {
  switch (reason) {
    case "preflight_failed":
      return "Preflight refused the upgrade. Nothing was changed.";
    case "invalid_request":
      // UPG-UX-2 D5: the server's runner could not read the request.
      return "The upgrade request was not accepted by the server. Nothing was changed. Request it again.";
    case "backup_failed":
    case "backup_verification_failed":
      return "The database backup could not be created or did not verify. Nothing was changed.";
    case "disk_space_low":
      // BKP-UX-1 D10: the backup an upgrade takes first refuses a nearly full disk.
      return "There is not enough free disk space on the server for the backup an upgrade takes first. Nothing was changed. Free space, then try again.";
    case "health_check_failed":
      return "The new version was started and did not pass its health check.";
    case "approved_release_changed":
      return "The release changed between your approval and the upgrade. Nothing was changed. Review the release and approve it again.";
    case "edge_network_conflict":
    case "app_access_admission_failed":
      return "The App Access setup on this server does not match what the new release needs. Nothing was changed.";
    case "app_access_authority_changed":
      return "The App Access signing authority changed during the upgrade. Do not run it again; follow the restore runbook.";
    default:
      return `The upgrade stopped (${reason || "upgrade_failed"}).`;
  }
}

/** How long ago, in words. Also the Backups section's (BKP-UX-1 D12). */
export function age(iso: string | undefined, now: number): string {
  if (!iso) return "";
  const minutes = Math.max(0, Math.floor((now - new Date(iso).getTime()) / 60000));
  if (minutes < 2) return "just now";
  if (minutes < 60) return `${minutes} minutes ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} ${hours === 1 ? "hour" : "hours"} ago`;
  return `${Math.floor(hours / 24)} days ago`;
}

/** D1: one finding as a sentence that names the gateway and what to do. */
export function upgradeFindingSentence(finding: HostUpgradeGatewayFinding, oldestPolicy: number, now = Date.now()): string {
  const name = finding.gateway_name;
  switch (finding.kind) {
    case "certificate_expired":
      // UPG-UX-2 D3: only a gateway with no key on record is told to enroll again.
      return `${name} cannot reconnect: its certificate expired ${age(finding.certificate_expired_at, now) || "already"} and it has no key on record to renew with. Enroll it again, or revoke it.`;
    case "certificate_expired_renewable":
      return `${name} is not connected: its certificate expired ${age(finding.certificate_expired_at, now) || "already"}. It renews by itself when its agent runs and can reach the control plane.`;
    case "agent_too_old":
      return `${name} runs an agent that is too old for this release (policy v${finding.policy_version ?? "?"}, needs v${oldestPolicy}). Update its agent first.`;
    case "never_reported":
      return `${name} has never reported. Confirm it is running, or revoke it.`;
    case "not_reporting":
      return finding.last_reported_at ? `${name} last reported ${age(finding.last_reported_at, now)}.` : `${name} has not reported.`;
    default:
      return `${name} runs agent ${finding.agent_version ?? "of another version"}.`;
  }
}

/** D8: gateways on another agent version, as one sentence. Empty when there are none. */
export function otherAgentSummary(findings: HostUpgradeGatewayFinding[], current: string | undefined): string {
  const others = findings.filter((finding) => finding.kind === "other_agent_version");
  if (others.length === 0) return "";
  const shown = others.slice(0, 5).map((finding) => `${finding.gateway_name} (${finding.agent_version})`).join(", ");
  const rest = others.length > 5 ? ` and ${others.length - 5} more` : "";
  const subject = others.length === 1 ? "1 gateway runs" : `${others.length} gateways run`;
  return `${subject} a different agent version${current ? ` than the control plane (${current})` : ""}: ${shown}${rest}.`;
}

/** UPG-UX-2 D2, D3: gateways that are away with an expired certificate and renew by themselves. They do not block. Empty when there are none. */
export function notConnectedSummary(findings: HostUpgradeGatewayFinding[], now = Date.now()): string {
  const away = findings.filter((finding) => finding.kind === "certificate_expired_renewable");
  if (away.length === 0) return "";
  const shown = away.slice(0, 5).map((finding) => `${finding.gateway_name} (${age(finding.certificate_expired_at, now) || "expired"})`).join(", ");
  const rest = away.length > 5 ? ` and ${away.length - 5} more` : "";
  const one = away.length === 1;
  return `${one ? "1 gateway is" : `${away.length} gateways are`} not connected, ${one ? "its" : "their"} certificate expired: ${shown}${rest}. ${one ? "It renews" : "They renew"} by ${one ? "itself" : "themselves"} when the agent runs and can reach the control plane, and ${one ? "gets" : "get"} this release then.`;
}

/** D4: the answer to "Check for updates". */
export function upgradeCheckSentence(result: UpgradeCheckResult, now = Date.now()): string {
  const when = `checked ${age(result.checked_at, now)}`;
  if (result.outcome === "unreachable") return `The release catalog could not be read (${when}).`;
  if (result.outcome === "newer_release") return `Tunnex ${result.version ?? "a newer release"} is available.`;
  return `You are up to date (${when}).`;
}

/** D6: the browser key that remembers a dismissed finished upgrade. */
export function dismissedUpgradeKey(host: Pick<HostUpgradeStatus, "request_id" | "target_source_sha">): string {
  return `tunnex.upgrade.dismissed.${host.request_id ?? host.target_source_sha ?? "unknown"}`;
}

/** UPG-UX-3 D1, D2: the card's title. `state` is the host status only when it is about this release. */
export function upgradeCardTitle(version: string, state: string | undefined): string {
  if (state === "healthy") return `Tunnex ${version} upgrade completed`;
  if (state === "failed") return `Tunnex ${version} upgrade stopped`;
  if (state && ACTIVE_UPGRADE_STATES.has(state)) return `Upgrading to Tunnex ${version}`;
  return `Tunnex ${version} is available`;
}

/** UPG-UX-3 D3: the release's edition fact as a sentence, not as the catalog's token. */
export function upgradeEditionSentence(compatibility: string | undefined): string {
  switch (compatibility) {
    case undefined:
    case "":
      return "";
    case "open+enterprise":
      return "For the open and enterprise editions.";
    case "open":
      return "For the open edition.";
    case "enterprise":
      return "For the enterprise edition.";
    default:
      return `Compatibility: ${compatibility}.`;
  }
}
