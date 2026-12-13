import "../resource-summary.css";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, apiErrorCode, apiErrorMessage, type HostUpgradeReadiness, type HostUpgradeStatus, type Meta, type UpgradeCheckResult } from "../lib/api";
import { ACTIVE_UPGRADE_STATES, UPGRADE_JOURNAL_COMMAND, dismissedUpgradeKey, upgradeCardTitle, upgradeEditionSentence, notConnectedSummary, otherAgentSummary, upgradeCheckSentence, upgradeFindingSentence, upgradeStageProgress, upgradeStopMessage } from "../lib/upgradeview";
import { InlineTerminalMfa } from "./InlineTerminalMfa";
import { useAuth } from "../lib/auth";
import { reloadConsole } from "../lib/reload";
import { readBackups } from "../lib/backups";

const activeStates = ACTIVE_UPGRADE_STATES;
const stageLabel: Record<string, string> = {
  idle: "Ready",
  requested: "Request accepted",
  verifying: "Verifying signed release",
  backing_up: "Creating and verifying database backup",
  preflight: "Running preflight checks",
  pulling: "Pulling verified images",
  restarting: "Restarting the control plane",
  health_check: "Checking control-plane health",
  healthy: "Upgrade completed and healthy",
  failed: "Upgrade stopped",
};
const stageMark: Record<string, string> = { done: "Done", current: "In progress", stopped: "Stopped here", waiting: "Waiting" };

function readDismissed(key: string): boolean {
  try { return window.localStorage.getItem(key) === "1"; } catch { return false; }
}

/** Deployment upgrade surface. Docker/root authority stays in the local runner. */

// LS-UX-1 D.2: Local Sharing upgrade refusals in words (the runner journal has the detail).
const localSharingReasons: Record<string, string> = {
  local_sharing_unmanaged: "Upgrade not started: Local Sharing on this server was set up by hand. Nothing was changed. Adopt it once (deploy/beam/README.md, \"Adopting a hand-written setup\"), then run the upgrade again.",
  local_sharing_admission_failed: "Upgrade not started: the Local Sharing setup does not match the server settings, or the new release has no signed Local Sharing proxy. Nothing was changed. The runner journal names the exact setting.",
  local_sharing_start_failed: "The control plane was upgraded and is healthy, but the Local Sharing proxy did not start. It was left stopped; fix the cause in the runner journal and run the upgrade again.",
};

export function UpgradeCenter({ onRunningChange }: { onRunningChange?: (running: boolean) => void } = {}) {
  const { state } = useAuth();
  const cpAdmin = state.status === "authed" && Boolean(state.user.cp_admin);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [host, setHost] = useState<HostUpgradeStatus | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [confirmingRerun, setConfirmingRerun] = useState(false);
  // Both host actions need the SA-UI-1 re-authentication (founder ruling).
  const [reauthPassword, setReauthPassword] = useState("");
  const [needsMfa, setNeedsMfa] = useState(false);
  const [busy, setBusy] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [error, setError] = useState("");
  // A request result is newer than an in-flight polling read. Without this
  // epoch, an initial idle read can land after the accepted POST and hide the
  // durable "Request accepted" state until the next polling interval.
  const refreshEpoch = useRef(0);
  // UPG-UX-1 D1/D8: what the host preflight would stop for, read before any password is asked.
  const [readiness, setReadiness] = useState<HostUpgradeReadiness | null>(null);
  const [readingReadiness, setReadingReadiness] = useState(false);
  // UPG-UX-1 D4: the answer to "Check for updates".
  const [check, setCheck] = useState<UpgradeCheckResult | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkUnavailable, setCheckUnavailable] = useState(false);
  const [checkError, setCheckError] = useState("");
  // UPG-UX-1 D6: a dismissed finished upgrade, remembered in this browser.
  const [dismissed, setDismissed] = useState<string | null>(null);
  const [showDetails, setShowDetails] = useState(false);
  // BKP-UX-1 D8: where the backup is. The upgrade status carries file names only.
  const [backupDirectory, setBackupDirectory] = useState("");
  const [copied, setCopied] = useState(false);
  // UPG-UX-4 D1: the catalog is read before the confirmation opens.
  const [preparing, setPreparing] = useState(false);
  const [changedTo, setChangedTo] = useState<string | null>(null);

  const loadReadiness = useCallback(async () => {
    if (!cpAdmin) return;
    setReadingReadiness(true);
    try {
      const { data } = await api.GET("/api/v1/admin/upgrade/readiness");
      if (data) setReadiness(data);
    } catch {
      // Readiness is advice. Without it the card is what it was before.
    } finally {
      setReadingReadiness(false);
    }
  }, [cpAdmin]);

  const refresh = useCallback(async () => {
    if (!cpAdmin) return;
    const epoch = refreshEpoch.current;
    try {
      const [metaResult, hostResult] = await Promise.all([
        api.GET("/api/v1/meta"),
        api.GET("/api/v1/admin/upgrade"),
      ]);
      if (epoch !== refreshEpoch.current) return;
      if (metaResult.data) setMeta(metaResult.data);
      if (hostResult.data) setHost(hostResult.data);
      setReconnecting(Boolean(metaResult.error || hostResult.error));
    } catch {
      // Expected while Compose recreates the API. Keep the last durable stage.
      setReconnecting(true);
    }
  }, [cpAdmin]);

  useEffect(() => {
    if (!cpAdmin) return;
    void refresh();
    const timer = window.setInterval(() => void refresh(), activeStates.has(host?.state ?? "") ? 2000 : 10000);
    return () => window.clearInterval(timer);
  }, [cpAdmin, host?.state, refresh]);

  const upgrade = meta?.upgrade;
  const hasAvailableUpgrade = Boolean(upgrade?.available);
  const active = activeStates.has(host?.state ?? "");
  const statusMatchesAvailable = Boolean(host?.target_source_sha && host.target_source_sha === upgrade?.source_sha);
  // UPG-UX-3 D1: a status left by an earlier upgrade does not describe a newer release that is offered now.
  // A refused request names no release (UPG-UX-2 D5): it is about the request just made.
  const hostApplies = Boolean(host && (active || statusMatchesAvailable || !hasAvailableUpgrade || (host.state === "failed" && !host.target_source_sha)));
  const showProgress = Boolean(host && hostApplies && (active || host.state === "failed" || (host.state === "healthy" && statusMatchesAvailable)));
  const finished = Boolean(host && host.state === "healthy" && statusMatchesAvailable && !hasAvailableUpgrade);
  const stopped = Boolean(host && hostApplies && host.state === "failed");
  // UPG-UX-4 D4: the agent version note is about the gateways, so readiness is read whenever nothing runs.
  const wantsReadiness = cpAdmin && Boolean(host) && !active;

  // UPG-UX-3 D5: the page around the card knows an upgrade is running.
  useEffect(() => { onRunningChange?.(active); }, [active, onRunningChange]);

  // UPG-UX-4 D7: this page was loaded from the release before. Once the upgrade it watched is healthy,
  // load the new release's console; the finished line is shown by it.
  const watchedRun = useRef(false);
  useEffect(() => {
    if (active) { watchedRun.current = true; return; }
    if (watchedRun.current && host?.state === "healthy") { watchedRun.current = false; reloadConsole(); }
    if (host?.state === "failed") watchedRun.current = false;
  }, [active, host?.state]);

  // BKP-UX-1 D8: read when the details are opened. Without an answer the names are shown alone.
  useEffect(() => {
    if (!cpAdmin || !showDetails) return;
    let current = true;
    readBackups()
      .then(({ data }) => { if (current && data?.directory) setBackupDirectory(data.directory); })
      .catch(() => { /* the names are still true */ });
    return () => { current = false; };
  }, [cpAdmin, showDetails]);

  useEffect(() => {
    if (wantsReadiness) void loadReadiness();
  }, [wantsReadiness, host?.state, loadReadiness]);

  const checkForUpdates = async () => {
    setChecking(true);
    setCheckError("");
    try {
      const { data, error: checkFailure } = await api.POST("/api/v1/admin/upgrade/check", {});
      if (apiErrorCode(checkFailure) === "update_check_disabled") { setCheckUnavailable(true); return; }
      if (checkFailure || !data) { setCheckError(apiErrorMessage(checkFailure, "Could not check for updates.")); return; }
      setCheck(data);
      refreshEpoch.current += 1;
      await refresh();
    } catch {
      setCheckError("Could not reach the API. Nothing was checked.");
    } finally {
      setChecking(false);
    }
  };

  // UPG-UX-4 D1: read the catalog now. The confirmation opens only for the release this card shows.
  const startUpgrade = async () => {
    const shown = upgrade?.source_sha;
    setPreparing(true);
    setError("");
    try {
      const { data, error: checkFailure } = await api.POST("/api/v1/admin/upgrade/check", {});
      if (checkFailure || !data || data.outcome === "unreachable") { setConfirming(true); return; }
      refreshEpoch.current += 1;
      const [metaResult, hostResult] = await Promise.all([api.GET("/api/v1/meta"), api.GET("/api/v1/admin/upgrade")]);
      const offered = metaResult.data?.upgrade;
      if (!offered) { setConfirming(true); return; }
      setMeta(metaResult.data ?? null);
      if (hostResult.data) setHost(hostResult.data);
      if (!offered.available) return;
      if (offered.source_sha === shown) { setChangedTo(null); setConfirming(true); return; }
      setChangedTo(offered.source_sha ?? null);
    } catch {
      // The server's own check stays the authority (D2).
      setConfirming(true);
    } finally {
      setPreparing(false);
    }
  };

  if (!cpAdmin) return null;
  const blockers = (readiness?.findings ?? []).filter((finding) => finding.blocking);
  const blocked = Boolean(readiness?.blocked && blockers.length > 0);
  const otherAgents = otherAgentSummary(readiness?.findings ?? [], readiness?.control_plane_version);
  const notConnected = notConnectedSummary(readiness?.findings ?? []);
  const dismissKey = host ? dismissedUpgradeKey(host) : "";
  const finishedDismissed = finished && (dismissed === dismissKey || readDismissed(dismissKey));

  if ((!hasAvailableUpgrade && !showProgress) || finishedDismissed) {
    // D4: nothing to upgrade. One line, and a way to read the catalog now.
    if (!upgrade?.current_version || upgrade.verified === false) return null;
    return (
      <section className="text-sm text-ink-secondary" aria-label="Control plane version">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>Tunnex {upgrade.current_version} is installed.</span>
          {!checkUnavailable && <button type="button" className="underline" disabled={checking} onClick={() => void checkForUpdates()}>{checking ? "Checking…" : "Check for updates"}</button>}
          {check && <span role="status" data-testid="upgrade-check-result">{upgradeCheckSentence(check)}</span>}
          {checkError && <span role="alert">{checkError}</span>}
        </div>
        {otherAgents && !active && <p className="mt-1" data-testid="upgrade-other-agents">{otherAgents} <a className="underline" href="/gateways">Open Gateways</a></p>}
      </section>
    );
  }
  if (finished && host) {
    // D6: a finished upgrade is one neutral line that can be dismissed.
    const dismiss = () => {
      try { window.localStorage.setItem(dismissKey, "1"); } catch { /* remembered for this visit only */ }
      setDismissed(dismissKey);
    };
    return (
      <section className="rounded-xl border border-line p-3 text-sm" aria-label="Upgrade completed">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="text-ink-heading">Tunnex {host.target_version ?? upgrade?.current_version ?? ""} is installed.</span>
          {(host.backup_dump || host.backup_manifest) && <button type="button" className="underline text-ink-secondary" aria-expanded={showDetails} onClick={() => setShowDetails((open) => !open)}>Details</button>}
          <button type="button" className="underline text-ink-secondary" onClick={dismiss}>Dismiss</button>
        </div>
        {showDetails && (
          <dl className="tnx-resource-facts">
            {backupDirectory && <div className="tnx-resource-fact-wide"><dt className="font-semibold">Backup directory on the server</dt><dd><code data-testid="upgrade-backup-directory">{backupDirectory}</code></dd></div>}
            {host.backup_dump && <div><dt className="font-semibold">Database backup taken before the upgrade</dt><dd>{host.backup_dump}</dd></div>}
            {host.backup_manifest && <div><dt className="font-semibold">Backup manifest</dt><dd>{host.backup_manifest}</dd></div>}
          </dl>
        )}
        {otherAgents && <p className="mt-2 text-ink-secondary" data-testid="upgrade-other-agents">{otherAgents} <a className="underline" href="/gateways">Open Gateways</a></p>}
      </section>
    );
  }
  if (upgrade && (!upgrade.verified || upgrade.state === "failed")) {
    return (
      <section className="rounded-xl border border-red-400/30 bg-red-400/10 p-4" aria-label="Upgrade blocked">
        <h2 className="text-sm font-semibold text-ink-heading">Update blocked</h2>
        <p className="mt-1 text-sm text-ink-secondary">Installation verification failed. This installation may be tampered or incomplete.</p>
        <p className="mt-2 text-xs text-ink-tertiary">Restore the last verified backup or contact your deployment administrator.</p>
      </section>
    );
  }

  const repairCommand = "curl -fsSL https://get.tunnex.io | sh";
  const requestUpgrade = async (rerun = false) => {
    setBusy(true);
    setError("");
    try {
      const body = host?.reauthentication?.password ? { current_password: reauthPassword } : {};
      const { data, error: requestError } = rerun
        ? await api.POST("/api/v1/admin/upgrade/rerun", { body })
        : await api.POST("/api/v1/admin/upgrade", { body });
      if (apiErrorCode(requestError) === "mfa_step_up_required") {
        setNeedsMfa(true);
        return;
      }
      if (requestError || !data) {
        setError(apiErrorMessage(requestError, "Could not request the host upgrade."));
        return;
      }
      refreshEpoch.current += 1;
      setHost(data);
      setConfirming(false);
      setConfirmingRerun(false);
      setReauthPassword("");
      setNeedsMfa(false);
    } catch {
      setError("Could not reach the API. No new request was confirmed.");
    } finally {
      setBusy(false);
    }
  };

  const reauth = host?.reauthentication;
  const cancelConfirm = () => { setConfirming(false); setConfirmingRerun(false); setReauthPassword(""); setNeedsMfa(false); };
  // The MFA step-up is rendered outside each form (mfaStep): forms must not nest.
  const reauthFields = (submitLabel: string) => (
    <>
      {reauth?.password && (
        <label className="mt-3 block text-sm">Current password
          <input className="mt-1 block w-full rounded-md border border-line bg-transparent px-2 py-1" type="password" autoComplete="current-password" required value={reauthPassword} disabled={busy} onChange={event => setReauthPassword(event.target.value)} />
        </label>
      )}
      {!needsMfa && (
        <div className="mt-3 flex gap-2">
          <button type="submit" className="rounded-md border border-amber-300/40 px-3 py-2 text-sm" disabled={busy}>{busy ? "Requesting…" : submitLabel}</button>
          <button type="button" className="rounded-md border border-line px-3 py-2 text-sm" disabled={busy} onClick={cancelConfirm}>Cancel</button>
        </div>
      )}
      {reauth?.mfa && !needsMfa && <p className="mt-2 text-xs text-ink-secondary">You may be asked to verify MFA.</p>}
    </>
  );
  const mfaStep = (action: string, rerun: boolean) => needsMfa && (
    <InlineTerminalMfa action={action} freshnessSeconds={300} onVerified={() => { setNeedsMfa(false); void requestUpgrade(rerun); }} onCancel={() => setNeedsMfa(false)} />
  );
  const noReauthNote = (what: string) => reauth && !reauth.available && (
    <p className="mt-3 text-sm text-ink-secondary" role="note">{what} needs re-authentication, and your account has no password or authenticator on this server. Set up an authenticator app in your account settings, or run the upgrade on the server.</p>
  );

  const direct = upgrade?.approval_mode === "host_updater" && host?.available;
  // UPG-1 D2 forward fix: the server offers this only for the same verified
  // release (same sequence and source SHA) after a failed upgrade to it.
  const rerunAvailable = Boolean(direct && host?.state === "failed" && host.rerun_available && !hasAvailableUpgrade);
  const titleVersion = statusMatchesAvailable ? (host?.target_version ?? upgrade?.version ?? "new release") : (upgrade?.version ?? host?.target_version ?? "new release");
  return (
    <section className="rounded-xl border border-amber-400/30 bg-amber-400/10 p-4" aria-label="Upgrade available">
      <h2 className="text-sm font-semibold text-ink-heading">
        {upgradeCardTitle(titleVersion, hostApplies ? host?.state : undefined)}
      </h2>
      {upgrade && (
        <p className="mt-1 text-sm text-ink-secondary">
          {upgradeEditionSentence(upgrade.compatibility)}
          {upgrade.downtime ? ` Downtime: ${upgrade.downtime}.` : ""}
        </p>
      )}
      <dl className="tnx-resource-facts">
        {upgrade && <div><dt className="font-semibold">Installed version</dt><dd>{upgrade.current_version || "unknown"}</dd></div>}
        <div><dt className="font-semibold">Target version</dt><dd>{titleVersion}</dd></div>
        {host && showProgress && host.state === "requested" && !reconnecting && <div><dt className="font-semibold">Upgrade state</dt><dd>{stageLabel.requested}</dd></div>}
        {host?.backup_dump && showProgress && <div><dt className="font-semibold">{host.state === "failed" ? "Backup taken before the stop (kept)" : "Database backup"}</dt><dd>{host.backup_dump}</dd></div>}
        {host?.backup_manifest && showProgress && <div><dt className="font-semibold">Backup manifest</dt><dd>{host.backup_manifest}</dd></div>}
      </dl>
      {host && showProgress && (
        <ol className="mt-3 grid gap-1 text-sm" aria-label="Upgrade stages">
          {upgradeStageProgress(host, reconnecting).map((stage) => (
            <li key={stage.state} data-progress={stage.progress} className={stage.progress === "waiting" ? "text-ink-tertiary" : stage.progress === "stopped" ? "text-red-200" : "text-ink-secondary"}>
              <span className="font-semibold">{stage.label}</span> · {stageMark[stage.progress]}
            </li>
          ))}
        </ol>
      )}
      {active && <p className="mt-2 text-sm text-ink-secondary" data-testid="upgrade-running-note">Keep this page open. The console restarts for about a minute during the upgrade and this page reconnects by itself. Devices and gateways stay connected.</p>}
      {reconnecting && <p className="mt-2 text-xs text-amber-200">{active ? "The control plane is restarting. Reconnecting…" : "The control plane cannot be reached right now. Reconnecting…"}</p>}
      {stopped && host && (host.reason_code && localSharingReasons[host.reason_code]
        ? <p className="mt-2 text-sm text-red-200">{localSharingReasons[host.reason_code]}</p>
        : <div className="mt-2 text-sm" data-testid="upgrade-stop-reason">
            <p className="text-red-200">{upgradeStopMessage(host.reason_code)}</p>
            <p className="mt-1 text-xs text-ink-tertiary">The detail is on the server: <code>{UPGRADE_JOURNAL_COMMAND}</code></p>
          </div>)}
      {blocked && !active && (
        <div className="mt-3 rounded-md border border-red-400/30 p-3 text-sm" role="group" aria-label="Fix these first">
          <p className="font-semibold text-ink-heading">Fix these first</p>
          <p className="mt-1 text-ink-secondary">The upgrade stops at preflight while {blockers.length === 1 ? "this gateway is" : "these gateways are"} in this state. Nothing is changed when it stops.</p>
          <ul className="mt-2 grid gap-1">
            {blockers.map((finding) => (
              <li key={`${finding.gateway_id}-${finding.kind}`}>{upgradeFindingSentence(finding, readiness?.oldest_supported_policy_version ?? 0)}{finding.org_name ? <span className="text-ink-tertiary"> · {finding.org_name}</span> : null}</li>
            ))}
          </ul>
          {Boolean(readiness?.more_findings) && <p className="mt-1 text-ink-tertiary">And {readiness?.more_findings} more.</p>}
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <a className="underline" href="/gateways">Open Gateways</a>
            <button type="button" className="rounded-md border border-line px-3 py-2 text-sm" disabled={readingReadiness} onClick={() => void loadReadiness()}>{readingReadiness ? "Checking…" : "Check again"}</button>
          </div>
        </div>
      )}
      {notConnected && !active && <p className="mt-2 text-sm text-ink-secondary" data-testid="upgrade-not-connected">{notConnected} <a className="underline" href="/gateways">Open Gateways</a></p>}
      {otherAgents && !active && <p className="mt-2 text-sm text-ink-secondary" data-testid="upgrade-other-agents">{otherAgents} <a className="underline" href="/gateways">Open Gateways</a></p>}
      {error && <p className="mt-2 text-sm text-red-200" role="alert">{error}</p>}
      {changedTo && changedTo === upgrade?.source_sha && !active && !confirming && <p className="mt-2 text-sm text-ink-heading" role="status" data-testid="upgrade-release-changed">Tunnex {upgrade.version} was published after this page was loaded. This card now shows it. Read its release notes, then upgrade.</p>}
      {upgrade?.release_notes_url && (
        <p className="mt-3"><a className="text-sm underline" href={upgrade.release_notes_url} target="_blank" rel="noreferrer">Read release notes</a></p>
      )}

      {direct && hasAvailableUpgrade && !active && !(host?.state === "healthy" && statusMatchesAvailable) && noReauthNote("Upgrading from the dashboard")}
      {direct && hasAvailableUpgrade && !active && !blocked && !(host?.state === "healthy" && statusMatchesAvailable) && reauth?.available !== false && (
        confirming ? (
          <div className="mt-3 rounded-md border border-amber-300/30 p-3">
            <form aria-label="Confirm upgrade" onSubmit={event => { event.preventDefault(); void requestUpgrade(); }}>
              <p className="text-sm text-ink-secondary">This backs up the database and checks the backup, runs preflight, then upgrades this control plane to {upgrade.version}. It usually takes a few minutes. Devices and gateways stay connected; this console is away for about a minute while it restarts.</p>
              {reauthFields("Confirm upgrade")}
            </form>
            {mfaStep("Upgrade the control plane", false)}
          </div>
        ) : (
          <button type="button" className="mt-3 rounded-md border border-amber-300/40 px-3 py-2 text-sm" disabled={preparing} onClick={() => void startUpgrade()}>{preparing ? "Checking the release…" : stopped ? "Try the upgrade again" : "Upgrade control plane"}</button>
        )
      )}

      {rerunAvailable && noReauthNote("Running the upgrade again")}
      {rerunAvailable && !blocked && reauth?.available !== false && (
        confirmingRerun ? (
          <div className="mt-3 rounded-md border border-amber-300/30 p-3">
            <form aria-label="Confirm running the upgrade again" onSubmit={event => { event.preventDefault(); void requestUpgrade(true); }}>
              <p className="text-sm text-ink-secondary">Run the same verified release {titleVersion} again. A new database backup is created and verified first, then preflight runs and the upgrade finishes. An older release is never installed.</p>
              {reauthFields("Confirm and run again")}
            </form>
            {mfaStep("Run the upgrade again", true)}
          </div>
        ) : (
          <div className="mt-3">
            <p className="text-sm text-ink-secondary">Running the upgrade again is the supported fix after a failed upgrade.</p>
            <button type="button" className="mt-2 rounded-md border border-amber-300/40 px-3 py-2 text-sm" onClick={() => setConfirmingRerun(true)}>Run the upgrade again</button>
          </div>
        )
      )}

      {!direct && hasAvailableUpgrade && (
        <div className="mt-3">
          <p className="text-sm text-ink-secondary">This installation predates UI-managed upgrades. Run this once on the server to add upgrade support, then return here.</p>
          <p className="mt-2 text-sm"><code>{repairCommand}</code></p>
          <button type="button" className="mt-2 rounded-md border border-amber-300/40 px-3 py-2 text-sm" onClick={() => { void navigator.clipboard?.writeText(repairCommand); setCopied(true); }}>{copied ? "Copied" : "Copy repair installer command"}</button>
        </div>
      )}
      <p className="mt-2 text-xs text-ink-tertiary">The upgrade runs on the server, not in this browser: it verifies the signed release, backs up the database, runs preflight, upgrades and checks health. This console is never given root access to the server.</p>
    </section>
  );
}
