import "../resource-summary.css";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, apiErrorCode } from "../lib/api";
import { useAuth } from "../lib/auth";
import { readBackups, requestBackup, saveBackupSchedule } from "../lib/backups";
import {
  BACKUP_COMMAND,
  BACKUP_GUIDE_URL,
  BACKUP_JOURNAL_COMMAND,
  BACKUP_KEEP_MAX,
  BACKUP_KEEP_MIN,
  BACKUP_SCHEDULES,
  BACKUP_TIMER_COMMAND,
  EXPORT_KEY_COMMAND,
  INSTALL_BACKUP_UNITS_COMMAND,
  RESTORE_COMMAND,
  SCHEDULE_OFF_WARNING,
  UPGRADE_RUNNING_NOTE,
  backupAttemptMarker,
  backupKindLabel,
  backupProgressMarker,
  backupRequestRefusal,
  backupRestoredSentence,
  backupScheduleRefusal,
  backupScheduleSaved,
  backupStatusLine,
  newestBackupsFirst,
  parseBackupKeep,
  type BackupSchedule,
  type HostBackupItem,
  type HostBackups,
} from "../lib/backupview";
import { formatBytes } from "../lib/hubsetview";
import { ACTIVE_UPGRADE_STATES, age } from "../lib/upgradeview";
import { BackupCloudSettings } from "./BackupCloudSettings";
import { BackupAlertOrganization } from "./BackupAlertOrganization";
import { BackupRestoreTest } from "./BackupRestoreTest";
import { COPIED_NOTICE, CopyableValue } from "./CopyableValue";
import { LoadRetry } from "./LoadRetry";
import { Badge, Button, DataTable, Field, Input, Loading, Select } from "./ui";

const toneClass = { ok: "text-ink-heading", neutral: "text-ink-secondary", warning: "text-amber-300", problem: "text-danger" } as const;

/** A command for the server, to copy. The sentence under it says whether the copy happened. */
function Command({ value, label, testId }: { value: string; label: string; testId: string }) {
  const [notice, setNotice] = useState("");
  return (
    <div>
      <CopyableValue value={value} label={label} data-testid={testId} onNotice={(result) => setNotice(result === COPIED_NOTICE ? result : "Select the command and copy it manually.")} />
      {notice && <p role="status" className="mt-1 text-xs text-ink-tertiary">{notice}</p>}
    </div>
  );
}

type Waiting = { marker: string; lastSuccess: string; since: number; sawRunning: boolean };
type Result = { ok: true; text: string } | { ok: false; text: string };

/**
 * BKP-UX-1 D12: Settings, Installation, Backups. Deployment administrators only.
 *
 * It reads what the server says about its backups and can ask for one. It cannot restore, download or
 * delete: a restore replaces the database and is run on the server, and a dump in a browser is the
 * database off the server.
 */
const STALLED = "The server did not finish this backup. Check the server, or take one there with the command below.";

export function BackupsSettings({ pollMs = 2000, startTimeoutMs = 120000, stallTimeoutMs = 15 * 60000, slowAfterMs = 120000, slowPollMs = 10000 }: { pollMs?: number; startTimeoutMs?: number; stallTimeoutMs?: number; slowAfterMs?: number; slowPollMs?: number } = {}) {
  const { state } = useAuth();
  const cpAdmin = state.status === "authed" && Boolean(state.user.cp_admin);
  const [backups, setBackups] = useState<HostBackups | null>(null);
  const [loadError, setLoadError] = useState("");
  const [upgradeRunning, setUpgradeRunning] = useState(false);
  const [requesting, setRequesting] = useState(false);
  const [awaiting, setAwaiting] = useState(false);
  const [refused, setRefused] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  // Only where the server does not say when it last wrote: a backup with nothing new for 15 minutes
  // is said not to have finished. It is still followed, and a late result replaces the sentence.
  // Where the server sends `updated_at`, the verdict is the server's: it reports such a run as failed.
  const [stalled, setStalled] = useState(false);
  // A backup followed for two minutes is asked about less often.
  const [slow, setSlow] = useState(false);
  const progress = useRef({ marker: "", since: 0 });
  // The schedule as chosen and not yet saved. Null follows what the server has.
  const [draftSchedule, setDraftSchedule] = useState<BackupSchedule | null>(null);
  const [draftKeep, setDraftKeep] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [scheduleResult, setScheduleResult] = useState<Result | null>(null);
  const scheduleId = useId();
  const waiting = useRef<Waiting | null>(null);
  const known = useRef<HostBackups | null>(null);
  // An answer that arrives after a newer one is dropped: polls overlap when the API is slow.
  const asked = useRef(0);
  const applied = useRef(0);
  const alive = useRef(true);
  const stateId = useId();
  const keyId = useId();
  const restoreId = useId();
  const serverId = useId();

  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  /** A new answer from the server, from a read or from an accepted request. */
  const apply = useCallback((next: HostBackups) => {
    known.current = next;
    setBackups(next);
    setLoadError("");
    const marker = backupProgressMarker(next);
    if (marker !== progress.current.marker) progress.current = { marker, since: Date.now() };
    setStalled(next.state === "running" && !next.updated_at && Date.now() - progress.current.since >= stallTimeoutMs);
    const wait = waiting.current;
    if (!wait) return;
    if (next.state === "running") { wait.sawRunning = true; return; }
    const ended = wait.sawRunning || backupAttemptMarker(next) !== wait.marker;
    if (!ended && Date.now() - wait.since < startTimeoutMs) return;
    waiting.current = null;
    setAwaiting(false);
    if (ended && next.state === "failed") return; // The status line says why, once.
    if (ended && next.last_success_at && next.last_success_at !== wait.lastSuccess) {
      const newest = newestBackupsFirst(next.items ?? [])[0];
      setResult({ ok: true, text: newest ? `Backup taken and verified: ${newest.name} (${formatBytes(newest.size_bytes)}).` : "Backup taken and verified." });
      return;
    }
    setResult({ ok: false, text: ended ? "The server recorded no result for this backup. Take one on the server with the command below." : "The server has not started the backup. Take one on the server with the command below." });
  }, [startTimeoutMs, stallTimeoutMs]);

  const load = useCallback(async () => {
    const turn = ++asked.current;
    let next: HostBackups | undefined;
    try {
      next = (await readBackups()).data;
    } catch {
      next = undefined;
    }
    if (!alive.current || turn < applied.current) return;
    applied.current = turn;
    // While a backup is followed, one unanswered read is not news: the last answer stays.
    if (next) apply(next);
    else if (!known.current) setLoadError("The backup status could not be read.");
  }, [apply]);

  const loadUpgrade = useCallback(async () => {
    try {
      const { data } = await api.GET("/api/v1/admin/upgrade");
      if (alive.current && data) setUpgradeRunning(ACTIVE_UPGRADE_STATES.has(data.state));
    } catch {
      // The server refuses a backup during an upgrade; this only says so earlier.
    }
  }, []);

  useEffect(() => {
    if (!cpAdmin) return;
    void load();
    void loadUpgrade();
  }, [cpAdmin, load, loadUpgrade]);

  const following = cpAdmin && (awaiting || backups?.state === "running");
  useEffect(() => {
    if (!following) return;
    setSlow(false);
    const timer = window.setTimeout(() => setSlow(true), slowAfterMs);
    return () => window.clearTimeout(timer);
  }, [following, slowAfterMs]);
  const every = slow || stalled ? slowPollMs : pollMs;
  useEffect(() => {
    if (!following) return;
    const timer = window.setInterval(() => void load(), every);
    return () => window.clearInterval(timer);
  }, [following, load, every]);

  if (!cpAdmin) return null;

  const backUpNow = async () => {
    const before = known.current;
    setRequesting(true);
    setRefused("");
    setResult(null);
    try {
      const { data, error } = await requestBackup();
      if (!alive.current) return;
      if (error || !data) {
        setRefused(backupRequestRefusal(apiErrorCode(error)));
        // Another backup, an upgrade or a missing runner: read what the server says now.
        void load();
        void loadUpgrade();
        return;
      }
      applied.current = ++asked.current;
      waiting.current = { marker: before ? backupAttemptMarker(before) : "", lastSuccess: before?.last_success_at ?? "", since: Date.now(), sawRunning: false };
      setAwaiting(true);
      apply(data);
    } catch {
      if (alive.current) setRefused("Could not reach the API. No backup was requested.");
    } finally {
      if (alive.current) setRequesting(false);
    }
  };

  const now = Date.now();
  // "Back up now" and the schedule need the bridge to the server, not the server's timer.
  const canRequest = Boolean(backups?.available);
  // A Compose server without the request watcher still reports its backups; a server with no bridge
  // at all (Kubernetes) reports neither a directory nor a list.
  const reported = Boolean(backups && (backups.available || backups.directory || (backups.items ?? []).length > 0));
  const line = backups && reported ? backupStatusLine(backups, now) : null;
  const savedSchedule: BackupSchedule = backups?.schedule ?? "daily";
  const savedKeep = backups?.keep ?? 7;
  const schedule = draftSchedule ?? savedSchedule;
  const keepText = draftKeep ?? String(savedKeep);
  const keepChosen = parseBackupKeep(keepText);
  const scheduleChanged = schedule !== savedSchedule || keepChosen !== savedKeep;
  const timerMissing = Boolean(line) && backups?.state !== "running" && backups?.state !== "failed" && backups?.schedule !== "off" && (backups?.timer === "off" || backups?.timer === "unavailable");

  const saveSchedule = async () => {
    if (keepChosen === null) return;
    setSaving(true);
    setScheduleResult(null);
    try {
      const { data, error, response } = await saveBackupSchedule(schedule, keepChosen);
      if (!alive.current) return;
      if (error || !data) { setScheduleResult({ ok: false, text: backupScheduleRefusal(apiErrorCode(error), response?.status) }); return; }
      applied.current = ++asked.current;
      apply(data);
      setDraftSchedule(null);
      setDraftKeep(null);
      setScheduleResult({ ok: true, text: backupScheduleSaved(data.schedule, data.keep) });
    } catch {
      if (alive.current) setScheduleResult({ ok: false, text: "Could not reach the API. The schedule was not saved." });
    } finally {
      if (alive.current) setSaving(false);
    }
  };
  const running = backups?.state === "running";
  const items = newestBackupsFirst(backups?.items ?? []);
  const keep = backups?.keep;

  return (
    <div className="space-y-6" data-testid="backups-settings">
      <section aria-labelledby={stateId} className="space-y-3">
        <h3 id={stateId} className="sr-only">Backup state</h3>
        {loadError && <LoadRetry error={loadError} onRetry={() => { setLoadError(""); void load(); void loadUpgrade(); }} />}
        {!backups && !loadError && <Loading label="Reading the backup status…" />}
        {line && (
          <div>
            <p role={line.role} data-testid="backup-status-line" data-tone={line.tone} className={`text-sm font-semibold ${toneClass[line.tone]}`}>{line.text}</p>
            {line.last && <p className="mt-1 text-sm text-ink-secondary">{line.last}</p>}
            {backupRestoredSentence(backups?.last_restore) && <p className="mt-1 text-sm text-ink-secondary" data-testid="backup-last-restore">{backupRestoredSentence(backups?.last_restore)}</p>}
            {backups?.state === "failed" && <p className="mt-1 text-xs text-ink-tertiary" data-testid="backup-journal">The detail is on the server: <code>{BACKUP_JOURNAL_COMMAND}</code></p>}
          </div>
        )}
        {timerMissing && backups?.timer === "off" && (
          <div className="space-y-2">
            <p className="text-sm text-ink-secondary">The backup timer on this server is turned off. Turn it on, on the server:</p>
            <Command value={BACKUP_TIMER_COMMAND} label="Copy timer command" testId="backup-timer-command" />
          </div>
        )}
        {timerMissing && backups?.timer === "unavailable" && <p className="text-sm text-ink-secondary">This server has no backup timer, so scheduled backups cannot run here. Take them on the server with the command below.</p>}
        {backups && !canRequest && reported && (
          <div className="space-y-2">
            <p role="note" data-testid="backup-unavailable" className="text-sm text-ink-secondary">Backups cannot be started from the console on this server: the watcher that takes its requests is not installed. Install it and the backup timer, on the server:</p>
            <Command value={INSTALL_BACKUP_UNITS_COMMAND} label="Copy install command" testId="backup-install-units-command" />
          </div>
        )}
        {backups && !reported && (
          <>
            <p role="note" data-testid="backup-unavailable" className="text-sm text-ink-secondary">Backups from the console are unavailable on this server: it has no backup runner, so this page cannot start or schedule one.</p>
            <p className="text-sm text-ink-secondary" data-testid="backup-kubernetes">On Kubernetes, <a className="text-brand underline" href={BACKUP_GUIDE_URL} target="_blank" rel="noreferrer">follow the guide</a>.</p>
          </>
        )}
        {backups && canRequest && (
          <div className="space-y-2">
            <Button type="button" disabled={requesting || awaiting || running || upgradeRunning} onClick={() => void backUpNow()}>{requesting || awaiting ? "Backing up…" : "Back up now"}</Button>
            <p className="text-xs text-ink-tertiary">Limited to one request in ten minutes.</p>
            {upgradeRunning && !refused && <p className="text-sm text-ink-secondary">{UPGRADE_RUNNING_NOTE}</p>}
            {awaiting && !stalled && <p role="status" data-testid="backup-progress" className="text-sm text-ink-secondary">{running ? "A backup is running. Keep this page open; the result appears here." : "Backup requested. Waiting for the server to start it."}</p>}
            {refused && <p role="alert" data-testid="backup-request-refused" className="text-sm text-danger">{refused}</p>}
            {stalled
              ? <p role="alert" data-testid="backup-request-result" className="text-sm text-danger">{STALLED}</p>
              : result && <p role={result.ok ? "status" : "alert"} data-testid="backup-request-result" className={`text-sm ${result.ok ? "text-ink-heading" : "text-danger"}`}>{result.text}</p>}
          </div>
        )}
      </section>

      {backups && reported && (
        <section aria-labelledby={scheduleId} className="space-y-3">
          <h3 id={scheduleId} className="text-sm font-semibold text-ink-heading">Schedule</h3>
          <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); if (scheduleChanged && keepChosen !== null) void saveSchedule(); }}>
            <div className="flex flex-wrap items-start gap-4">
              <Field label="Schedule">
                <Select width="auto" value={schedule} disabled={saving} onChange={(event) => { setDraftSchedule(event.target.value as BackupSchedule); setScheduleResult(null); }}>
                  {BACKUP_SCHEDULES.map((entry) => <option key={entry.value} value={entry.value}>{entry.label}</option>)}
                </Select>
              </Field>
              <Field label="Scheduled backups to keep">
                <Input type="number" inputMode="numeric" min={BACKUP_KEEP_MIN} max={BACKUP_KEEP_MAX} step={1} required value={keepText} disabled={saving} aria-invalid={keepChosen === null} onChange={(event) => { setDraftKeep(event.target.value); setScheduleResult(null); }} />
              </Field>
            </div>
            {keepChosen === null && <p className="text-xs text-danger">Enter a whole number from 1 to 90.</p>}
            {schedule === "off" && <p role="note" data-testid="backup-schedule-off-warning" className="text-sm text-amber-300">{SCHEDULE_OFF_WARNING}</p>}
            <Button type="submit" disabled={saving || !scheduleChanged || keepChosen === null}>{saving ? "Saving…" : "Save"}</Button>
            {scheduleResult && <p role={scheduleResult.ok ? "status" : "alert"} data-testid="backup-schedule-result" className={`text-sm ${scheduleResult.ok ? "text-ink-heading" : "text-danger"}`}>{scheduleResult.text}</p>}
          </form>
        </section>
      )}
      {backups && reported && <BackupRestoreTest backups={backups} onSaved={(next) => { applied.current = ++asked.current; apply(next); }} />}
      {backups && reported && <BackupAlertOrganization backups={backups} onSaved={(next) => { applied.current = ++asked.current; apply(next); }} />}

      {backups && reported && (
        <div className="space-y-3">
          <dl className="tnx-resource-facts tnx-resource-facts-single">
            {backups.directory && <div><dt>Where the backups are, on the server</dt><dd><code data-testid="backup-directory">{backups.directory}</code></dd></div>}
            {keep !== undefined && <div><dt>How many are kept</dt><dd data-testid="backup-keep">{keep === 1 ? "The newest scheduled backup is kept." : `The newest ${keep} scheduled backups are kept.`} Manual, before-upgrade and before-restore backups are never deleted by Tunnex.</dd></div>}
          </dl>
          <DataTable<HostBackupItem>
            variant="flat"
            caption="Backups on this server"
            rows={items}
            rowKey={(item) => item.name}
            failed={false}
            filterable={false}
            pageSize={0}
            empty="No backups are recorded on this server yet."
            columns={[
              { key: "taken", header: "Taken", cell: (item) => <time dateTime={item.taken_at} title={item.taken_at}>{age(item.taken_at, now)}</time> },
              { key: "kind", header: "Kind", cell: (item) => <>{backupKindLabel(item.kind)}{!item.verified && <> <Badge tone="warn">Not verified</Badge></>}</> },
              { key: "size", header: "Size", numeric: true, cell: (item) => formatBytes(item.size_bytes) },
              { key: "file", header: "File", cell: (item) => <code className="break-all font-mono text-xs">{item.name}</code> },
              // BKP-UX-2 D13: shown once the server has copied, or tried to copy, to the cloud.
              ...(backups.cloud ? [{ key: "cloud", header: "Cloud", cell: (item: HostBackupItem) => item.cloud ? <span data-testid="backup-in-cloud" title={item.cloud.uploaded_at}>In the cloud</span> : <span className="text-ink-tertiary">Not copied</span> }] : []),
            ]}
          />
        </div>
      )}

      {backups && reported && <BackupCloudSettings backups={backups} />}

      <section aria-labelledby={serverId} className="space-y-2">
        <h3 id={serverId} className="text-sm font-semibold text-ink-heading">On the server</h3>
        <p className="text-sm text-ink-secondary">{backups && !reported ? "On a Docker Compose server:" : "The same verified backup, taken from the installation directory on the server:"}</p>
        <Command value={BACKUP_COMMAND} label="Copy backup command" testId="backup-command" />
      </section>

      <section aria-labelledby={keyId} className="space-y-2">
        <h3 id={keyId} className="text-sm font-semibold text-ink-heading">Master key</h3>
        <p className="text-sm text-ink-secondary">A backup cannot be restored without this server's master key. The key is not in the backup. Export it once, and keep the file somewhere other than the backups and off this server.</p>
        <Command value={EXPORT_KEY_COMMAND} label="Copy export command" testId="backup-export-key-command" />
      </section>

      <section aria-labelledby={restoreId} className="space-y-2">
        <h3 id={restoreId} className="text-sm font-semibold text-ink-heading">Restore</h3>
        <p className="text-sm text-ink-secondary">A restore replaces the database, so it is run on the server by the person doing it, not from this console. This checks the backup against this server and changes nothing. Add <code>--apply</code> to restore. Before it restores, it takes a backup of the current database, so the restore can be undone.</p>
        <Command value={RESTORE_COMMAND} label="Copy restore command" testId="backup-restore-command" />
        <p className="text-sm"><a className="text-brand underline" href={BACKUP_GUIDE_URL} target="_blank" rel="noreferrer">Read the backup and restore guide</a></p>
      </section>
    </div>
  );
}
