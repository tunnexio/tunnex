import type { BackupSchedule, HostBackupItem, HostBackups } from "./api";
import { age } from "./upgradeview";

// BKP-UX-1 D12: words for the Backups section. No requests here.

export type { BackupSchedule, HostBackupItem, HostBackups } from "./api";

export const BACKUP_COMMAND = "./upgrade.sh --backup";
export const EXPORT_KEY_COMMAND = "./upgrade.sh --export-key /root/tunnex-master.key";
export const RESTORE_COMMAND = "./upgrade.sh --restore DUMP --manifest-file MANIFEST";
export const BACKUP_TIMER_COMMAND = "sudo systemctl enable --now tunnex-backup.timer";
/** Installs the watcher that takes the console's requests, and the backup timer. */
export const INSTALL_BACKUP_UNITS_COMMAND = "sudo ./upgrade.sh --install-backup-units";
export const BACKUP_GUIDE_URL = "https://tunnex.io/docs/backup-restore/";

// A scheduled backup runs under tunnex-backup, one asked for here under the upgrade runner.
export const BACKUP_JOURNAL_COMMAND = "journalctl -u tunnex-backup -u tunnex-upgrade-runner -n 200";
export const BACKUP_KEEP_MIN = 1;
export const BACKUP_KEEP_MAX = 90;

export const BACKUP_SCHEDULES: ReadonlyArray<{ value: BackupSchedule; label: string }> = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
  { value: "monthly", label: "Monthly" },
];

export function backupScheduleLabel(schedule: string | undefined): string {
  return BACKUP_SCHEDULES.find((entry) => entry.value === schedule)?.label ?? "Daily";
}

/**
 * How old the newest verified backup may be before the line is a warning: the schedule's interval plus
 * its grace, the same as the "Backups are overdue" alert (BKP-UX-3 D12).
 */
const STALE_AFTER: Record<string, { hours: number; words: string }> = {
  daily: { hours: 36, words: "36 hours" },
  weekly: { hours: 9 * 24, words: "9 days" },
  monthly: { hours: 33 * 24, words: "33 days" },
};

export const SCHEDULE_OFF_WARNING = "No backup will be taken automatically. Take one before every change you could not undo.";

/** The number of scheduled backups to keep, as typed. Null when it is not a whole number from 1 to 90. */
export function parseBackupKeep(text: string): number | null {
  if (!/^\d{1,2}$/.test(text.trim())) return null;
  const keep = Number(text.trim());
  return keep >= BACKUP_KEEP_MIN && keep <= BACKUP_KEEP_MAX ? keep : null;
}

/** What saving the schedule answered, in place. */
export function backupScheduleSaved(schedule: string | undefined, keep: number | undefined): string {
  if (schedule === "off") return "Saved. Scheduled backups are off.";
  return `Saved. Scheduled backups: ${backupScheduleLabel(schedule)}, keeping the newest ${keep ?? 7}.`;
}

export function backupScheduleRefusal(code: string | undefined, status?: number): string {
  if (code === "host_backup_unavailable") return "The schedule cannot be saved on this server: it has no backup runner.";
  // The OpenAPI validator answers first with `validation_failed`, the handler with `invalid_request`.
  if (status === 400 || code === "invalid_request" || code === "validation_failed") return "The schedule was not saved: the server did not accept these values. Choose a schedule and a number from 1 to 90.";
  return "The schedule was not saved.";
}

/** Why a backup failed, as the end of "The last backup failed: …". */
export function backupFailureSentence(reason: string | null | undefined): string {
  switch (reason) {
    case "backup_failed":
      return "the database dump could not be created.";
    case "backup_empty":
      return "the database dump was empty.";
    case "backup_verification_failed":
      return "the backup was created and did not verify.";
    case "disk_space_low":
      return "there is not enough free disk space where backups are kept.";
    case "database_unreachable":
      return "the database could not be reached.";
    case "upgrade_running":
      return "an upgrade was running.";
    default:
      return `the backup stopped (${reason || "backup_failed"}).`;
  }
}

export const UPGRADE_RUNNING_NOTE = "An upgrade is running. It takes its own backup; back up again when it has finished.";

/** Why "Back up now" was refused, by the error code of the answer. */
export function backupRequestRefusal(code: string | undefined): string {
  switch (code) {
    case "backup_running":
      return "A backup is already running.";
    case "upgrade_running":
      return UPGRADE_RUNNING_NOTE;
    case "rate_limited":
      return "A backup was requested from the console in the last 10 minutes. Try again later.";
    case "host_backup_unavailable":
      return "Backups from the console are unavailable on this server. Take one on the server with the command below.";
    default:
      return "The backup could not be requested.";
  }
}

export function backupKindLabel(kind: string): string {
  if (kind === "scheduled") return "Scheduled";
  if (kind === "pre_upgrade") return "Before upgrade";
  if (kind === "pre_restore") return "Before restore";
  return "Manual";
}

export interface BackupStatusLine {
  tone: "ok" | "warning" | "problem" | "neutral";
  /** `alert` where the line is a problem someone has to act on. */
  role: "status" | "alert";
  text: string;
  /** When the line is not about the last verified backup, how old that one is. */
  last: string;
}

/**
 * The one line of state. A failure is said first, then a schedule that is off, then a schedule nothing
 * runs, then a backup older than the schedule allows.
 */
export function backupStatusLine(backups: Pick<HostBackups, "state" | "schedule" | "timer" | "reason_code" | "last_success_at" | "last_failure">, now = Date.now()): BackupStatusLine {
  const taken = backups.last_success_at ? new Date(backups.last_success_at).getTime() : NaN;
  const known = Number.isFinite(taken);
  const last = known ? `Last verified backup: ${age(backups.last_success_at, now)}.` : "No verified backup is recorded.";
  if (backups.state === "running") return { tone: "neutral", role: "status", text: "A backup is running.", last };
  if (backups.state === "failed") return { tone: "problem", role: "alert", text: `The last backup failed: ${backupFailureSentence(backups.reason_code || backups.last_failure?.reason_code)}`, last };
  if (backups.schedule === "off") return { tone: "warning", role: "status", text: "Scheduled backups are off.", last };
  if (backups.timer === "off" || backups.timer === "unavailable") return { tone: "warning", role: "alert", text: `The schedule is set to ${backupScheduleLabel(backups.schedule)}, and nothing on this server runs it.`, last };
  const stale = STALE_AFTER[backups.schedule ?? "daily"] ?? STALE_AFTER.daily;
  if (!known || now - taken > stale.hours * 3600 * 1000) return { tone: "warning", role: "alert", text: `No verified backup in the last ${stale.words}.`, last };
  return { tone: "ok", role: "status", text: last, last: "" };
}

/** What changes when a backup attempt ends, whichever way it ends. */
export function backupAttemptMarker(backups: Pick<HostBackups, "last_success_at" | "last_failure">): string {
  return `${backups.last_success_at ?? ""}|${backups.last_failure?.at ?? ""}`;
}

/** Newest first, whatever order the index was read in. */
export function newestBackupsFirst(items: HostBackupItem[]): HostBackupItem[] {
  return [...items].sort((a, b) => new Date(b.taken_at).getTime() - new Date(a.taken_at).getTime());
}

/** What changes while the server works on a backup. The same value for 15 minutes means it is not. */
export function backupProgressMarker(backups: Pick<HostBackups, "state" | "updated_at" | "last_success_at" | "last_failure" | "items">): string {
  // The server's own last write is the fact: a long backup that keeps writing is alive.
  if (backups.updated_at) return `${backups.state}|${backups.updated_at}`;
  return [backups.state, backupAttemptMarker(backups), ...(backups.items ?? []).map((item) => item.name)].join("|");
}

/** BKP-UX-1 D14: the record a restore leaves. Empty when there is none or its time cannot be read. */
export function backupRestoredSentence(restore: HostBackups["last_restore"]): string {
  if (!restore) return "";
  const at = new Date(restore.at);
  // The host may not know the file's name; the restore is still said.
  const from = restore.dump || "a backup";
  if (Number.isNaN(at.getTime())) return restore.dump ? `Restored from ${restore.dump}.` : "";
  // In UTC, and said so: the server's own clock, the same for every reader of this page.
  const day = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "numeric", month: "long", year: "numeric" }).format(at);
  const time = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(at);
  return `Restored from ${from} on ${day}, ${time} UTC.`;
}
