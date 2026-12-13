import type { components } from "@tunnex/shared";

// BKP-UX-3 D11: words for the restore test in Settings, Backups. No requests here.

export type RestoreTestSetting = components["schemas"]["HostBackupRestoreTest"];
export type RestoreTestRecord = components["schemas"]["HostRestoreTestRecord"];
export type RestoreTestSkip = components["schemas"]["HostRestoreTestSkip"];

export const RESTORE_TEST_COMMAND = "./upgrade.sh --restore-test";

export const RESTORE_TEST_SETTINGS: ReadonlyArray<{ value: RestoreTestSetting; label: string }> = [
  { value: "off", label: "Off" },
  { value: "weekly", label: "Weekly" },
  { value: "monthly", label: "Monthly" },
];

export function restoreTestSettingLabel(value: string | undefined): string {
  return RESTORE_TEST_SETTINGS.find((entry) => entry.value === value)?.label ?? "Weekly";
}

export const RESTORE_TEST_EXPLAINED =
  "A restore test restores the newest verified backup into a temporary database on this server, checks it and removes it. It runs after the daily scheduled backup. It needs free disk space for a copy of the database, plus the database's write-ahead log allowance (max_wal_size, 1 GB by default), plus 1 GB.";

export const RESTORE_TEST_OFF_WARNING = `Nothing will prove that backups can be restored. Run ${RESTORE_TEST_COMMAND} on the server before you rely on one.`;

/** A date in UTC, said so: the server's clock, the same for every reader. */
function utcDay(at: string): string | null {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return null;
  return new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "numeric", month: "long", year: "numeric" }).format(date);
}

/** Why a restore test failed, as the end of "The last restore test failed: …". */
export function restoreTestFailureSentence(reason: string | null | undefined): string {
  switch (reason) {
    case "backup_damaged":
      return "the backup file does not match the checksum recorded when it was taken.";
    case "wrong_master_key":
      return "this server's master key is not the one the backup was taken with.";
    case "manifest_refused":
      return "the backup's manifest was refused.";
    case "schema_mismatch":
      return "the restored database does not have the schema version the backup recorded.";
    case "sanity_check_failed":
      return "core tables are missing from the restored database.";
    case "cleanup_failed":
      return "the temporary test database could not be removed afterwards.";
    case "database_unreachable":
      return "the database could not be reached.";
    default:
      return "the backup could not be restored into a temporary database.";
  }
}

/** What to do about a failed restore test. */
export function restoreTestToDo(reason: string | null | undefined): string {
  switch (reason) {
    case "wrong_master_key":
      return "Put back the master key this server had when the backup was taken, or take a new backup now. Then run the test again on the server:";
    case "cleanup_failed":
      return "Run the test again on the server; it removes the leftover test database first:";
    default:
      return "Take a new backup, then run the test on the server to see the detail:";
  }
}

/** Why a restore test did not run, as the end of "… was skipped on DATE: …". */
export function restoreTestSkipSentence(reason: string | null | undefined): string {
  switch (reason) {
    case "no_backup":
      return "there is no verified backup to test.";
    case "external_database":
      return "not available with an external database.";
    case "disk_space_low":
      return "there was not enough free disk space for a temporary copy of the database.";
    case "upgrade_running":
      return "an upgrade was running.";
    case "backup_running":
      return "a backup was running.";
    case "restore_running":
      return "a restore was running.";
    case "api_unavailable":
      return "the control plane API was not running.";
    case "identifiers_refused":
      return "POSTGRES_DB and POSTGRES_USER in .env may contain only letters, digits and underscores (at most 30 characters) for the test.";
    default:
      return "it could not run.";
  }
}

export interface RestoreTestLine {
  tone: "ok" | "problem" | "neutral";
  role: "status" | "alert";
  text: string;
  /** The command to copy when the line asks for it. */
  todo?: string;
  /** A newer skip, said after the last result. */
  skipped?: string;
}

/** The one line about the last restore test. Null when there is nothing to say (the test is off and none ran). */
export function restoreTestLine(setting: string | undefined, last: RestoreTestRecord | undefined, skip: RestoreTestSkip | undefined): RestoreTestLine | null {
  const skipDay = skip ? utcDay(skip.at) : null;
  const skipped = skip && skipDay ? `The latest restore test was skipped on ${skipDay} (UTC): ${restoreTestSkipSentence(skip.reason_code)}` : undefined;
  if (last?.result === "failed") {
    return { tone: "problem", role: "alert", text: `The last restore test failed: ${restoreTestFailureSentence(last.reason_code)}`, todo: restoreTestToDo(last.reason_code), skipped };
  }
  if (last?.result === "passed") {
    const day = utcDay(last.at);
    const from = last.dump ? ` (backup ${last.dump})` : "";
    return { tone: "ok", role: "status", text: day ? `Last restore test: passed on ${day} (UTC)${from}.` : `Last restore test: passed${from}.`, skipped };
  }
  if (skipped) return { tone: "neutral", role: "status", text: skipped };
  if (setting === "off") return null;
  return { tone: "neutral", role: "status", text: "No restore test is recorded yet. The first one runs after the next scheduled backup." };
}

export function restoreTestSaved(value: string | undefined): string {
  if (value === "off") return "Saved. Restore tests are off.";
  return `Saved. A restore test runs ${value === "monthly" ? "monthly" : "weekly"}.`;
}

export function restoreTestRefusal(code: string | undefined, status?: number): string {
  if (code === "host_backup_unavailable") return "The setting cannot be saved on this server: it has no backup runner.";
  if (status === 400 || code === "invalid_request" || code === "validation_failed") return "The setting was not saved: the server did not accept this value.";
  return "The setting was not saved.";
}
