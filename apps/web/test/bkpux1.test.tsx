import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { BACKUP_COMMAND, BACKUP_JOURNAL_COMMAND, INSTALL_BACKUP_UNITS_COMMAND, BACKUP_TIMER_COMMAND, EXPORT_KEY_COMMAND, RESTORE_COMMAND, backupFailureSentence, backupKindLabel, backupProgressMarker, backupRequestRefusal, backupRestoredSentence, backupScheduleRefusal, backupStatusLine, type HostBackupItem, type HostBackups } from "../src/lib/backupview";

// BKP-UX-1 D8, D12: the console says where the backups are, how old the last verified one is, and takes one on request.

const mocks = vi.hoisted(() => ({
  cpAdmin: true,
  backups: null as unknown,
  backupsError: null as Record<string, unknown> | null,
  host: { available: true, state: "idle" } as Record<string, unknown>,
  meta: { edition: "open", upgrade: { available: false, verified: true, current_version: "v0.1.61" } } as Record<string, unknown>,
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
}));

vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "u-1", email: "admin@example.com", email_verified: true, cp_admin: mocks.cpAdmin } } }),
}));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, apiErrorMessage: (_error: unknown, fallback: string) => fallback, api: { GET: mocks.get, POST: mocks.post, PUT: mocks.put } };
});

import { BackupsSettings } from "../src/components/BackupsSettings";
import { upgradeStageProgress, upgradeStopMessage } from "../src/lib/upgradeview";
import { UpgradeCenter } from "../src/components/UpgradeCenter";

const NOW = Date.now();
const ago = (hours: number) => new Date(NOW - hours * 3600 * 1000).toISOString();
const item = (name: string, kind: HostBackupItem["kind"], hours: number, size = 18234511, verified = true): HostBackupItem => ({ name, kind, taken_at: ago(hours), size_bytes: size, verified });
const status = (over: Partial<HostBackups> = {}): HostBackups => ({
  available: true,
  directory: "/opt/tunnex/backups",
  schedule: "daily",
  keep: 7,
  restore_test: "weekly",
  timer: "on",
  state: "idle",
  updated_at: ago(3),
  last_success_at: ago(3),
  items: [
    item("tunnex-20261213T100000Z-scheduled.dump", "scheduled", 3),
    item("tunnex-20261212T181500Z-manual.dump", "manual", 19, 900),
    item("tunnex-20261211T090000Z-123e4567.dump", "pre_upgrade", 52, 5 * 1024 * 1024 * 1024),
  ],
  ...over,
});
const refusal = (code: string) => ({ error: { error: { code, message: "server words" } } });

afterEach(() => { cleanup(); window.localStorage.clear(); });
beforeEach(() => {
  mocks.cpAdmin = true;
  mocks.backups = status();
  mocks.backupsError = null;
  mocks.host = { available: true, state: "idle" };
  mocks.meta = { edition: "open", upgrade: { available: false, verified: true, current_version: "v0.1.61" } };
  mocks.get.mockReset();
  mocks.post.mockReset();
  mocks.put.mockReset();
  mocks.put.mockImplementation(async (path: string) => { throw new Error(`unexpected PUT ${path}`); });
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/admin/backups") return mocks.backupsError ?? { data: mocks.backups };
    if (path === "/api/v1/admin/backups/destination") return { data: { configured: false, provider: "none", credentials_configured: false, lock_days: 0, keep_in_cloud: 0 } };
    if (path === "/api/v1/admin/upgrade") return { data: mocks.host };
    // BKP-UX-3: the alert organization part lists the caller's organizations.
    if (path === "/api/v1/organizations") return { data: [{ id: "org-home", name: "Home" }] };
    if (path === "/api/v1/meta") return { data: mocks.meta };
    if (path === "/api/v1/admin/upgrade/readiness") return { error: { error: { code: "x" } } };
    throw new Error(`unexpected GET ${path}`);
  });
  mocks.post.mockImplementation(async (path: string) => { throw new Error(`unexpected POST ${path}`); });
});

const show = (stallTimeoutMs = 60000) => render(<BackupsSettings pollMs={5} startTimeoutMs={60} stallTimeoutMs={stallTimeoutMs} />);
const line = () => screen.findByTestId("backup-status-line");

describe("BKP-UX-1 D12: the words", () => {
  it("has one plain sentence for each failure reason", () => {
    expect(backupFailureSentence("backup_failed")).toBe("the database dump could not be created.");
    expect(backupFailureSentence("backup_empty")).toBe("the database dump was empty.");
    expect(backupFailureSentence("backup_verification_failed")).toBe("the backup was created and did not verify.");
    expect(backupFailureSentence("disk_space_low")).toBe("there is not enough free disk space where backups are kept.");
    expect(backupFailureSentence("database_unreachable")).toBe("the database could not be reached.");
    expect(backupFailureSentence("upgrade_running")).toBe("an upgrade was running.");
    expect(backupFailureSentence("something_new")).toBe("the backup stopped (something_new).");
    expect(backupFailureSentence(undefined)).toBe("the backup stopped (backup_failed).");
  });

  it("labels the three kinds", () => {
    expect(backupKindLabel("scheduled")).toBe("Scheduled");
    expect(backupKindLabel("manual")).toBe("Manual");
    expect(backupKindLabel("pre_upgrade")).toBe("Before upgrade");
    expect(backupKindLabel("pre_restore")).toBe("Before restore");
  });

  it("turns each refusal of a request into a sentence", () => {
    expect(backupRequestRefusal("backup_running")).toBe("A backup is already running.");
    expect(backupRequestRefusal("upgrade_running")).toBe("An upgrade is running. It takes its own backup; back up again when it has finished.");
    expect(backupRequestRefusal("rate_limited")).toBe("A backup was requested from the console in the last 10 minutes. Try again later.");
    expect(backupRequestRefusal("host_backup_unavailable")).toBe("Backups from the console are unavailable on this server. Take one on the server with the command below.");
    expect(backupRequestRefusal(undefined)).toBe("The backup could not be requested.");
  });

  it("names the host agent's options as the decision paper does", () => {
    expect(BACKUP_COMMAND).toBe("./upgrade.sh --backup");
    expect(EXPORT_KEY_COMMAND).toBe("./upgrade.sh --export-key /root/tunnex-master.key");
    expect(RESTORE_COMMAND).toBe("./upgrade.sh --restore DUMP --manifest-file MANIFEST");
    expect(BACKUP_TIMER_COMMAND).toBe("sudo systemctl enable --now tunnex-backup.timer");
    expect(INSTALL_BACKUP_UNITS_COMMAND).toBe("sudo ./upgrade.sh --install-backup-units");
    expect(BACKUP_JOURNAL_COMMAND).toBe("journalctl -u tunnex-backup -u tunnex-upgrade-runner -n 200");
  });

  it("decides the one line of state", () => {
    expect(backupStatusLine(status(), NOW)).toEqual({ tone: "ok", role: "status", text: "Last verified backup: 3 hours ago.", last: "" });
    // BKP-UX-3 D12: Daily allows 36 hours, as the "Backups overdue" alert does.
    expect(backupStatusLine(status({ last_success_at: ago(35) }), NOW).tone).toBe("ok");
    expect(backupStatusLine(status({ last_success_at: ago(49) }), NOW)).toEqual({ tone: "warning", role: "alert", text: "No verified backup in the last 36 hours.", last: "Last verified backup: 2 days ago." });
    expect(backupStatusLine(status({ last_success_at: undefined }), NOW)).toEqual({ tone: "warning", role: "alert", text: "No verified backup in the last 36 hours.", last: "No verified backup is recorded." });
    expect(backupStatusLine(status({ state: "failed", reason_code: "disk_space_low" }), NOW)).toEqual({ tone: "problem", role: "alert", text: "The last backup failed: there is not enough free disk space where backups are kept.", last: "Last verified backup: 3 hours ago." });
    expect(backupStatusLine(status({ state: "failed", reason_code: undefined, last_failure: { at: ago(1), reason_code: "backup_empty" } }), NOW).text).toBe("The last backup failed: the database dump was empty.");
    expect(backupStatusLine(status({ schedule: "off" }), NOW)).toEqual({ tone: "warning", role: "status", text: "Scheduled backups are off.", last: "Last verified backup: 3 hours ago." });
    expect(backupStatusLine(status({ state: "running" }), NOW)).toEqual({ tone: "neutral", role: "status", text: "A backup is running.", last: "Last verified backup: 3 hours ago." });
    // A failure is said before the schedule: it is the newer fact.
    expect(backupStatusLine(status({ schedule: "off", state: "failed", reason_code: "backup_failed" }), NOW).text).toBe("The last backup failed: the database dump could not be created.");
  });

  it("allows a verified backup the age its schedule allows", () => {
    const days = (n: number) => ago(n * 24 + 1);
    expect(backupStatusLine(status({ schedule: "weekly", last_success_at: days(8) }), NOW).text).toBe("Last verified backup: 8 days ago.");
    expect(backupStatusLine(status({ schedule: "weekly", last_success_at: days(9) }), NOW)).toEqual({ tone: "warning", role: "alert", text: "No verified backup in the last 9 days.", last: "Last verified backup: 9 days ago." });
    expect(backupStatusLine(status({ schedule: "monthly", last_success_at: days(32) }), NOW).tone).toBe("ok");
    expect(backupStatusLine(status({ schedule: "monthly", last_success_at: days(33) }), NOW).text).toBe("No verified backup in the last 33 days.");
    expect(backupStatusLine(status({ schedule: "monthly", last_success_at: undefined }), NOW).text).toBe("No verified backup in the last 33 days.");
  });

  it("says when the schedule is set and nothing on the server runs it", () => {
    expect(backupStatusLine(status({ timer: "off" }), NOW)).toEqual({ tone: "warning", role: "alert", text: "The schedule is set to Daily, and nothing on this server runs it.", last: "Last verified backup: 3 hours ago." });
    expect(backupStatusLine(status({ schedule: "weekly", timer: "unavailable" }), NOW).text).toBe("The schedule is set to Weekly, and nothing on this server runs it.");
    expect(backupStatusLine(status({ schedule: "monthly", timer: "off" }), NOW).text).toBe("The schedule is set to Monthly, and nothing on this server runs it.");
    // Off is the administrator's choice; the timer is then not the news.
    expect(backupStatusLine(status({ schedule: "off", timer: "off" }), NOW).text).toBe("Scheduled backups are off.");
    // Before the server has said anything about its timer, nothing is claimed about it.
    expect(backupStatusLine(status({ timer: undefined }), NOW).tone).toBe("ok");
  });
});

describe("BKP-UX-1: an upgrade whose own backup found no room", () => {
  it("says so on the upgrade card and marks the backup stage", () => {
    expect(upgradeStopMessage("disk_space_low")).toBe("There is not enough free disk space on the server for the backup an upgrade takes first. Nothing was changed. Free space, then try again.");
    expect(upgradeStageProgress({ state: "failed", reason_code: "disk_space_low" }).find((stage) => stage.progress === "stopped")?.state).toBe("backing_up");
  });
});

describe("BKP-UX-1 D12: the status line", () => {
  it("says how old the last verified backup is", async () => {
    show();
    const status = await line();
    expect(status.textContent).toBe("Last verified backup: 3 hours ago.");
    expect(status.getAttribute("role")).toBe("status");
    expect(status.getAttribute("data-tone")).toBe("ok");
  });

  it("warns when the newest verified backup is older than two days", async () => {
    mocks.backups = status({ last_success_at: ago(72) });
    show();
    const status_ = await line();
    expect(status_.textContent).toBe("No verified backup in the last 36 hours.");
    expect(status_.getAttribute("role")).toBe("alert");
    expect(status_.getAttribute("data-tone")).toBe("warning");
    expect(screen.getByText("Last verified backup: 3 days ago.")).toBeTruthy();
  });

  it("warns when a scheduled server has never taken one", async () => {
    mocks.backups = status({ last_success_at: undefined, items: [] });
    show();
    expect((await line()).textContent).toBe("No verified backup in the last 36 hours.");
    expect(screen.getByText("No verified backup is recorded.")).toBeTruthy();
    expect(screen.getByText("No backups are recorded on this server yet.")).toBeTruthy();
  });

  it("says why the last backup failed, and where the server's log is", async () => {
    mocks.backups = status({ state: "failed", reason_code: "database_unreachable", last_failure: { at: ago(1), reason_code: "database_unreachable" } });
    show();
    const status_ = await line();
    expect(status_.textContent).toBe("The last backup failed: the database could not be reached.");
    expect(status_.getAttribute("role")).toBe("alert");
    expect(status_.getAttribute("data-tone")).toBe("problem");
    expect(screen.getByTestId("backup-journal").textContent).toBe("The detail is on the server: journalctl -u tunnex-backup -u tunnex-upgrade-runner -n 200");
  });

  it("does not point at the log when nothing failed", async () => {
    show();
    await line();
    expect(screen.queryByTestId("backup-journal")).toBeNull();
  });

  it("says scheduled backups are off", async () => {
    mocks.backups = status({ schedule: "off", timer: "off" });
    show();
    const status_ = await line();
    expect(status_.textContent).toBe("Scheduled backups are off.");
    expect(status_.getAttribute("role")).toBe("status");
    expect(screen.getByText("Last verified backup: 3 hours ago.")).toBeTruthy();
    expect(screen.queryByTestId("backup-timer-command")).toBeNull();
  });

  it("warns by the schedule: nine days for Weekly", async () => {
    mocks.backups = status({ schedule: "weekly", last_success_at: ago(10 * 24) });
    show();
    expect((await line()).textContent).toBe("No verified backup in the last 9 days.");
    expect(screen.getByText("Last verified backup: 10 days ago.")).toBeTruthy();
  });

  it("says the schedule is set and the server's timer is turned off, with the command", async () => {
    mocks.backups = status({ timer: "off" });
    show();
    const status_ = await line();
    expect(status_.textContent).toBe("The schedule is set to Daily, and nothing on this server runs it.");
    expect(status_.getAttribute("role")).toBe("alert");
    expect(screen.getByText("The backup timer on this server is turned off. Turn it on, on the server:")).toBeTruthy();
    expect(screen.getByTestId("backup-timer-command").textContent).toBe("sudo systemctl enable --now tunnex-backup.timer");
    expect(screen.getByRole("button", { name: "Copy timer command" })).toBeTruthy();
    // "Back up now" needs the bridge, not the timer.
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
  });

  it("does not offer a timer command where the server has no timer", async () => {
    mocks.backups = status({ schedule: "weekly", timer: "unavailable" });
    show();
    expect((await line()).textContent).toBe("The schedule is set to Weekly, and nothing on this server runs it.");
    expect(screen.getByText("This server has no backup timer, so scheduled backups cannot run here. Take them on the server with the command below.")).toBeTruthy();
    expect(screen.queryByTestId("backup-timer-command")).toBeNull();
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
    expect(screen.queryByTestId("backup-unavailable")).toBeNull();
  });

  it("offers Retry when the status cannot be read, and claims nothing", async () => {
    mocks.backupsError = refusal("internal");
    show();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("The backup status could not be read.");
    expect(screen.queryByTestId("backup-status-line")).toBeNull();
    expect(screen.queryByRole("button", { name: "Back up now" })).toBeNull();
    // The commands and the master key note do not depend on the status.
    expect(screen.getByTestId("backup-export-key-command").textContent).toBe("./upgrade.sh --export-key /root/tunnex-master.key");
    mocks.backupsError = null;
    fireEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    expect((await line()).textContent).toBe("Last verified backup: 3 hours ago.");
  });
});

describe("BKP-UX-1 D12: where they are and what is there", () => {
  it("shows the directory, how many scheduled ones are kept, and the list", async () => {
    show();
    await line();
    expect(screen.getByTestId("backup-directory").textContent).toBe("/opt/tunnex/backups");
    expect(screen.getByTestId("backup-keep").textContent).toBe("The newest 7 scheduled backups are kept. Manual, before-upgrade and before-restore backups are never deleted by Tunnex.");
    const table = screen.getByRole("table", { name: "Backups on this server" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0].textContent).toContain("3 hours ago");
    expect(rows[0].textContent).toContain("Scheduled");
    expect(rows[0].textContent).toContain("17.4 MB");
    expect(rows[0].textContent).toContain("tunnex-20261213T100000Z-scheduled.dump");
    expect(rows[1].textContent).toContain("19 hours ago");
    expect(rows[1].textContent).toContain("Manual");
    expect(rows[1].textContent).toContain("900 B");
    expect(rows[2].textContent).toContain("2 days ago");
    expect(rows[2].textContent).toContain("Before upgrade");
    expect(rows[2].textContent).toContain("5.0 GB");
  });

  it("puts the newest first whatever order the server sent, and marks one that did not verify", async () => {
    mocks.backups = status({ items: [item("old.dump", "manual", 30), item("new.dump", "scheduled", 1, 2048, false)] });
    show();
    const table = await screen.findByRole("table", { name: "Backups on this server" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows[0].textContent).toContain("new.dump");
    expect(rows[0].textContent).toContain("Not verified");
    expect(rows[1].textContent).toContain("old.dump");
    expect(rows[1].textContent).not.toContain("Not verified");
  });

  it("labels the safety backup a restore took", async () => {
    mocks.backups = status({ items: [item("tunnex-20261213T120000Z-prerestore.dump", "pre_restore", 1)] });
    show();
    const table = await screen.findByRole("table", { name: "Backups on this server" });
    expect(within(table).getAllByRole("row")[1].textContent).toContain("Before restore");
  });

  it("says when this server was restored, and from what", async () => {
    mocks.backups = status({ last_restore: { at: "2026-12-10T12:00:00Z", dump: "tunnex-20261209T100000Z-scheduled.dump" } });
    show();
    await line();
    const restored = screen.getByTestId("backup-last-restore");
    expect(restored.textContent).toBe("Restored from tunnex-20261209T100000Z-scheduled.dump on 10 December 2026, 12:00 UTC.");
    expect(restored.getAttribute("role")).toBeNull();
    expect(restored.closest("[role=alert]")).toBeNull();
  });

  it("gives the time of a restore in UTC whatever the browser's zone", () => {
    expect(backupRestoredSentence({ at: "2026-12-10T08:00:00Z", dump: "a.dump" })).toBe("Restored from a.dump on 10 December 2026, 08:00 UTC.");
    expect(backupRestoredSentence({ at: "2026-12-31T23:59:30+05:30", dump: "a.dump" })).toBe("Restored from a.dump on 31 December 2026, 18:29 UTC.");
    expect(backupRestoredSentence({ at: "2027-01-01T00:05:00Z", dump: "a.dump" })).toBe("Restored from a.dump on 1 January 2027, 00:05 UTC.");
    expect(backupRestoredSentence({ at: "not a time", dump: "a.dump" })).toBe("Restored from a.dump.");
    expect(backupRestoredSentence({ at: "2026-12-10T08:00:00Z" })).toBe("Restored from a backup on 10 December 2026, 08:00 UTC.");
    expect(backupRestoredSentence({ at: "2026-12-10T08:00:00Z", dump: "" })).toBe("Restored from a backup on 10 December 2026, 08:00 UTC.");
    expect(backupRestoredSentence({ at: "not a time" })).toBe("");
    expect(backupRestoredSentence(undefined)).toBe("");
  });

  it("says nothing about a restore that never happened", async () => {
    show();
    await line();
    expect(screen.queryByTestId("backup-last-restore")).toBeNull();
  });

  it("says keep in the singular", async () => {
    mocks.backups = status({ keep: 1 });
    show();
    await line();
    expect(screen.getByTestId("backup-keep").textContent).toContain("The newest scheduled backup is kept.");
  });

  it("has no restore button and no download link, only the command and the guide", async () => {
    show();
    await line();
    expect(screen.queryByRole("button", { name: /restore/i })).toMatchObject({ textContent: "Copy restore command" });
    expect(screen.getAllByRole("button").filter((button) => /download/i.test(button.textContent ?? ""))).toHaveLength(0);
    const links = screen.getAllByRole("link");
    expect(links).toHaveLength(1);
    expect(links[0].textContent).toBe("Read the backup and restore guide");
    expect(links[0].getAttribute("href")).toBe("https://tunnex.io/docs/backup-restore/");
    expect(document.querySelector("a[download]")).toBeNull();
    const restore = screen.getByRole("region", { name: "Restore" });
    expect(within(restore).getByTestId("backup-restore-command").textContent).toBe("./upgrade.sh --restore DUMP --manifest-file MANIFEST");
    expect(restore.textContent).toContain("A restore replaces the database, so it is run on the server by the person doing it, not from this console.");
    expect(restore.textContent).toContain("This checks the backup against this server and changes nothing. Add --apply to restore. Before it restores, it takes a backup of the current database, so the restore can be undone.");
  });

  it("says the master key once, with the command that exports it", async () => {
    show();
    await line();
    const key = screen.getByRole("region", { name: "Master key" });
    expect(key.textContent).toContain("A backup cannot be restored without this server's master key. The key is not in the backup. Export it once, and keep the file somewhere other than the backups and off this server.");
    expect(within(key).getByTestId("backup-export-key-command").textContent).toBe("./upgrade.sh --export-key /root/tunnex-master.key");
    const write = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: write } });
    fireEvent.click(within(key).getByRole("button", { name: "Copy export command" }));
    await waitFor(() => expect(write).toHaveBeenCalledWith("./upgrade.sh --export-key /root/tunnex-master.key"));
    expect(await within(key).findByText("Copied to clipboard.")).toBeTruthy();
  });

  it("asks for the command to be selected when the clipboard refuses", async () => {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: vi.fn().mockRejectedValue(new Error("denied")) } });
    show();
    await line();
    fireEvent.click(screen.getByRole("button", { name: "Copy backup command" }));
    expect(await screen.findByText("Select the command and copy it manually.")).toBeTruthy();
  });
});

describe("BKP-UX-1 D12: Back up now", () => {
  const accept = (next: () => HostBackups) => mocks.post.mockImplementation(async (path: string) => {
    if (path !== "/api/v1/admin/backups") throw new Error(`unexpected POST ${path}`);
    mocks.backups = next();
    return { data: mocks.backups, response: { status: 202 } };
  });

  it("shows progress, then the new backup at the top", async () => {
    accept(() => status({ state: "running" }));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    expect(await screen.findByText("A backup is running. Keep this page open; the result appears here.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Backing up…" })).toHaveProperty("disabled", true);
    expect(mocks.post).toHaveBeenCalledTimes(1);

    const taken = item("tunnex-20261213T131500Z-manual.dump", "manual", 0, 18234511);
    mocks.backups = status({ last_success_at: taken.taken_at, items: [taken, ...status().items] });
    const result = await screen.findByTestId("backup-request-result");
    expect(result.textContent).toBe("Backup taken and verified: tunnex-20261213T131500Z-manual.dump (17.4 MB).");
    expect(result.getAttribute("role")).toBe("status");
    expect((await line()).textContent).toBe("Last verified backup: just now.");
    const rows = within(screen.getByRole("table", { name: "Backups on this server" })).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(4);
    expect(rows[0].textContent).toContain("tunnex-20261213T131500Z-manual.dump");
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
  });

  it("waits for a runner that has not started yet instead of reporting the old state", async () => {
    accept(() => status());
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    expect(await screen.findByText("Backup requested. Waiting for the server to start it.")).toBeTruthy();
    expect(screen.queryByTestId("backup-request-result")).toBeNull();
    mocks.backups = status({ state: "running" });
    expect(await screen.findByText("A backup is running. Keep this page open; the result appears here.")).toBeTruthy();
    const taken = item("tunnex-20261213T131500Z-manual.dump", "manual", 0);
    mocks.backups = status({ last_success_at: taken.taken_at, items: [taken] });
    expect((await screen.findByTestId("backup-request-result")).textContent).toContain("Backup taken and verified");
  });

  it("says so when the server never starts the backup", async () => {
    accept(() => status());
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    const result = await screen.findByTestId("backup-request-result");
    expect(result.textContent).toBe("The server has not started the backup. Take one on the server with the command below.");
    expect(result.getAttribute("role")).toBe("alert");
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
  });

  it("says why the backup failed, in the status line, once", async () => {
    accept(() => status({ state: "running" }));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    await screen.findByRole("button", { name: "Backing up…" });
    mocks.backups = status({ state: "failed", reason_code: "disk_space_low", last_failure: { at: new Date().toISOString(), reason_code: "disk_space_low" } });
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("The last backup failed: there is not enough free disk space where backups are kept."));
    expect(screen.getByTestId("backup-status-line").getAttribute("role")).toBe("alert");
    expect(screen.getAllByText(/not enough free disk space/)).toHaveLength(1);
    expect(screen.queryByTestId("backup-request-result")).toBeNull();
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
  });

  it("leaves the verdict on a long backup to the server when the server says when it last wrote", async () => {
    accept(() => status({ state: "running" }));
    show(40);
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    await screen.findByTestId("backup-progress");
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(screen.queryByTestId("backup-request-result")).toBeNull();
    expect(screen.getByTestId("backup-progress")).toBeTruthy();
    // The server gives up on it after 15 minutes and says so; the section follows.
    mocks.backups = status({ state: "failed", reason_code: "backup_failed", last_failure: { at: new Date().toISOString(), reason_code: "backup_failed" } });
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("The last backup failed: the database dump could not be created."));
    expect(screen.queryByTestId("backup-request-result")).toBeNull();
  });

  it("follows a long backup to its result", async () => {
    accept(() => status({ state: "running" }));
    show(40);
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    await new Promise((resolve) => setTimeout(resolve, 120));
    const taken = item("tunnex-20261213T131500Z-manual.dump", "manual", 0);
    mocks.backups = status({ last_success_at: taken.taken_at, updated_at: taken.taken_at, items: [taken] });
    expect((await screen.findByTestId("backup-request-result")).textContent).toBe("Backup taken and verified: tunnex-20261213T131500Z-manual.dump (17.4 MB).");
  });

  it("asks less often once a backup has run for two minutes", async () => {
    accept(() => status({ state: "running" }));
    render(<BackupsSettings pollMs={5} startTimeoutMs={60} stallTimeoutMs={60000} slowAfterMs={40} slowPollMs={5000} />);
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    await screen.findByTestId("backup-progress");
    await new Promise((resolve) => setTimeout(resolve, 100));
    const reads = mocks.get.mock.calls.length;
    expect(reads).toBeGreaterThan(3);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(mocks.get.mock.calls.length).toBe(reads);
    expect(screen.getByTestId("backup-progress")).toBeTruthy();
  });

  it("says a backup did not finish when the server sends no time of its last write, and takes it back when a result comes", async () => {
    accept(() => status({ state: "running", updated_at: undefined }));
    render(<BackupsSettings pollMs={5} startTimeoutMs={60} stallTimeoutMs={40} slowAfterMs={60000} slowPollMs={10} />);
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    const result = await screen.findByTestId("backup-request-result");
    expect(result.textContent).toBe("The server did not finish this backup. Check the server, or take one there with the command below.");
    expect(result.getAttribute("role")).toBe("alert");
    expect(screen.queryByTestId("backup-progress")).toBeNull();
    const taken = item("tunnex-20261213T131500Z-manual.dump", "manual", 0);
    mocks.backups = status({ last_success_at: taken.taken_at, updated_at: undefined, items: [taken] });
    await waitFor(() => expect(screen.getByTestId("backup-request-result").textContent).toBe("Backup taken and verified: tunnex-20261213T131500Z-manual.dump (17.4 MB)."));
    expect(screen.getByTestId("backup-request-result").getAttribute("role")).toBe("status");
    expect(screen.queryByText("The server did not finish this backup. Check the server, or take one there with the command below.")).toBeNull();
    expect(screen.getByTestId("backup-status-line").textContent).toBe("Last verified backup: just now.");
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
  });

  it("goes by the server's last write, not by the list, when it sends one", () => {
    const base = status({ state: "running" });
    expect(backupProgressMarker({ ...base, items: [] })).toBe(backupProgressMarker(base));
    expect(backupProgressMarker({ ...base, updated_at: new Date(NOW).toISOString() })).not.toBe(backupProgressMarker(base));
    const untimed = status({ state: "running", updated_at: undefined });
    expect(backupProgressMarker({ ...untimed, items: [] })).not.toBe(backupProgressMarker(untimed));
  });

  it("does the same for a backup it did not start", async () => {
    mocks.backups = status({ state: "running", updated_at: undefined });
    render(<BackupsSettings pollMs={5} startTimeoutMs={60} stallTimeoutMs={40} slowAfterMs={60000} slowPollMs={10} />);
    expect((await screen.findByTestId("backup-request-result")).textContent).toBe("The server did not finish this backup. Check the server, or take one there with the command below.");
    mocks.backups = status({ state: "failed", updated_at: undefined, reason_code: "backup_empty", last_failure: { at: new Date().toISOString(), reason_code: "backup_empty" } });
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("The last backup failed: the database dump was empty."));
    expect(screen.queryByTestId("backup-request-result")).toBeNull();
  });

  it("does not call a timed backup dead on its own", async () => {
    mocks.backups = status({ state: "running" });
    show(40);
    await line();
    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(screen.queryByTestId("backup-request-result")).toBeNull();
    expect(screen.getByTestId("backup-status-line").textContent).toBe("A backup is running.");
  });

  it("says the limit under the button and asks for no password", async () => {
    show();
    await line();
    expect(screen.getByText("Limited to one request in ten minutes.")).toBeTruthy();
    expect(screen.queryByLabelText(/password/i)).toBeNull();
  });

  it("reads 409 backup_running as a sentence and shows the running backup", async () => {
    mocks.post.mockImplementation(async () => { mocks.backups = status({ state: "running" }); return refusal("backup_running"); });
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    const refused = await screen.findByTestId("backup-request-refused");
    expect(refused.textContent).toBe("A backup is already running.");
    expect(refused.getAttribute("role")).toBe("alert");
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("A backup is running."));
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", true);
  });

  it("reads 409 upgrade_running as a sentence", async () => {
    mocks.post.mockImplementation(async () => refusal("upgrade_running"));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    expect((await screen.findByTestId("backup-request-refused")).textContent).toBe("An upgrade is running. It takes its own backup; back up again when it has finished.");
  });

  it("reads 429 as a sentence with no Retry button", async () => {
    mocks.post.mockImplementation(async () => refusal("rate_limited"));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    expect((await screen.findByTestId("backup-request-refused")).textContent).toBe("A backup was requested from the console in the last 10 minutes. Try again later.");
    expect(screen.queryByRole("button", { name: /retry/i })).toBeNull();
    expect(screen.queryByText("server words")).toBeNull();
  });

  it("reads 503 as unavailable and points at the command", async () => {
    mocks.post.mockImplementation(async () => refusal("host_backup_unavailable"));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    expect((await screen.findByTestId("backup-request-refused")).textContent).toBe("Backups from the console are unavailable on this server. Take one on the server with the command below.");
    expect(screen.getByTestId("backup-command").textContent).toBe("./upgrade.sh --backup");
  });

  it("says nothing was requested when the API cannot be reached", async () => {
    mocks.post.mockImplementation(async () => { throw new Error("network"); });
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Back up now" }));
    expect((await screen.findByTestId("backup-request-refused")).textContent).toBe("Could not reach the API. No backup was requested.");
  });

  it("is disabled while a backup is running, and follows it to the end", async () => {
    mocks.backups = status({ state: "running" });
    show();
    expect((await line()).textContent).toBe("A backup is running.");
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", true);
    mocks.backups = status({ last_success_at: new Date().toISOString() });
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("Last verified backup: just now."));
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
    expect(mocks.post).not.toHaveBeenCalled();
  });

  it("is disabled while an upgrade is running, and says why", async () => {
    mocks.host = { available: true, state: "pulling" };
    show();
    await line();
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", true);
    expect(screen.getByText("An upgrade is running. It takes its own backup; back up again when it has finished.")).toBeTruthy();
  });

  it("stays usable when the upgrade status cannot be read", async () => {
    mocks.get.mockImplementation(async (path: string) => {
      if (path === "/api/v1/admin/backups") return { data: mocks.backups };
      throw new Error("down");
    });
    show();
    await line();
    expect(screen.getByRole("button", { name: "Back up now" })).toHaveProperty("disabled", false);
  });
});

describe("BKP-UX-1 D12: without the host bridge", () => {
  it("explains what is unavailable and does not present the commands as this server's", async () => {
    mocks.backups = { available: false, schedule: "daily", keep: 7, state: "idle", items: [] };
    show();
    const note = await screen.findByTestId("backup-unavailable");
    expect(note.textContent).toBe("Backups from the console are unavailable on this server: it has no backup runner, so this page cannot start or schedule one.");
    expect(note.getAttribute("role")).toBe("note");
    expect(screen.queryByRole("button", { name: "Back up now" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Schedule" })).toBeNull();
    expect(screen.queryByTestId("backup-install-units-command")).toBeNull();
    expect(screen.getByTestId("backup-kubernetes").textContent).toBe("On Kubernetes, follow the guide.");
    expect(within(screen.getByTestId("backup-kubernetes")).getByRole("link", { name: "follow the guide" }).getAttribute("href")).toBe("https://tunnex.io/docs/backup-restore/");
    expect(screen.getByText("On a Docker Compose server:")).toBeTruthy();
    expect(screen.queryByText("The same verified backup, taken from the installation directory on the server:")).toBeNull();
    expect(screen.getByTestId("backup-command").textContent).toBe("./upgrade.sh --backup");
    expect(screen.getByRole("button", { name: "Copy backup command" })).toBeTruthy();
    expect(screen.queryByTestId("backup-directory")).toBeNull();
    expect(screen.queryByTestId("backup-status-line")).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByRole("region", { name: "Master key" })).toBeTruthy();
    expect(mocks.post).not.toHaveBeenCalled();
  });

  it("on a Compose server without the request watcher, shows everything the server recorded and how to install it", async () => {
    mocks.backups = status({ available: false, last_restore: { at: "2026-12-10T08:00:00Z", dump: "x.dump" } });
    show();
    expect((await line()).textContent).toBe("Last verified backup: 3 hours ago.");
    const note = screen.getByTestId("backup-unavailable");
    expect(note.textContent).toBe("Backups cannot be started from the console on this server: the watcher that takes its requests is not installed. Install it and the backup timer, on the server:");
    expect(note.getAttribute("role")).toBe("note");
    expect(screen.getByTestId("backup-install-units-command").textContent).toBe("sudo ./upgrade.sh --install-backup-units");
    expect(screen.getByRole("button", { name: "Copy install command" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Back up now" })).toBeNull();
    expect(screen.queryByText("Limited to one request in ten minutes.")).toBeNull();
    expect(screen.getByTestId("backup-last-restore").textContent).toBe("Restored from x.dump on 10 December 2026, 08:00 UTC.");
    expect(screen.getByTestId("backup-directory").textContent).toBe("/opt/tunnex/backups");
    expect(screen.getByTestId("backup-keep").textContent).toContain("The newest 7 scheduled backups are kept.");
    expect(within(screen.getByRole("table", { name: "Backups on this server" })).getAllByRole("row")).toHaveLength(4);
    expect(screen.getByRole("region", { name: "Schedule" })).toBeTruthy();
    expect(screen.queryByTestId("backup-kubernetes")).toBeNull();
    expect(screen.queryByText("On a Docker Compose server:")).toBeNull();
    expect(screen.getByText("The same verified backup, taken from the installation directory on the server:")).toBeTruthy();
    expect(mocks.post).not.toHaveBeenCalled();
  });

  it("keeps the schedule form there, and saves it", async () => {
    mocks.backups = status({ available: false });
    mocks.put.mockImplementation(async (_path: string, init: { body: { schedule: HostBackups["schedule"]; keep: number } }) => { mocks.backups = status({ available: false, ...init.body }); return { data: mocks.backups }; });
    show();
    await line();
    const region = screen.getByRole("region", { name: "Schedule" });
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "weekly" } });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    expect((await within(region).findByTestId("backup-schedule-result")).textContent).toBe("Saved. Scheduled backups: Weekly, keeping the newest 7.");
  });

  it("counts a directory alone, or a list alone, as a Compose server", async () => {
    mocks.backups = status({ available: false, items: [], last_success_at: undefined });
    const first = show();
    expect((await line()).textContent).toBe("No verified backup in the last 36 hours.");
    expect(screen.getByTestId("backup-install-units-command")).toBeTruthy();
    first.unmount();
    mocks.backups = status({ available: false, directory: undefined });
    show();
    await line();
    expect(screen.getByTestId("backup-install-units-command")).toBeTruthy();
    expect(screen.queryByTestId("backup-kubernetes")).toBeNull();
  });

  it("does not say Compose or Kubernetes where the bridge is there", async () => {
    show();
    await line();
    expect(screen.queryByText("On a Docker Compose server:")).toBeNull();
    expect(screen.queryByTestId("backup-kubernetes")).toBeNull();
    expect(screen.getByText("The same verified backup, taken from the installation directory on the server:")).toBeTruthy();
  });
});

describe("BKP-UX-1 D9, D12: the schedule is a setting", () => {
  const form = async () => { await line(); return screen.getByRole("region", { name: "Schedule" }); };
  const saved = (body: { schedule: HostBackups["schedule"]; keep: number }) => { mocks.backups = status(body); return { data: mocks.backups }; };

  it("shows the saved schedule and keeps Save disabled until something changed", async () => {
    mocks.backups = status({ schedule: "weekly", keep: 12 });
    show();
    const region = await form();
    const select = within(region).getByLabelText("Schedule") as HTMLSelectElement;
    expect(select.value).toBe("weekly");
    expect(Array.from(select.options).map((option) => option.textContent)).toEqual(["Off", "Daily", "Weekly", "Monthly"]);
    const keep = within(region).getByLabelText("Scheduled backups to keep") as HTMLInputElement;
    expect(keep.value).toBe("12");
    expect(keep.getAttribute("min")).toBe("1");
    expect(keep.getAttribute("max")).toBe("90");
    expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", true);
    fireEvent.change(select, { target: { value: "daily" } });
    expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", false);
    fireEvent.change(select, { target: { value: "weekly" } });
    expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", true);
    expect(mocks.put).not.toHaveBeenCalled();
  });

  it("saves the schedule and the number kept, and says so in place", async () => {
    mocks.put.mockImplementation(async (_path: string, init: { body: { schedule: HostBackups["schedule"]; keep: number } }) => saved(init.body));
    show();
    const region = await form();
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "monthly" } });
    fireEvent.change(within(region).getByLabelText("Scheduled backups to keep"), { target: { value: "24" } });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    const result = await within(region).findByTestId("backup-schedule-result");
    expect(result.textContent).toBe("Saved. Scheduled backups: Monthly, keeping the newest 24.");
    expect(result.getAttribute("role")).toBe("status");
    expect(mocks.put).toHaveBeenCalledExactlyOnceWith("/api/v1/admin/backups/schedule", { body: { schedule: "monthly", keep: 24 } });
    expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", true);
    expect(screen.getByTestId("backup-keep").textContent).toContain("The newest 24 scheduled backups are kept.");
  });

  it("shows what Off means before it is saved", async () => {
    mocks.put.mockImplementation(async (_path: string, init: { body: { schedule: HostBackups["schedule"]; keep: number } }) => saved(init.body));
    show();
    const region = await form();
    expect(within(region).queryByTestId("backup-schedule-off-warning")).toBeNull();
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "off" } });
    expect(within(region).getByTestId("backup-schedule-off-warning").textContent).toBe("No backup will be taken automatically. Take one before every change you could not undo.");
    expect(mocks.put).not.toHaveBeenCalled();
    expect(screen.getByTestId("backup-status-line").textContent).toBe("Last verified backup: 3 hours ago.");
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    expect((await within(region).findByTestId("backup-schedule-result")).textContent).toBe("Saved. Scheduled backups are off.");
    expect(mocks.put).toHaveBeenCalledExactlyOnceWith("/api/v1/admin/backups/schedule", { body: { schedule: "off", keep: 7 } });
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("Scheduled backups are off."));
  });

  it("does not send a number outside 1 to 90", async () => {
    show();
    const region = await form();
    const keep = within(region).getByLabelText("Scheduled backups to keep");
    for (const value of ["0", "91", "", "3.5"]) {
      fireEvent.change(keep, { target: { value } });
      expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", true);
      expect(within(region).getByText("Enter a whole number from 1 to 90.")).toBeTruthy();
    }
    fireEvent.change(keep, { target: { value: "90" } });
    expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", false);
    expect(within(region).queryByText("Enter a whole number from 1 to 90.")).toBeNull();
    expect(mocks.put).not.toHaveBeenCalled();
  });

  it("says when the server refuses the values, and keeps what was typed", async () => {
    mocks.put.mockImplementation(async () => refusal("invalid_request"));
    show();
    const region = await form();
    fireEvent.change(within(region).getByLabelText("Scheduled backups to keep"), { target: { value: "30" } });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    const result = await within(region).findByTestId("backup-schedule-result");
    expect(result.textContent).toBe("The schedule was not saved: the server did not accept these values. Choose a schedule and a number from 1 to 90.");
    expect(result.getAttribute("role")).toBe("alert");
    expect((within(region).getByLabelText("Scheduled backups to keep") as HTMLInputElement).value).toBe("30");
    expect(within(region).getByRole("button", { name: "Save" })).toHaveProperty("disabled", false);
    expect(screen.getByTestId("backup-keep").textContent).toContain("The newest 7 scheduled backups are kept.");
  });

  it("reads every 400 as bad values, whichever check answered", async () => {
    expect(backupScheduleRefusal("invalid_request", 400)).toBe("The schedule was not saved: the server did not accept these values. Choose a schedule and a number from 1 to 90.");
    expect(backupScheduleRefusal("validation_failed", 400)).toBe(backupScheduleRefusal("invalid_request", 400));
    expect(backupScheduleRefusal("something_else", 400)).toBe(backupScheduleRefusal("invalid_request", 400));
    expect(backupScheduleRefusal("validation_failed", undefined)).toBe(backupScheduleRefusal("invalid_request", 400));
    mocks.put.mockImplementation(async () => ({ ...refusal("validation_failed"), response: { status: 400 } }));
    show();
    const region = await form();
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "weekly" } });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    expect((await within(region).findByTestId("backup-schedule-result")).textContent).toBe("The schedule was not saved: the server did not accept these values. Choose a schedule and a number from 1 to 90.");
  });

  it("says the schedule cannot be saved where there is no backup runner", async () => {
    expect(backupScheduleRefusal("host_backup_unavailable", 503)).toBe("The schedule cannot be saved on this server: it has no backup runner.");
    mocks.put.mockImplementation(async () => ({ ...refusal("host_backup_unavailable"), response: { status: 503 } }));
    show();
    const region = await form();
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "weekly" } });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    const result = await within(region).findByTestId("backup-schedule-result");
    expect(result.textContent).toBe("The schedule cannot be saved on this server: it has no backup runner.");
    expect(result.getAttribute("role")).toBe("alert");
  });

  it("says nothing was saved for any other refusal and when the API cannot be reached", async () => {
    mocks.put.mockImplementation(async () => refusal("internal"));
    show();
    const region = await form();
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "weekly" } });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    expect((await within(region).findByTestId("backup-schedule-result")).textContent).toBe("The schedule was not saved.");
    mocks.put.mockImplementation(async () => { throw new Error("network"); });
    fireEvent.click(within(region).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(within(region).getByTestId("backup-schedule-result").textContent).toBe("Could not reach the API. The schedule was not saved."));
  });

  it("keeps an unsaved choice while a running backup is followed", async () => {
    mocks.backups = status({ state: "running" });
    show();
    const region = await form();
    fireEvent.change(within(region).getByLabelText("Schedule"), { target: { value: "monthly" } });
    mocks.backups = status({ last_success_at: new Date().toISOString() });
    await waitFor(() => expect(screen.getByTestId("backup-status-line").textContent).toBe("Last verified backup: just now."));
    expect((within(region).getByLabelText("Schedule") as HTMLSelectElement).value).toBe("monthly");
  });
});

describe("BKP-UX-1 D12: deployment administrators only", () => {
  it("renders nothing and reads nothing for anyone else", () => {
    mocks.cpAdmin = false;
    const { container } = show();
    expect(container.textContent).toBe("");
    expect(mocks.get).not.toHaveBeenCalled();
    expect(mocks.post).not.toHaveBeenCalled();
  });
});

describe("BKP-UX-1 D8: a finished upgrade's Details say where the backup is", () => {
  beforeEach(() => {
    mocks.host = { available: true, state: "healthy", request_id: "123e4567-e89b-42d3-a456-426614174000", target_version: "v0.1.61", target_source_sha: "b".repeat(40), backup_dump: "tunnex-20261213T100000Z-123e4567.dump", backup_manifest: "tunnex-20261213T100000Z-123e4567.manifest.json" };
    mocks.meta = { edition: "open", upgrade: { available: false, verified: true, current_version: "v0.1.61", source_sha: "b".repeat(40) } };
  });

  it("shows the directory with the file names", async () => {
    render(<UpgradeCenter />);
    const done = await screen.findByRole("region", { name: "Upgrade completed" });
    expect(within(done).queryByText("/opt/tunnex/backups")).toBeNull();
    fireEvent.click(within(done).getByRole("button", { name: "Details" }));
    expect((await within(done).findByTestId("upgrade-backup-directory")).textContent).toBe("/opt/tunnex/backups");
    expect(within(done).getByText("Backup directory on the server")).toBeTruthy();
    expect(within(done).getByText("tunnex-20261213T100000Z-123e4567.dump")).toBeTruthy();
    expect(within(done).getByText("tunnex-20261213T100000Z-123e4567.manifest.json")).toBeTruthy();
  });

  it("shows the names alone when the backups call fails", async () => {
    mocks.backupsError = refusal("internal");
    render(<UpgradeCenter />);
    const done = await screen.findByRole("region", { name: "Upgrade completed" });
    fireEvent.click(within(done).getByRole("button", { name: "Details" }));
    expect(within(done).getByText("tunnex-20261213T100000Z-123e4567.dump")).toBeTruthy();
    expect(within(done).getByText("tunnex-20261213T100000Z-123e4567.manifest.json")).toBeTruthy();
    await waitFor(() => expect(mocks.get).toHaveBeenCalledWith("/api/v1/admin/backups"));
    expect(within(done).queryByTestId("upgrade-backup-directory")).toBeNull();
  });

  it("shows the names alone when the server reports no directory", async () => {
    mocks.backups = status({ available: false, directory: undefined });
    render(<UpgradeCenter />);
    const done = await screen.findByRole("region", { name: "Upgrade completed" });
    fireEvent.click(within(done).getByRole("button", { name: "Details" }));
    await waitFor(() => expect(mocks.get).toHaveBeenCalledWith("/api/v1/admin/backups"));
    expect(within(done).getByText("tunnex-20261213T100000Z-123e4567.dump")).toBeTruthy();
    expect(within(done).queryByTestId("upgrade-backup-directory")).toBeNull();
  });

  it("does not read the backups while the details are closed", async () => {
    render(<UpgradeCenter />);
    await screen.findByRole("region", { name: "Upgrade completed" });
    expect(mocks.get.mock.calls.some(([path]) => path === "/api/v1/admin/backups")).toBe(false);
  });
});
