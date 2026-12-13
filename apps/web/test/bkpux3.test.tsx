import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import {
  RESTORE_TEST_COMMAND,
  restoreTestFailureSentence,
  restoreTestLine,
  restoreTestRefusal,
  restoreTestSaved,
  restoreTestSkipSentence,
} from "../src/lib/restoretestview";
import { auditActionLabel, auditChangeLabel, auditDetailText } from "../src/lib/auditview";
import type { HostBackups } from "../src/lib/api";

// BKP-UX-3 D10, D11, D12 in the console: the last restore test and its setting in Settings, Backups,
// the backup alerts in Alerts, and the audit title of the setting.

const mocks = vi.hoisted(() => ({
  cpAdmin: true,
  backups: null as unknown,
  rows: [] as unknown[],
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
}));
vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "u-1", email: "admin@example.com", email_verified: true, cp_admin: mocks.cpAdmin } } }),
}));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: { id: "org-a", name: "A" }, loading: false, failed: false }) }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, apiErrorMessage: (_e: unknown, fallback: string) => fallback, api: { GET: mocks.get, POST: mocks.post, PUT: mocks.put, DELETE: vi.fn() } };
});

import { BackupsSettings } from "../src/components/BackupsSettings";
import { isAlertEventKey } from "../src/components/AlertManagement";
import Alerts from "../src/pages/Alerts";

const NOW = Date.now();
const ago = (hours: number) => new Date(NOW - hours * 3600 * 1000).toISOString();
const status = (over: Partial<HostBackups> = {}): HostBackups => ({
  available: true, directory: "/opt/tunnex/backups", schedule: "daily", keep: 7, restore_test: "weekly", timer: "on",
  state: "idle", updated_at: ago(3), last_success_at: ago(3), items: [], ...over,
});

afterEach(cleanup);
beforeEach(() => {
  mocks.cpAdmin = true;
  mocks.backups = status();
  mocks.rows = [];
  mocks.get.mockReset().mockImplementation(async (path: string) => {
    if (path === "/api/v1/admin/backups") return { data: mocks.backups };
    if (path === "/api/v1/admin/upgrade") return { data: { available: true, state: "idle" } };
    if (path.endsWith("/members")) return { data: [{ user_id: "u-1", role: "owner" }] };
    if (path.endsWith("/alert-occurrences")) return { data: mocks.rows };
    if (path.endsWith("/alerting-settings")) return { data: { enabled: true } };
    if (path.endsWith("/alert-destinations")) return { data: [] };
    if (path === "/api/v1/organizations") return { data: [{ id: "org-home", name: "Home" }, { id: "org-ops", name: "Ops" }] };
    // BKP-UX-2: the cloud copy part reads its destination; none is set here.
    if (path === "/api/v1/admin/backups/destination") return { data: { configured: false, provider: "none", credentials_configured: false, lock_days: 0, keep_in_cloud: 0 } };
    return { data: [] };
  });
  mocks.put.mockReset().mockImplementation(async (path: string) => { throw new Error(`unexpected PUT ${path}`); });
  mocks.post.mockReset();
});

const show = () => render(<BackupsSettings pollMs={5} startTimeoutMs={60} />);
const region = async () => screen.findByTestId("backup-restore-test");

describe("BKP-UX-3 D11: the words", () => {
  it("says the last test, in UTC, with the backup it restored", () => {
    expect(restoreTestLine("weekly", { at: "2026-12-13T03:10:00Z", result: "passed", dump: "tunnex-20261213T030000Z-scheduled.dump" }, undefined))
      .toEqual({ tone: "ok", role: "status", text: "Last restore test: passed on 13 December 2026 (UTC) (backup tunnex-20261213T030000Z-scheduled.dump).", skipped: undefined });
    expect(restoreTestLine("weekly", { at: "2026-12-13T23:59:00Z", result: "passed" }, undefined)?.text).toBe("Last restore test: passed on 13 December 2026 (UTC).");
    const failed = restoreTestLine("weekly", { at: "2026-12-13T03:10:00Z", result: "failed", reason_code: "schema_mismatch" }, { at: "2026-12-14T03:00:00Z", reason_code: "upgrade_running" });
    expect(failed).toEqual({
      tone: "problem", role: "alert",
      text: "The last restore test failed: the restored database does not have the schema version the backup recorded.",
      todo: "Take a new backup, then run the test on the server to see the detail:",
      skipped: "The latest restore test was skipped on 14 December 2026 (UTC): an upgrade was running.",
    });
    expect(restoreTestLine("weekly", undefined, undefined)?.text).toBe("No restore test is recorded yet. The first one runs after the next scheduled backup.");
    expect(restoreTestLine("off", undefined, undefined)).toBeNull();
    expect(restoreTestLine("off", undefined, { at: "2026-12-14T03:00:00Z", reason_code: "external_database" })?.text)
      .toBe("The latest restore test was skipped on 14 December 2026 (UTC): not available with an external database.");
  });

  it("has a sentence for every reason, and a fallback", () => {
    for (const [reason, words] of Object.entries({
      backup_damaged: "the backup file does not match the checksum recorded when it was taken.",
      wrong_master_key: "this server's master key is not the one the backup was taken with.",
      manifest_refused: "the backup's manifest was refused.",
      restore_failed: "the backup could not be restored into a temporary database.",
      schema_mismatch: "the restored database does not have the schema version the backup recorded.",
      sanity_check_failed: "core tables are missing from the restored database.",
      cleanup_failed: "the temporary test database could not be removed afterwards.",
      database_unreachable: "the database could not be reached.",
      something_new: "the backup could not be restored into a temporary database.",
    })) expect(restoreTestFailureSentence(reason)).toBe(words);
    for (const reason of ["no_backup", "external_database", "disk_space_low", "upgrade_running", "backup_running", "restore_running", "api_unavailable", "identifiers_refused"])
      expect(restoreTestSkipSentence(reason)).not.toBe("it could not run.");
    expect(restoreTestSkipSentence("x")).toBe("it could not run.");
    expect(restoreTestSaved("off")).toBe("Saved. Restore tests are off.");
    expect(restoreTestSaved("monthly")).toBe("Saved. A restore test runs monthly.");
    expect(restoreTestRefusal("host_backup_unavailable")).toBe("The setting cannot be saved on this server: it has no backup runner.");
    expect(restoreTestRefusal("validation_failed", 400)).toBe("The setting was not saved: the server did not accept this value.");
    expect(RESTORE_TEST_COMMAND).toBe("./upgrade.sh --restore-test");
  });
});

describe("BKP-UX-3 D11: Settings, Backups", () => {
  it("shows a passed test next to the schedule", async () => {
    mocks.backups = status({ last_restore_test: { at: "2026-12-13T03:10:00Z", result: "passed", dump: "tunnex-20261213T030000Z-scheduled.dump", duration_seconds: 42 } });
    show();
    const section = await region();
    const line = within(section).getByTestId("restore-test-line");
    expect(line.textContent).toBe("Last restore test: passed on 13 December 2026 (UTC) (backup tunnex-20261213T030000Z-scheduled.dump).");
    expect(line.getAttribute("role")).toBe("status");
    expect(within(section).queryByTestId("restore-test-command")).toBeNull();
    expect(within(section).getByText(RESTORE_TEST_COMMAND)).toBeTruthy();
    // It sits after the schedule.
    const schedule = screen.getByRole("heading", { name: "Schedule" });
    expect(schedule.compareDocumentPosition(section) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("says a failure as an alert, with what to do and the command to copy", async () => {
    mocks.backups = status({ last_restore_test: { at: "2026-12-13T03:10:00Z", result: "failed", reason_code: "wrong_master_key" }, last_restore_test_skip: { at: "2026-12-14T03:00:00Z", reason_code: "disk_space_low" } });
    show();
    const section = await region();
    const line = within(section).getByTestId("restore-test-line");
    expect(line.getAttribute("role")).toBe("alert");
    expect(line.textContent).toBe("The last restore test failed: this server's master key is not the one the backup was taken with.");
    expect(within(section).getByTestId("restore-test-todo").textContent).toContain("Put back the master key");
    expect(within(section).getByTestId("restore-test-command")).toBeTruthy();
    expect(within(section).getByTestId("restore-test-skipped").textContent).toBe("The latest restore test was skipped on 14 December 2026 (UTC): there was not enough free disk space for a temporary copy of the database.");
  });

  it("saves the setting, with the warning for Off before it is saved", async () => {
    mocks.put.mockImplementation(async (path: string, init: { body: unknown }) => {
      expect(path).toBe("/api/v1/admin/backups/restore-test");
      expect(init.body).toEqual({ restore_test: "off" });
      return { data: status({ restore_test: "off" }) };
    });
    show();
    const section = await region();
    const save = within(section).getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(within(section).queryByTestId("restore-test-off-warning")).toBeNull();
    fireEvent.change(within(section).getByLabelText("Test the newest backup"), { target: { value: "off" } });
    expect(within(section).getByTestId("restore-test-off-warning").textContent).toBe("Nothing will prove that backups can be restored. Run ./upgrade.sh --restore-test on the server before you rely on one.");
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    expect((await within(section).findByTestId("restore-test-result")).textContent).toBe("Saved. Restore tests are off.");
    expect(mocks.put).toHaveBeenCalledTimes(1);
    // With the test off and none recorded, there is no line to say.
    await waitFor(() => expect(within(section).queryByTestId("restore-test-line")).toBeNull());
    expect((within(section).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("says a refusal in place and keeps the choice", async () => {
    mocks.put.mockImplementation(async () => ({ error: { error: { code: "host_backup_unavailable", message: "x" } }, response: { status: 503 } }));
    show();
    const section = await region();
    fireEvent.change(within(section).getByLabelText("Test the newest backup"), { target: { value: "monthly" } });
    fireEvent.click(within(section).getByRole("button", { name: "Save" }));
    const result = await within(section).findByTestId("restore-test-result");
    expect(result.textContent).toBe("The setting cannot be saved on this server: it has no backup runner.");
    expect(result.getAttribute("role")).toBe("alert");
    expect((within(section).getByLabelText("Test the newest backup") as HTMLSelectElement).value).toBe("monthly");
  });

  it("is not shown on a server that reports nothing (Kubernetes)", async () => {
    mocks.backups = status({ available: false, directory: undefined, items: [], last_success_at: undefined, updated_at: undefined, timer: undefined });
    show();
    await screen.findByTestId("backup-kubernetes");
    expect(screen.queryByTestId("backup-restore-test")).toBeNull();
  });
});

describe("BKP-UX-3 D10: backup alerts in Alerts", () => {
  const occurrence = (over: Record<string, unknown>) => ({
    id: "01900000-0000-7000-8000-000000000101", event_key: "backup.failed", dedup_key: "deployment:backup:failed", resource_type: "control_plane",
    resource_id: "backups", resource_name: "Backups", severity: "warning",
    subject: "The last backup failed: the database could not be reached. Read the backup log on the server, fix the cause, then take a backup in Settings, Backups.",
    fields: { what_to_do: "Read the backup log on the server, fix the cause, then take a backup in Settings, Backups." }, state: "firing",
    first_observed_at: "2026-12-13T10:00:00Z", last_observed_at: "2026-12-13T10:05:00Z", occurrence_count: 1, ...over,
  });

  it("knows the five signals", () => {
    for (const key of ["backup.failed", "backup.overdue", "backup.schedule_not_running", "backup.restore_test_failed", "backup.restored"]) expect(isAlertEventKey(key)).toBe(true);
  });

  it("lists a backup alert under Backups, links to Settings, and says what to do", async () => {
    mocks.rows = [occurrence({}), occurrence({ id: "01900000-0000-7000-8000-000000000102", event_key: "backup.restored", dedup_key: "deployment:backup:restored:2026-12-13T10:00:00Z", severity: "info", subject: "The database was restored from a backup on 2026-12-13 10:00 UTC. Everyone signs in again.", fields: {} })];
    render(<MemoryRouter><Alerts /></MemoryRouter>);
    const table = await screen.findByRole("table", { name: "Active alerts" });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    const link = within(table).getAllByRole("link", { name: "Backups" })[0];
    expect(link.getAttribute("href")).toBe("/settings?section=backups");
    expect(within(table).getAllByText("Backups").length).toBeGreaterThan(1);
    fireEvent.click(within(table).getByRole("button", { name: /^The last backup failed/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("What to do")).toBeTruthy();
    expect(within(dialog).getByText("Read the backup log on the server, fix the cause, then take a backup in Settings, Backups.")).toBeTruthy();
  });

  it("offers the signals in a Backups group of a routing policy", async () => {
    render(<MemoryRouter><Alerts /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("tab", { name: "Management" }));
    fireEvent.click(await screen.findByRole("button", { name: "New routing policy" }));
    const dialog = screen.getByRole("dialog", { name: "New routing policy" });
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Policy name" }), { target: { value: "Backups" } });
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Endpoint" }), { target: { value: "https://hooks.example.com/x" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Backups" }));
    for (const label of ["Backup failed", "Backups overdue", "Backup schedule not running on the server", "Restore test failed", "Database restored from a backup"])
      expect(within(dialog).getByLabelText(label)).toBeTruthy();
  });
});

describe("BKP-UX-3 D5: the audit title of the setting", () => {
  it("reads as words", () => {
    expect(auditActionLabel("control_plane.backup_restore_test_updated")).toBe("Restore test setting changed");
    expect(auditChangeLabel({ action: "control_plane.backup_restore_test_updated", details: { previous_restore_test: "weekly", restore_test: "off" } })).toBe("Restore test setting changed · Weekly → Off");
    expect(auditChangeLabel({ action: "control_plane.backup_restore_test_updated", details: {} })).toBe("Restore test setting changed");
    expect(auditDetailText("restore_test", "monthly", "control_plane.backup_restore_test_updated")).toBe("Monthly");
  });
});

describe("BKP-UX-3 D9: where backup alerts go", () => {
  it("names the one organization and changes it", async () => {
    mocks.backups = status({ alert_organization: { id: "org-home", name: "Home" } });
    mocks.put.mockImplementation(async (path: string, init: { body: unknown }) => {
      expect(path).toBe("/api/v1/admin/backups/alert-organization");
      expect(init.body).toEqual({ organization_id: "org-ops" });
      return { data: status({ alert_organization: { id: "org-ops", name: "Ops" } }) };
    });
    show();
    const section = await screen.findByTestId("backup-alert-organization");
    expect(within(section).getByTestId("backup-alert-organization-line").textContent).toBe("Backup alerts are recorded in Alerts of Home, and only there.");
    fireEvent.click(within(section).getByRole("button", { name: "Change" }));
    const select = await within(section).findByLabelText("Organization that receives backup alerts") as HTMLSelectElement;
    await waitFor(() => expect(select.options.length).toBe(2));
    const save = within(section).getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.change(select, { target: { value: "org-ops" } });
    fireEvent.click(save);
    expect((await within(section).findByTestId("backup-alert-organization-result")).textContent).toBe("Saved. Backup alerts now go to Ops.");
    expect(within(section).getByTestId("backup-alert-organization-line").textContent).toBe("Backup alerts are recorded in Alerts of Ops, and only there.");
  });

  it("says a refusal in place, and says when there is no organization", async () => {
    mocks.backups = status({ alert_organization: undefined });
    mocks.put.mockImplementation(async () => ({ error: { error: { code: "alert_organization_not_allowed", message: "x" } } }));
    show();
    const section = await screen.findByTestId("backup-alert-organization");
    expect(within(section).getByTestId("backup-alert-organization-line").textContent).toBe("No organization receives backup alerts: no deployment administrator owns one.");
    fireEvent.click(within(section).getByRole("button", { name: "Change" }));
    const select = await within(section).findByLabelText("Organization that receives backup alerts");
    await waitFor(() => expect((select as HTMLSelectElement).options.length).toBe(3));
    fireEvent.change(select, { target: { value: "org-ops" } });
    fireEvent.click(within(section).getByRole("button", { name: "Save" }));
    expect((await within(section).findByTestId("backup-alert-organization-result")).textContent).toBe("Not saved: choose an organization in which you are an owner or administrator.");
  });

  it("reads the audit title", () => {
    expect(auditChangeLabel({ action: "control_plane.backup_alert_org_updated", details: { previous_organization_name: "Home", organization_name: "Ops" } })).toBe("Backup alert organization changed · Home → Ops");
    expect(auditChangeLabel({ action: "control_plane.backup_alert_org_updated", details: { organization_name: "Ops" } })).toBe("Backup alert organization changed · Ops");
  });

  it("links a backup alert to Settings only for a deployment administrator", async () => {
    mocks.cpAdmin = false;
    mocks.rows = [{ id: "01900000-0000-7000-8000-000000000101", event_key: "backup.failed", dedup_key: "deployment:backup:failed", resource_type: "control_plane",
      resource_id: "backups", resource_name: "Backups", severity: "warning", subject: "The last backup failed: x. Do y.", fields: {}, state: "firing",
      first_observed_at: "2026-12-13T10:00:00Z", last_observed_at: "2026-12-13T10:05:00Z", occurrence_count: 1 }];
    render(<MemoryRouter><Alerts /></MemoryRouter>);
    const table = await screen.findByRole("table", { name: "Active alerts" });
    expect(within(table).queryByRole("link", { name: "Backups" })).toBeNull();
    expect(within(table).getAllByText("Backups").length).toBeGreaterThan(0);
  });
});
