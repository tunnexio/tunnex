import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { otherAgentSummary, upgradeCheckSentence, upgradeFindingSentence, upgradeStageProgress, upgradeStopMessage } from "../src/lib/upgradeview";

// UPG-UX-1: the one-click upgrade says what blocks it, what it is doing and why it stopped.

const mocks = vi.hoisted(() => ({
  host: { available: true, state: "idle" } as Record<string, unknown>,
  readiness: null as Record<string, unknown> | null,
  check: { data: { outcome: "up_to_date", checked_at: new Date().toISOString(), fresh: true, current_version: "v0.1.5" } } as Record<string, unknown>,
  get: vi.fn(),
  post: vi.fn(),
}));

const meta = { edition: "open", upgrade: { available: true, verified: true, current_version: "v0.1.5", version: "v0.1.7", source_sha: "b".repeat(40), state: "available", approval_mode: "host_updater", release_notes_url: "https://example.com/notes" } };

vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "cp-1", email: "cp@example.com", email_verified: true, cp_admin: true } } }),
}));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, apiErrorMessage: (_error: unknown, fallback: string) => fallback, api: { GET: mocks.get, POST: mocks.post } };
});

import { UpgradeCenter } from "../src/components/UpgradeCenter";

const GW = "01a21b36-5018-7328-afcf-e98fcfc10c09";
const finding = (kind: string, name: string, extra: Record<string, unknown> = {}) => ({ kind, blocking: ["certificate_expired", "agent_too_old", "never_reported"].includes(kind), gateway_id: `${GW.slice(0, -2)}${name.length.toString().padStart(2, "0")}`, gateway_name: name, org_id: "o1", org_name: "Acme", ...extra });
const readiness = (findings: unknown[], blocked: boolean) => ({ blocked, total_gateways: 3, oldest_supported_policy_version: 15, control_plane_version: "v0.1.5", checked_at: new Date().toISOString(), findings });

afterEach(() => { cleanup(); window.localStorage.clear(); });
beforeEach(() => {
  mocks.host = { available: true, state: "idle", reauthentication: { password: true, mfa: false, available: true } };
  mocks.readiness = readiness([], false);
  meta.upgrade.available = true;
  mocks.get.mockReset();
  mocks.post.mockReset();
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/meta") return { data: meta };
    if (path === "/api/v1/admin/upgrade") return { data: mocks.host };
    if (path === "/api/v1/admin/upgrade/readiness") return mocks.readiness ? { data: mocks.readiness } : { error: { error: { code: "x" } } };
    throw new Error(`unexpected GET ${path}`);
  });
  mocks.post.mockImplementation(async (path: string) => {
    if (path === "/api/v1/admin/upgrade/check") return mocks.check;
    throw new Error(`unexpected POST ${path}`);
  });
});

describe("UPG-UX-1 D1: blockers are named before a password is asked", () => {
  it("lists the gateways that would stop the upgrade and replaces the upgrade button", async () => {
    const expired = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString();
    mocks.readiness = readiness([finding("certificate_expired", "onprem-gw-a", { certificate_expired_at: expired }), finding("agent_too_old", "branch-gw", { policy_version: 14 }), finding("not_reporting", "quiet-gw", { last_reported_at: expired })], true);
    render(<UpgradeCenter />);
    const group = await screen.findByRole("group", { name: "Fix these first" });
    expect(within(group).getByText(/onprem-gw-a cannot reconnect: its certificate expired 3 days ago and it has no key on record to renew with\. Enroll it again, or revoke it\./)).toBeTruthy();
    expect(within(group).getByText(/branch-gw runs an agent that is too old for this release \(policy v14, needs v15\)\. Update its agent first\./)).toBeTruthy();
    expect(within(group).queryByText(/quiet-gw/)).toBeNull();
    expect(within(group).getByRole("link", { name: "Open Gateways" }).getAttribute("href")).toBe("/gateways");
    expect(screen.queryByRole("button", { name: "Upgrade control plane" })).toBeNull();
    expect(screen.queryByLabelText("Current password")).toBeNull();

    mocks.readiness = readiness([], false);
    fireEvent.click(within(group).getByRole("button", { name: "Check again" }));
    expect(await screen.findByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
    expect(screen.queryByRole("group", { name: "Fix these first" })).toBeNull();
  });

  it("keeps the upgrade button when readiness cannot be read", async () => {
    mocks.readiness = null;
    render(<UpgradeCenter />);
    expect(await screen.findByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
  });

  it("writes each finding as a sentence", () => {
    const now = Date.parse("2026-11-30T12:00:00Z");
    expect(upgradeFindingSentence(finding("never_reported", "gw-c") as never, 15, now)).toBe("gw-c has never reported. Confirm it is running, or revoke it.");
    expect(upgradeFindingSentence(finding("not_reporting", "gw-d", { last_reported_at: "2026-11-30T07:00:00Z" }) as never, 15, now)).toBe("gw-d last reported 5 hours ago.");
  });
});

describe("UPG-UX-1 D2, D3, D7: a stop says why and where", () => {
  it("names the reason, the stage it stopped in and the command for the detail", async () => {
    meta.upgrade.available = false;
    mocks.host = { available: true, state: "failed", reason_code: "preflight_failed", target_version: "v0.1.7", target_source_sha: "b".repeat(40), backup_dump: "postgres-1.dump", rerun_available: true, reauthentication: { password: true, mfa: false, available: true } };
    mocks.readiness = readiness([finding("certificate_expired", "onprem-gw-a", { certificate_expired_at: new Date(Date.now() - 7200e3).toISOString() })], true);
    render(<UpgradeCenter />);
    const reason = await screen.findByTestId("upgrade-stop-reason");
    expect(reason.textContent).toContain("Preflight refused the upgrade. Nothing was changed.");
    expect(reason.textContent).toContain("journalctl -u tunnex-upgrade-runner -n 200");
    expect(screen.queryByText(/Review the local runner journal/)).toBeNull();
    expect(screen.getByText("Backup taken before the stop (kept)")).toBeTruthy();
    const stages = within(screen.getByRole("list", { name: "Upgrade stages" })).getAllByRole("listitem");
    expect(stages.map((item) => item.getAttribute("data-progress"))).toEqual(["done", "done", "stopped", "waiting", "waiting", "waiting"]);
    expect(await screen.findByText(/onprem-gw-a cannot reconnect: its certificate expired 2 hours ago/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Run the upgrade again" })).toBeNull();
    expect(screen.getByRole("button", { name: "Check again" })).toBeTruthy();
  });

  it("has a sentence for every reason the runner writes, and claims no change only before images are replaced", () => {
    for (const reason of ["preflight_failed", "backup_failed", "backup_verification_failed", "approved_release_changed", "edge_network_conflict", "app_access_admission_failed"]) {
      expect(upgradeStopMessage(reason)).toContain("Nothing was changed.");
    }
    for (const reason of ["health_check_failed", "app_access_authority_changed", "handoff_failed", "upgrade_failed", undefined]) {
      expect(upgradeStopMessage(reason)).not.toContain("Nothing was changed");
    }
    expect(upgradeStopMessage("handoff_failed")).toBe("The upgrade stopped (handoff_failed).");
    expect(upgradeStopMessage(undefined)).toBe("The upgrade stopped (upgrade_failed).");
  });

  it("marks stages while it runs", () => {
    expect(upgradeStageProgress({ state: "pulling" }).map((stage) => stage.progress)).toEqual(["done", "done", "done", "current", "waiting", "waiting"]);
    expect(upgradeStageProgress({ state: "requested" }).map((stage) => stage.progress)).toEqual(["waiting", "waiting", "waiting", "waiting", "waiting", "waiting"]);
    expect(upgradeStageProgress({ state: "failed", reason_code: "upgrade_failed" }).every((stage) => stage.progress === "waiting")).toBe(true);
    expect(upgradeStageProgress({ state: "healthy" }).every((stage) => stage.progress === "done")).toBe(true);
  });

  it("shows the stage list during an upgrade", async () => {
    mocks.host = { available: true, state: "pulling", target_version: "v0.1.7", target_source_sha: "b".repeat(40) };
    render(<UpgradeCenter />);
    const stages = within(await screen.findByRole("list", { name: "Upgrade stages" })).getAllByRole("listitem");
    expect(stages[3].textContent).toBe("Pull the new images · In progress");
    expect(stages[0].textContent).toBe("Verify the signed release · Done");
  });
});

describe("UPG-UX-1 D4: check for updates", () => {
  it("offers one line when nothing is to upgrade, and reads the catalog on request", async () => {
    meta.upgrade.available = false;
    render(<UpgradeCenter />);
    const line = await screen.findByRole("region", { name: "Control plane version" });
    expect(within(line).getByText("Tunnex v0.1.5 is installed.")).toBeTruthy();
    fireEvent.click(within(line).getByRole("button", { name: "Check for updates" }));
    await waitFor(() => expect(screen.getByTestId("upgrade-check-result").textContent).toBe("You are up to date (checked just now)."));
    expect(mocks.post).toHaveBeenCalledWith("/api/v1/admin/upgrade/check", {});
  });

  it("hides the action where update checks are off", async () => {
    meta.upgrade.available = false;
    mocks.check = { error: { error: { code: "update_check_disabled", message: "off" } } };
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Check for updates" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Check for updates" })).toBeNull());
    mocks.check = { data: { outcome: "up_to_date", checked_at: new Date().toISOString(), fresh: true } };
  });

  it("words the three outcomes", () => {
    const now = Date.parse("2026-11-30T12:00:00Z");
    expect(upgradeCheckSentence({ outcome: "newer_release", version: "v0.1.56", checked_at: "2026-11-30T12:00:00Z", fresh: true }, now)).toBe("Tunnex v0.1.56 is available.");
    expect(upgradeCheckSentence({ outcome: "unreachable", checked_at: "2026-11-30T11:50:00Z", fresh: false }, now)).toBe("The release catalog could not be read (checked 10 minutes ago).");
  });
});

describe("UPG-UX-1 D5: the link and the button do not share a line box", () => {
  it("puts release notes in its own block above the action", async () => {
    render(<UpgradeCenter />);
    const link = await screen.findByRole("link", { name: "Read release notes" });
    expect(link.parentElement?.tagName).toBe("P");
    expect(link.className).not.toContain("inline-block");
  });
});

describe("UPG-UX-1 D6, D8: a finished upgrade", () => {
  beforeEach(() => {
    meta.upgrade.available = false;
    mocks.host = { available: true, state: "healthy", request_id: "123e4567-e89b-42d3-a456-426614174000", target_version: "v0.1.7", target_source_sha: "b".repeat(40), backup_dump: "postgres-1.dump", backup_manifest: "backup-1.json" };
  });

  it("is one line with details behind a control, and can be dismissed for good", async () => {
    mocks.readiness = readiness([finding("other_agent_version", "gcp-gw", { agent_version: "v0.1.47" })], false);
    const first = render(<UpgradeCenter />);
    const line = await screen.findByRole("region", { name: "Upgrade completed" });
    expect(within(line).getByText("Tunnex v0.1.7 is installed.")).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Upgrade available" })).toBeNull();
    expect(within(line).queryByText("postgres-1.dump")).toBeNull();
    fireEvent.click(within(line).getByRole("button", { name: "Details" }));
    expect(within(line).getByText("postgres-1.dump")).toBeTruthy();
    expect((await within(line).findByTestId("upgrade-other-agents")).textContent).toContain("1 gateway runs a different agent version than the control plane (v0.1.5): gcp-gw (v0.1.47).");
    fireEvent.click(within(line).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("region", { name: "Upgrade completed" })).toBeNull();
    expect(screen.getByRole("region", { name: "Control plane version" })).toBeTruthy();
    first.unmount();
    render(<UpgradeCenter />);
    expect(await screen.findByRole("region", { name: "Control plane version" })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Upgrade completed" })).toBeNull();
  });

  it("summarises several gateways and stays empty when there are none", () => {
    const many = Array.from({ length: 7 }, (_, i) => finding("other_agent_version", `gw-${i}`, { agent_version: "v0.1.1" }));
    expect(otherAgentSummary(many as never, "v0.1.5")).toBe("7 gateways run a different agent version than the control plane (v0.1.5): gw-0 (v0.1.1), gw-1 (v0.1.1), gw-2 (v0.1.1), gw-3 (v0.1.1), gw-4 (v0.1.1) and 2 more.");
    expect(otherAgentSummary([finding("not_reporting", "x")] as never, "v0.1.5")).toBe("");
  });
});
