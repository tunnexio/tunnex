import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { upgradeCardTitle, upgradeEditionSentence, upgradeStageProgress } from "../src/lib/upgradeview";

// UPG-UX-3: the upgrade card describes the release that is offered, not the upgrade before it.

const mocks = vi.hoisted(() => ({
  host: {} as Record<string, unknown>,
  meta: {} as Record<string, unknown>,
  get: vi.fn(),
  post: vi.fn(),
}));

const NEW_SHA = "b".repeat(40);
const OLD_SHA = "a".repeat(40);
const offered = (extra: Record<string, unknown> = {}) => ({ edition: "open", upgrade: { available: true, verified: true, current_version: "v0.1.56", version: "v0.1.57", source_sha: NEW_SHA, state: "available", approval_mode: "host_updater", compatibility: "open+enterprise", downtime: "brief control-plane restart", release_notes_url: "https://example.com/notes", ...extra } });
const reauthentication = { password: true, mfa: false, available: true };
// What the server still holds after the upgrade to v0.1.56 finished.
const earlier = (state: string, extra: Record<string, unknown> = {}) => ({ available: true, state, request_id: "req-old", target_version: "v0.1.56", target_source_sha: OLD_SHA, backup_dump: "tunnex-old.dump", backup_manifest: "tunnex-old.manifest.json", reauthentication, ...extra });

vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "cp-1", email: "cp@example.com", email_verified: true, cp_admin: true } } }),
}));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, apiErrorMessage: (_error: unknown, fallback: string) => fallback, api: { GET: mocks.get, POST: mocks.post } };
});

import { UpgradeCenter } from "../src/components/UpgradeCenter";

afterEach(() => { cleanup(); window.localStorage.clear(); });
beforeEach(() => {
  mocks.meta = offered();
  mocks.host = earlier("healthy");
  mocks.get.mockReset();
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/meta") return { data: mocks.meta };
    if (path === "/api/v1/admin/upgrade") return { data: mocks.host };
    if (path === "/api/v1/admin/upgrade/readiness") return { data: { blocked: false, total_gateways: 1, oldest_supported_policy_version: 15, control_plane_version: "v0.1.56", checked_at: new Date().toISOString(), findings: [] } };
    throw new Error(`unexpected GET ${path}`);
  });
});

describe("UPG-UX-3 D1: an earlier upgrade does not describe the release offered now", () => {
  it("offers the new release and shows nothing of the finished upgrade before it", async () => {
    render(<UpgradeCenter />);
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.57 is available" })).toBeTruthy();
    expect(screen.queryByText(/upgrade completed/)).toBeNull();
    expect(screen.queryByText("tunnex-old.dump")).toBeNull();
    expect(screen.queryByText("tunnex-old.manifest.json")).toBeNull();
    expect(screen.queryByRole("list", { name: "Upgrade stages" })).toBeNull();
    expect(screen.getByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
  });

  it("shows nothing of a stopped upgrade to an earlier release either", async () => {
    mocks.host = earlier("failed", { reason_code: "preflight_failed" });
    render(<UpgradeCenter />);
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.57 is available" })).toBeTruthy();
    expect(screen.queryByTestId("upgrade-stop-reason")).toBeNull();
    expect(screen.queryByText("tunnex-old.dump")).toBeNull();
    expect(screen.queryByRole("list", { name: "Upgrade stages" })).toBeNull();
  });

  it("still says a stopped upgrade to this release stopped, with its backup and reason", async () => {
    mocks.host = earlier("failed", { reason_code: "preflight_failed", target_version: "v0.1.57", target_source_sha: NEW_SHA });
    render(<UpgradeCenter />);
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.57 upgrade stopped" })).toBeTruthy();
    expect(screen.getByTestId("upgrade-stop-reason").textContent).toContain("Preflight refused the upgrade. Nothing was changed.");
    expect(screen.getByText("tunnex-old.dump")).toBeTruthy();
    expect(screen.getByRole("list", { name: "Upgrade stages" })).toBeTruthy();
  });
});

describe("UPG-UX-3 D2: a running upgrade says it is running", () => {
  it("names the release being installed and says the page reconnects by itself", async () => {
    mocks.host = earlier("pulling", { target_version: "v0.1.57", target_source_sha: NEW_SHA });
    render(<UpgradeCenter />);
    expect(await screen.findByRole("heading", { name: "Upgrading to Tunnex v0.1.57" })).toBeTruthy();
    expect(screen.getByTestId("upgrade-running-note").textContent).toBe("Keep this page open. The console restarts for about a minute during the upgrade and this page reconnects by itself. Devices and gateways stay connected.");
    expect(screen.queryByRole("button", { name: "Upgrade control plane" })).toBeNull();
  });

  it("has a title for every state", () => {
    expect(upgradeCardTitle("v1", undefined)).toBe("Tunnex v1 is available");
    expect(upgradeCardTitle("v1", "idle")).toBe("Tunnex v1 is available");
    expect(upgradeCardTitle("v1", "requested")).toBe("Upgrading to Tunnex v1");
    expect(upgradeCardTitle("v1", "health_check")).toBe("Upgrading to Tunnex v1");
    expect(upgradeCardTitle("v1", "failed")).toBe("Tunnex v1 upgrade stopped");
    expect(upgradeCardTitle("v1", "healthy")).toBe("Tunnex v1 upgrade completed");
  });
});

describe("UPG-UX-3 D3: the words", () => {
  it("says the editions as a sentence", async () => {
    expect(upgradeEditionSentence("open+enterprise")).toBe("For the open and enterprise editions.");
    expect(upgradeEditionSentence("open")).toBe("For the open edition.");
    expect(upgradeEditionSentence("enterprise")).toBe("For the enterprise edition.");
    expect(upgradeEditionSentence("needs PostgreSQL 16")).toBe("Compatibility: needs PostgreSQL 16.");
    expect(upgradeEditionSentence(undefined)).toBe("");
    render(<UpgradeCenter />);
    expect(await screen.findByText("For the open and enterprise editions. Downtime: brief control-plane restart.")).toBeTruthy();
    expect(screen.queryByText(/open\+enterprise/)).toBeNull();
  });

  it("says what the upgrade does and how long before it asks for the password", async () => {
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByText("This backs up the database and checks the backup, runs preflight, then upgrades this control plane to v0.1.57. It usually takes a few minutes. Devices and gateways stay connected; this console is away for about a minute while it restarts.")).toBeTruthy();
    expect(screen.getByText(/The upgrade runs on the server, not in this browser/)).toBeTruthy();
    expect(screen.queryByText(/Docker\/root authority|applied state|management-plane/)).toBeNull();
  });

  it("shows the command an older installation has to run", async () => {
    mocks.host = { available: false, state: "idle" };
    render(<UpgradeCenter />);
    expect(await screen.findByText("curl -fsSL https://get.tunnex.io | sh")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Copy repair installer command" }));
    expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();
  });
});

describe("UPG-UX-3 D4: the restart is shown as the restart", () => {
  const current = (rows: Array<{ state: string; progress: string }>) => rows.find(row => row.progress === "current")?.state;

  it("moves to the restart when a running upgrade stops answering", () => {
    expect(current(upgradeStageProgress({ state: "pulling" }))).toBe("pulling");
    const rows = upgradeStageProgress({ state: "pulling" }, true);
    expect(current(rows)).toBe("restarting");
    expect(rows.find(row => row.state === "pulling")?.progress).toBe("done");
    expect(current(upgradeStageProgress({ state: "health_check" }, true))).toBe("health_check");
  });

  it("does not guess for an upgrade that is not running", () => {
    expect(upgradeStageProgress({ state: "failed", reason_code: "preflight_failed" }, true).find(row => row.state === "preflight")?.progress).toBe("stopped");
    expect(upgradeStageProgress({ state: "healthy" }, true).every(row => row.progress === "done")).toBe(true);
  });

  it("says restarting on the card when the API is away during an upgrade", async () => {
    mocks.host = earlier("pulling", { target_version: "v0.1.57", target_source_sha: NEW_SHA });
    let calls = 0;
    mocks.get.mockImplementation(async (path: string) => {
      if (path === "/api/v1/meta") { calls += 1; if (calls > 1) throw new Error("down"); return { data: mocks.meta }; }
      if (path === "/api/v1/admin/upgrade") return { data: mocks.host };
      return { data: null };
    });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const running: boolean[] = [];
      render(<UpgradeCenter onRunningChange={(value) => running.push(value)} />);
      expect(await screen.findByRole("heading", { name: "Upgrading to Tunnex v0.1.57" })).toBeTruthy();
      await vi.advanceTimersByTimeAsync(2500);
      expect(await screen.findByText("The control plane is restarting. Reconnecting…")).toBeTruthy();
      expect(screen.getByText("Restart the control plane").closest("li")?.getAttribute("data-progress")).toBe("current");
      expect(running.at(-1)).toBe(true);
    } finally { vi.useRealTimers(); }
  });
});
