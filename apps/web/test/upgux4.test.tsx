import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

// UPG-UX-4: the card offers the release that is really there.

const mocks = vi.hoisted(() => ({
  host: {} as Record<string, unknown>,
  meta: {} as Record<string, unknown>,
  afterCheck: null as Record<string, unknown> | null,
  check: {} as Record<string, unknown> | (() => never),
  findings: [] as unknown[],
  get: vi.fn(),
  post: vi.fn(),
}));

const SHA_58 = "a".repeat(40);
const SHA_59 = "b".repeat(40);
const release = (version: string, sha: string, extra: Record<string, unknown> = {}) => ({ edition: "open", upgrade: { available: true, verified: true, current_version: "v0.1.57", version, source_sha: sha, state: "available", approval_mode: "host_updater", release_notes_url: `https://example.com/${version}`, ...extra } });
const installed = (version: string) => ({ edition: "open", upgrade: { available: false, verified: true, current_version: version, state: "current", approval_mode: "host_updater" } });
const reauthentication = { password: true, mfa: false, available: true };
const checked = (outcome: string, version?: string) => ({ data: { outcome, version, checked_at: new Date().toISOString(), fresh: true } });
const otherAgent = { kind: "other_agent_version", blocking: false, gateway_id: "01a21b36-5018-7328-afcf-e98fcfc10c09", gateway_name: "gcp-gw", org_id: "o1", org_name: "Acme", agent_version: "v0.1.53" };

vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "cp-1", email: "cp@example.com", email_verified: true, cp_admin: true } } }),
}));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, apiErrorMessage: (_error: unknown, fallback: string) => fallback, api: { GET: mocks.get, POST: mocks.post } };
});

const reload = vi.hoisted(() => vi.fn());
vi.mock("../src/lib/reload", () => ({ reloadConsole: reload }));

import { UpgradeCenter } from "../src/components/UpgradeCenter";

afterEach(() => { cleanup(); window.localStorage.clear(); });
beforeEach(() => {
  mocks.meta = release("v0.1.58", SHA_58);
  mocks.afterCheck = null;
  mocks.host = { available: true, state: "idle", reauthentication };
  mocks.check = checked("newer_release", "v0.1.58");
  mocks.findings = [];
  reload.mockReset();
  mocks.get.mockReset();
  mocks.post.mockReset();
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/meta") return { data: mocks.meta };
    if (path === "/api/v1/admin/upgrade") return { data: mocks.host };
    if (path === "/api/v1/admin/upgrade/readiness") return { data: { blocked: false, total_gateways: 1, oldest_supported_policy_version: 15, control_plane_version: "v0.1.57", checked_at: new Date().toISOString(), findings: mocks.findings } };
    throw new Error(`unexpected GET ${path}`);
  });
  mocks.post.mockImplementation(async (path: string) => {
    if (path === "/api/v1/admin/upgrade/check") {
      if (typeof mocks.check === "function") return mocks.check();
      // The catalog read is what changes the offer.
      if (mocks.afterCheck) mocks.meta = mocks.afterCheck;
      return mocks.check;
    }
    throw new Error(`unexpected POST ${path}`);
  });
});

describe("UPG-UX-4 D1: the catalog is read when the administrator asks to upgrade", () => {
  it("opens the confirmation when the same release is still offered", async () => {
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByLabelText("Current password")).toBeTruthy();
    expect(mocks.post).toHaveBeenCalledWith("/api/v1/admin/upgrade/check", {});
    expect(screen.getByText(/then upgrades this control plane to v0\.1\.58\./)).toBeTruthy();
    expect(screen.queryByTestId("upgrade-release-changed")).toBeNull();
  });

  it("shows the newer release and asks for no password when the catalog names another one", async () => {
    mocks.afterCheck = release("v0.1.59", SHA_59);
    mocks.check = checked("newer_release", "v0.1.59");
    render(<UpgradeCenter />);
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.58 is available" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.59 is available" })).toBeTruthy();
    expect(screen.getByTestId("upgrade-release-changed").textContent).toBe("Tunnex v0.1.59 was published after this page was loaded. This card now shows it. Read its release notes, then upgrade.");
    expect(screen.queryByLabelText("Current password")).toBeNull();
    expect(screen.getByRole("link", { name: "Read release notes" }).getAttribute("href")).toBe("https://example.com/v0.1.59");
    expect(mocks.post).not.toHaveBeenCalledWith("/api/v1/admin/upgrade", expect.anything());

    // The second press is for the release the card now shows.
    fireEvent.click(screen.getByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByLabelText("Current password")).toBeTruthy();
    expect(screen.getByText(/then upgrades this control plane to v0\.1\.59\./)).toBeTruthy();
    expect(screen.queryByTestId("upgrade-release-changed")).toBeNull();
  });

  it("leaves when the catalog no longer offers a release", async () => {
    mocks.afterCheck = installed("v0.1.57");
    mocks.check = checked("up_to_date");
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByRole("region", { name: "Control plane version" })).toBeTruthy();
    expect(screen.queryByLabelText("Current password")).toBeNull();
  });

  it("opens the confirmation as before when the catalog cannot be read", async () => {
    mocks.check = checked("unreachable");
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByLabelText("Current password")).toBeTruthy();
  });

  it("opens the confirmation as before where update checks are turned off, or the API is away", async () => {
    mocks.check = { error: { error: { code: "update_check_disabled", message: "off" } } };
    const first = render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByLabelText("Current password")).toBeTruthy();
    first.unmount();
    mocks.check = () => { throw new Error("down"); };
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByLabelText("Current password")).toBeTruthy();
  });

  it("gets a stopped approval of a replaced release onto the right release", async () => {
    // What the demo deployment showed on 2026-12-02: the server refused v0.1.58 because the catalog named v0.1.59.
    mocks.host = { available: true, state: "failed", reason_code: "approved_release_changed", request_id: "r1", target_version: "v0.1.58", target_source_sha: SHA_58, reauthentication };
    mocks.afterCheck = release("v0.1.59", SHA_59);
    mocks.check = checked("newer_release", "v0.1.59");
    render(<UpgradeCenter />);
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.58 upgrade stopped" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Try the upgrade again" }));
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.59 is available" })).toBeTruthy();
    expect(screen.queryByTestId("upgrade-stop-reason")).toBeNull();
    expect(screen.getByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
  });
});

describe("UPG-UX-4 D3: a stopped upgrade's button says it is a second try", () => {
  it("reads 'Try the upgrade again' after a stop and 'Upgrade control plane' before one", async () => {
    mocks.host = { available: true, state: "failed", reason_code: "backup_failed", request_id: "r1", target_version: "v0.1.58", target_source_sha: SHA_58, reauthentication };
    const first = render(<UpgradeCenter />);
    expect(await screen.findByRole("button", { name: "Try the upgrade again" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Upgrade control plane" })).toBeNull();
    first.unmount();
    mocks.host = { available: true, state: "idle", reauthentication };
    render(<UpgradeCenter />);
    expect(await screen.findByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
  });
});

describe("UPG-UX-4 D4: the agent version note belongs to the gateways", () => {
  const sentence = "1 gateway runs a different agent version than the control plane (v0.1.57): gcp-gw (v0.1.53).";

  it("stays after the finished line is dismissed", async () => {
    mocks.meta = installed("v0.1.57");
    mocks.host = { available: true, state: "healthy", request_id: "r1", target_version: "v0.1.57", target_source_sha: SHA_58 };
    (mocks.meta.upgrade as Record<string, unknown>).source_sha = SHA_58;
    mocks.findings = [otherAgent];
    render(<UpgradeCenter />);
    const done = await screen.findByRole("region", { name: "Upgrade completed" });
    expect((await within(done).findByTestId("upgrade-other-agents")).textContent).toContain(sentence);
    fireEvent.click(within(done).getByRole("button", { name: "Dismiss" }));
    const line = screen.getByRole("region", { name: "Control plane version" });
    expect(within(line).getByTestId("upgrade-other-agents").textContent).toContain(sentence);
    expect(within(line).getByRole("link", { name: "Open Gateways" }).getAttribute("href")).toBe("/gateways");
  });

  it("is shown on an installation that was never upgraded from the console", async () => {
    mocks.meta = installed("v0.1.57");
    mocks.findings = [otherAgent];
    render(<UpgradeCenter />);
    const line = await screen.findByRole("region", { name: "Control plane version" });
    expect((await within(line).findByTestId("upgrade-other-agents")).textContent).toContain(sentence);
  });

  it("is absent when every gateway runs the control plane's version", async () => {
    mocks.meta = installed("v0.1.57");
    render(<UpgradeCenter />);
    await screen.findByRole("region", { name: "Control plane version" });
    await waitFor(() => expect(mocks.get).toHaveBeenCalledWith("/api/v1/admin/upgrade/readiness"));
    expect(screen.queryByTestId("upgrade-other-agents")).toBeNull();
  });
});

describe("UPG-UX-4 D5: the stage is said once", () => {
  it("has no 'Upgrade state' row from the first stage on", async () => {
    mocks.host = { available: true, state: "pulling", request_id: "r1", target_version: "v0.1.58", target_source_sha: SHA_58 };
    render(<UpgradeCenter />);
    const stages = await screen.findByRole("list", { name: "Upgrade stages" });
    expect(within(stages).getByText("Pull the new images").closest("li")?.getAttribute("data-progress")).toBe("current");
    expect(screen.queryByText("Upgrade state")).toBeNull();
    expect(screen.queryByText("Pulling verified images")).toBeNull();
  });

  it("says 'Request accepted' before the first stage", async () => {
    mocks.host = { available: true, state: "requested", request_id: "r1", target_version: "v0.1.58", target_source_sha: SHA_58 };
    render(<UpgradeCenter />);
    expect(await screen.findByText("Request accepted")).toBeTruthy();
  });
});

describe("UPG-UX-4 D7: the new release's console is loaded when the upgrade is healthy", () => {
  const running = { available: true, state: "health_check", request_id: "r1", target_version: "v0.1.58", target_source_sha: SHA_58 };
  const finish = async (state: Record<string, unknown>) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      render(<UpgradeCenter />);
      expect(await screen.findByRole("heading", { name: "Upgrading to Tunnex v0.1.58" })).toBeTruthy();
      expect(reload).not.toHaveBeenCalled();
      mocks.host = state;
      await vi.advanceTimersByTimeAsync(2500);
    } finally { vi.useRealTimers(); }
  };

  it("loads the console again once, after an upgrade this page watched", async () => {
    mocks.host = running;
    await finish({ ...running, state: "healthy" });
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  });

  it("does not load it again for an upgrade that stopped", async () => {
    mocks.host = running;
    await finish({ ...running, state: "failed", reason_code: "health_check_failed" });
    expect(await screen.findByRole("heading", { name: "Tunnex v0.1.58 upgrade stopped" })).toBeTruthy();
    expect(reload).not.toHaveBeenCalled();
  });

  it("does not load it again for an upgrade that was already finished when the page opened", async () => {
    mocks.meta = installed("v0.1.58");
    (mocks.meta.upgrade as Record<string, unknown>).source_sha = SHA_58;
    mocks.host = { ...running, state: "healthy" };
    render(<UpgradeCenter />);
    expect(await screen.findByRole("region", { name: "Upgrade completed" })).toBeTruthy();
    expect(reload).not.toHaveBeenCalled();
  });
});
