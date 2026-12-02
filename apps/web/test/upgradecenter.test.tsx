import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";

const mocks = vi.hoisted(() => ({
  cpAdmin: true,
  hostState: { available: true, state: "idle" } as Record<string, unknown>,
  get: vi.fn(),
  post: vi.fn(),
}));

const meta = {
  edition: "open",
  upgrade: {
    available: true,
    verified: true,
    current_version: "v0.1.5",
    current_source_sha: "a".repeat(64),
    version: "v0.1.7",
    source_sha: "b".repeat(64),
    sequence: 61,
    state: "available",
    approval_mode: "host_updater",
  },
};

vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({
    state: mocks.cpAdmin
      ? { status: "authed", user: { id: "cp-1", email: "cp@example.com", email_verified: true, cp_admin: true } }
      : { status: "authed", user: { id: "owner-1", email: "owner@example.com", email_verified: true, cp_admin: false } },
  }),
}));

vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    apiErrorMessage: (_error: unknown, fallback: string) => fallback,
    api: { GET: mocks.get, POST: mocks.post },
  };
});

import { UpgradeCenter } from "../src/components/UpgradeCenter";

afterEach(cleanup);

beforeEach(() => {
  mocks.cpAdmin = true;
  mocks.hostState = { available: true, state: "idle" };
  meta.upgrade.available = true;
  mocks.get.mockReset();
  mocks.post.mockReset();
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/meta") return { data: meta };
    if (path === "/api/v1/admin/upgrade") return { data: mocks.hostState };
    throw new Error(`unexpected GET ${path}`);
  });
  mocks.post.mockImplementation(async (path: string) => {
    // UPG-UX-4 D1: the catalog is read first; here it still names the release shown.
    if (path === "/api/v1/admin/upgrade/check") return { data: { outcome: "newer_release", version: "v0.1.7", checked_at: new Date().toISOString(), fresh: true } };
    if (path !== "/api/v1/admin/upgrade" && path !== "/api/v1/admin/upgrade/rerun") throw new Error(`unexpected POST ${path}`);
    mocks.hostState = {
      available: true,
      state: "requested",
      request_id: "123e4567-e89b-42d3-a456-426614174000",
      target_version: "v0.1.7",
      target_source_sha: "b".repeat(64),
    };
    return { data: mocks.hostState };
  });
});

describe("control-plane upgrade authority", () => {
  it("does not expose host upgrade controls to a non-CP-admin", () => {
    mocks.cpAdmin = false;
    render(<UpgradeCenter />);

    expect(screen.queryByRole("region", { name: "Upgrade available" })).toBeNull();
    expect(mocks.get).not.toHaveBeenCalled();
    expect(mocks.post).not.toHaveBeenCalled();
  });

  it("requires confirmation and requests the server-selected verified target", async () => {
    render(<UpgradeCenter />);

    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    expect(await screen.findByText(/This backs up the database and checks the backup/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Confirm upgrade" }));

    await waitFor(() => expect(mocks.post).toHaveBeenCalledTimes(2));
    expect(mocks.post).toHaveBeenCalledWith("/api/v1/admin/upgrade", { body: {} });
    expect(await screen.findByText("Request accepted")).toBeTruthy();
  });

  it("renders durable backup progress without exposing host paths", async () => {
    mocks.hostState = {
      available: true,
      state: "backing_up",
      target_version: "v0.1.7",
      backup_dump: "postgres-20260821.dump",
      backup_manifest: "backup-20260821.json",
    };

    render(<UpgradeCenter />);

    // UPG-UX-4 D5: the stage is said once, in the stage list.
    const stage = (await screen.findByText("Back up the database")).closest("li");
    expect(stage?.getAttribute("data-progress")).toBe("current");
    expect(screen.queryByText("Creating and verifying database backup")).toBeNull();
    expect(screen.getByText("postgres-20260821.dump")).toBeTruthy();
    expect(screen.getByText("backup-20260821.json")).toBeTruthy();
    expect(screen.queryByText(/\/var\/lib\/tunnex/)).toBeNull();
  });

  it("does not advertise an absent update or let an earlier healthy target hide a newer release", async () => {
    meta.upgrade.available = false;
    render(<UpgradeCenter />);
    await waitFor(() => expect(mocks.get).toHaveBeenCalled());
    expect(screen.queryByRole("region", { name: "Upgrade available" })).toBeNull();
    cleanup();

    meta.upgrade.available = true;
    mocks.hostState = {
      available: true,
      state: "healthy",
      target_source_sha: "c".repeat(40),
      target_version: "v0.1.6",
    };
    render(<UpgradeCenter />);
    expect(await screen.findByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
  });

  it("asks for the current password and MFA before an ordinary upgrade too", async () => {
    mocks.hostState = { available: true, state: "idle", reauthentication: { password: true, mfa: true, available: true } };
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Upgrade control plane" }));
    await screen.findByLabelText("Current password");
    mocks.post.mockImplementationOnce(async () => ({ error: { error: { code: "mfa_step_up_required", message: "Verify MFA" } } }));
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "correct horse" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm upgrade" }));
    expect(await screen.findByRole("region", { name: "MFA for Upgrade the control plane" })).toBeTruthy();
    expect(mocks.post).toHaveBeenCalledWith("/api/v1/admin/upgrade", { body: { current_password: "correct horse" } });
  });

  it("explains when the account cannot re-authenticate for an upgrade", async () => {
    mocks.hostState = { available: true, state: "idle", reauthentication: { password: false, mfa: false, available: false } };
    render(<UpgradeCenter />);
    expect(await screen.findByText(/Upgrading from the dashboard needs re-authentication/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Upgrade control plane" })).toBeNull();
  });

  it("offers a confirmed re-run of the same release after a failed upgrade (forward fix)", async () => {
    meta.upgrade.available = false;
    mocks.hostState = {
      available: true,
      state: "failed",
      reason_code: "health_check_failed",
      target_version: "v0.1.7",
      target_source_sha: "b".repeat(40),
      rerun_available: true,
      reauthentication: { password: true, mfa: false, available: true },
    };
    render(<UpgradeCenter />);
    expect(await screen.findByText("Tunnex v0.1.7 upgrade stopped")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Upgrade control plane" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Run the upgrade again" }));
    expect(screen.getByText(/An older release is never installed/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "correct horse" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm and run again" }));
    await waitFor(() => expect(mocks.post).toHaveBeenCalledTimes(1));
    expect(mocks.post).toHaveBeenCalledWith("/api/v1/admin/upgrade/rerun", { body: { current_password: "correct horse" } });
    expect(await screen.findByText("Request accepted")).toBeTruthy();
  });

  it("explains a Local Sharing refusal in words instead of a code (LS-UX-1)", async () => {
    meta.upgrade.available = false;
    mocks.hostState = { available: true, state: "failed", reason_code: "local_sharing_unmanaged", target_version: "v0.1.7", target_source_sha: "b".repeat(40), rerun_available: true, reauthentication: { password: true, mfa: false, available: true } };
    render(<UpgradeCenter />);
    expect(await screen.findByText(/Local Sharing on this server was set up by hand/)).toBeTruthy();
    expect(screen.queryByText(/local_sharing_unmanaged/)).toBeNull();
  });

  it("asks for MFA when the server requires a fresh verification for the re-run", async () => {
    meta.upgrade.available = false;
    mocks.hostState = { available: true, state: "failed", target_version: "v0.1.7", target_source_sha: "b".repeat(40), rerun_available: true, reauthentication: { password: false, mfa: true, available: true } };
    mocks.post.mockImplementationOnce(async () => ({ error: { error: { code: "mfa_step_up_required", message: "Verify MFA" } } }));
    render(<UpgradeCenter />);
    fireEvent.click(await screen.findByRole("button", { name: "Run the upgrade again" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm and run again" }));
    expect(await screen.findByRole("region", { name: "MFA for Run the upgrade again" })).toBeTruthy();
    expect(mocks.post).toHaveBeenCalledWith("/api/v1/admin/upgrade/rerun", { body: {} });
  });

  it("explains when the account cannot re-authenticate for a re-run", async () => {
    meta.upgrade.available = false;
    mocks.hostState = { available: true, state: "failed", target_version: "v0.1.7", target_source_sha: "b".repeat(40), rerun_available: true, reauthentication: { password: false, mfa: false, available: false } };
    render(<UpgradeCenter />);
    expect(await screen.findByText(/no password or authenticator on this server/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Run the upgrade again" })).toBeNull();
  });

  it("does not offer a re-run the server did not offer", async () => {
    meta.upgrade.available = false;
    mocks.hostState = { available: true, state: "failed", reason_code: "app_access_authority_changed", target_version: "v0.1.7", target_source_sha: "b".repeat(40), rerun_available: false };
    render(<UpgradeCenter />);
    expect(await screen.findByText(/App Access signing authority changed during the upgrade\. Do not run it again/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Run the upgrade again" })).toBeNull();
    expect(mocks.post).not.toHaveBeenCalled();
  });

  it("offers installer repair instead of a missing helper on old installations", async () => {
    mocks.hostState = { available: false, state: "idle" };
    render(<UpgradeCenter />);
    expect(await screen.findByRole("button", { name: "Copy repair installer command" })).toBeTruthy();
    expect(screen.getByText(/predates UI-managed upgrades/)).toBeTruthy();
  });
});
