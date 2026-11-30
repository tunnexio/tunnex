import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { notConnectedSummary, upgradeFindingSentence, upgradeStopMessage } from "../src/lib/upgradeview";
import { policyHealthBadge } from "../src/lib/healthview";
import { groupNotes } from "../src/lib/gatewaysview";

// UPG-UX-2: an expired gateway certificate says what really helps, and stops an upgrade only when
// the gateway cannot renew it.

const mocks = vi.hoisted(() => ({
  host: { available: true, state: "idle" } as Record<string, unknown>,
  readiness: null as Record<string, unknown> | null,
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

const NOW = Date.UTC(2026, 10, 30, 12, 0, 0);
const daysAgo = (days: number, from = NOW) => new Date(from - days * 24 * 3600 * 1000).toISOString();
const finding = (kind: string, name: string, extra: Record<string, unknown> = {}) => ({ kind, blocking: kind === "certificate_expired", gateway_id: `01a21b36-5018-7328-afcf-e98fcfc10c${name.length.toString().padStart(2, "0")}`, gateway_name: name, org_id: "01a21b34-065b-7348-a3c0-9f1cf038bdf7", org_name: "Acme", ...extra });
const readiness = (findings: unknown[], blocked: boolean) => ({ blocked, total_gateways: 3, oldest_supported_policy_version: 15, control_plane_version: "v0.1.5", checked_at: new Date().toISOString(), findings });

afterEach(() => { cleanup(); window.localStorage.clear(); });
beforeEach(() => {
  mocks.host = { available: true, state: "idle", reauthentication: { password: true, mfa: false, available: true } };
  mocks.get.mockReset();
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/meta") return { data: meta };
    if (path === "/api/v1/admin/upgrade") return { data: mocks.host };
    if (path === "/api/v1/admin/upgrade/readiness") return { data: mocks.readiness };
    throw new Error(`unexpected GET ${path}`);
  });
});

describe("UPG-UX-2 D3: the words", () => {
  it("tells a gateway that renews by itself from one that cannot", () => {
    expect(upgradeFindingSentence(finding("certificate_expired_renewable", "gw-a", { certificate_expired_at: daysAgo(3) }) as never, 15, NOW))
      .toBe("gw-a is not connected: its certificate expired 3 days ago. It renews by itself when its agent runs and can reach the control plane.");
    expect(upgradeFindingSentence(finding("certificate_expired", "gw-b", { certificate_expired_at: daysAgo(3) }) as never, 15, NOW))
      .toBe("gw-b cannot reconnect: its certificate expired 3 days ago and it has no key on record to renew with. Enroll it again, or revoke it.");
  });

  it("summarises the gateways that are away, and says nothing when there are none", () => {
    expect(notConnectedSummary([finding("certificate_expired_renewable", "gw-a", { certificate_expired_at: daysAgo(3) })] as never, NOW))
      .toBe("1 gateway is not connected, its certificate expired: gw-a (3 days ago). It renews by itself when the agent runs and can reach the control plane, and gets this release then.");
    expect(notConnectedSummary([finding("certificate_expired_renewable", "gw-a", { certificate_expired_at: daysAgo(3) }), finding("certificate_expired_renewable", "gw-bb", { certificate_expired_at: daysAgo(5) })] as never, NOW))
      .toBe("2 gateways are not connected, their certificate expired: gw-a (3 days ago), gw-bb (5 days ago). They renew by themselves when the agent runs and can reach the control plane, and get this release then.");
    expect(notConnectedSummary([finding("certificate_expired", "gw-b"), finding("not_reporting", "gw-c")] as never, NOW)).toBe("");
  });

  it("does not tell anyone to enroll a gateway again on the health label", () => {
    const badge = policyHealthBadge({ status: "active", policy_degraded: true, policy_degraded_kind: "cert_expired_cannot_reconnect" } as never);
    expect(badge?.label).toBe("certificate expired, gateway not reconnecting");
    expect(groupNotes([{ health: badge } as never])).toEqual(["A running gateway renews an expired certificate by itself within minutes. This one has not: start its agent or check that it can reach the control plane. Enroll it again only if it was enrolled before gateway keys were recorded, or revoke it if it is gone."]);
  });
});

describe("UPG-UX-2 D2: only a gateway that cannot renew stops the upgrade", () => {
  it("keeps the upgrade button and names the gateway that is away", async () => {
    mocks.readiness = readiness([finding("certificate_expired_renewable", "onprem-gw-a", { certificate_expired_at: daysAgo(3, Date.now()) })], false);
    render(<UpgradeCenter />);
    expect(await screen.findByRole("button", { name: "Upgrade control plane" })).toBeTruthy();
    expect(screen.queryByRole("group", { name: "Fix these first" })).toBeNull();
    const note = await screen.findByTestId("upgrade-not-connected");
    expect(note.textContent).toContain("1 gateway is not connected, its certificate expired: onprem-gw-a (3 days ago). It renews by itself when the agent runs and can reach the control plane, and gets this release then.");
    expect(within(note).getByRole("link", { name: "Open Gateways" }).getAttribute("href")).toBe("/gateways");
  });

  it("still stops for a gateway with no key on record, and lists the other one below", async () => {
    mocks.readiness = readiness([finding("certificate_expired", "old-gw", { certificate_expired_at: daysAgo(3, Date.now()) }), finding("certificate_expired_renewable", "onprem-gw-a", { certificate_expired_at: daysAgo(3, Date.now()) })], true);
    render(<UpgradeCenter />);
    const group = await screen.findByRole("group", { name: "Fix these first" });
    expect(within(group).getByText(/old-gw cannot reconnect: its certificate expired 3 days ago and it has no key on record to renew with\. Enroll it again, or revoke it\./)).toBeTruthy();
    expect(within(group).queryByText(/onprem-gw-a/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Upgrade control plane" })).toBeNull();
    expect((await screen.findByTestId("upgrade-not-connected")).textContent).toContain("onprem-gw-a");
  });
});

describe("UPG-UX-2 D5: a request the server's runner refused", () => {
  it("is said in words", () => {
    expect(upgradeStopMessage("invalid_request")).toBe("The upgrade request was not accepted by the server. Nothing was changed. Request it again.");
  });

  it("is shown on the card with no request identifier", async () => {
    mocks.readiness = readiness([], false);
    mocks.host = { available: true, state: "failed", reason_code: "invalid_request", updated_at: new Date().toISOString(), reauthentication: { password: true, mfa: false, available: true } };
    render(<UpgradeCenter />);
    expect((await screen.findByTestId("upgrade-stop-reason")).textContent).toContain("The upgrade request was not accepted by the server. Nothing was changed. Request it again.");
  });
});
