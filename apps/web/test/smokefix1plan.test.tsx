import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

const licence = vi.hoisted(() => ({ tier: "trial", state: "valid" }));
vi.mock("../src/lib/api", () => ({
  api: {
    GET: async (path: string) => path === "/api/v1/license"
      ? { data: { tier: licence.tier, state: licence.state, gateway_ceiling: 2, org_ceiling: 1, features: [] } }
      : path === "/api/v1/meta" ? { data: { edition: "enterprise" } }
      : { data: [{ user_id: "u1", role: "member" }] },
  },
  loadOne: async (call: () => Promise<{ data?: unknown; error?: unknown }>) => {
    const { data, error } = await call();
    return error || data === undefined ? { ok: false, error: "x" } : { ok: true, data };
  },
}));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: { id: "org-a" } }) }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ state: { status: "authed", user: { id: "u1" } } }) }));
import { IdentityBadges } from "../src/components/IdentityBadges";
import { planLabel } from "../src/lib/plans";

afterEach(cleanup);

// SMOKE-FIX-1 F11: the profile menu shows the licence tier, never the old edition name.
describe("profile menu plan", () => {
  it("shows Trial on a Trial licence, not Enterprise", async () => {
    render(<IdentityBadges variant="menu" />);
    expect(await screen.findByText("Trial")).toBeTruthy();
    expect(screen.queryByText(/enterprise/i)).toBeNull();
  });
  it("names every tier and an expired one", () => {
    expect(["community", "trial", "starter", "growth", "scale"].map((tier) => planLabel(tier))).toEqual(["Community", "Trial", "Starter", "Growth", "Scale"]);
    expect(planLabel("growth", "expired")).toBe("Growth (expired)");
    expect(planLabel("enterprise")).toBeNull();
  });
});
