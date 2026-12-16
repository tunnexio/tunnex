import { describe, expect, it } from "vitest";
import { cidrsOverlap, siteLinkExposure } from "../src/lib/sitelinkview";
import { checkOutcome, joinOffer } from "../src/lib/rangecheck";
import { gatewayHealthSummary } from "../src/lib/healthview";

// SMOKE-FIX-2 D4: an overlapping network is never named as a link target.
describe("siteLinkExposure never lists an overlapping range", () => {
  it("drops Network B whose range equals the new one, keeps the real peer", () => {
    const exposure = siteLinkExposure({
      mode: "enforcing",
      newRange: "10.30.0.0/24",
      others: [
        { name: "Network B", ranges: ["10.30.0.0/24"] },
        { name: "Network A", ranges: ["10.20.0.0/24"] },
      ],
    });
    expect(exposure?.networks.map((n) => n.name)).toEqual(["Network A"]);
    expect(exposure?.heading).toBe("This links 10.30.0.0/24 to 1 other network");
  });
  it("says nothing when the only other network overlaps", () => {
    expect(siteLinkExposure({ mode: "off", newRange: "10.30.0.0/16", others: [{ name: "Network B", ranges: ["10.30.1.0/24"] }] })).toBeNull();
  });
  it("cidrsOverlap: containment and equality overlap, adjacency does not, junk never does", () => {
    expect(cidrsOverlap("10.30.0.0/24", "10.30.0.0/24")).toBe(true);
    expect(cidrsOverlap("10.30.0.0/16", "10.30.5.0/24")).toBe(true);
    expect(cidrsOverlap("10.30.0.0/24", "10.30.1.0/24")).toBe(false);
    expect(cidrsOverlap("10.30.0.0/24", "not a range")).toBe(false);
  });
});

// SMOKE-FIX-2 D2/D3: the server's answer shaped for the console.
describe("range check outcome", () => {
  it("reads ok, refused and a malformed answer (never ok)", () => {
    expect(checkOutcome({ ok: true })).toEqual({ kind: "ok" });
    expect(checkOutcome({ ok: false, message: "m" })).toEqual({ kind: "refused", message: "m", conflict: null });
    expect(checkOutcome(undefined)).toEqual({ kind: "unchecked" });
  });
  const exact = { kind: "refused" as const, message: "m", conflict: { kind: "network", network_id: "s-b", network_name: "Network B", same_range: true } };
  it("offers to join only an exact match, only for a gateway not yet in a network", () => {
    expect(joinOffer(exact, false)).toEqual({ networkId: "s-b", networkName: "Network B" });
    expect(joinOffer(exact, true)).toBeNull();
    expect(joinOffer({ ...exact, conflict: { ...exact.conflict, same_range: false } }, false)).toBeNull();
    expect(joinOffer({ kind: "ok" }, false)).toBeNull();
  });
});

// SMOKE-FIX-2 D7: a revoked gateway is retired, never a problem.
describe("gatewayHealthSummary", () => {
  const node = (status: string, degraded = false, unattributable = false) =>
    ({ status, policy_degraded: degraded, policy_degraded_kind: degraded ? "silent_desync" : null, unattributable }) as never;
  it("keeps revoked in the distribution but out of attention and healthy", () => {
    const s = gatewayHealthSummary([node("active"), node("revoked", false, true), node("active", true)]);
    expect(s.total).toBe(3);
    expect(s.healthy).toBe(1);
    expect(s.unhealthy).toBe(1);
    expect(s.revoked).toBe(1);
    expect(s.affected).toBe(1);
    expect(s.unattributed).toBe(0);
    expect(s.groups.map(([label]) => label)).not.toContain("revoked");
  });
  it("a deployment whose only problem is a revoked gateway needs no attention", () => {
    const s = gatewayHealthSummary([node("active"), node("revoked")]);
    expect(s.affected).toBe(0);
    expect(s.groups).toEqual([]);
  });
});
