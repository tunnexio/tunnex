// SMOKE-FIX-2 D2/D3 — the step-2 range check, shared by every place that creates or extends a network
// (the setup wizard, Site-to-site "Add a network" which embeds it, Sites "Route a LAN", and a network's
// "Add a range").
//
// The server runs the ONE disjointness validator (`POST /routed-lans/check`); this file only asks it and
// shapes the answer. No disjointness is computed in JS.

import { api, apiErrorMessage } from "./api";

export interface RangeConflict {
  kind: string;
  range?: string;
  network_id?: string;
  network_name?: string;
  same_range: boolean;
}

export type RangeCheckOutcome =
  | { kind: "ok" }
  /** The server refused the range; message is its plain sentence. */
  | { kind: "refused"; message: string; conflict: RangeConflict | null }
  /** The check could not be reached. The create still validates (and is all-or-nothing). */
  | { kind: "unchecked" };

export const uncheckedNote =
  "The range could not be checked just now. Tunnex checks it again when you create the network.";

export async function checkRange(orgId: string, cidr: string, nodeId?: string): Promise<RangeCheckOutcome> {
  try {
    const res = await api.POST("/api/v1/organizations/{orgId}/routed-lans/check", {
      params: { path: { orgId } },
      body: { cidr: cidr.trim(), ...(nodeId ? { node_id: nodeId } : {}) },
    });
    if (res.error) return { kind: "refused", message: apiErrorMessage(res.error, "This range cannot be used."), conflict: null };
    return checkOutcome(res.data);
  } catch {
    return { kind: "unchecked" };
  }
}

/** PURE: the server's answer as an outcome. A malformed answer is never read as "ok". */
export function checkOutcome(data: unknown): RangeCheckOutcome {
  const d = data as { ok?: boolean; message?: string; conflict?: RangeConflict } | undefined;
  if (d?.ok === true) return { kind: "ok" };
  if (d?.ok === false) return { kind: "refused", message: d.message ?? "This range cannot be used.", conflict: d.conflict ?? null };
  return { kind: "unchecked" };
}

/**
 * PURE: when the range IS an existing network's range, the gateway can join that network instead of
 * creating a second one. Only offered for a gateway that is not in a network yet (a bound gateway's bind
 * would be refused) and only for an exact match (a partial overlap has no network to join).
 */
export function joinOffer(
  outcome: RangeCheckOutcome | null,
  gatewayInNetwork: boolean,
): { networkId: string; networkName: string } | null {
  if (!outcome || outcome.kind !== "refused" || gatewayInNetwork) return null;
  const c = outcome.conflict;
  if (!c?.same_range || !c.network_id) return null;
  return { networkId: c.network_id, networkName: c.network_name || "that network" };
}

/** Adds the gateway to an existing network (the existing bind; multi-gateway networks since 0037). */
export async function joinNetwork(orgId: string, networkId: string, nodeId: string): Promise<string | null> {
  try {
    const res = await api.POST("/api/v1/organizations/{orgId}/sites/{siteId}/bind", {
      params: { path: { orgId, siteId: networkId } },
      body: { node_id: nodeId },
    });
    return res.error ? apiErrorMessage(res.error, "The gateway could not be added to the network.") : null;
  } catch {
    return "The answer was interrupted. Check Sites before trying again; the gateway may already have been added.";
  }
}
