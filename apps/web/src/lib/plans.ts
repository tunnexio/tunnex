// SMOKE-FIX-1 F11: the plan names a licence can carry, in one place. The old edition model
// ("open"/"enterprise") is a gating seam, never a plan name shown to a person.
export type PlanTier = "community" | "trial" | "starter" | "growth" | "scale";

export const PLAN_LABELS: Record<PlanTier, string> = {
  community: "Community",
  trial: "Trial",
  starter: "Starter",
  growth: "Growth",
  scale: "Scale",
};

/** The plan as a person reads it: "Trial", "Growth (expired)". Null when the tier is not known. */
export function planLabel(tier: string | null | undefined, state?: string | null): string | null {
  const normalized = tier?.toLowerCase() as PlanTier | undefined;
  if (!normalized || !(normalized in PLAN_LABELS)) return null;
  const label = PLAN_LABELS[normalized];
  return state === "expired" || state === "lapsed" ? `${label} (expired)` : label;
}
