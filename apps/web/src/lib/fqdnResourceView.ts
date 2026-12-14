import type { components } from "@tunnex/shared";
import type { FQDNResource, LicenseStatus } from "./api";

/** FQDN-UX-1 view helpers over the generated FQDNResource contract. */
export type FQDNResourceState = FQDNResource["state"];
export type FQDNResourceView = FQDNResource;

/** The longest grace the server keeps the last good addresses after a resolver failure (D12). */
export const FQDN_GRACE_SECONDS = 300;

export const FQDN_NAME_MAX = 100;
export const FQDN_LABEL_MAX = 60;
/** apps/api/internal/licence/entitlements.go: every tier except Community carries fqdn_resources. */
export const FQDN_PLANS = "Trial, Starter, Growth and Scale";
export const FQDN_PLAN_SENTENCE = `FQDN access is not in your current plan. It is included in the ${FQDN_PLANS} plans, not in Community.`;
export const ZERO_TRUST_OWNER_SENTENCE = "An owner or admin turns this on.";

/** The server counts characters (code points), so the console does too. */
export const textLength = (value: string) => Array.from(value.trim()).length;
export const withinLimit = (value: string, max: number) => textLength(value) <= max;

export function asFQDNResources(data: FQDNResource[] | undefined | unknown): FQDNResourceView[] {
  return Array.isArray(data) ? (data as FQDNResource[]) : [];
}
export const isArchived = (resource: Pick<FQDNResource, "archived_at" | "state">) => !!resource.archived_at || resource.state === "archived";
/** Archived resources leave every list and picker; rule rows still resolve them by name. */
export const liveResources = <T extends Pick<FQDNResource, "archived_at" | "state">>(resources: readonly T[]) => resources.filter(resource => !isArchived(resource));

/** The server says whether DELETE will archive (history kept) or delete. */
export const hasHistory = (resource: Pick<FQDNResource, "has_history">) => resource.has_history;

/** DELETE answers 200 `{ archived: boolean }`. */
export const archivedFromDelete = (data: { archived: boolean } | undefined) => data?.archived === true;

/** Some answers were refused while others are in use: the resource stays ready, the refused ones allow nothing. */
export const partiallyDropped = (resource: Pick<FQDNResource, "state" | "dropped_addresses">) => resource.state === "healthy" && resource.dropped_addresses.length > 0;

/**
 * D12 grace: the last lookup failed (last good is older than the latest resolve), so the last good addresses
 * stay allowed until the latest resolve + TTL, never more than five minutes after the failure. Null when not in grace.
 */
export function graceUntil(resource: Pick<FQDNResource, "state" | "refreshed_at" | "last_good_at" | "effective_ttl_seconds">): Date | null {
  if (resource.state !== "healthy" || !resource.refreshed_at || !resource.last_good_at) return null;
  const resolved = Date.parse(resource.refreshed_at), good = Date.parse(resource.last_good_at);
  if (!Number.isFinite(resolved) || !Number.isFinite(good) || good >= resolved) return null;
  const ttl = resource.effective_ttl_seconds ?? FQDN_GRACE_SECONDS;
  return new Date(resolved + Math.min(ttl, FQDN_GRACE_SECONDS) * 1000);
}

/** Licence: true / false when known, null when it could not be read (the server still refuses). */
export function fqdnEntitled(status: LicenseStatus | null | undefined): boolean | null {
  if (!status || !Array.isArray(status.features)) return null;
  return status.features.includes("fqdn_resources");
}

export const stateFilterValues: FQDNResourceState[] = ["waiting_for_feature", "draft", "unconfigured", "resolving", "healthy", "stale", "failed", "nxdomain", "outside_approved_ranges"];

export function stateLabel(state: FQDNResourceState): string {
  switch (state) {
    case "waiting_for_feature": return "Waiting for FQDN access to be turned on";
    case "outside_approved_ranges": return "Outside approved ranges";
    case "draft": return "Draft";
    case "unconfigured": return "No DNS profile";
    case "resolving": return "Resolving";
    case "healthy": return "Ready";
    case "stale": return "Out of date";
    case "failed": return "Lookup failed";
    case "nxdomain": return "Hostname not found";
    case "archived": return "Archived";
    default: return String(state);
  }
}

/** Every state ends with what the administrator does next. */
export function nextStep(resource: Pick<FQDNResource, "state" | "application_ipsec_path" | "dropped_addresses"> & Partial<Pick<FQDNResource, "has_history">>): string {
  switch (resource.state) {
    case "waiting_for_feature": return "Nothing is looked up while FQDN access is off. Turn on FQDN access; rules become ready after the first lookup.";
    case "outside_approved_ranges": {
      const dropped = resource.dropped_addresses.length ? ` Dropped addresses: ${resource.dropped_addresses.join(", ")}.` : "";
      const fix = resource.application_ipsec_path
        ? "Add the range to the connection's approved remote ranges, or fix the DNS record."
        : "Add the range to the site's routed ranges, or fix the DNS record.";
      return `The hostname resolved only to addresses outside the approved ranges, so it allows no traffic.${dropped} ${fix}`;
    }
    case "draft": return "This resource has no site and gateway yet, so it allows no traffic. Edit it and choose where it is looked up.";
    case "unconfigured": return "The selected gateway has no DNS profile for this hostname. Add one under DNS configuration.";
    case "resolving": return resource.has_history ? "A new lookup is running. Refresh in a minute." : "The first lookup is running. Refresh in a minute.";
    case "healthy": return "Rules that use this resource allow traffic to its resolved addresses. Check them before changing it.";
    case "stale": return "The last lookup is out of date, so it allows no traffic. Check that the gateway is online and can reach its DNS server.";
    case "nxdomain": return "The DNS server says this hostname does not exist. Check the spelling and the DNS record.";
    case "archived": return "This resource is archived. Its history stays in the audit log; create a new resource to use the hostname again.";
    default: return "The last lookup failed, so it allows no traffic. Check the DNS server and the gateway, then refresh.";
  }
}

/** Times as people read them; the raw value stays in the title attribute. */
export function readableTime(value: string | Date | null | undefined): string {
  if (!value) return "Not yet";
  const time = value instanceof Date ? value.getTime() : Date.parse(value);
  if (!Number.isFinite(time)) return "Not available";
  return new Date(time).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function graceSentence(until: Date) {
  return `The DNS server did not answer; the last good addresses stay allowed until ${readableTime(until)}. Check that the gateway can reach its DNS server and that the server is up.`;
}
export function droppedSentence(addresses: readonly string[]) {
  return `Some answers were outside the approved ranges and allow no traffic: ${addresses.join(", ")}. Add the range, or fix the DNS record.`;
}

/** D17: which gateway resolved the active addresses. Failover reads always; the selected gateway only on detail. */
export function resolvedThrough(resource: Pick<FQDNResource, "resolved_by_gateway" | "resolver_context">, detail: boolean): string | null {
  const by = resource.resolved_by_gateway;
  if (!by) return null;
  const selected = resource.resolver_context;
  const name = by.name || "another gateway of this site";
  if (selected && by.id !== selected.gateway_id) return `Resolved through ${name} while ${selected.gateway_name} is offline`;
  return detail ? `Resolved through ${name}` : null;
}

/** D25: an administrator change is being applied. Only Ready and Resolving say so. */
export function updatingNote(resource: Pick<FQDNResource, "state" | "updating">): string | null {
  if (!resource.updating) return null;
  if (resource.state === "healthy") return "Updating… Applying your change; current addresses stay allowed until the new lookup finishes.";
  if (resource.state === "resolving") return "Applying your change. The new lookup is running; refresh in a minute.";
  return null;
}

type RuleReference = components["schemas"]["FQDNResourceRuleReference"];
const SOURCE_WORDS: Record<RuleReference["source_kind"], string> = { group: "group", user: "user", site: "site", cidr: "addresses", agent: "agent", agent_group: "agent group" };
/** D24: a rule as people know it, "group Engineering → Acme internal app". */
export function ruleReferenceLabel(rule: RuleReference, resourceName: string) {
  return `${SOURCE_WORDS[rule.source_kind] ?? rule.source_kind} ${rule.source_name || "(removed)"} → ${resourceName}${rule.enabled ? "" : " (off)"}`;
}
export const moreRules = (listed: number, total: number) => total > listed ? `and ${total - listed} more` : null;
