// Flow logs — the view-model.

import type { AccessEvent as APIAccessEvent } from "./api";
import { beamActionLabel } from "./beam";
import type { components } from "@tunnex/shared";
//
// ⛔ THE FOURTH UNREACHABLE-SURFACE INSTANCE. `GET …/access-events` and `…/access-log/health`
// shipped in S7.5.1 and `apps/web` rendered NEITHER — same class as the five idp-sync endpoints
// S14.14 closed. Neither the old page census nor the founder's list found it; only running the
// census against the DESIGN did.
//
// F07 adds agent identity from the successfully applied gateway artifact. It still refuses the
// human-trigger inference: current ownership is accountability, not proof that a human initiated
// a packet. Current display names are labelled current; event-time identity remains the UUID.

export type AccessEvent = APIAccessEvent;
export type Decision = AccessEvent["decision"];

export type AccessIdentityKind = "person" | "device" | "agent";

export type AccessIdentityLabels = {
  person?: string | null;
  device?: string | null;
  agent?: string | null;
};

export type AccessIdentityRef = {
  kind: AccessIdentityKind;
  id: string;
};

export type AccessIdentityQuery = {
  src_user_id?: string;
  src_device_id?: string;
  src_agent_id?: string;
};

export type CurrentAccessIdentity = {
  id: string;
  label: string;
};

export type CurrentAccessIdentities = {
  people: readonly CurrentAccessIdentity[];
  devices: readonly CurrentAccessIdentity[];
  agents: readonly CurrentAccessIdentity[];
};

export type AccessIdentityOption = AccessIdentityRef & {
  value: string;
  label: string;
};

export type AccessIdentityOptions = {
  people: AccessIdentityOption[];
  devices: AccessIdentityOption[];
  agents: AccessIdentityOption[];
};

function idPreview(id: string): string {
  return id.slice(0, 8);
}

/** A native select value that cannot confuse a user, device and agent sharing a UUID-shaped id. */
export function accessIdentityValue(kind: AccessIdentityKind, id: string): string {
  return `${kind}:${id}`;
}

export function parseAccessIdentityValue(value: string): AccessIdentityRef | null {
  const colon = value.indexOf(":");
  if (colon < 1 || colon === value.length - 1) return null;
  const kind = value.slice(0, colon);
  if (kind !== "person" && kind !== "device" && kind !== "agent") return null;
  return { kind, id: value.slice(colon + 1) };
}

/** The server parameters are mutually exclusive by construction. */
export function accessIdentityQuery(value: string): AccessIdentityQuery {
  const identity = parseAccessIdentityValue(value);
  if (!identity) return {};
  switch (identity.kind) {
    case "person":
      return { src_user_id: identity.id };
    case "device":
      return { src_device_id: identity.id };
    case "agent":
      return { src_agent_id: identity.id };
  }
}

export function accessIdentityOptionLabel(
  kind: AccessIdentityKind,
  id: string,
  currentLabel?: string | null,
): string {
  if (currentLabel) {
    switch (kind) {
      case "person":
        return `${currentLabel} (current member label) · ${idPreview(id)}`;
      case "device":
        return `${currentLabel} (current device name) · ${idPreview(id)}`;
      case "agent":
        return `${currentLabel} (current agent name) · ${idPreview(id)}`;
    }
  }
  switch (kind) {
    case "person":
      return `person ${id} (current member unavailable)`;
    case "device":
      return `device ${id} (current name unavailable)`;
    case "agent":
      return `AI agent ${id} (current name unavailable)`;
  }
}

/** Identity references carried by the event itself; inventory/address matches never add one. */
export function eventIdentityRefs(e: AccessEvent): AccessIdentityRef[] {
  const refs: AccessIdentityRef[] = [];
  if (e.src_user_id) refs.push({ kind: "person", id: e.src_user_id });
  const agentID = e.src_agent_id ??
    (e.src_kind === "agent" ? e.src_device_id ?? undefined : undefined);
  if (agentID) refs.push({ kind: "agent", id: agentID });
  else if (e.src_device_id) refs.push({ kind: "device", id: e.src_device_id });
  return refs;
}

/**
 * Current inventory supplies labels; immutable events supply historical UUIDs. A selected historical
 * value is retained even while changing the filter clears the rows for a server refetch.
 */
export function accessIdentityOptions(
  events: readonly AccessEvent[],
  current: CurrentAccessIdentities,
  selectedValue = "",
): AccessIdentityOptions {
  const maps = {
    person: new Map<string, string>(),
    device: new Map<string, string>(),
    agent: new Map<string, string>(),
  };
  for (const identity of current.people) maps.person.set(identity.id, identity.label);
  for (const identity of current.devices) maps.device.set(identity.id, identity.label);
  for (const identity of current.agents) maps.agent.set(identity.id, identity.label);
  for (const event of events) {
    for (const identity of eventIdentityRefs(event)) {
      if (!maps[identity.kind].has(identity.id)) maps[identity.kind].set(identity.id, "");
    }
  }
  const selected = parseAccessIdentityValue(selectedValue);
  if (selected && !maps[selected.kind].has(selected.id)) {
    maps[selected.kind].set(selected.id, "");
  }
  const optionsFor = (kind: AccessIdentityKind): AccessIdentityOption[] =>
    [...maps[kind]].map(([id, currentLabel]) => ({
      kind,
      id,
      value: accessIdentityValue(kind, id),
      label: accessIdentityOptionLabel(kind, id, currentLabel),
    })).sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  return {
    people: optionsFor("person"),
    devices: optionsFor("device"),
    agents: optionsFor("agent"),
  };
}

/**
 * ⛔ `gap` IS A FIRST-CLASS VERDICT AND IT IS THE MOST IMPORTANT ONE.
 *
 * `seq` is a per-org monotonic sequence for tamper-evidence. A `gap` marker means events are
 * MISSING — the feed is not complete — and `deny_count` carries how many. A security feed that
 * rendered a gap as just another row, or dropped it because the design's chip list does not mention
 * it, would present an incomplete log as a complete one. The design's five chips are
 * allow/deny/deny_aggregate/terminated; the SCHEMA has five decisions including `gap`.
 */
export function decisionLabel(d: Decision): string {
  switch (d) {
    case "allow":
      return "ALLOW";
    case "deny":
      return "DENY";
    case "deny_aggregate":
      return "DENY_AGG";
    case "terminated":
      return "TERMINATED";
    case "gap":
      return "GAP";
  }
}

export function decisionTone(d: Decision): "ok" | "warn" | "bad" | "gap" {
  switch (d) {
    case "allow":
      return "ok";
    case "deny":
      return "bad";
    case "deny_aggregate":
      return "warn";
    case "terminated":
      return "warn";
    case "gap":
      return "gap";
  }
}

/**
 * The RULE / CAUSE cell — what the server can actually say about why.
 *
 * ⚠ NAMES COME FROM A LOOKUP THE CALLER OWNS. `rule_id`, `dst_resource_id` and `dst_group_id` are
 * UUIDs; resolving them is the page's job, and an unresolved id renders as an id rather than as a
 * blank — an empty cause cell reads as "no reason", which is a different and untrue claim.
 */
export function causeFor(
  e: AccessEvent,
  ruleName: (id: string) => string | null,
): string {
  if (e.beam) return e.beam.reason.replace(/_/g, " ") || "Local Sharing access outcome recorded";
  if (e.decision === "gap") {
    const n = e.deny_count ?? 0;
    return n > 0
      ? `${n} events missing from the log, sequence gap`
      : "sequence gap, events are missing from the log";
  }
  if (e.decision === "deny_aggregate") {
    const n = e.deny_count ?? 0;
    return n > 0 ? `${n} denies aggregated` : "denies aggregated";
  }
  if (e.rule_id) {
    const name = ruleName(e.rule_id);
    return name ? `rule: ${name}` : `rule: ${e.rule_id.slice(0, 8)}`;
  }
  // No rule matched. This is the DEFAULT-DENY answer and it is the most common deny reason.
  // ⛔ NOT an em-dash. `placeholderglyph.test.ts` bans it as a VALUE — a dash reads as data that
  // happens to be short, and "n/a" reads as an answer. Caught by that guard on this file's first run.
  return e.decision === "deny" ? "no matching grant" : "n/a";
}

/** DESTINATION — address plus port, protocol only where it adds something. */
export function destinationFor(e: AccessEvent): string {
  if (e.beam) return `Share ${e.beam.share_id.slice(0, 8)}`;
  const port = e.dst_port ? `:${e.dst_port}` : "";
  return `${e.dst_ip}${port}`;
}

/**
 * Device/agent identity is artifact-stamped and the recorded person is resolved by verified id at
 * ingest. Inventory is display-only: its current labels never replace the event-time UUIDs.
 */
export function sourceFor(
  e: AccessEvent,
  labels: AccessIdentityLabels = {},
): string {
  if (e.beam) return e.src_user_id ? `browser reviewer ${labels.person || idPreview(e.src_user_id)}${labels.person ? " (current member label)" : ""}` : "Browser reviewer not recorded";
  const parts: string[] = [];
  const agentID = e.src_agent_id ??
    (e.src_kind === "agent" ? e.src_device_id ?? undefined : undefined);
  if (agentID) {
    parts.push(
      labels.agent
        ? `${labels.agent} (current agent name)`
        : `AI agent ${idPreview(agentID)} (current name unavailable)`,
    );
  } else if (e.src_device_id) {
    parts.push(
      labels.device
        ? `${labels.device} (current device name)`
        : `device ${idPreview(e.src_device_id)} (current name unavailable)`,
    );
  }
  if (e.src_user_id) {
    parts.push(
      labels.person
        ? `recorded person ${labels.person} (current member label)`
        : `recorded person ${idPreview(e.src_user_id)} (current member unavailable)`,
    );
  }
  return parts.length > 0 ? `${parts.join(" · ")} · ${e.src_ip}` : e.src_ip;
}

export const ATTRIBUTION_NOTE =
  "Source device and AI-agent IDs come from the successfully applied gateway policy; the recorded person comes from org-scoped ownership verified at ingest. Names are current labels only, and a recorded person is accountability, not proof that they initiated the traffic. Identity is never inferred from an IP address.";

export function eventTimeline(e: AccessEvent): string[] {
  if (e.beam) return [`Authenticated browser reviewer ${e.src_user_id ?? "not recorded"}`, `Share ${e.beam.share_id}`, `${beamActionLabel(e.beam.action)} · ${e.beam.reason || "reason not recorded"}`, `Control-plane audit recorded at ${e.created_at}`];
  const reason = e.decision_reason?.replace(/_/g, " ") ?? "reason unavailable";
  const agentID = e.src_agent_id ??
    (e.src_kind === "agent" ? e.src_device_id ?? undefined : undefined);
  const person = e.src_user_id
    ? `recorded person ${e.src_user_id}`
    : "recorded person not recorded";
  const source = agentID
    ? `Source AI agent ${agentID} · ${person} · configuration revision ${e.src_config_revision ?? "not recorded"}`
    : e.src_device_id
      ? `Source device ${e.src_device_id} · source kind ${e.src_kind ?? "not recorded"} · ${person}`
      : e.src_user_id
        ? `Recorded person ${e.src_user_id} · source device not recorded`
        : `Source ${e.src_ip} · source identity not recorded`;
  const applied = e.policy_hash && e.policy_version
    ? `Gateway ${e.node_id ?? "not recorded"} · applied policy v${e.policy_version} · ${e.policy_hash}`
    : `Gateway ${e.node_id ?? "not recorded"} · applied policy version not recorded`;
  const route = `${e.src_ip} → ${e.dst_ip} · ${e.protocol.toUpperCase()}${e.dst_port ? `/${e.dst_port}` : ""} · rule ${e.rule_id ?? "no matching grant"}`;
  const decision = `${e.decision.toUpperCase()} · ${reason} · ingest sequence ${e.seq} at ${e.created_at}`;
  return [source, applied, route, decision];
}

/**
 * ⛔ THE KEYSET CURSOR IS THE INGEST CLOCK, NOT THE OBSERVATION CLOCK — and the schema warns about
 * exactly this: `occurred_at` is the agent's clock and is explicitly "NOT the pagination clock".
 *
 * Paginating on `occurred_at` would skew: an agent with a slow clock inserts events that sort
 * before rows already shown, so a page boundary could skip them forever. The cursor is
 * `(created_at, id)`.
 */
export function nextCursor(
  page: AccessEvent[],
): { cursor_ts: string; cursor_id: string } | null {
  const last = page[page.length - 1];
  return last ? { cursor_ts: last.created_at, cursor_id: last.id } : null;
}

/** A short page means the end — the API documents it, so the client must not ask again. */
export function isLastPage(page: AccessEvent[], limit: number): boolean {
  return page.length < limit;
}

/**
 * ⛔ WHAT WAS CUT FROM THIS SCREEN, AND WHY — each measured against the spec, not judged.
 *
 * Kept as data so the panel can SAY what it does not show. A screen that silently omits four of
 * the design's controls looks unfinished; one that names them looks decided.
 */
export const FLOW_LOG_CUTS: readonly { what: string; why: string }[] = [
  {
    what: "JSONL export",
    why: "DEFERRED with the on-disk JSONL writer (S7.5.1b), the spec says so in a comment where the endpoint would be. The wireframe labels it deferred too.",
  },
  {
    what: "Per-verdict filter chips (allow / deny / deny_aggregate / terminated)",
    why: "the API has ONE verdict filter, `denies_only`; the source-identity filters are orthogonal. Filtering a keyset page client-side would hide events on OTHER pages while looking like a complete filter, a feed that under-reports is worse than one that does not filter.",
  },
  {
    what: "The verdict timeline and its totals (allow 528 · deny 68 · …)",
    why: "there is no aggregate endpoint. Those totals span far more than one page, so computing them from the rows in hand would state a number the server never counted.",
  },
] as const;

/** Verdict-state only; source identity is represented separately by AccessIdentityQuery. */
export type FlowFilter = { deniesOnly: boolean };

/**
 * Retention health, from `/access-log/health`.
 *
 * ⛔ `retention_failed` MEANS THE HOT WINDOW MAY BE GROWING — the schema says so. That is a
 * disk-exhaustion warning wearing a housekeeping name, so it renders loud rather than as a stat.
 */
export type AccessEventCollectorStatus =
  components["schemas"]["AccessEventCollectorStatus"];

export type AccessLogHealth = components["schemas"]["AccessLogHealth"];

export function retentionNote(h: AccessLogHealth): {
  text: string;
  loud: boolean;
  tone: "muted" | "warn" | "danger";
} {
  if (h.retention_failed) {
    return {
      text: "The last retention sweep failed, old events may not have been dropped, so the hot window can keep growing. Check the control-plane logs.",
      loud: true,
      tone: "danger",
    };
  }
  if (!h.retention_last_sweep) {
    return {
      text: "Retention pruning has not run yet.",
      loud: false,
      tone: "warn",
    };
  }
  return {
    text: `Last sweep dropped ${h.retention_dropped.toLocaleString()} event${h.retention_dropped === 1 ? "" : "s"}.`,
    loud: false,
    tone: "muted",
  };
}

export function collectorStateLabel(
  state: AccessEventCollectorStatus["state"],
): string {
  switch (state) {
    case "active":
      return "Active";
    case "disabled":
      return "Disabled";
    case "source_error":
      return "Source error";
    case "delivery_error":
      return "Delivery error";
    case "stale":
      return "Heartbeat stale";
    case "unknown":
      return "Not reported";
  }
}

export function collectorStateTone(
  state: AccessEventCollectorStatus["state"],
): "ok" | "muted" | "warn" | "danger" {
  switch (state) {
    case "active":
      return "ok";
    case "disabled":
      return "muted";
    case "unknown":
      return "warn";
    case "stale":
    case "source_error":
    case "delivery_error":
      return "danger";
  }
}

/**
 * Copy for a successfully loaded empty feed. Collector health is the authority for whether collection is
 * active; the absence of rows is never treated as evidence that it is.
 */
export function emptyAccessEventsNote(
  health: AccessLogHealth | null,
  healthFailed: boolean,
): string {
  if (healthFailed) {
    return "No access events are retained. Gateway collector status is unavailable, so this empty feed does not prove collection is active.";
  }
  if (!health) {
    return "No access events are retained. Checking gateway collector status…";
  }
  const collectors = health.gateway_collectors;
  if (!collectors || collectors.length === 0) {
    return "No access events are retained. No gateway has reported collector status yet.";
  }
  if (collectors.every((collector) => collector.state === "disabled")) {
    return "No access events are retained because collection is disabled on every gateway.";
  }
  if (
    collectors.some(
      (collector) =>
        collector.state === "source_error" ||
        collector.state === "delivery_error" ||
        collector.state === "stale",
    )
  ) {
    return "No access events are retained. One or more gateway collector heartbeats are stale or report an error.";
  }
  if (collectors.every((collector) => collector.state === "unknown")) {
    return "No access events are retained. Gateway collector state has not been reported yet.";
  }
  return "No access events were recorded in the retained window.";
}

// ── OBS-UX-1 ─────────────────────────────────────────────────────────────────────────────

/**
 * D1: with Zero Trust off a gateway accepts tunnel traffic without logging it, so an empty or short
 * list is not evidence that nothing connected. Shown above the list.
 */
export const ZERO_TRUST_OFF_NOTE =
  "Zero Trust is off. Connections are allowed without access rules and are not recorded. Only connections blocked by an explicit deny are listed. Turn on Zero Trust to record every connection.";
/** The empty list under that note: it must not read as "nothing connected". */
export const ZERO_TRUST_OFF_EMPTY = "No blocked connections are retained. Allowed connections are not recorded while Zero Trust is off.";

/** Today's names, read once per visit. A map that is absent could not be read; nothing is claimed from it. */
export type AccessEventNames = {
  resources?: ReadonlyMap<string, string> | null;
  /** The ids of the access rules that exist now. */
  rules?: ReadonlySet<string> | null;
  gateways?: ReadonlyMap<string, string> | null;
};

/** D2: the resource the event names, when it still exists. */
export function destinationResourceName(e: AccessEvent, names: AccessEventNames): string | null {
  return (e.dst_resource_id && names.resources?.get(e.dst_resource_id)) || null;
}

/** D2: the destination as a name and an address; the address alone when no resource is named. */
export function namedDestinationFor(e: AccessEvent, names: AccessEventNames): string {
  const name = e.beam ? null : destinationResourceName(e, names);
  return name ? `${name} · ${destinationFor(e)}` : destinationFor(e);
}

/**
 * D2: why, in words. An event decided by a rule names the rule's destination instead of the rule's
 * id; a rule that is not in today's list was removed since. Everything else reads as before.
 */
export function reasonFor(e: AccessEvent, names: AccessEventNames): string {
  if (e.beam || !e.rule_id || e.decision === "gap" || e.decision === "deny_aggregate") {
    const cause = causeFor(e, () => null);
    return cause === "n/a" ? e.decision_reason?.replace(/_/g, " ") || "Reason not recorded" : cause;
  }
  const verb = e.decision === "allow" ? "Allowed by" : "Matched";
  if (names.rules && !names.rules.has(e.rule_id)) return `${verb} an access rule that was removed since`;
  const resource = destinationResourceName(e, names);
  return resource ? `${verb} the access rule to ${resource}` : `${verb} an access rule`;
}

/** D2: a gateway as its name and id; the id alone when the name is not known. */
export function gatewayLabel(nodeId: string | null | undefined, names: AccessEventNames): string {
  if (!nodeId) return "not recorded";
  const name = names.gateways?.get(nodeId);
  return name ? `${name} (${nodeId})` : nodeId;
}

/** D5: how long events are kept, from the organization's saved values. */
export function retentionWindowNote(days: number, rowCap: number): string {
  return `Events are kept for ${days.toLocaleString("en-US")} day${days === 1 ? "" : "s"}, up to ${rowCap.toLocaleString("en-US")} events. Above that, the oldest are removed first.`;
}

// D4: a date range on the time the control plane received the event, which is the order of the list.

export type DayRange = { from: string; to: string };
export const NO_DAY_RANGE: DayRange = { from: "", to: "" };

function validDay(day: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const date = new Date(`${day}T00:00:00`);
  return Number.isFinite(date.getTime()) && date.getDate() === Number(day.slice(8, 10)) && date.getMonth() + 1 === Number(day.slice(5, 7));
}

export function dayRangeError(range: DayRange): string | null {
  if ((range.from && !validDay(range.from)) || (range.to && !validDay(range.to))) return "Choose valid calendar dates.";
  if (range.from && range.to && range.from > range.to) return "Choose an end date on or after the start date.";
  return null;
}

/** Where reading starts: just after the end of the "To" day, in the viewer's time zone. */
export function dayRangeStart(range: DayRange): { cursor_ts: string } | null {
  if (!range.to) return null;
  const end = new Date(`${range.to}T23:59:59.999`);
  return { cursor_ts: new Date(end.getTime() + 1).toISOString() };
}

/**
 * Cuts a newest-first page at the start of the "From" day. `ended` is true when a row older than the
 * range was reached, so there is nothing further to read.
 */
export function withinDayRange<Row extends { created_at: string }>(rows: Row[], range: DayRange): { rows: Row[]; ended: boolean } {
  if (!range.from) return { rows, ended: false };
  const start = new Date(`${range.from}T00:00:00`).getTime();
  const kept = rows.filter((row) => Date.parse(row.created_at) >= start);
  return { rows: kept, ended: kept.length < rows.length };
}

/** How close two denies of the same connection must be to show as one row (SMOKE-FIX-1 F4). */
export const REPEATED_DENY_WINDOW_MS = 2 * 60 * 1000;

export type EventGroup = { event: AccessEvent; count: number; oldest: string };

/**
 * SMOKE-FIX-1 F4: repeated denies of the same connection, as one row with a count.
 *
 * The gateway records every dropped packet, so one blocked attempt is a SYN and its retransmits: four
 * attempts became sixteen rows. The stored log stays per packet (it is the evidence, and CSV export keeps
 * every line); the list groups CONSECUTIVE plain denies on a page with the same source, destination, port
 * and protocol, each within two minutes of the next. Allows, terminations, gaps and the per-source flood
 * aggregates are never grouped. Rows arrive newest first; the group shows the newest event.
 */
export function groupRepeatedDenies(rows: AccessEvent[]): EventGroup[] {
  const groups: EventGroup[] = [];
  const key = (e: AccessEvent) => [e.src_ip, e.src_device_id ?? "", e.src_agent_id ?? "", e.dst_ip ?? "", e.dst_port ?? "", e.protocol, e.rule_id ?? ""].join("|");
  for (const event of rows) {
    const last = groups[groups.length - 1];
    if (
      last && event.decision === "deny" && !event.beam && last.event.decision === "deny" && !last.event.beam &&
      key(event) === key(last.event) &&
      Math.abs(Date.parse(last.oldest) - Date.parse(event.occurred_at)) <= REPEATED_DENY_WINDOW_MS
    ) {
      last.count += 1;
      last.oldest = event.occurred_at;
      continue;
    }
    groups.push({ event, count: 1, oldest: event.occurred_at });
  }
  return groups;
}
