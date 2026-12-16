// Audit log — the actor, resolved honestly.
//
// ⛔ "system" MEANT TWO DIFFERENT THINGS ON THE SAME SCREEN.
//
// `AuditLog.tsx` rendered `a.actor_id ? actorName(members, a.actor_id) : "system"`. MEASURED
// across 100 served rows on the enterprise stack:
//
//   40 rows carry `actor_id`      -> a member's name          ✅
//   26 rows carry `actor_system`  -> rendered "system"        the NAME was discarded
//   34 rows carry NEITHER         -> rendered "system"        identical to the above
//
// So the same word answered *a named subsystem did this* and *nobody recorded who did this*, and
// **an attribution gap was invisible** — the fallback word for "unknown" was the word already in
// use for "known, and here is its name".
//
// The registered finding was "the Audit Log discards every named actor_system". True, and the
// smaller half. The larger half is what discarding it CONCEALS.

import type { Member } from "./api";
import { beamActionLabel } from "./beam";
import { k8sApiLabel, ruleCountPhrase } from "./k8sapiaccess";
import { ssoTestOutcomeText } from "./ssoerrors";

export type AuditRow = {
  actor_id?: string | null;
  actor_system?: string | null;
  /** Set by the deployment audit log, whose actors are on no organization's roster (OBS-SEC-1 D2). */
  actor_email?: string | null;
  action: string;
  /** Event metadata. Carries the actor's identity when the roster cannot supply it (see below). */
  details?: Record<string, unknown> | null;
};

/**
 * Four arms, because the server can express four things and the screen could express two.
 *
 * `unattributed` is FIRST-CLASS and deliberately not folded into `system`: it is the state that
 * says *the server never recorded who did this*, which is a defect to be surfaced rather than a
 * category of actor. Four server actions currently land here — `hub_set.promotion`,
 * `hub_set.failback`, `hub_set.membership`, `node.enrolled` — all system-initiated, all using the
 * human insert path with a NULL actor instead of `InsertSystemAuditLog`. Registered separately;
 * this screen must not hide it while it is unfixed.
 */
export type ActorKind =
  | "human"
  | "system"
  | "unknown_human"
  | "unattributed"
  /**
   * ⛔ A FIFTH ARM, BECAUSE THE FOURTH WOULD HAVE LIED ABOUT A REAL PERSON.
   *
   * S12.11 gave deployment administrators the power to change a role in ANY organization. They are
   * typically a member of NONE of them — so their `actor_id` is not on the roster this screen
   * resolves against, and the existing arms would have rendered *"former member 019fc421"*: a
   * confident false claim about somebody who was never a member at all, attached to the one event
   * class an org's owners most need to read correctly.
   *
   * The row names them (`actor_email` + `actor_kind` in the metadata) precisely because the roster
   * cannot.
   */
  | "cp_admin";

export type ResolvedActor = {
  kind: ActorKind;
  label: string;
  /** True when the row cannot say who acted — rendered as a warning, not as metadata. */
  gap: boolean;
};

/**
 * ⛔ `rosterKnown` EXISTS BECAUSE "NOT ON THE ROSTER" AND "NO ROSTER" ARE DIFFERENT FACTS.
 *
 * With an empty roster every human actor resolved to *"former member 019fc421"* — a FALSE
 * STATEMENT ABOUT A PERSON, asserted confidently, about someone who may be a current member
 * sitting in the next room. The Overview feed hits this exactly: `/overview` serves `members` as a
 * COUNT, so the roster is a separate second-class read that can be slow or fail.
 *
 * A missing lookup table is OUR ignorance, not a fact about the actor. When the roster is not
 * known, a human reads as an unnamed human and nothing is claimed about their membership.
 */
export function resolveActor(
  row: AuditRow,
  members: Member[],
  rosterKnown = true,
): ResolvedActor {
  // ⛔ NAMED SYSTEM ACTOR FIRST. A row carrying `actor_system` is fully attributed — it is not a
  // fallback and must never render as the generic word.
  if (row.actor_system && row.actor_system.trim() !== "") {
    const key = row.actor_system.trim();
    return { kind: "system", label: SYSTEM_ACTOR_LABELS[key] ?? key, gap: false };
  }
  // ⛔ BEFORE THE ROSTER LOOKUP, because the roster is the thing that cannot answer here. A
  // deployment administrator acting inside a tenant they do not belong to is FULLY attributed — the
  // row carries who they are — and must not be resolved by absence from a list they were never on.
  const kind = row.details?.["actor_kind"];
  if (kind === "cp_admin") {
    const email = row.details?.["actor_email"];
    const who = typeof email === "string" && email !== "" ? email : "unnamed";
    return { kind: "cp_admin", label: `${who} (deployment admin)`, gap: false };
  }
  if (row.actor_id && row.actor_id.trim() !== "") {
    const m = members.find((mm) => mm.user_id === row.actor_id);
    // The deployment audit log names its own actors: no roster holds them, and absence from this
    // organization's roster says nothing about them.
    if (!m && row.actor_email && row.actor_email.trim() !== "") {
      return { kind: "human", label: row.actor_email.trim(), gap: false };
    }
    // A human who has left the roster is still ATTRIBUTED — we know who, we just cannot name
    // them. That is a different state from "nobody recorded it", so it keeps its own kind and
    // does NOT set `gap`.
    if (m) return { kind: "human", label: m.name || m.email, gap: false };
    return {
      kind: "unknown_human",
      // Says only what is true in each case. "former member" is a CLAIM — it is made only when we
      // actually looked at the roster and they were not on it.
      label: rosterKnown
        ? `former member ${row.actor_id.slice(0, 8)}`
        : `member ${row.actor_id.slice(0, 8)}`,
      gap: false,
    };
  }
  // SMOKE-FIX-1 F5: rows with no actor are written by Tunnex itself (gateway enrolment, routing
  // recomputes) by versions that did not name the part. Shown calmly as "System"; still its own kind, so
  // it is counted apart from named system actors.
  return { kind: "unattributed", label: "System", gap: true };
}

/**
 * ⛔ THE SCREEN MUST NOT LAUNDER A SERVER DEFECT INTO A CATEGORY.
 *
 * "not recorded" reads as a property of the event; it is a property of OUR WRITE PATH. The note
 * says so, so that an operator reading an unattributed security-relevant row knows the gap is
 * ours and does not go looking for a person who was never recorded.
 */
export const UNATTRIBUTED_NOTE =
  "Recorded by Tunnex itself without naming which part. Newer versions name it, for example Gateway or Site routing.";

/** SMOKE-FIX-1 F5: the system actors written since this story, in words. Unknown keys show as recorded. */
const SYSTEM_ACTOR_LABELS: Record<string, string> = {
  gateway: "Gateway",
  "site-routing": "Site routing",
};

/** The page-level note when some rows have no named actor. */
export function unattributedPageNote(count: number): string {
  return `${count} ${count === 1 ? "event" : "events"} on this page ${count === 1 ? "was" : "were"} recorded by Tunnex itself without naming which part. Newer events name it.`;
}

/** The known system actors, for the filter. Derived from rows, never hardcoded. */
export function systemActors(rows: AuditRow[]): string[] {
  const seen = new Set<string>();
  for (const r of rows) {
    if (r.actor_system && r.actor_system.trim() !== "")
      seen.add(r.actor_system.trim());
  }
  return [...seen].sort();
}

/** How many rows on this page cannot say who acted. Counted, never estimated. */
export function unattributedCount(rows: AuditRow[]): number {
  return rows.filter((r) => resolveActor(r, []).gap).length;
}

// ── what changed ─────────────────────────────────────────────────────────────────────────

type AuditChange = Pick<AuditRow, "action" | "details">;

function detailText(row: AuditChange, key: string): string | null {
  const value = row.details?.[key];
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

function detailCount(row: AuditChange, key: string): number | null {
  const value = row.details?.[key];
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : null;
}

/** The action's last segment as words: "policy.rule_created" reads "Rule created". */
// OBS-SEC-1: sign-in activity and the gateway control address, in words. The last segment alone
// ("Updated", "Signed in") would not say what was updated or how the sign-in ended.
const ACCOUNT_ACTION_LABELS: Record<string, string> = {
  "auth.signed_in": "Signed in",
  "auth.sign_in_failed": "Sign-in failed",
  "auth.signed_out": "Signed out",
  "auth.password_changed": "Password changed",
  "auth.password_reset": "Password reset with an emailed link",
  "gateway_endpoint.updated": "Gateway control address changed",
  // SSO-UX-1 D19: "Config updated" did not say whose configuration.
  "sso.config_updated": "Sign-in settings changed",
  "sso.config_tested": "Sign-in settings tested",
  "sso.config_removed": "Sign-in settings removed",
  "sso.connection_removed": "Sign-in connection removed",
  "idp_sync.config_removed": "Directory sync removed",
  "idp_sync.config_updated": "Directory sync credential saved",
  "idp_sync.group_mapped": "Directory group mapped",
  "idp_sync.group_unmapped": "Directory group un-mapped",
  "idp_sync.activation_changed": "Directory sync paused or resumed",
  "group.member_synced_added": "Member added by directory sync",
  "group.member_synced_removed": "Member removed by directory sync",
  // BKP-UX-1 D9, D11, D14: "Backup requested" alone was right; the other two were not what happened.
  "control_plane.backup_requested": "Backup requested",
  "control_plane.backup_schedule_updated": "Backup schedule changed",
  "backup.restored": "Database restored from a backup",
  // BKP-UX-2 D4: the cloud copy destination. The rows hold no secret, endpoint or bucket.
  "control_plane.backup_destination_updated": "Cloud copy destination changed",
  "control_plane.backup_destination_tested": "Cloud copy destination tested",
  // BKP-UX-3 D5: how often the server proves that its newest backup restores.
  "control_plane.backup_restore_test_updated": "Restore test setting changed",
  // BKP-UX-3 D9: the one organization that receives backup alerts.
  "control_plane.backup_alert_org_updated": "Backup alert organization changed",
  // OBS-UX-1 D7: "Admin reset" did not say what was reset.
  "mfa.admin_reset": "Two-factor authentication reset by an administrator",
};

const SIGN_IN_METHODS: Record<string, string> = {
  password: "password",
  password_totp: "password and two-factor code",
  password_recovery_code: "password and recovery code",
  sso: "single sign-on",
};
const SIGN_IN_FAILURES: Record<string, string> = {
  wrong_password: "wrong password",
  password_not_set: "this account has no password",
  account_deactivated: "the account is deactivated",
  wrong_code: "wrong two-factor code",
  too_many_wrong_codes: "too many wrong two-factor codes",
  rate_limited: "too many failed sign-ins",
};

// OBS-UX-1 D7: the product's own spelling for the short forms action keys and target kinds use.
const BACKUP_SCHEDULE_NAMES: Record<string, string> = { off: "Off", daily: "Daily", weekly: "Weekly", monthly: "Monthly" };

/** "Daily, keep 7" from a schedule change's recorded values. null when either is missing. */
function backupScheduleWords(row: AuditChange, scheduleKey: string, keepKey: string): string | null {
  const schedule = BACKUP_SCHEDULE_NAMES[detailText(row, scheduleKey) ?? ""], keep = detailCount(row, keepKey);
  return schedule && keep !== null ? `${schedule}, keep ${keep}` : null;
}

// BKP-UX-2 D4: what a cloud copy destination row says, in words.
const BACKUP_PROVIDER_NAMES: Record<string, string> = { s3: "Amazon S3", gcs: "Google Cloud Storage", azure: "Azure Blob Storage" };
function backupDestinationWords(row: AuditChange): string | null {
  const provider = detailText(row, "provider") ?? "";
  if (row.action === "control_plane.backup_destination_updated") {
    if (provider === "none") return "turned off";
    return BACKUP_PROVIDER_NAMES[provider] ?? null;
  }
  if (row.action === "control_plane.backup_destination_tested") {
    const result = detailText(row, "result");
    const name = BACKUP_PROVIDER_NAMES[provider];
    if (result === "passed") return name ? `${name}, passed` : "passed";
    if (result === "failed") return name ? `${name}, failed` : "failed";
  }
  return null;
}

const SPELLING: Record<string, string> = {
  mcp: "MCP", ai: "AI", api: "API", cli: "CLI", sso: "SSO", mfa: "MFA", fqdn: "FQDN", ipsec: "IPsec",
  k8s: "Kubernetes", idp: "IdP", dns: "DNS", ip: "IP", tls: "TLS", url: "URL", id: "ID",
  org: "organization", invite: "invitation", node: "gateway", cp: "control plane",
};

/** A key segment as words: "mcp_tool_approval" reads "MCP tool approval". */
function keyWords(segment: string): string {
  return segment.split(/[_-]+/).filter(Boolean).map((word) => SPELLING[word] ?? word).join(" ");
}

function sentenceCase(words: string): string {
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/**
 * An action key as a title. The last segment alone when it already says what was acted on ("Rule
 * created"); with the segment before it when it is one verb, so "agent.mcp_tool_approval.denied" reads
 * "MCP tool approval denied" and not "Denied" (OBS-UX-1 D7).
 */
function actionWords(action: string): string {
  const segments = action.split(".").filter(Boolean);
  const leaf = segments.at(-1) ?? action;
  const subject = segments.length > 1 && !/[_-]/.test(leaf) ? `${keyWords(segments.at(-2)!)} ` : "";
  return sentenceCase(`${subject}${keyWords(leaf)}`);
}

// ── what was acted on (OBS-UX-1 D6) ──────────────────────────────────────────────────────

const TARGET_KINDS: Record<string, string> = {
  beam_share: "Local share", vault_entry: "Vault credential", vault_service: "Vault service",
  agent: "Agent", device: "Device", node: "Gateway", resource: "Resource", policy_rule: "Access rule",
  group: "User group", user_group: "User group", agent_group: "Agent group", agent_mcp_profile: "MCP profile",
  user: "Person", membership: "Membership", invitation: "Invitation", organization: "Organization", org: "Organization",
  ai_policy: "AI policy", ai_workload: "Workload", ai_workload_enrollment_key: "Workload enrollment key",
  ai_workload_static_key: "Workload API key", ai_workload_instance: "Workload instance",
  k8s_cluster: "Kubernetes cluster", k8s_service: "Kubernetes service", fqdn_resource: "FQDN resource",
  cli_credential: "CLI credential", site: "Site", site_subnet: "Network range",
};

// SSO-UX-1 D19: keys whose words, read off the key, are not what a person would call the field.
const DETAIL_LABELS: Record<string, string> = {
  linked_people: "People linked",
  issuer_url: "Issuer",
};

// Keys that mean something particular on one action and are another event's own word elsewhere.
const ACTION_DETAIL_LABELS: Record<string, Record<string, string>> = {
  "idp_sync.group_mapped": {
    idp_group_id: "Directory group ID",
    group_name: "Tunnex group",
    created: "New group",
  },
};

const DIRECTORY_NAMES: Record<string, string> = {
  microsoft: "Microsoft Entra",
  google: "Google Workspace",
  okta: "Okta",
};

/** A recorded detail's key as words: "tool_name" reads "Tool name". */
export function auditDetailLabel(key: string, action?: string): string {
  return (
    (action ? ACTION_DETAIL_LABELS[action]?.[key] : undefined) ??
    DETAIL_LABELS[key] ??
    sentenceCase(keyWords(key))
  );
}

/**
 * A recorded value in words, for the few details where the raw value is not what a person reads.
 * null means "show the value as recorded".
 */
export function auditDetailText(key: string, value: unknown, action?: string): string | null {
  if (key === "secret_replaced" && typeof value === "boolean") return value ? "Yes" : "No";
  // The outcome of a test of Google or Microsoft sign-in is recorded as a code.
  if (action === "sso.config_tested" && key === "outcome" && typeof value === "string")
    return ssoTestOutcomeText(value);
  if (action === "control_plane.backup_schedule_updated" && (key === "schedule" || key === "previous_schedule") && typeof value === "string")
    return BACKUP_SCHEDULE_NAMES[value] ?? null;
  if (action === "control_plane.backup_restore_test_updated" && (key === "restore_test" || key === "previous_restore_test") && typeof value === "string")
    return BACKUP_SCHEDULE_NAMES[value] ?? null;
  // Directory sync: the directory by its name, and its two yes-or-no facts in words.
  if (action?.startsWith("idp_sync.")) {
    if (key === "provider" && typeof value === "string") return DIRECTORY_NAMES[value] ?? null;
    if (typeof value === "boolean") {
      if (action === "idp_sync.group_mapped" && key === "created") return value ? "Yes" : "No";
      if (action === "idp_sync.activation_changed" && key === "enabled") return value ? "Yes" : "No";
    }
  }
  return null;
}

type AuditTarget = { target_type?: string | null; target_id?: string | null; target_name?: string | null; details?: Record<string, unknown> | null };

/** The kind of thing an event acted on, in words. */
export function auditTargetKind(type: string): string {
  return TARGET_KINDS[type] ?? sentenceCase(keyWords(type));
}

/**
 * The target as "Kind · name". The name is today's name, sent by the server; a target that no longer
 * exists, or a kind the server does not name, keeps its shortened id.
 */
export function auditTargetLabel(entry: AuditTarget): string {
  if (!entry.target_type) return "No target recorded";
  const kind = auditTargetKind(entry.target_type);
  const name = entry.target_name?.trim();
  if (name) return `${kind} · ${name}`;
  // SMOKE-FIX-1 F5: a removed network range still reads as its range, which the event recorded.
  const cidr = entry.details?.["cidr"];
  if (entry.target_type === "site_subnet" && typeof cidr === "string" && cidr) return `${kind} · ${cidr}`;
  const id = entry.target_id ?? "";
  if (!id) return kind;
  return `${kind} · ${/^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(id) ? `${id.slice(0, 4)}…${id.slice(-8)}` : id}`;
}

// The rule actions that carry their destination in the metadata when it is a cluster's Kubernetes API.
const RULE_ACTIONS = new Set([
  "policy.rule_created",
  "policy.rule_deleted",
  "policy.rule_enabled",
  "policy.rule_disabled",
  "policy.grant_expired",
]);

/**
 * The destination a rule event names, when the row says it is a cluster's Kubernetes API (K8N-3).
 * Read from the row's own metadata, never looked up: the cluster may be gone by the time this is read.
 */
export function auditK8sApiDestination(row: AuditChange): string | null {
  if (!RULE_ACTIONS.has(row.action)) return null;
  const cluster = detailText(row, "dst_k8s_api_cluster");
  if (cluster) return k8sApiLabel(cluster);
  return row.details?.["dst_kind"] === "k8s_api" ? k8sApiLabel("a cluster whose name was not recorded") : null;
}

// ── Vault (VAULT-UX-1 V3) ─────────────────────────────────────────────────────────────────

const VAULT_ACTION_LABELS: Record<string, string> = {
  "vault.created": "Credential added",
  "vault.quick_created": "Password generated and saved",
  "vault.configured": "Credential details added",
  "vault.updated": "New secret version saved",
  "vault.details_changed": "Credential details changed",
  "vault.revealed": "Secret revealed",
  "vault.copied": "Secret copied",
  "vault.deleted": "Credential deleted",
  "vault.service_created": "Vault service added",
  "vault.personal_entries_purged": "Personal credentials removed with the membership",
};

/** Every Vault action, for the audit filter's suggestions. */
export const VAULT_AUDIT_ACTIONS = Object.keys(VAULT_ACTION_LABELS);

// VAULT-UX-2 W1: "family.*" in the Action filter is a whole action family, sent as action_prefix, so a
// family filter can never miss an action because it lives on another target type.
const ACTION_FAMILY = /^((?:[a-z][a-z0-9_]*\.)+)\*$/;
const FAMILY_LABELS: Record<string, string> = { "vault.": "All Vault activity", "beam.": "All Local Sharing activity" };
/** The Vault family filter, as the Action field shows it. */
export const VAULT_ACTION_FAMILY = "vault.*";
/** LS-UX-4 P26: every Local Sharing action, including policy, project and server changes on other target types. */
export const BEAM_ACTION_FAMILY = "beam.*";

/** The audit query for what the Action field holds: an exact action, or a family as action_prefix. */
export function auditActionQuery(action: string): { action?: string; action_prefix?: string } {
  const value = action.trim();
  if (!value) return {};
  const family = ACTION_FAMILY.exec(value);
  return family && family[1].length <= 64 ? { action_prefix: family[1] } : { action: value };
}

const VAULT_DETAIL_KEYS = new Set(["title", "service", "visibility", "kind", "version", "recipient", "recipient_kind", "recipient_from", "fields", "entries", "reason"]);

/** Vault evidence through an allowlist, like Local Sharing's: labels and counts only, never anything else. */
export function vaultAuditDetails(details: Record<string, unknown>): [string, string | number | boolean][] {
  const out: [string, string | number | boolean][] = [];
  for (const [key, value] of Object.entries(details)) {
    if (!VAULT_DETAIL_KEYS.has(key)) continue;
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") out.push([key, value]);
    else if (Array.isArray(value) && value.every(item => typeof item === "string")) out.push([key, value.join(", ")]);
  }
  return out;
}

/**
 * An action as words where there is no event to read, such as the action filter's suggestions. It names
 * no cluster, because none is involved yet.
 */
export function auditActionLabel(action: string): string {
  const family = ACTION_FAMILY.exec(action);
  if (family) return FAMILY_LABELS[family[1]] ?? `All ${family[1].slice(0, -1)} activity`;
  if (VAULT_ACTION_LABELS[action]) return VAULT_ACTION_LABELS[action];
  if (action.startsWith("beam.")) return beamActionLabel(action);
  if (action === "k8s.api_access_enabled") return "Kubernetes API access turned on";
  if (action === "k8s.api_access_disabled") return "Kubernetes API access turned off";
  if (ACCOUNT_ACTION_LABELS[action]) return ACCOUNT_ACTION_LABELS[action];
  return actionWords(action);
}

/**
 * What changed, in words. Every action reads as its own last segment, as before; the two API access
 * actions name the cluster, and a rule event whose destination is a cluster's Kubernetes API says so.
 */
export function auditChangeLabel(row: AuditChange): string {
  if (row.action === "k8s.api_access_enabled" || row.action === "k8s.api_access_disabled") {
    const cluster = detailText(row, "cluster") ?? "a cluster whose name was not recorded";
    return `${auditActionLabel(row.action)} for ${cluster}`;
  }
  if (row.action.startsWith("vault.") && VAULT_ACTION_LABELS[row.action]) {
    // Assigned credentials carry their title; personal ones are recorded without one (VAULT-UX-1 V3).
    const title = detailText(row, "title");
    if (title) return `${VAULT_ACTION_LABELS[row.action]} · ${title}`;
    if (detailText(row, "visibility") === "personal") return `${VAULT_ACTION_LABELS[row.action]} · personal credential`;
    return VAULT_ACTION_LABELS[row.action];
  }
  if (ACCOUNT_ACTION_LABELS[row.action]) {
    const label = ACCOUNT_ACTION_LABELS[row.action];
    const reason = detailText(row, "reason"), method = detailText(row, "method");
    if (row.action === "auth.sign_in_failed" && reason && SIGN_IN_FAILURES[reason]) return `${label} · ${SIGN_IN_FAILURES[reason]}`;
    if (row.action === "auth.signed_in" && method && SIGN_IN_METHODS[method]) return `${label} · ${SIGN_IN_METHODS[method]}`;
    if (row.action === "control_plane.backup_schedule_updated") {
      const before = backupScheduleWords(row, "previous_schedule", "previous_keep"), after = backupScheduleWords(row, "schedule", "keep");
      if (before && after) return `${label} · ${before} → ${after}`;
    }
    if (row.action === "control_plane.backup_restore_test_updated") {
      const before = BACKUP_SCHEDULE_NAMES[detailText(row, "previous_restore_test") ?? ""], after = BACKUP_SCHEDULE_NAMES[detailText(row, "restore_test") ?? ""];
      if (before && after) return `${label} · ${before} → ${after}`;
    }
    if (row.action === "control_plane.backup_alert_org_updated") {
      const before = detailText(row, "previous_organization_name"), after = detailText(row, "organization_name");
      if (after) return before ? `${label} · ${before} → ${after}` : `${label} · ${after}`;
    }
    const dump = detailText(row, "dump");
    if (row.action === "backup.restored" && dump) return `${label} · ${dump}`;
    const cloudWords = backupDestinationWords(row);
    if (cloudWords) return `${label} · ${cloudWords}`;
    return label;
  }
  const destination = auditK8sApiDestination(row);
  return destination ? `${actionWords(row.action)} · ${destination}` : actionWords(row.action);
}

/** One sentence of consequence for the detail view, from the recorded counts. null when there is none. */
export function auditChangeConsequence(row: AuditChange): string | null {
  if (row.action === "k8s.api_access_enabled") {
    const n = detailCount(row, "rules_taking_effect");
    if (n === null) return null;
    return n === 0 ? "No access rule named this cluster's API, so nobody could reach it yet."
      : `${ruleCountPhrase(n)} that already named this cluster's API took effect again.`;
  }
  if (row.action === "k8s.api_access_disabled") {
    const n = detailCount(row, "rules_kept");
    if (n === null) return null;
    return n === 0 ? "No access rule named this cluster's API."
      : `${ruleCountPhrase(n)} that named this cluster's API ${n === 1 ? "was" : "were"} kept and allow${n === 1 ? "s" : ""} nothing until API access is turned on again.`;
  }
  return null;
}
