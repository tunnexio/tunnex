// Directory sync (IdP) — the view-model.
//
// FIVE ENDPOINTS, ZERO CALL SITES before this story (censused against `apps/web/src`, excluding
// `edition.ts` which is a path MANIFEST and would have matched by construction):
//
//   PUT    …/idp-sync/{provider}                     putIdpSyncConfig    unreachable
//   GET    …/idp-sync/{provider}/health              getIdpSyncHealth    unreachable
//   POST   …/idp-sync/{provider}/trigger             triggerIdpSync      unreachable
//   POST   …/idp-sync/{provider}/groups              mapIdpGroup         unreachable
//   DELETE …/idp-sync/{provider}/groups/{groupId}    unmapIdpGroup       unreachable
//
// Three of them are in EPIC 14's unreachable-eleven. This file is the consuming layer.

import type { Role } from "./api";
import { can } from "./rbac";

/**
 * ⛔ THIS PANEL DOES NOT RUN ON `org:update`, AND THAT IS A MEASURED FACT ABOUT THE SERVER.
 *
 * Every handler gates on POLICY permissions, not org ones — `PermPolicyManage` for the four
 * mutations (`idp_sync_handlers.go:31/78/96/125`) and `PermPolicyView` for health (`:60`).
 * The wireframe places directory sync under Settings, and it is built there because it is a
 * CREDENTIAL surface that shares SSO's providers and sealed-secret shape — but the gate is the
 * server's, not the screen's.
 *
 * CONSEQUENCE, STATED RATHER THAN DISCOVERED LATER: an operator with `org:update` and without
 * `policy:manage` reaches Settings and cannot use this panel. The panel is HIDDEN for them, not
 * rendered-and-refusing — a control that only ever produces a 403 is a worse answer than no
 * control (S14.11/S14.12: permission BEFORE edition, and never imply an action you cannot take).
 */
export type IdpGate =
  { kind: "hidden" } | { kind: "upsell" } | { kind: "ready" };

export function idpGate(i: {
  role: Role | null;
  isEnterprise: boolean;
}): IdpGate {
  // Permission first, mirroring the handlers: authorize runs before the edition check.
  if (!i.role || !can(i.role, "policy:manage")) return { kind: "hidden" };
  if (!i.isEnterprise) return { kind: "upsell" };
  return { kind: "ready" };
}

export type SyncTier = "ok" | "degraded" | "escalated";

export type IdpHealth = {
 enabled?: boolean;
 client_id?: string;
 okta_org_url?: string;
 sso_connection_id?: string;
  provisioning_allowed?: boolean;
  provider: string;
  sync_health: string;
  last_sync_ok: boolean;
  last_sync_error?: string | null;
  last_sync_at?: string | null;
  /** True only when the last recorded failure was the credential check (SSO-UX-1 D9). */
  credential_check_failed?: boolean;
};

/**
 * ⛔ "NOT CONFIGURED" IS A STATE. A FAILED READ IS NOT. — the third instance of this shape, and
 * the first where it was built right the first time rather than repaired.
 *
 * Unlike domain claims, this surface CAN be read: `GET …/health` answers `404` with a stable
 * `idp_sync_not_configured` (`enterprise/idpsync/service.go:141`) when no credential exists. So
 * existence is knowable and gets its own arm, and only a NON-404 failure lands in `unknown`.
 *
 * The health read carries what may be shown of the credential (`client_id`, `enabled`, the Okta
 * organization and connection). The secret, the tenant and the service-account JSON are never read
 * back, so the credential form starts with those fields empty.
 */
export type IdpConfigState =
  | { kind: "unknown" }
  | { kind: "unsupported" }
  | { kind: "unconfigured" }
  | { kind: "configured"; health: IdpHealth };

/**
 * Four arms. A provider the server does not serve answers `provider_not_supported`; that is knowable
 * and final, so it is its own arm and not `unknown`, which would offer a Retry that can never succeed
 * over a Configure form for a credential the server refuses to store.
 */
export function idpConfigState(i: {
  errorCode?: string | null;
  failed: boolean;
  health: IdpHealth | null;
}): IdpConfigState {
  if (i.errorCode === "provider_not_supported") return { kind: "unsupported" };
  if (i.errorCode === "idp_sync_not_configured")
    return { kind: "unconfigured" };
  if (i.failed || !i.health) return { kind: "unknown" };
  return { kind: "configured", health: i.health };
}

/** SSO-UX-1 D14: Entra, Google and Okta are all served now; only an unknown provider reads this. */
export const UNSUPPORTED_NOTE = "This directory is not supported.";

export function syncTier(h: IdpHealth): SyncTier {
  return h.sync_health === "ok" ||
    h.sync_health === "degraded" ||
    h.sync_health === "escalated"
    ? h.sync_health
    : // A tier the client does not know is NOT quietly rendered as healthy. `escalated` is the
      // safe direction: it is the one that asks a human to look.
      "escalated";
}

/**
 * The two-tier state in words, with the ceiling named.
 *
 * MEASURED from `ClassifySyncHealth` (`enterprise/idpsync/health.go`), not invented:
 * `EscalationCeiling` is **3× the 10-minute poll interval = 30 minutes**, anchored on the last
 * SUCCESSFUL sync — or on the config's creation time if it has never synced, so a credential
 * that is wrong from birth still escalates. The tier is DERIVED at read time, never a stored
 * dead-green field.
 */
export function tierCopy(t: SyncTier): {
  label: string;
  text: string;
  loud: boolean;
} {
  switch (t) {
    case "ok":
      return {
        label: "Synced",
        text: "The last directory poll succeeded.",
        loud: false,
      };
    case "degraded":
      return {
        label: "Sync failing",
        text: "A poll is failing, but the last successful sync is recent (under 30 minutes). Group membership is still being enforced from the last good sync.",
        loud: false,
      };
    case "escalated":
      return {
        label: "Sync failing for over 30 minutes",
        text: "Polls have been failing for more than 30 minutes, three whole cycles. Group membership is frozen at the last successful sync and is drifting from the directory.",
        loud: true,
      };
  }
}

/**
 * SSO-UX-1 D1: a configuration with no successful sync, no sync time and no recorded error has not been
 * synced. The server's tiers are anchored on the configuration's creation time, so directly after a
 * credential is saved it answers `degraded`, and `escalated` half an hour later, although nothing
 * failed. The console derives the state from fields it already receives; the tiers and their alerting
 * are not changed.
 */
export type SyncStatus =
  | "not_synced"
  | "never_synced_failing"
  | "ready"
  | SyncTier;

export const NOT_SYNCED_TEXT =
  "No sync has run yet. Map a group, then choose Sync now.";

/**
 * SSO-UX-1 D9: a sync runs the credential check first, also when no group is mapped. A check that
 * passed with nothing mapped has proved the credential and synced nothing, so it does not read "Synced".
 */
export const READY_TEXT = "Credential accepted. Map a group to start syncing.";

/**
 * A sync has failed and none has ever succeeded. The tier texts speak of "the last successful sync",
 * which does not exist here, so this state has its own sentence; the reason is shown above it.
 */
export const NEVER_SYNCED_FAILING_TEXT =
  "The directory has not been synced yet. Correct the credential and save it again.";

/** An Okta directory an administrator paused is not polled, and "Sync now" does nothing there. */
export const PAUSED_TEXT = "Directory sync is paused. Resume it to sync.";

/** Shown while the console runs the sync after a group is mapped. */
export const SYNCING_GROUP = "Syncing the group…";

/** The group was mapped, and the request that syncs it did not get through. */
export const GROUP_MAPPED_NOT_SYNCED =
  "The group was mapped. Choose Sync now to sync it.";

/**
 * SSO-UX-1 D9: what the server records as `last_sync_error` when the credential check fails. They are
 * fixed sentences. The server also says so with `credential_check_failed`; these are read only when
 * that field is absent.
 */
export const CREDENTIAL_CHECK_SENTENCES: ReadonlySet<string> = new Set([
  "Microsoft Entra refused the client ID or secret.",
  "The application has no permission to read groups. Grant GroupMember.Read.All and User.Read.All (Application) and admin consent.",
  "The service-account JSON could not be read.",
  "Google refused the delegation. Authorise the service account's client ID for the two read-only scopes, and check the delegated administrator's address.",
  "The Admin SDK API is not enabled in the service account's Google Cloud project.",
  "The delegated user may not read groups. Use a Workspace administrator.",
  "Okta refused the client ID or key. Check the client ID, and that this key is registered on the application under Public key / Private key.",
  "The Okta application has not been granted okta.users.read and okta.groups.read. Grant both under Okta API Scopes.",
  "The Okta application has no administrator role that can read users and groups. Assign it a read-only administrator role.",
  "The Okta application requires DPoP, which directory sync does not use. Turn off Require Demonstrating Proof of Possession on the application.",
  "The directory could not be reached. It is tried again at the next sync.",
]);

/**
 * Whether the last failure was the credential check, as opposed to any other failed sync (a mapped
 * group that no longer exists, a members read that failed). Only the first is a reason to keep an
 * administrator on the credential form.
 */
export function credentialCheckFailed(h: IdpHealth): boolean {
  if (h.last_sync_ok) return false;
  if (typeof h.credential_check_failed === "boolean")
    return h.credential_check_failed;
  return Boolean(h.last_sync_error) && CREDENTIAL_CHECK_SENTENCES.has(h.last_sync_error!);
}

/** Shown while the console runs the sync after a credential is saved (D9). */
export const CHECKING_CREDENTIAL = "Checking the credential…";

/** The credential was stored, and the request that checks it did not get through. */
export const CHECK_NOT_RUN =
  "The credential was saved, but it could not be checked. Choose Sync now to check it.";

/**
 * `mappedGroups` is the number of groups mapped for this provider, or undefined when the groups have
 * not been read. Unknown is not zero: "ready" is only said when nothing is known to be mapped.
 */
export function syncStatus(h: IdpHealth, mappedGroups?: number): SyncStatus {
  // Ahead of the tier switch: `syncTier` keeps sending a tier it does not know to `escalated`.
  if (!h.last_sync_ok && !h.last_sync_at && !h.last_sync_error)
    return "not_synced";
  // A failure with no successful sync behind it, whatever tier the server's clock has reached.
  if (!h.last_sync_ok && !h.last_sync_at) return "never_synced_failing";
  const tier = syncTier(h);
  if (tier === "ok" && h.last_sync_ok && mappedGroups === 0) return "ready";
  return tier;
}

/** The words for a state (D2). The membership note and "last successful sync" belong to the tiers only. */
export function syncStatusCopy(s: SyncStatus): {
  label: string;
  text: string;
  loud: boolean;
} {
  if (s === "not_synced")
    return { label: "Not synced yet", text: NOT_SYNCED_TEXT, loud: false };
  if (s === "never_synced_failing")
    return { label: "Sync failing", text: NEVER_SYNCED_FAILING_TEXT, loud: false };
  if (s === "ready")
    return { label: "Ready, no group mapped", text: READY_TEXT, loud: false };
  return tierCopy(s);
}

/**
 * What the row shows. Not synced and ready are neutral, not a warning. An Okta directory an
 * administrator paused reads "Paused"; one that is failing keeps saying so, paused or not.
 */
export function syncRowView(
  h: IdpHealth,
  mappedGroups?: number,
): {
  label: string;
  tone: "muted" | "live" | "warn" | "danger";
} {
  const status = syncStatus(h, mappedGroups);
  if (
    h.enabled === false &&
    (status === "ok" || status === "not_synced" || status === "ready")
  )
    return { label: "Paused", tone: "muted" };
  return {
    label: syncStatusCopy(status).label,
    tone:
      status === "ok"
        ? "live"
        : status === "degraded" || status === "never_synced_failing"
          ? "warn"
          : status === "escalated"
            ? "danger"
            : "muted",
  };
}

/**
 * ⛔ WHAT A STALE SYNC ACTUALLY MEANS FOR ACCESS, which no health badge conveys on its own.
 *
 * The reconciler is fail-static (S7.5.2): a failing poll does NOT empty the groups, it leaves
 * the last good membership in place. That is the safe choice for availability and the unsafe one
 * for deprovisioning — someone removed from a directory group KEEPS their access for as long as
 * the sync is broken. An operator reading only "degraded" would not know that.
 */
export const FAIL_STATIC_NOTE =
  "Membership is kept from the last successful sync, not emptied, so while sync is broken, a user removed in the directory keeps their access here until it recovers.";

/** A Tunnex group the directory owns. Derived from the groups list; there is no mappings read. */
export type MappedGroup = {
  id: string;
  name: string;
  origin?: string;
  idp_provider?: string;
  idp_group_id?: string;
};

/**
 * The mapped-group list, derived rather than fetched.
 *
 * There is NO endpoint that lists mappings — but `GET …/groups` returns `origin`,
 * `idp_provider` and `idp_group_id` (`openapi.yaml:2442-2444`), and `user_groups` carries a
 * CHECK constraint (`user_groups_origin_shape`) guaranteeing an `idp_sync` row has BOTH idp
 * fields. So the list is knowable from a read the app already makes, and no endpoint is owed.
 */
export function mappedGroups<T extends MappedGroup>(
  groups: T[],
  provider: string,
): T[] {
  return groups.filter(
    (g) => g.origin === "idp_sync" && g.idp_provider === provider,
  );
}

/**
 * ⛔ THE UNMAP BLAST RADIUS — check 7b, and it is the S14.12 cascade one screen over.
 *
 * `UnmapGroup` (`enterprise/idpsync/service.go:276`) does three things and the 204 mentions none
 * of them: it unbinds the group, **deletes every member row**
 * (`DeleteGroupMembersByGroup`), and calls `PushOrgNodes` because "the group's grants disappear
 * org-wide". The group SURVIVES as an empty manual group, so any policy rule referencing it is
 * NOT cascade-deleted — it stays and compiles to nothing, which is the quietest possible failure:
 * the rule is still listed, still looks enforced, and matches no device.
 *
 * ⚠ NO NUMBER IS NAMED HERE. The server serves no preview and the 204 has no body; a
 * client-computed member count would be a second source of truth about what the server is about
 * to do (S14.12's law). The RISK is named; the COUNT is not.
 */
export const UNMAP_CONSEQUENCES = [
  "Every member is removed from this group.",
  "The group stays, as an empty manual group, it is not deleted.",
  "Any access rule using this group keeps existing but will match nobody.",
  "Nodes are re-pushed org-wide, so access changes immediately.",
] as const;

/** The confirm is armed only by typing the group's own name — a delete-shaped verb. */
export function unmapConfirmSatisfied(typed: string, name: string): boolean {
  return (
    typed.trim().toLowerCase() === name.trim().toLowerCase() &&
    name.trim() !== ""
  );
}

/**
 * Where an administrator finds a directory group's ID, for the field that takes one typed in.
 * SSO-UX-1 D10 adds a search over the directory's groups; the typed ID stays for a directory that
 * cannot be listed.
 */
export const IDP_GROUP_ID_HELP: Record<string, string> = {
  microsoft:
    "The Entra group's Object ID (a GUID), Entra admin centre › Groups › the group › Object ID.",
  google:
    "The Google Workspace group's email address or immutable ID, Admin console › Directory › Groups.",
  okta: "The Okta group's ID, Okta Admin Console › Directory › Groups › the group. It is the last part of the page address and starts with 00g.",
};

/** The server answers at most this many directory groups for one search (D10). */
export const GROUP_SEARCH_LIMIT = 100;

/** The server limits listings per organization and answers 429 beyond that. */
export const GROUP_SEARCH_RATE_LIMITED =
  "Too many searches. Wait a moment and try again.";

/** A search that failed for a reason other than the directory itself, which has its own sentences. */
export const GROUP_SEARCH_FAILED = "The directory's groups could not be listed.";

/** What the group search says under its results: nothing found, or only the first page shown. */
export function groupSearchNote(query: string, count: number): string {
  const q = query.trim();
  if (count === 0)
    return q ? `No group starts with "${q}".` : "The directory has no groups.";
  if (count >= GROUP_SEARCH_LIMIT)
    return "Showing the first 100. Type more of the name to narrow it.";
  return "";
}

/** SSO-UX-1 D10: with an ID typed in, the console no longer lets a group be named after the ID. */
export const GROUP_NAME_REQUIRED = "Enter a name for the Tunnex group.";

/** SSO-UX-1 D13: Entra and Google add a directory member only when that person is already a member. */
export const DIRECTORY_MEMBERSHIP_NOTE =
  "A directory member is added to the group when they are a member of this organization, matched by email. Someone who has not signed in yet is added at the sync after they join.";

export function idpGroupIdHelp(provider: string): string {
  return (
    IDP_GROUP_ID_HELP[provider] ??
    "The directory group's unique identifier, as your directory shows it."
  );
}

/** SSO-UX-1 D16: directory sync is removed only when no group is mapped. */
export const UNMAP_BEFORE_REMOVING =
  "Un-map every group before removing directory sync.";

/** What removing directory sync does, said before it is done. */
export function directoryRemoveConsequences(provider: string): string[] {
  const consequences = [
    "The stored credential and the configuration are deleted.",
    // What STOPS, which a list of what is deleted does not say.
    "People already added keep their membership. Someone who is later removed or disabled in the directory is no longer removed here.",
    "Groups that were un-mapped stay as ordinary groups.",
  ];
  // An Okta connection that directory sync is bound to admits only people of the mapped groups.
  // Without directory sync it is an ordinary connection again.
  if (provider === "okta")
    consequences.push(
      "The Okta connection stops being managed by directory sync: if it is enabled, a person with a verified email who is not yet a member can then sign in and become a member.",
    );
  return consequences;
}

/** Server error codes, each read off the service rather than guessed. */
export function idpErrorCopy(code: string | null | undefined): string {
  switch (code) {
    // SSO-UX-1 D7: Entra and Google had no sentence and read "Could not complete the request."
    case "invalid_microsoft_credentials":
      return "Check the Entra application's client ID, client secret and tenant ID.";
    case "invalid_google_credentials":
      return "Check the service-account JSON and the delegated administrator's email address.";
    case "conflict":
      return "That directory group is already mapped to a Tunnex group.";
    case "groups_mapped":
      return UNMAP_BEFORE_REMOVING;
    case "invalid_okta_credentials": return "Check the Okta API Services client ID and RSA private JWK, including its key ID.";
    case "invalid_okta_connection": return "Select a tested and enabled Okta SSO connection from the same directory.";
    case "directory_namespace_locked": return "This directory is already bound to its SSO connection. Reload the configuration; its directory and connection cannot be replaced.";
    case "directory_identity_conflict": return "An existing account needs authenticated company-sign-in linking before it can be synced.";
    case "idp_sync_not_configured": // service.go:141/160/228
      return "Configure this provider's credential before mapping groups.";
    case "group_not_empty": // service.go:253 — D1 refuse-unless-empty
      return "Only an empty group can be converted to directory sync. Remove its members first, or map to a new group instead.";
    case "group_already_synced": // service.go:249
      return "That group is already directory-managed.";
    case "group_not_found":
      return "That group no longer exists.";
    case "invalid_request":
      return "Check what was entered and try again.";
    case "provider_not_supported":
      return UNSUPPORTED_NOTE;
    case "edition_required":
      return "Directory sync is an enterprise capability.";
    default:
      return "Could not complete the request.";
  }
}

/**
 * ⛔ A DIRECTORY-OWNED GROUP CANNOT BE HAND-EDITED, AND THE ACCESS SCREEN WAS OFFERING IT ANYWAY.
 *
 * MEASURED: `AddGroupMember` refuses with **`409 idp_managed_group`** — *"this group is managed
 * by directory sync; members cannot be edited manually"* (`enterprise/policy/service.go:125`).
 * The web read `origin` NOWHERE, so `GroupRow` gated its Add/Remove controls on `canManage`
 * alone and rendered them on synced groups too. Every use was a guaranteed 409.
 *
 * That is the "never imply an action it did not perform" rule in its plainest form, and it is
 * S14.14's finding about a screen S14.12 shipped: the reconciler owned those rows all along, and
 * the only place that fact was written down was a server error string nobody could reach without
 * clicking.
 *
 * ⚠ The DELETE control stays. Deleting a synced group is genuinely allowed (it is un-mapping
 * plus removal); it is only MEMBERSHIP the reconciler owns. Hiding the wrong verb would trade
 * one wrong affordance for another.
 */
export function isDirectoryManaged(g: { origin?: string }): boolean {
  return g.origin === "idp_sync";
}

export const DIRECTORY_MANAGED_NOTE =
  "Members are synced from the directory and cannot be edited here. Change the group in your directory, or un-map it in Settings › Directory sync.";

/** The row badge. Short, because it sits inline next to the group name. */
export const DIRECTORY_MANAGED_BADGE = "DIRECTORY";
