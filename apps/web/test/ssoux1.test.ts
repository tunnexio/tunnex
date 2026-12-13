// SSO-UX-1: the view-model. What the console says about a directory that has not been synced, the status
// words, the sentences for refused saves and refused sign-ins, and the redirect address it shows.
import { describe, expect, it } from "vitest";
import {
  CHECKING_CREDENTIAL,
  CREDENTIAL_CHECK_SENTENCES,
  GROUP_MAPPED_NOT_SYNCED,
  GROUP_SEARCH_RATE_LIMITED,
  NEVER_SYNCED_FAILING_TEXT,
  PAUSED_TEXT,
  SYNCING_GROUP,
  credentialCheckFailed,
  DIRECTORY_MEMBERSHIP_NOTE,
  GROUP_SEARCH_LIMIT,
  NOT_SYNCED_TEXT,
  READY_TEXT,
  groupSearchNote,
  UNSUPPORTED_NOTE,
  idpErrorCopy,
  idpGroupIdHelp,
  syncRowView,
  syncStatus,
  syncStatusCopy,
  syncTier,
  tierCopy,
  type IdpHealth,
} from "../src/lib/idpsyncview";
import {
  PROVIDER_NEEDS,
  SECRET_NOTE,
  SSO_SETUP_GUIDE_URL,
  connectionCallbackUrl,
  microsoftTenantMissing,
  publicBase,
  secretNote,
  ssoRedirectUri,
  ssoSaveErrorCopy,
} from "../src/lib/ssoview";
import {
  ACCOUNT_DEACTIVATED,
  SSO_LOGIN_ERRORS,
  SSO_START_FALLBACK,
  ssoLoginErrorText,
  ssoResultMessages,
  ssoStartErrorText,
} from "../src/lib/ssoerrors";

const base: IdpHealth = {
  provider: "microsoft",
  sync_health: "degraded",
  last_sync_ok: false,
};

describe("D1: a directory that has not been synced yet says so", () => {
  it("no success, no sync time and no error is not a failure", () => {
    // The server anchors its tiers on the creation time, so a credential saved a minute ago is
    // "degraded" and one saved an hour ago is "escalated". Nothing has failed in either.
    expect(syncStatus(base)).toBe("not_synced");
    expect(syncStatus({ ...base, sync_health: "escalated" })).toBe("not_synced");
    expect(syncStatus({ ...base, last_sync_at: null, last_sync_error: null })).toBe(
      "not_synced",
    );
    expect(syncStatus({ ...base, last_sync_error: "" })).toBe("not_synced");
  });

  it("a recorded error, a sync time or a success is never read as not synced", () => {
    expect(syncStatus({ ...base, last_sync_error: "401 from the directory" })).toBe(
      "never_synced_failing",
    );
    expect(
      syncStatus({
        ...base,
        sync_health: "escalated",
        last_sync_error: "401 from the directory",
        last_sync_at: "2026-12-12T09:00:00Z",
      }),
    ).toBe("escalated");
    expect(syncStatus({ ...base, last_sync_at: "2026-12-12T10:00:00Z" })).toBe(
      "degraded",
    );
    expect(
      syncStatus({ ...base, sync_health: "ok", last_sync_ok: true }),
    ).toBe("ok");
  });

  it("an unknown tier still asks a human to look once anything has been recorded", () => {
    const unknown = { ...base, sync_health: "something_new" };
    expect(syncTier(unknown)).toBe("escalated");
    expect(
      syncStatus({ ...unknown, last_sync_at: "2026-12-12T09:00:00Z" }),
    ).toBe("escalated");
    // Never synced and failing has its own words, and they are a failure's words too.
    expect(syncRowView({ ...unknown, last_sync_error: "boom" }).tone).toBe("warn");
  });

  it("the dialog text names the next step and none of the failure words", () => {
    expect(NOT_SYNCED_TEXT).toBe(
      "No sync has run yet. Map a group, then choose Sync now.",
    );
    const copy = syncStatusCopy("not_synced");
    expect(copy.label).toBe("Not synced yet");
    expect(copy.text).toBe(NOT_SYNCED_TEXT);
    expect(copy.loud).toBe(false);
    expect(copy.text).not.toMatch(/fail|never/i);
  });
});

describe("D2: status words are sentences an administrator reads", () => {
  it("the four states", () => {
    expect(syncStatusCopy("ok").label).toBe("Synced");
    expect(syncStatusCopy("degraded").label).toBe("Sync failing");
    expect(syncStatusCopy("escalated").label).toBe(
      "Sync failing for over 30 minutes",
    );
    expect(tierCopy("ok").label).toBe("Synced");
    for (const s of ["not_synced", "ok", "degraded", "escalated"] as const)
      expect(syncStatusCopy(s).label).not.toMatch(/[A-Z]{3,}/);
  });

  it("only the long failure is loud", () => {
    expect(syncStatusCopy("escalated").loud).toBe(true);
    for (const s of ["not_synced", "ok", "degraded", "ready", "never_synced_failing"] as const)
      expect(syncStatusCopy(s).loud).toBe(false);
  });

  it("the row is neutral for not synced, and coloured only for what it knows", () => {
    expect(syncRowView(base)).toEqual({ label: "Not synced yet", tone: "muted" });
    expect(
      syncRowView({ ...base, sync_health: "ok", last_sync_ok: true }),
    ).toEqual({ label: "Synced", tone: "live" });
    const synced = { ...base, last_sync_at: "2026-12-12T09:00:00Z" };
    expect(syncRowView({ ...synced, last_sync_error: "x" })).toEqual({
      label: "Sync failing",
      tone: "warn",
    });
    expect(
      syncRowView({ ...synced, sync_health: "escalated", last_sync_error: "x" }),
    ).toEqual({ label: "Sync failing for over 30 minutes", tone: "danger" });
  });

  it("a paused Okta directory reads Paused, but a failing one still says it is failing", () => {
    const okta = { ...base, provider: "okta", enabled: false };
    expect(
      syncRowView({ ...okta, sync_health: "ok", last_sync_ok: true }),
    ).toEqual({ label: "Paused", tone: "muted" });
    expect(syncRowView(okta)).toEqual({ label: "Paused", tone: "muted" });
    expect(
      syncRowView({
        ...okta,
        sync_health: "escalated",
        last_sync_error: "x",
        last_sync_at: "2026-12-12T09:00:00Z",
      }).label,
    ).toBe("Sync failing for over 30 minutes");
    // `enabled` missing is not paused.
    expect(
      syncRowView({ ...base, sync_health: "ok", last_sync_ok: true }).label,
    ).toBe("Synced");
  });
});

describe("D9: a credential that was accepted, with no group mapped", () => {
  const ok = { ...base, sync_health: "ok", last_sync_ok: true };

  it("is ready, not synced: nothing has been synced yet", () => {
    expect(syncStatus(ok, 0)).toBe("ready");
    expect(syncStatusCopy("ready")).toEqual({
      label: "Ready, no group mapped",
      text: "Credential accepted. Map a group to start syncing.",
      loud: false,
    });
    expect(READY_TEXT).toBe("Credential accepted. Map a group to start syncing.");
    expect(syncRowView(ok, 0)).toEqual({
      label: "Ready, no group mapped",
      tone: "muted",
    });
  });

  it("with a group mapped, or with the groups not read, it stays Synced", () => {
    expect(syncStatus(ok, 1)).toBe("ok");
    expect(syncRowView(ok, 3).label).toBe("Synced");
    // Unknown is not zero: a groups read that failed must not claim nothing is mapped.
    expect(syncStatus(ok)).toBe("ok");
    expect(syncRowView(ok).label).toBe("Synced");
  });

  it("a failure or a never-synced directory is not made ready by having no groups", () => {
    expect(syncStatus(base, 0)).toBe("not_synced");
    expect(syncStatus({ ...base, last_sync_error: "x" }, 0)).toBe(
      "never_synced_failing",
    );
  });

  it("a paused Okta directory still reads Paused", () => {
    expect(syncRowView({ ...ok, provider: "okta", enabled: false }, 0).label).toBe(
      "Paused",
    );
  });

  it("says what it is doing while the check runs", () => {
    expect(CHECKING_CREDENTIAL).toBe("Checking the credential…");
  });
});

describe("D9: which failures are the credential's", () => {
  it("the sentences of the credential check, as the server writes them", () => {
    // apps/api/internal/idpsync/provider.go. Read only when the server's flag is absent.
    expect([...CREDENTIAL_CHECK_SENTENCES].sort()).toEqual(
      [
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
      ].sort(),
    );
  });

  it("the server's flag decides when it is there", () => {
    const failed = { ...base, last_sync_error: "a group no longer exists upstream" };
    expect(credentialCheckFailed({ ...failed, credential_check_failed: true })).toBe(true);
    expect(credentialCheckFailed({ ...failed, credential_check_failed: false })).toBe(false);
    // Even over a sentence that looks like the check's.
    expect(
      credentialCheckFailed({
        ...base,
        last_sync_error: "The delegated user may not read groups. Use a Workspace administrator.",
        credential_check_failed: false,
      }),
    ).toBe(false);
  });

  it("without the flag, the fixed sentences decide", () => {
    expect(
      credentialCheckFailed({
        ...base,
        last_sync_error: "The Admin SDK API is not enabled in the service account's Google Cloud project.",
      }),
    ).toBe(true);
    expect(
      credentialCheckFailed({ ...base, last_sync_error: "a group no longer exists upstream" }),
    ).toBe(false);
    expect(credentialCheckFailed(base)).toBe(false);
  });

  it("a successful sync is never a failed check", () => {
    expect(
      credentialCheckFailed({
        ...base,
        sync_health: "ok",
        last_sync_ok: true,
        credential_check_failed: true,
      }),
    ).toBe(false);
  });
});

describe("a failing directory that has never synced", () => {
  const failing = { ...base, last_sync_error: "Microsoft Entra refused the client ID or secret." };

  it("does not say the last successful sync is recent: there was none", () => {
    for (const tier of ["degraded", "escalated", "something_new"]) {
      const h = { ...failing, sync_health: tier };
      expect(syncStatus(h)).toBe("never_synced_failing");
      expect(syncRowView(h)).toEqual({ label: "Sync failing", tone: "warn" });
    }
    const copy = syncStatusCopy("never_synced_failing");
    expect(copy.label).toBe("Sync failing");
    expect(copy.text).toBe(
      "The directory has not been synced yet. Correct the credential and save it again.",
    );
    expect(copy.text).toBe(NEVER_SYNCED_FAILING_TEXT);
    expect(copy.text).not.toMatch(/recent|30 minutes/);
  });

  it("with a successful sync behind it, the tiers speak as before", () => {
    const h = { ...failing, last_sync_at: "2026-12-12T10:00:00Z" };
    expect(syncStatus(h)).toBe("degraded");
    expect(syncStatus({ ...h, sync_health: "escalated" })).toBe("escalated");
  });
});

describe("mapping and pausing say what happens next", () => {
  it("the sentences", () => {
    expect(SYNCING_GROUP).toBe("Syncing the group…");
    expect(GROUP_MAPPED_NOT_SYNCED).toBe(
      "The group was mapped. Choose Sync now to sync it.",
    );
    expect(PAUSED_TEXT).toBe("Directory sync is paused. Resume it to sync.");
    expect(GROUP_SEARCH_RATE_LIMITED).toBe(
      "Too many searches. Wait a moment and try again.",
    );
  });
});

describe("D10: what the group search says about its results", () => {
  it("nothing found names what was typed", () => {
    expect(groupSearchNote("eng", 0)).toBe('No group starts with "eng".');
    expect(groupSearchNote("  eng ", 0)).toBe('No group starts with "eng".');
  });

  it("a full page says it is the first hundred", () => {
    expect(GROUP_SEARCH_LIMIT).toBe(100);
    expect(groupSearchNote("", 100)).toBe(
      "Showing the first 100. Type more of the name to narrow it.",
    );
    expect(groupSearchNote("e", 100)).toBe(
      "Showing the first 100. Type more of the name to narrow it.",
    );
  });

  it("says nothing when the list is the whole answer", () => {
    expect(groupSearchNote("", 7)).toBe("");
    expect(groupSearchNote("e", 99)).toBe("");
    // An empty directory is not "nothing starts with nothing".
    expect(groupSearchNote("", 0)).toBe("The directory has no groups.");
  });

  it("a refused request no longer describes mapping onto an existing group", () => {
    expect(idpErrorCopy("invalid_request")).not.toMatch(/existing group|not both/i);
  });
});

describe("D5, D6: what the sign-in dialog requires", () => {
  it("the tenant is required while the configuration is enabled", () => {
    for (const tenant of ["", "  ", "common", "Organizations", " consumers "])
      expect(microsoftTenantMissing(tenant, true)).toBe(true);
    expect(microsoftTenantMissing("tenant-guid", true)).toBe(false);
  });

  it("a configuration that is being turned off may have no tenant, but never a shared endpoint", () => {
    expect(microsoftTenantMissing("", false)).toBe(false);
    expect(microsoftTenantMissing("   ", false)).toBe(false);
    expect(microsoftTenantMissing("common", false)).toBe(true);
    expect(microsoftTenantMissing("tenant-guid", false)).toBe(false);
  });

  it("the note under a stored secret says it can be left empty, and there is none without one", () => {
    // The field showed dots for a stored secret. Dots look like a value in the field; the note says
    // the same thing without the field ever looking filled in.
    expect(secretNote(true)).toBe("Leave empty to keep the stored secret.");
    expect(secretNote(false)).toBe("");
  });

  it("a blank client ID has its sentence", () => {
    expect(ssoSaveErrorCopy("invalid_request", "client ID is required")).toBe(
      "Enter the client ID.",
    );
  });
});

describe("D7, D10, D14: directory sentences", () => {
  it("the refused Entra and Google credentials have their own sentences", () => {
    const generic = idpErrorCopy("brand_new");
    for (const code of [
      "invalid_microsoft_credentials",
      "invalid_google_credentials",
      "conflict",
    ]) {
      expect(idpErrorCopy(code)).not.toBe(generic);
      expect(idpErrorCopy(code)).toMatch(/\.$/);
    }
    expect(idpErrorCopy("invalid_microsoft_credentials")).toMatch(/tenant/i);
    expect(idpErrorCopy("invalid_google_credentials")).toMatch(/service-account/i);
    expect(idpErrorCopy("conflict")).toMatch(/already mapped/i);
  });

  it("no sentence says directory sync is Entra only", () => {
    expect(UNSUPPORTED_NOTE).toBe("This directory is not supported.");
    expect(idpErrorCopy("provider_not_supported")).toBe(
      "This directory is not supported.",
    );
  });

  it("Okta has its own hint for the group ID", () => {
    expect(idpGroupIdHelp("okta")).toMatch(/Okta/);
    expect(idpGroupIdHelp("okta")).not.toMatch(/Entra|Object ID|Google/);
    expect(idpGroupIdHelp("okta")).not.toBe(idpGroupIdHelp("something_else"));
  });
});

describe("D4: the redirect address is built from the server's public address", () => {
  it("uses public_base_url and drops a trailing slash", () => {
    expect(
      ssoRedirectUri("microsoft", "https://vpn.example.com/", "http://localhost:5173"),
    ).toBe("https://vpn.example.com/api/v1/auth/sso/microsoft/callback");
    expect(
      ssoRedirectUri("google", "https://vpn.example.com", "http://localhost:5173"),
    ).toBe("https://vpn.example.com/api/v1/auth/sso/google/callback");
  });

  it("falls back to the browser's address only when the server names none", () => {
    for (const empty of [undefined, null, "", "   "])
      expect(publicBase(empty, "https://console.example.com")).toBe(
        "https://console.example.com",
      );
    expect(publicBase("https://vpn.example.com//", "https://other")).toBe(
      "https://vpn.example.com",
    );
  });

  it("the connection wizard uses the same public address before the first save", () => {
    expect(connectionCallbackUrl("https://vpn.example.com/", "http://localhost")).toBe(
      "https://vpn.example.com/api/v1/auth/sso-connections/callback",
    );
    expect(connectionCallbackUrl("", "http://localhost")).toBe(
      "http://localhost/api/v1/auth/sso-connections/callback",
    );
  });
});

describe("D7: a refused sign-in save has a sentence", () => {
  it("maps by code first", () => {
    expect(ssoSaveErrorCopy("sso_tenant_required", "raw")).toBe(
      "Enter your organization's tenant ID. The shared endpoints (common, organizations, consumers) are not supported.",
    );
    expect(ssoSaveErrorCopy("sso_secret_required", "raw")).toBe(
      "Enter the client secret.",
    );
  });

  it("keeps the server's text for a refused domain list, and nothing else", () => {
    expect(
      ssoSaveErrorCopy("invalid_allowed_domains", "example is not a domain"),
    ).toBe("example is not a domain");
    expect(ssoSaveErrorCopy("invalid_allowed_domains", undefined)).toBe(
      "Could not save the sign-in settings.",
    );
    expect(ssoSaveErrorCopy("internal", "pq: connection refused")).toBe(
      "Could not save the sign-in settings.",
    );
    expect(ssoSaveErrorCopy(undefined, undefined)).toBe(
      "Could not save the sign-in settings.",
    );
  });
});

describe("D11: the sign-in page says why", () => {
  const table: Record<string, string> = {
    // Okta answers `access_denied` for a person who is not assigned to the application, so the
    // sentence for that code cannot say only "cancelled".
    sso_consent_denied:
      "Company sign-in was cancelled or refused by your identity provider. Try again, or ask your administrator whether you are assigned to Tunnex there.",
    sso_provider_refused:
      "Your identity provider refused this sign-in. Ask your administrator whether you are assigned to Tunnex there.",
    sso_verification_failed:
      "The answer from your identity provider could not be verified. Try again. If it keeps happening, an administrator has to check the sign-in settings.",
    idp_email_unverified:
      "Your identity provider has not verified this email address. Verify it there and try again.",
    sso_not_configured:
      "This sign-in was changed or turned off while you were signing in. Start again.",
    sso_test_stale:
      "This sign-in was changed or turned off while you were signing in. Start again.",
    sso_discovery_failed:
      "The identity provider could not be reached. Try again in a few minutes.",
    edition_required:
      "New people cannot be added to this organization right now. Ask an administrator.",
    account_deactivated: "This account has been deactivated. Ask an administrator.",
  };

  it("the deactivated sentence is the password one plus whom to ask, and nothing more about the account", () => {
    expect(ACCOUNT_DEACTIVATED).toBe("This account has been deactivated.");
    expect(ssoLoginErrorText("account_deactivated")).toBe(
      `${ACCOUNT_DEACTIVATED} Ask an administrator.`,
    );
  });

  it("every code of the decision has its sentence", () => {
    for (const [code, sentence] of Object.entries(table))
      expect(ssoLoginErrorText(code)).toBe(sentence);
  });

  it("the sentences SSO-SEC-1 added are still there", () => {
    for (const code of [
      "invalid_state",
      "directory_membership_required",
      "directory_identity_conflict",
      "sso_link_required",
      "sso_membership_required",
      "sso_domain_not_allowed",
      "unverified_local_exists",
    ])
      expect(SSO_LOGIN_ERRORS[code]).toBeTruthy();
  });

  it("an unknown code is a sentence, never the code", () => {
    expect(ssoLoginErrorText("something_internal")).toBe(
      "Single sign-on failed. Please try again or sign in with your password.",
    );
  });

  it("a failure to start is chosen by the code, and has one fallback", () => {
    expect(SSO_START_FALLBACK).toBe(
      "Company sign-in is not available right now. Ask an administrator.",
    );
    expect(ssoStartErrorText("sso_tenant_required")).toBe(SSO_START_FALLBACK);
    expect(ssoStartErrorText("edition_required")).toBe(SSO_START_FALLBACK);
    expect(ssoStartErrorText(undefined)).toBe(SSO_START_FALLBACK);
    expect(ssoStartErrorText("sso_discovery_failed")).toBe(
      table.sso_discovery_failed,
    );
    expect(ssoStartErrorText("sso_not_configured")).toBe(table.sso_not_configured);
    // The one failure the person can act on keeps a sentence that says how.
    expect(ssoStartErrorText("sso_org_ambiguous")).toMatch(/organization/i);
    expect(ssoStartErrorText("sso_org_ambiguous")).not.toBe(SSO_START_FALLBACK);
  });

  it("the Settings results stay in step with the sign-in page", () => {
    expect(ssoResultMessages.sso_provider_refused).toBe(
      SSO_LOGIN_ERRORS.sso_provider_refused,
    );
    expect(ssoResultMessages.sso_not_configured).toBe(
      SSO_LOGIN_ERRORS.sso_not_configured,
    );
    expect(ssoResultMessages.sso_consent_denied).toBe(
      SSO_LOGIN_ERRORS.sso_consent_denied,
    );
    for (const code of [
      "sso_consent_denied",
      "sso_test_stale",
      "sso_discovery_failed",
      "sso_verification_failed",
      "idp_email_unverified",
      "sso_domain_not_allowed",
      "sso_link_required",
      "invalid_state",
    ])
      expect(ssoResultMessages[code]).toBeTruthy();
    // Shown for Okta and OpenID Connect connections too, so it does not name Google.
    expect(ssoResultMessages.sso_domain_not_allowed).not.toMatch(/Google/);
  });
});

describe("D12, D13: what each dialog names", () => {
  it("links to the guide", () => {
    expect(SSO_SETUP_GUIDE_URL).toBe("https://tunnex.io/docs/sso-setup/");
  });

  it("lists what each provider needs", () => {
    expect(PROVIDER_NEEDS["microsoft-sso"].join(" ")).toMatch(/Value, not its ID/);
    expect(PROVIDER_NEEDS["google-sso"].join(" ")).toMatch(/OAuth web client/);
    const entra = PROVIDER_NEEDS["microsoft-directory"].join(" ");
    expect(entra).toMatch(/GroupMember\.Read\.All/);
    expect(entra).toMatch(/User\.Read\.All/);
    expect(entra).toMatch(/admin consent/i);
    const google = PROVIDER_NEEDS["google-directory"].join(" ");
    expect(google).toMatch(/admin\.directory\.group\.readonly/);
    expect(google).toMatch(/admin\.directory\.user\.readonly/);
    expect(google).toMatch(/domain-wide delegation/);
  });

  it("the credential note and the membership note are the decision's sentences", () => {
    expect(SECRET_NOTE).toBe(
      "The secret is stored encrypted and is not shown again. Enter a new one to replace it.",
    );
    expect(DIRECTORY_MEMBERSHIP_NOTE).toBe(
      "A directory member is added to the group when they are a member of this organization, matched by email. Someone who has not signed in yet is added at the sync after they join.",
    );
  });
});
