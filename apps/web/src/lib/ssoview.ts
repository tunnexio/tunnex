// SSO form — what a control is allowed to ASSERT.
//
// ⛔ A CONTROL WHOSE DEFAULT READS AS A FACT.
//
// Found on the review stack: Google SSO showed **"Enabled" CHECKED** and a **dotted secret field**
// on a provider the server answers `404 sso_not_configured` for. Microsoft showed the identical
// checked box and identical dots — and IS configured. The two were visually indistinguishable, and
// one of them was asserting something false.
//
// MEASURED, all three halves:
//   · `GET /sso/google`   -> 404 sso_not_configured   (nothing is stored)
//   · `useState(true)`    -> the box is checked BEFORE any load, and an unconfigured provider never
//                            calls `setEnabled`, so it simply stays checked
//   · `placeholder="••••••••"` renders unconditionally, with no relation to whether a secret exists
//
// An admin reading that screen concludes Google SSO is enabled with a stored secret. **Neither is
// true.** This is the S14.11 collapse one field over: there the failure was a FAILED READ rendering
// as "not configured"; here it is a FORM DEFAULT rendering as "configured".

/**
 * What the toggle MEANS depends on the arm, so the label must too.
 *
 * Configured  -> it reflects STORED STATE. "Enabled" is a statement about the server.
 * Unconfigured -> nothing is stored, so it can only be an INTENT about the config being created.
 *                 Calling that "Enabled" states a fact that does not exist yet.
 */
export function enabledLabel(configured: boolean): string {
  return configured ? "Enabled" : "Enable when saved";
}

/**
 * What is said under the secret field (SSO-UX-1 D6).
 *
 * The field used to show dots as a placeholder when a secret was stored. Dots in a field read as a
 * value in the field, and an empty field that looks filled in is the defect this file is about. A
 * stored secret is now stated in words under the field, and the field has no placeholder in either arm.
 */
export function secretNote(configured: boolean): string {
  return configured ? "Leave empty to keep the stored secret." : "";
}

/**
 * Whether the panel may show the toggle as reflecting server state at all.
 *
 * Kept as its own predicate rather than inlined, because the assertion that matters is the
 * NEGATIVE one — and a boolean that is always true cannot be told from one that is correctly true.
 */
export function toggleReflectsServer(configured: boolean): boolean {
  return configured;
}

/**
 * SSO-SEC-1 D7: the Google domain list as typed. Commas, spaces or new lines separate; a leading "@"
 * and capitals are dropped; a domain is listed once. The server validates the shape.
 */
export function parseAllowedDomains(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const domain = raw.trim().replace(/^@/, "").toLowerCase();
    if (domain && !out.includes(domain)) out.push(domain);
  }
  return out;
}

/** What the list means, said where the administrator types it. An empty list is NOT "anyone". */
export function allowedDomainsNote(domains: string[]): string {
  if (domains.length === 0)
    return "No domain listed: only people who are already members can sign in with Google. Nobody new is added.";
  return `People with a Google address at ${domains.join(", ")} can sign in, and are added to the organization the first time. Everyone else is refused.`;
}

/** The provider name a person reads. */
export function ssoProviderName(provider: string): string {
  return provider === "microsoft" ? "Microsoft" : provider === "google" ? "Google" : provider;
}

/**
 * SSO-UX-1 D4: the address the server uses for itself (`public_base_url` of `GET /api/v1/meta`), without
 * a trailing slash. The browser's address is the fallback only when the server names none: an
 * administrator who opened the console through an alias or a tunnel would otherwise register a redirect
 * address the server never sends.
 */
export function publicBase(
  publicBaseUrl: string | null | undefined,
  origin: string,
): string {
  const configured = (publicBaseUrl ?? "").trim().replace(/\/+$/, "");
  return configured || origin.replace(/\/+$/, "");
}

/** The redirect URI to register at Google or Microsoft. */
export function ssoRedirectUri(
  provider: string,
  publicBaseUrl: string | null | undefined,
  origin: string,
): string {
  return `${publicBase(publicBaseUrl, origin)}/api/v1/auth/sso/${provider}/callback`;
}

/** The redirect URI of an Okta or OpenID Connect connection, before its first save returns one. */
export function connectionCallbackUrl(
  publicBaseUrl: string | null | undefined,
  origin: string,
): string {
  return `${publicBase(publicBaseUrl, origin)}/api/v1/auth/sso-connections/callback`;
}

export const SSO_TENANT_REQUIRED =
  "Enter your organization's tenant ID. The shared endpoints (common, organizations, consumers) are not supported.";
export const SSO_SECRET_REQUIRED = "Enter the client secret.";
export const SSO_SAVE_FAILED = "Could not save the sign-in settings.";

export const SSO_CLIENT_ID_REQUIRED = "Enter the client ID.";

/**
 * SSO-UX-1 D5, as the server applies it to a save (`sso_tenant_required`): a Microsoft configuration
 * saved as enabled must name its own tenant. One that is being turned off may have none, so that a
 * configuration stored before the rule can still be disabled. A shared endpoint typed in (common,
 * organizations, consumers) is never a tenant, enabled or not.
 */
export function microsoftTenantMissing(tenant: string, enabled: boolean): boolean {
  const t = tenant.trim().toLowerCase();
  if (t === "") return enabled;
  return ["common", "organizations", "consumers"].includes(t);
}

/**
 * SSO-UX-1 D7: the sentence for a refused save of Google or Microsoft sign-in, by code. Only the refused
 * domain list keeps the server's text, which names the entry that is wrong; nothing else the server
 * says is shown.
 */
export function ssoSaveErrorCopy(
  code: string | null | undefined,
  serverMessage: string | null | undefined,
): string {
  switch (code) {
    case "sso_tenant_required":
      return SSO_TENANT_REQUIRED;
    case "sso_secret_required":
      return SSO_SECRET_REQUIRED;
    // The only thing a save of these fields is refused for as `invalid_request` is a blank client ID.
    case "invalid_request":
      return SSO_CLIENT_ID_REQUIRED;
    case "invalid_allowed_domains":
      return serverMessage || SSO_SAVE_FAILED;
    default:
      return SSO_SAVE_FAILED;
  }
}

/** SSO-UX-1 D12. */
export const SSO_SETUP_GUIDE_URL = "https://tunnex.io/docs/sso-setup/";

export const SECRET_NOTE =
  "The secret is stored encrypted and is not shown again. Enter a new one to replace it.";

/** What has to exist at the provider before the fields can be filled in (D12). Okta keeps its own text. */
export type ProviderNeedsKey =
  | "microsoft-sso"
  | "google-sso"
  | "microsoft-directory"
  | "google-directory"
  | "okta-directory";

export const PROVIDER_NEEDS: Record<ProviderNeedsKey, readonly string[]> = {
  "microsoft-sso": [
    "A web application registered for this tenant only.",
    "The redirect URI above.",
    "The client secret's Value, not its ID.",
  ],
  "google-sso": [
    "An OAuth web client.",
    "The redirect URI above.",
    "List your domain below, or only existing members can sign in.",
  ],
  "microsoft-directory": [
    "A separate application, not the one used for sign-in.",
    "Application permissions GroupMember.Read.All and User.Read.All.",
    "Admin consent for both.",
  ],
  "google-directory": [
    "The Admin SDK API enabled.",
    "A service account with domain-wide delegation for admin.directory.group.readonly and admin.directory.user.readonly.",
    "An administrator for the service account to act as.",
    // Found in the walk: a new organization cannot make the key the form asks for.
    "A key for the service account. New Google Cloud organizations block key creation (iam.managed.disableServiceAccountKeyCreation); an organization policy administrator must allow it on the project.",
  ],
  "okta-directory": [
    "A separate API Services application, not the one used for sign-in.",
    "Public key / Private key client authentication with this key, DPoP not required.",
    "Okta API scopes okta.users.read and okta.groups.read.",
    "A read-only administrator role for the application.",
  ],
};

// ── SSO-UX-1 D15: testing a saved configuration ──────────────────────────────────────────

export const SAVE_BEFORE_TESTING = "Save your changes before testing.";
export const TEST_BEFORE_ENABLING = "Test it before you enable it.";

/**
 * Whether the dialog holds something that is not saved. The test runs against what is stored, so it is
 * not offered while what is on screen differs from it.
 */
export function ssoConfigDirty(
  view: {
    client_id: string;
    tenant_id?: string;
    enabled: boolean;
    allowed_domains?: string[];
  },
  form: {
    clientId: string;
    clientSecret: string;
    tenantId: string;
    enabled: boolean;
    domains: string;
  },
): boolean {
  return (
    form.clientId.trim() !== view.client_id ||
    form.clientSecret !== "" ||
    form.tenantId.trim() !== (view.tenant_id ?? "") ||
    form.enabled !== view.enabled ||
    parseAllowedDomains(form.domains).join(",") !==
      (view.allowed_domains ?? []).join(",")
  );
}

/** A test that could not be started, by code. The server's message is not shown. */
export function ssoTestStartErrorCopy(code: string | null | undefined): string {
  switch (code) {
    case "sso_tenant_required":
      return SSO_TENANT_REQUIRED;
    case "sso_discovery_failed":
      return "The identity provider could not be reached. Try again in a few minutes.";
    case "sso_not_configured":
      return "Save the configuration before testing it.";
    default:
      return "The test could not be started.";
  }
}

// ── SSO-UX-1 D16: removing what was configured ───────────────────────────────────────────

export const SSO_DISABLE_BEFORE_REMOVING = "Disable sign-in before removing it.";
export const CONNECTION_DISABLE_BEFORE_REMOVING =
  "Disable the connection before removing it.";

/** What removing Google or Microsoft sign-in does, said before it is done. */
export function ssoRemoveConsequences(providerName: string): string[] {
  return [
    "The configuration and its stored secret are deleted.",
    "People keep their link to their provider account. Configure the same tenant again and they can sign in as before.",
    `Until then they cannot sign in with ${providerName}.`,
  ];
}

export function ssoRemoveErrorCopy(code: string | null | undefined): string {
  return code === "sso_enabled"
    ? SSO_DISABLE_BEFORE_REMOVING
    : "Could not remove the sign-in settings.";
}

/** The server's own sentence for 409 `connection_in_use`, said before the removal is tried. */
export const CONNECTION_USED_BY_DIRECTORY =
  "Directory sync uses this connection. Remove directory sync for Okta first.";

export const CONNECTION_REMOVE_CONSEQUENCE =
  "The connection and the links of the people who sign in through it are deleted. Nobody is deleted or deactivated.";
export const CONNECTION_USAGE_UNKNOWN =
  "The people who sign in through this connection could not be counted.";

/**
 * How many people sign in through a connection, and how many of them have no other way in. The counts
 * are the server's (`GET …/usage`).
 */
export function connectionUsageSentence(
  linkedPeople: number,
  withoutPassword: number,
): string {
  if (linkedPeople <= 0) return "Nobody signs in through this connection.";
  const needs = "no password and will need an invitation or a password reset.";
  if (linkedPeople === 1)
    return `1 person signs in through this connection. They have ${withoutPassword > 0 ? needs : "a password."}`;
  const first = `${linkedPeople} people sign in through this connection.`;
  if (withoutPassword <= 0) return `${first} All of them have a password.`;
  return `${first} ${withoutPassword} of them ${withoutPassword === 1 ? "has" : "have"} ${needs}`;
}

// ── SSO-UX-1 D21: company sign-in without a licence ──────────────────────────────────────

/**
 * What an administrator reads above the sign-in settings that exist on a deployment whose licence no
 * longer covers them. A licence may stop granting; it never stops turning sign-in off.
 */
export const SSO_LICENCE_NOTICE =
  "Company sign-in is not in this deployment's licence. It cannot be added, changed or turned on without a licence. Existing sign-ins keep working, and you can still turn them off or remove them.";

/** A request the server refused for want of a licence (`edition_required`), said where it was made. */
export const SSO_LICENCE_NEEDED =
  "This needs a licence. Install a licence key, then try again.";

/** Said before sign-in is turned off without a licence: there is no way back without one. */
export const SSO_NO_ENABLE_WITHOUT_LICENCE =
  "It cannot be turned back on until a licence is installed.";

export function ssoDisableConsequences(providerName: string): string[] {
  return [
    `People can no longer sign in with ${providerName}.`,
    SSO_NO_ENABLE_WITHOUT_LICENCE,
  ];
}

export const CONNECTION_DISABLE_CONSEQUENCES: readonly string[] = [
  "People can no longer sign in through this connection.",
  SSO_NO_ENABLE_WITHOUT_LICENCE,
];
