// Company sign-in: what a person reads when it fails.
//
// One file for the two places that say it: the sign-in page (a callback that refused, or a sign-in that
// could not start) and Settings (the result of a connection test or of linking an identity). SSO-SEC-1 D9
// gave every refusal a sentence; SSO-UX-1 D11 adds the codes that still read "Single sign-on failed" and
// stops the server's own message from being shown to a person who is signing in.

/**
 * What a deactivated account reads, by password and by company sign-in alike. Company sign-in adds only
 * whom to ask, so neither way of signing in says more about the account than the other.
 */
export const ACCOUNT_DEACTIVATED = "This account has been deactivated.";

// `access_denied` from the provider. Most providers send it when the person chooses Cancel; Okta
// also sends it for a person who is not assigned to the application, so the sentence covers both.
const CANCELLED_OR_REFUSED =
  "Company sign-in was cancelled or refused by your identity provider. Try again, or ask your administrator whether you are assigned to Tunnex there.";

/**
 * A sign-in that could not start, or could not finish for a reason that is not the person's. Declared
 * here, above the maps that use it.
 */
export const SSO_START_FALLBACK =
  "Company sign-in is not available right now. Ask an administrator.";

const PROVIDER_REFUSED =
  "Your identity provider refused this sign-in. Ask your administrator whether you are assigned to Tunnex there.";
const CHANGED_WHILE_SIGNING_IN =
  "This sign-in was changed or turned off while you were signing in. Start again.";
const PROVIDER_UNREACHABLE =
  "The identity provider could not be reached. Try again in a few minutes.";

/** By the code the callbacks put in `/login?sso_error=`. */
export const SSO_LOGIN_ERRORS: Record<string, string> = {
  invalid_state:
    "This sign-in expired or belongs to another browser. Start company sign-in again here.",
  directory_membership_required:
    "Your account must have active access through a mapped Okta group. Ask your administrator to check directory sync.",
  directory_identity_conflict:
    "Your verified Okta email does not match the imported account. Ask your administrator to check the directory identity.",
  sso_link_required:
    "An account with this email already exists. Sign in with your password or your existing method, then open Settings → Authentication → Link company sign-in. No password yet? Use Forgot password to set one.",
  sso_membership_required:
    "This sign-in is for members of the organization. Ask an administrator to invite you. If you already have an account, accept the invitation with it, then link company sign-in in Settings.",
  sso_domain_not_allowed:
    "Your email address is not in a domain this organization allows for Google sign-in. Use your work account, or ask an administrator.",
  account_deactivated: `${ACCOUNT_DEACTIVATED} Ask an administrator.`,
  sso_consent_denied: CANCELLED_OR_REFUSED,
  // Any other `error` from the provider.
  sso_provider_refused: PROVIDER_REFUSED,
  sso_verification_failed:
    "The answer from your identity provider could not be verified. Try again. If it keeps happening, an administrator has to check the sign-in settings.",
  unverified_local_exists:
    "An account with this email already exists and its email is not verified yet. Sign in with your password, verify the email, then link company sign-in in Settings.",
  idp_email_unverified:
    "Your identity provider has not verified this email address. Verify it there and try again.",
  sso_not_configured: CHANGED_WHILE_SIGNING_IN,
  sso_test_stale: CHANGED_WHILE_SIGNING_IN,
  sso_discovery_failed: PROVIDER_UNREACHABLE,
  // SSO-UX-1 D18: the provider's answer was accepted and the session could not be created.
  sso_unavailable: SSO_START_FALLBACK,
  // At the callback this is a lapsed licence: existing members sign in, nobody new is added.
  edition_required:
    "New people cannot be added to this organization right now. Ask an administrator.",
};

const SSO_LOGIN_FALLBACK =
  "Single sign-on failed. Please try again or sign in with your password.";

export function ssoLoginErrorText(code: string): string {
  return SSO_LOGIN_ERRORS[code] ?? SSO_LOGIN_FALLBACK;
}

/**
 * A sign-in that could not start. The sentence is chosen by the code and the server's message is never
 * shown: it is written for an administrator ("Microsoft SSO requires your organization's Entra tenant
 * ID; shared endpoints are not supported") and is read by whoever opens the sign-in page.
 */
const SSO_START_ERRORS: Record<string, string> = {
  // The one start failure the person can act on: the page then shows the organization field.
  sso_org_ambiguous:
    "More than one organization uses this sign-in. Enter your organization to continue.",
  sso_not_configured: CHANGED_WHILE_SIGNING_IN,
  sso_test_stale: CHANGED_WHILE_SIGNING_IN,
  sso_discovery_failed: PROVIDER_UNREACHABLE,
};

export function ssoStartErrorText(code: string | null | undefined): string {
  return (code && SSO_START_ERRORS[code]) || SSO_START_FALLBACK;
}

/**
 * By the code a connection test or an identity link returns to Settings with (`?sso_test=`). The reader
 * is in Settings and has just tested or linked, so several sentences say what to check; the ones that
 * mean the same as on the sign-in page are the same constants.
 */
export const ssoResultMessages: Record<string, string> = {
  verified: "Sign-in verified. Review the connection below before enabling it.",
  linked:
    "Your company identity is linked. You can use company SSO on your next sign-in.",
  sso_consent_denied: CANCELLED_OR_REFUSED,
  sso_provider_refused: PROVIDER_REFUSED,
  sso_not_configured: CHANGED_WHILE_SIGNING_IN,
  sso_test_stale:
    "The connection or your session changed during the test. Reload and test again.",
  sso_discovery_failed:
    "The issuer could not be reached. Check its public HTTPS discovery endpoints.",
  sso_verification_failed:
    "The provider response could not be verified. Check the client credentials and required email claims.",
  sso_link_required:
    "The identity could not be linked. Use an identity matching your verified account email.",
  // Shown after a Google, Microsoft, Okta or OpenID Connect flow alike, so it names no provider.
  sso_domain_not_allowed:
    "The identity could not be linked. Its email address is not in a domain this organization allows.",
  idp_email_unverified:
    "The identity could not be linked. The provider has not verified its email address.",
  forbidden:
    "Your current account no longer has permission to complete this operation.",
  invalid_state:
    "This sign-in expired, was already used, or belongs to another browser. Start again here.",
  sso_failed:
    "Sign-in could not be completed. Retry, or ask your administrator to check the provider configuration.",
};

// ── SSO-UX-1 D15: the test of Google or Microsoft sign-in ────────────────────────────────

/** A test signs nobody in and returns no email address, so the sentence names no one. */
export const SSO_TEST_WORKED =
  "The test sign-in worked. Nobody was signed in and nothing was changed.";

const SSO_TEST_RESULTS: Record<string, string> = {
  verified: SSO_TEST_WORKED,
  // About the administrator's own session, not about the provider.
  sso_test_stale:
    "The test was started in another session, or you signed out. Start it again.",
  forbidden: "You no longer have permission to change sign-in settings.",
};

/** What the sign-in page would say, for the failures a test shares with a sign-in (D11). */
const SSO_TEST_AS_SIGN_IN = [
  "sso_consent_denied",
  "sso_provider_refused",
  "sso_verification_failed",
  "idp_email_unverified",
  "sso_domain_not_allowed",
  "sso_not_configured",
  "sso_discovery_failed",
];

const SSO_TEST_FAILED =
  "The test sign-in could not be completed. Check the client ID, the secret and the redirect URI, then test again.";

/** The sentence for the result a test returns to Settings with. Never the code itself. */
export function ssoProviderTestText(result: string): string {
  if (SSO_TEST_RESULTS[result]) return SSO_TEST_RESULTS[result];
  if (SSO_TEST_AS_SIGN_IN.includes(result)) return SSO_LOGIN_ERRORS[result];
  return SSO_TEST_FAILED;
}

export type SsoTestResult = {
  result: string;
  orgId: string | null;
  /** google or microsoft when the flow was theirs (a link or a test); null for a connection. */
  provider: "google" | "microsoft" | null;
  /** "test" when the server marks the return as that of a test of Google or Microsoft sign-in. */
  flow: string | null;
  /** The Okta or OpenID Connect connection the flow went through, when it was one. */
  connectionId: string | null;
};

/**
 * The result a flow returned to Settings with, read by parameter name:
 * `?sso_test=…&sso_org=…[&sso_provider=…][&sso_flow=test]`.
 *
 * A connection test carries no `sso_provider`. Linking a Google or Microsoft identity (SSO-SEC-1 D5)
 * and testing Google or Microsoft sign-in (SSO-UX-1 D15) both carry it, with the same result codes;
 * the return of a test also carries `sso_flow=test`.
 */
export function readSsoTestResult(search: string): SsoTestResult | null {
  const params = new URLSearchParams(search);
  const result = params.get("sso_test");
  if (!result) return null;
  const provider = params.get("sso_provider");
  return {
    result,
    orgId: params.get("sso_org"),
    provider: provider === "google" || provider === "microsoft" ? provider : null,
    flow: params.get("sso_flow"),
    connectionId: params.get("sso_connection"),
  };
}

/** The address without the parameters of a result that has been read. Path, other parameters and hash stay. */
export function withoutSsoTestParams(address: string): string {
  const url = new URL(address, "http://local");
  for (const key of ["sso_test", "sso_org", "sso_provider", "sso_flow", "sso_connection"])
    url.searchParams.delete(key);
  return `${url.pathname}${url.search}${url.hash}`;
}

/**
 * Whether a returned result is that of a test of Google or Microsoft sign-in, and so belongs to that
 * provider's row and to nothing else. Only the server's `sso_flow=test` says so: a link of the same
 * provider returns with the same parameters and codes, and is shown with the links.
 */
export function isProviderTestResult(
  returned: SsoTestResult | null,
): returned is SsoTestResult & { provider: "google" | "microsoft" } {
  return Boolean(returned) && returned!.flow === "test" && returned!.provider !== null;
}

/**
 * Who shows a returned result. Three places read `sso_test`; each result has one owner, so it is shown
 * once, and the owner takes its parameters out of the address so a reload does not show it again.
 *
 *   · "provider-row": a test of Google or Microsoft sign-in (`sso_flow=test`).
 *   · "connections": the test of an Okta or OpenID Connect connection.
 *   · "links": a link, of Google or Microsoft or through a connection.
 *   · "connection-flow": a failure of a connection flow. The server returns the test and the link of
 *     a connection to the same address, so a failure does not say which it was. The connections panel
 *     shows it where there is one (an administrator); the link panel where there is not (a member,
 *     who can only have started a link).
 */
export type SsoResultOwner = "provider-row" | "connections" | "links" | "connection-flow";

export function ssoResultOwner(returned: SsoTestResult | null): SsoResultOwner | null {
  if (!returned) return null;
  if (isProviderTestResult(returned)) return "provider-row";
  if (returned.provider !== null) return "links";
  if (returned.result === "linked" || returned.result === "sso_link_required") return "links";
  if (returned.result === "verified") return "connections";
  return returned.connectionId !== null ? "connection-flow" : "links";
}

/**
 * SSO-UX-1 D19: the recorded outcome of a test (`sso.config_tested`), as the audit log shows it. Short
 * phrases, because they sit in a list of facts; the sentences above are for the administrator who
 * ran the test.
 */
const SSO_TEST_OUTCOMES: Record<string, string> = {
  verified: "Worked",
  sso_consent_denied: "Cancelled or refused at the provider",
  sso_provider_refused: "Refused by the provider",
  sso_verification_failed: "Answer could not be verified",
  idp_email_unverified: "Email not verified at the provider",
  sso_domain_not_allowed: "Domain not allowed",
  sso_test_stale: "Started in another session",
  sso_not_configured: "Removed during the test",
  sso_discovery_failed: "Provider could not be reached",
  forbidden: "Permission was lost",
};

export function ssoTestOutcomeText(outcome: string): string {
  return SSO_TEST_OUTCOMES[outcome] ?? "Failed";
}
