// SSO-UX-1 D15, D16, D18, D19: the view-model. The test of Google and Microsoft sign-in and where its
// result is shown, what a removal says before it happens, and the audit log's words.
import { describe, expect, it } from "vitest";
import {
  SSO_LOGIN_ERRORS,
  SSO_START_FALLBACK,
  SSO_TEST_WORKED,
  isProviderTestResult,
  readSsoTestResult,
  ssoResultOwner,
  ssoLoginErrorText,
  ssoProviderTestText,
  withoutSsoTestParams,
} from "../src/lib/ssoerrors";
import {
  CONNECTION_DISABLE_BEFORE_REMOVING,
  SAVE_BEFORE_TESTING,
  SSO_DISABLE_BEFORE_REMOVING,
  TEST_BEFORE_ENABLING,
  connectionUsageSentence,
  ssoConfigDirty,
  ssoRemoveConsequences,
  ssoRemoveErrorCopy,
  ssoTestStartErrorCopy,
} from "../src/lib/ssoview";
import {
  UNMAP_BEFORE_REMOVING,
  directoryRemoveConsequences,
  idpErrorCopy,
} from "../src/lib/idpsyncview";
import {
  auditActionLabel,
  auditChangeLabel,
  auditDetailLabel,
  auditDetailText,
} from "../src/lib/auditview";
import { ssoTestOutcomeText } from "../src/lib/ssoerrors";
import { isEnterprisePath } from "../src/lib/edition";

describe("D15: the result of a test sign-in", () => {
  it("success says that nothing happened to anybody, and names no one", () => {
    expect(SSO_TEST_WORKED).toBe(
      "The test sign-in worked. Nobody was signed in and nothing was changed.",
    );
    expect(ssoProviderTestText("verified")).toBe(SSO_TEST_WORKED);
    expect(SSO_TEST_WORKED).not.toMatch(/@/);
  });

  it("the failures of a sign-in read as on the sign-in page", () => {
    for (const code of [
      "sso_consent_denied",
      "sso_provider_refused",
      "sso_verification_failed",
      "idp_email_unverified",
      "sso_domain_not_allowed",
      "sso_not_configured",
      "sso_discovery_failed",
    ])
      expect(ssoProviderTestText(code)).toBe(SSO_LOGIN_ERRORS[code]);
  });

  it("the two that are about the administrator's own session have their own sentences", () => {
    expect(ssoProviderTestText("sso_test_stale")).toBe(
      "The test was started in another session, or you signed out. Start it again.",
    );
    expect(ssoProviderTestText("forbidden")).toBe(
      "You no longer have permission to change sign-in settings.",
    );
  });

  it("anything else is a sentence for an administrator, never the code", () => {
    for (const code of ["sso_failed", "something_internal"]) {
      expect(ssoProviderTestText(code)).not.toContain(code);
      expect(ssoProviderTestText(code)).not.toMatch(/sign in with your password/);
      expect(ssoProviderTestText(code)).toMatch(/\.$/);
    }
    expect(ssoProviderTestText("sso_failed")).toBe(ssoProviderTestText("something_internal"));
  });

  it("is read from the address with the provider it belongs to", () => {
    expect(
      readSsoTestResult(
        "?section=authentication&sso_test=verified&sso_org=org-1&sso_provider=microsoft",
      ),
    ).toEqual({ result: "verified", orgId: "org-1", provider: "microsoft", flow: null, connectionId: null });
    expect(
      readSsoTestResult(
        "?sso_provider=microsoft&sso_org=org-1&sso_test=verified&section=authentication&sso_flow=test",
      ),
    ).toEqual({ result: "verified", orgId: "org-1", provider: "microsoft", flow: "test", connectionId: null });
    // A connection test or a link has no provider: it belongs to the connections and link panels.
    expect(
      readSsoTestResult("?section=authentication&sso_test=linked&sso_org=org-1"),
    ).toEqual({ result: "linked", orgId: "org-1", provider: null, flow: null, connectionId: null });
    expect(
      readSsoTestResult("?sso_connection=c-1&sso_org=org-1&sso_test=verified")?.connectionId,
    ).toBe("c-1");
    expect(readSsoTestResult("?section=authentication")).toBeNull();
    // Only the two providers that have this test.
    expect(
      readSsoTestResult("?sso_test=verified&sso_org=o&sso_provider=okta")?.provider,
    ).toBeNull();
  });

  it("a result is a test's only when the server says so with sso_flow=test", () => {
    const test = (result: string) =>
      readSsoTestResult(`?sso_flow=test&sso_test=${result}&sso_org=org-1&sso_provider=google`);
    const link = (result: string) =>
      readSsoTestResult(`?sso_test=${result}&sso_org=org-1&sso_provider=google`);
    for (const code of ["verified", "sso_consent_denied", "sso_verification_failed", "sso_failed", "forbidden"]) {
      expect(test(code)?.flow).toBe("test");
      expect(isProviderTestResult(test(code))).toBe(true);
      // A link of the same provider returns with the same parameters, minus the flow.
      expect(link(code)?.flow).toBeNull();
      expect(isProviderTestResult(link(code))).toBe(false);
    }
    expect(isProviderTestResult(link("linked"))).toBe(false);
    // Another value of the parameter is not a test, and a test of something else is not a provider's.
    expect(
      isProviderTestResult(
        readSsoTestResult("?sso_flow=link&sso_test=verified&sso_org=org-1&sso_provider=google"),
      ),
    ).toBe(false);
    expect(
      isProviderTestResult(readSsoTestResult("?sso_flow=test&sso_test=verified&sso_org=org-1")),
    ).toBe(false);
    expect(isProviderTestResult(null)).toBe(false);
  });

  it("every result has one owner, so it is shown once", () => {
    const owner = (query: string) => ssoResultOwner(readSsoTestResult(query));
    // A test of Google or Microsoft sign-in: that provider's row.
    expect(owner("?sso_flow=test&sso_provider=google&sso_org=o&sso_test=verified")).toBe("provider-row");
    expect(owner("?sso_flow=test&sso_provider=google&sso_org=o&sso_test=sso_failed")).toBe("provider-row");
    // A link of Google or Microsoft: the link panel, never the connections panel.
    expect(owner("?sso_provider=google&sso_org=o&sso_test=linked")).toBe("links");
    expect(owner("?sso_provider=google&sso_org=o&sso_test=sso_consent_denied")).toBe("links");
    // A connection: its test belongs to the connections panel, its link to the link panel.
    expect(owner("?sso_connection=c&sso_org=o&sso_test=verified")).toBe("connections");
    expect(owner("?sso_connection=c&sso_org=o&sso_test=linked")).toBe("links");
    expect(owner("?sso_connection=c&sso_org=o&sso_test=sso_link_required")).toBe("links");
    // Any other failure of a connection flow is sent by both its test and its link with the same
    // address: the connections panel shows it when there is one, the link panel when there is not.
    expect(owner("?sso_connection=c&sso_org=o&sso_test=sso_consent_denied")).toBe("connection-flow");
    expect(owner("?sso_connection=c&sso_org=o&sso_test=sso_failed")).toBe("connection-flow");
    expect(owner("")).toBeNull();
  });

  it("the connection parameter is taken out of the address with the others", () => {
    expect(
      withoutSsoTestParams(
        "/settings?section=authentication&sso_connection=c-1&sso_org=org-1&sso_test=verified",
      ),
    ).toBe("/settings?section=authentication");
  });

  it("the handled parameters are taken out of the address and nothing else is", () => {
    expect(
      withoutSsoTestParams(
        "/settings?section=authentication&sso_flow=test&sso_test=verified&sso_org=org-1&sso_provider=google#x",
      ),
    ).toBe("/settings?section=authentication#x");
    expect(withoutSsoTestParams("/settings?sso_test=a&sso_org=b&sso_provider=c&sso_flow=test")).toBe(
      "/settings",
    );
  });

  it("says why the button is disabled and what to do with a disabled configuration", () => {
    expect(SAVE_BEFORE_TESTING).toBe("Save your changes before testing.");
    expect(TEST_BEFORE_ENABLING).toBe("Test it before you enable it.");
  });

  it("a test that cannot start has a sentence by code, and never the server's message", () => {
    expect(ssoTestStartErrorCopy("sso_tenant_required")).toMatch(/tenant ID/);
    expect(ssoTestStartErrorCopy("sso_discovery_failed")).toBe(
      SSO_LOGIN_ERRORS.sso_discovery_failed,
    );
    expect(ssoTestStartErrorCopy("sso_not_configured")).toBe(
      "Save the configuration before testing it.",
    );
    expect(ssoTestStartErrorCopy("internal")).toBe("The test could not be started.");
    expect(ssoTestStartErrorCopy(undefined)).toBe("The test could not be started.");
  });
});

describe("D15: unsaved changes", () => {
  const view = {
    client_id: "app-1",
    tenant_id: "tenant-1",
    enabled: true,
    allowed_domains: ["example.com"],
  };
  const form = {
    clientId: "app-1",
    clientSecret: "",
    tenantId: "tenant-1",
    enabled: true,
    domains: "example.com",
  };

  it("what was read from the server is not a change", () => {
    expect(ssoConfigDirty(view, form)).toBe(false);
    expect(ssoConfigDirty(view, { ...form, clientId: " app-1 ", tenantId: " tenant-1" })).toBe(false);
    expect(ssoConfigDirty(view, { ...form, domains: "Example.com, " })).toBe(false);
    expect(
      ssoConfigDirty({ ...view, tenant_id: undefined, allowed_domains: undefined }, { ...form, tenantId: "", domains: "" }),
    ).toBe(false);
  });

  it("every field counts, the secret too", () => {
    expect(ssoConfigDirty(view, { ...form, clientId: "app-2" })).toBe(true);
    expect(ssoConfigDirty(view, { ...form, clientSecret: "x" })).toBe(true);
    expect(ssoConfigDirty(view, { ...form, tenantId: "tenant-2" })).toBe(true);
    expect(ssoConfigDirty(view, { ...form, enabled: false })).toBe(true);
    expect(ssoConfigDirty(view, { ...form, domains: "example.org" })).toBe(true);
  });
});

describe("D16: what a removal says first", () => {
  it("sign-in settings", () => {
    expect(ssoRemoveConsequences("Microsoft")).toEqual([
      "The configuration and its stored secret are deleted.",
      "People keep their link to their provider account. Configure the same tenant again and they can sign in as before.",
      "Until then they cannot sign in with Microsoft.",
    ]);
    expect(ssoRemoveConsequences("Google")[2]).toBe(
      "Until then they cannot sign in with Google.",
    );
    expect(SSO_DISABLE_BEFORE_REMOVING).toBe("Disable sign-in before removing it.");
    expect(ssoRemoveErrorCopy("sso_enabled")).toBe(SSO_DISABLE_BEFORE_REMOVING);
    expect(ssoRemoveErrorCopy("internal")).toBe("Could not remove the sign-in settings.");
  });

  it("a connection: how many people, in the singular and the plural", () => {
    expect(connectionUsageSentence(0, 0)).toBe("Nobody signs in through this connection.");
    expect(connectionUsageSentence(12, 3)).toBe(
      "12 people sign in through this connection. 3 of them have no password and will need an invitation or a password reset.",
    );
    expect(connectionUsageSentence(12, 1)).toBe(
      "12 people sign in through this connection. 1 of them has no password and will need an invitation or a password reset.",
    );
    expect(connectionUsageSentence(1, 1)).toBe(
      "1 person signs in through this connection. They have no password and will need an invitation or a password reset.",
    );
    expect(connectionUsageSentence(1, 0)).toBe(
      "1 person signs in through this connection. They have a password.",
    );
    expect(connectionUsageSentence(5, 0)).toBe(
      "5 people sign in through this connection. All of them have a password.",
    );
    expect(CONNECTION_DISABLE_BEFORE_REMOVING).toBe(
      "Disable the connection before removing it.",
    );
  });

  it("directory sync, and what else it means for Okta", () => {
    const common = [
      "The stored credential and the configuration are deleted.",
      // What stops, which a list of what is deleted does not say.
      "People already added keep their membership. Someone who is later removed or disabled in the directory is no longer removed here.",
      "Groups that were un-mapped stay as ordinary groups.",
    ];
    expect(directoryRemoveConsequences("microsoft")).toEqual(common);
    expect(directoryRemoveConsequences("google")).toEqual(common);
    expect(directoryRemoveConsequences("okta")).toEqual([
      ...common,
      "The Okta connection stops being managed by directory sync: if it is enabled, a person with a verified email who is not yet a member can then sign in and become a member.",
    ]);
    expect(UNMAP_BEFORE_REMOVING).toBe(
      "Un-map every group before removing directory sync.",
    );
    expect(idpErrorCopy("groups_mapped")).toBe(UNMAP_BEFORE_REMOVING);
  });
});

describe("D18: a failure after the provider's answer", () => {
  it("has the sentence of a sign-in that is not available", () => {
    expect(ssoLoginErrorText("sso_unavailable")).toBe(
      "Company sign-in is not available right now. Ask an administrator.",
    );
    expect(ssoLoginErrorText("sso_unavailable")).toBe(SSO_START_FALLBACK);
  });
});

describe("D19: the audit log names what changed in a sign-in configuration", () => {
  it("titles", () => {
    const titles: Record<string, string> = {
      "sso.config_updated": "Sign-in settings changed",
      "sso.config_tested": "Sign-in settings tested",
      "sso.config_removed": "Sign-in settings removed",
      "sso.connection_removed": "Sign-in connection removed",
      "idp_sync.config_removed": "Directory sync removed",
    };
    for (const [action, title] of Object.entries(titles)) {
      expect(auditActionLabel(action)).toBe(title);
      expect(auditChangeLabel({ action, details: {} })).toBe(title);
    }
  });

  it("field labels", () => {
    expect(auditDetailLabel("tenant_id")).toBe("Tenant ID");
    expect(auditDetailLabel("secret_replaced")).toBe("Secret replaced");
    expect(auditDetailLabel("outcome")).toBe("Outcome");
    expect(auditDetailLabel("linked_people")).toBe("People linked");
    expect(auditDetailLabel("issuer_url")).toBe("Issuer");
    // Keys with no label of their own still read as words.
    expect(auditDetailLabel("tool_name")).toBe("Tool name");
  });

  it("whether the secret was replaced reads Yes or No", () => {
    expect(auditDetailText("secret_replaced", true)).toBe("Yes");
    expect(auditDetailText("secret_replaced", false)).toBe("No");
    // Nothing else is reworded here.
    expect(auditDetailText("enabled", true)).toBeNull();
    expect(auditDetailText("secret_replaced", "maybe")).toBeNull();
  });
});

describe("D19: the outcome of a test reads as a phrase, not a code", () => {
  const phrases: Record<string, string> = {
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

  it("one phrase per outcome, and Failed for anything else", () => {
    for (const [code, phrase] of Object.entries(phrases))
      expect(ssoTestOutcomeText(code)).toBe(phrase);
    expect(ssoTestOutcomeText("sso_failed")).toBe("Failed");
    expect(ssoTestOutcomeText("something_new")).toBe("Failed");
  });

  it("the audit log shows the phrase for a tested configuration only", () => {
    for (const [code, phrase] of Object.entries(phrases))
      expect(auditDetailText("outcome", code, "sso.config_tested")).toBe(phrase);
    expect(auditDetailText("outcome", "sso_failed", "sso.config_tested")).toBe("Failed");
    // Another action's "outcome" is its own and is shown as recorded.
    expect(auditDetailText("outcome", "verified", "something.else")).toBeNull();
    expect(auditDetailText("outcome", "verified")).toBeNull();
    expect(auditDetailText("outcome", 3, "sso.config_tested")).toBeNull();
    expect(auditDetailText("provider", "google", "sso.config_tested")).toBeNull();
  });
});

describe("D19: the audit log names what happened to directory sync", () => {
  it("titles", () => {
    const titles: Record<string, string> = {
      "idp_sync.config_updated": "Directory sync credential saved",
      "idp_sync.group_mapped": "Directory group mapped",
      "idp_sync.group_unmapped": "Directory group un-mapped",
      "idp_sync.activation_changed": "Directory sync paused or resumed",
      "idp_sync.config_removed": "Directory sync removed",
      "group.member_synced_added": "Member added by directory sync",
      "group.member_synced_removed": "Member removed by directory sync",
    };
    for (const [action, title] of Object.entries(titles)) {
      expect(auditActionLabel(action)).toBe(title);
      expect(auditChangeLabel({ action, details: {} })).toBe(title);
    }
  });

  it("field labels of a mapping, and only of a mapping", () => {
    const mapped = "idp_sync.group_mapped";
    expect(auditDetailLabel("idp_group_id", mapped)).toBe("Directory group ID");
    expect(auditDetailLabel("group_name", mapped)).toBe("Tunnex group");
    expect(auditDetailLabel("created", mapped)).toBe("New group");
    expect(auditDetailLabel("members_removed", "idp_sync.group_unmapped")).toBe(
      "Members removed",
    );
    // "created" on any other event is that event's own word.
    expect(auditDetailLabel("created", "something.else")).toBe("Created");
    expect(auditDetailLabel("created")).toBe("Created");
    expect(auditDetailLabel("group_name", "something.else")).toBe("Group name");
  });

  it("Yes and No, and the directory by its name", () => {
    expect(auditDetailText("created", true, "idp_sync.group_mapped")).toBe("Yes");
    expect(auditDetailText("created", false, "idp_sync.group_mapped")).toBe("No");
    expect(auditDetailText("enabled", true, "idp_sync.activation_changed")).toBe("Yes");
    expect(auditDetailText("enabled", false, "idp_sync.activation_changed")).toBe("No");
    for (const action of [
      "idp_sync.config_updated",
      "idp_sync.group_mapped",
      "idp_sync.group_unmapped",
      "idp_sync.config_removed",
    ]) {
      expect(auditDetailText("provider", "microsoft", action)).toBe("Microsoft Entra");
      expect(auditDetailText("provider", "google", action)).toBe("Google Workspace");
      expect(auditDetailText("provider", "okta", action)).toBe("Okta");
      expect(auditDetailText("provider", "something", action)).toBeNull();
    }
    // A sign-in provider is not a directory: "microsoft" there is Microsoft sign-in, as recorded.
    expect(auditDetailText("provider", "microsoft", "sso.config_updated")).toBeNull();
    expect(auditDetailText("created", true, "something.else")).toBeNull();
  });
});

describe("what Okta and Google need for directory sync", () => {
  it("Okta has its list", async () => {
    const { PROVIDER_NEEDS } = await import("../src/lib/ssoview");
    expect(PROVIDER_NEEDS["okta-directory"]).toEqual([
      "A separate API Services application, not the one used for sign-in.",
      "Public key / Private key client authentication with this key, DPoP not required.",
      "Okta API scopes okta.users.read and okta.groups.read.",
      "A read-only administrator role for the application.",
    ]);
  });

  it("Google names the key policy that blocks a new organization", async () => {
    const { PROVIDER_NEEDS } = await import("../src/lib/ssoview");
    const google = PROVIDER_NEEDS["google-directory"].join(" ");
    expect(google).toMatch(/iam\.managed\.disableServiceAccountKeyCreation/);
    expect(google).toMatch(/organization policy administrator/i);
    expect(google).toMatch(/Admin SDK API enabled/);
    expect(google).toMatch(/admin\.directory\.group\.readonly/);
    expect(google).toMatch(/admin\.directory\.user\.readonly/);
  });
});

describe("the test endpoint is an enterprise path", () => {
  it("is registered", () => {
    expect(isEnterprisePath("/api/v1/organizations/{orgId}/sso/{provider}/test")).toBe(true);
  });
});
