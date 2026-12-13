// SSO-UX-1 D15, D16: testing Google and Microsoft sign-in, and removing what was configured. Each
// component is mounted by itself with a fake client.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";

const { get, post } = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
// SsoSelfLink reads the module's client; everything else below is handed a fake.
vi.mock("../src/lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: get, POST: post } };
});

import type { api } from "../src/lib/api";
import { IdpSyncSection, SsoProvider } from "../src/pages/Settings";
import { SsoSelfLink } from "../src/components/SsoSelfLink";
import {
  SsoConnections,
  type SsoConnectionTransport,
} from "../src/components/SsoConnections";

const realLocation = window.location;
beforeEach(() => {
  get.mockReset();
  post.mockReset();
  get.mockResolvedValue({ data: { items: [] } });
});
afterEach(() => {
  cleanup();
  Object.defineProperty(window, "location", { configurable: true, value: realLocation });
  window.history.replaceState({}, "", "/");
});
/** The address a test of Google or Microsoft sign-in returns to: the server marks it with `sso_flow=test`. */
const testReturn = (result: string, provider = "microsoft", orgId = "org-1") =>
  `/settings?section=authentication&sso_flow=test&sso_org=${orgId}&sso_provider=${provider}&sso_test=${result}`;

type Answer = { data?: unknown; error?: unknown; response?: unknown };
const refusal = (code: string, message = "server words") => ({
  error: { error: { code, message } },
});
const view = {
  provider: "microsoft",
  client_id: "app-1111",
  tenant_id: "tenant-9999",
  enabled: false,
  secret_fingerprint: "fp-1",
  updated_at: new Date(Date.now() - 3600_000).toISOString(),
};
function ssoClient(read: Answer) {
  let stored = read;
  const client = {
    GET: vi.fn(async (): Promise<Answer> => stored),
    PUT: vi.fn(async (): Promise<Answer> => ({ data: {} })),
    POST: vi.fn(async (_path: string): Promise<Answer> => ({
      data: { redirect_url: "https://login.example.com/authorize?x=1" },
    })),
    DELETE: vi.fn(async (_path: string): Promise<Answer> => {
      stored = refusal("sso_not_configured");
      return { data: undefined };
    }),
  };
  return client;
}
function mountSso(
  client: ReturnType<typeof ssoClient>,
  provider: "google" | "microsoft" = "microsoft",
) {
  return render(
    <SsoProvider
      orgId="org-1"
      provider={provider}
      canEdit
      publicBaseUrl="https://vpn.example.com"
      ssoAPI={client as unknown as typeof api}
    />,
  );
}
async function openDialog(name = "Manage") {
  fireEvent.click(await screen.findByRole("button", { name }));
  return within(await screen.findByRole("dialog"));
}
/** The text of whatever the control's `aria-describedby` points at. */
function describedBy(control: HTMLElement): string {
  return (control.getAttribute("aria-describedby") ?? "")
    .split(/\s+/)
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent ?? "")
    .join(" ");
}

describe("D15: Test sign-in", () => {
  it("is not offered before a configuration is saved", async () => {
    mountSso(ssoClient(refusal("sso_not_configured")));
    const dialog = await openDialog("Configure");
    expect(dialog.queryByRole("button", { name: "Test sign-in" })).toBeNull();
    expect(dialog.queryByRole("button", { name: "Remove" })).toBeNull();
  });

  it("is offered for a saved configuration, with the advice for one that is not enabled", async () => {
    mountSso(ssoClient({ data: view }));
    const dialog = await openDialog();
    const test = dialog.getByRole("button", { name: "Test sign-in" }) as HTMLButtonElement;
    expect(test.disabled).toBe(false);
    expect(dialog.getByText("Test it before you enable it.")).toBeTruthy();
  });

  it("an enabled configuration can be tested too, without the advice", async () => {
    mountSso(ssoClient({ data: { ...view, enabled: true } }));
    const dialog = await openDialog();
    expect(
      (dialog.getByRole("button", { name: "Test sign-in" }) as HTMLButtonElement).disabled,
    ).toBe(false);
    expect(dialog.queryByText("Test it before you enable it.")).toBeNull();
  });

  it("is disabled while the dialog holds unsaved changes, and says why", async () => {
    const client = ssoClient({ data: view });
    mountSso(client);
    const dialog = await openDialog();
    const test = dialog.getByRole("button", { name: "Test sign-in" }) as HTMLButtonElement;
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "app-2222" },
    });
    expect(test.disabled).toBe(true);
    expect(describedBy(test)).toContain("Save your changes before testing.");
    expect(dialog.getByText("Save your changes before testing.")).toBeTruthy();
    // Put back, it can be tested again: what is tested is what is saved.
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "app-1111" },
    });
    expect(test.disabled).toBe(false);
    expect(dialog.queryByText("Save your changes before testing.")).toBeNull();
    expect(client.POST).not.toHaveBeenCalled();
  });

  it("sends the browser to the provider", async () => {
    const assign = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...realLocation, origin: realLocation.origin, search: "", assign },
    });
    const client = ssoClient({ data: view });
    mountSso(client);
    const dialog = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Test sign-in" }));
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith("https://login.example.com/authorize?x=1"),
    );
    // Nothing is kept in the browser: the server marks the return of a test.
    expect(window.sessionStorage.length).toBe(0);
    expect(client.POST).toHaveBeenCalledWith(
      "/api/v1/organizations/{orgId}/sso/{provider}/test",
      { params: { path: { orgId: "org-1", provider: "microsoft" } } },
    );
  });

  it("a test that cannot start says why inside the dialog, in the console's words", async () => {
    for (const [code, sentence] of [
      ["sso_discovery_failed", "The identity provider could not be reached. Try again in a few minutes."],
      ["sso_not_configured", "Save the configuration before testing it."],
      ["internal", "The test could not be started."],
    ]) {
      const client = ssoClient({ data: view });
      client.POST.mockResolvedValue(refusal(code, "pq: connection refused"));
      mountSso(client);
      const dialog = await openDialog();
      fireEvent.click(dialog.getByRole("button", { name: "Test sign-in" }));
      expect((await dialog.findByRole("alert")).textContent).toBe(sentence);
      expect(screen.queryByText(/pq:/)).toBeNull();
      cleanup();
    }
  });
});

describe("D15: where the result of a test is shown", () => {
  const connections: SsoConnectionTransport = {
    list: vi.fn().mockResolvedValue([]),
    save: vi.fn(),
    test: vi.fn(),
    activate: vi.fn(),
    usage: vi.fn(),
    remove: vi.fn(),
  };
  function page() {
    return render(
      <>
        <SsoSelfLink orgId="org-1" />
        <SsoProvider
          orgId="org-1"
          provider="google"
          canEdit
          ssoAPI={ssoClient({ data: { ...view, provider: "google", tenant_id: undefined } }) as unknown as typeof api}
        />
        <SsoProvider
          orgId="org-1"
          provider="microsoft"
          canEdit
          ssoAPI={ssoClient({ data: view }) as unknown as typeof api}
        />
        <SsoConnections orgId="org-1" canEdit transport={connections} />
      </>,
    );
  }
  const worked = "The test sign-in worked. Nobody was signed in and nothing was changed.";

  it("once, on the row of the provider that was tested, and the address is cleaned", async () => {
    window.history.replaceState({}, "", testReturn("verified"));
    page();
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(within(row).getByText(worked).getAttribute("role")).toBe("status");
    await screen.findByText(/No custom connections yet/);
    expect(screen.getAllByText(worked)).toHaveLength(1);
    // Neither panel that also reads `sso_test` shows a sentence of its own for it.
    expect(screen.queryByText(/Sign-in verified/)).toBeNull();
    expect(screen.queryByText(/Link company sign-in/)).toBeNull();
    expect(within(screen.getByTestId("sso-row-google")).queryByRole("status")).toBeNull();
    await waitFor(() =>
      expect(window.location.search).toBe("?section=authentication"),
    );
  });

  it("is in the dialog too when it is opened again", async () => {
    window.history.replaceState({}, "", testReturn("verified"));
    mountSso(ssoClient({ data: view }));
    const dialog = await openDialog();
    expect(dialog.getByText(worked)).toBeTruthy();
  });

  it("a failed test is a sentence on the row", async () => {
    for (const [result, sentence] of [
      ["sso_test_stale", "The test was started in another session, or you signed out. Start it again."],
      ["forbidden", "You no longer have permission to change sign-in settings."],
      ["sso_provider_refused", "Your identity provider refused this sign-in. Ask your administrator whether you are assigned to Tunnex there."],
      ["sso_failed", "The test sign-in could not be completed. Check the client ID, the secret and the redirect URI, then test again."],
    ]) {
      window.history.replaceState({}, "", testReturn(result));
      mountSso(ssoClient({ data: view }));
      const row = await screen.findByTestId("sso-row-microsoft");
      expect((await within(row).findByRole("status")).textContent).toBe(sentence);
      // Read once: the parameters, `sso_flow` with them, are gone.
      await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
      cleanup();
    }
  });

  it("a failed test is shown on its row and by nobody else", async () => {
    window.history.replaceState({}, "", testReturn("sso_consent_denied"));
    page();
    const row = await screen.findByTestId("sso-row-microsoft");
    expect((await within(row).findByRole("status")).textContent).toContain(
      "cancelled or refused",
    );
    await screen.findByText(/No custom connections yet/);
    expect(screen.getAllByText(/cancelled or refused/)).toHaveLength(1);
    expect(screen.queryByText(/Link company sign-in/)).toBeNull();
  });

  it("verified without sso_flow is not a provider test: it is not shown on the row", async () => {
    window.history.replaceState(
      {},
      "",
      "/settings?section=authentication&sso_test=verified&sso_org=org-1&sso_provider=microsoft",
    );
    page();
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(within(row).queryByRole("status")).toBeNull();
    expect(screen.queryByText(worked)).toBeNull();
  });

  it("a failed LINK of the same provider is not the row's: it stays with the link panel", async () => {
    // A link returns with the same parameters as a test, without `sso_flow`.
    window.history.replaceState(
      {},
      "",
      "/settings?section=authentication&sso_test=sso_consent_denied&sso_org=org-1&sso_provider=microsoft",
    );
    page();
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(within(row).queryByRole("status")).toBeNull();
    const link = within(screen.getByRole("region", { name: "Link company sign-in" }));
    expect(link.getByRole("status").textContent).toContain("cancelled or refused");
    // Its owner, the link panel, has read it and cleaned the address.
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
  });

  it("a result for another organization or another provider is not this row's", async () => {
    window.history.replaceState({}, "", testReturn("verified", "microsoft", "org-2"));
    mountSso(ssoClient({ data: view }));
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(within(row).queryByRole("status")).toBeNull();
    // Not this row's to remove either.
    expect(window.location.search).toContain("sso_test=verified");
  });

  it("a connection test, which names no provider, still belongs to the connections panel", async () => {
    window.history.replaceState(
      {},
      "",
      "/settings?section=authentication&sso_test=verified&sso_org=org-1",
    );
    page();
    const panel = within(await screen.findByRole("region", { name: "Company single sign-on" }));
    expect(
      await panel.findByText("Sign-in verified. Review the connection below before enabling it."),
    ).toBeTruthy();
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(screen.queryByText(worked)).toBeNull();
    // Its owner, the connections panel, has read it and cleaned the address.
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
  });
});

describe("D16: removing Google or Microsoft sign-in", () => {
  it("is refused while sign-in is enabled, with what to do first", async () => {
    const client = ssoClient({ data: { ...view, enabled: true } });
    mountSso(client);
    const dialog = await openDialog();
    const remove = dialog.getByRole("button", { name: "Remove" }) as HTMLButtonElement;
    expect(remove.disabled).toBe(true);
    expect(describedBy(remove)).toContain("Disable sign-in before removing it.");
    expect(dialog.getByText("Disable sign-in before removing it.")).toBeTruthy();
  });

  it("asks for the provider's name, says what happens, and then removes", async () => {
    const client = ssoClient({ data: view });
    mountSso(client);
    const dialog = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Remove" }));
    const confirm = within(dialog.getByTestId("sso-remove-microsoft"));
    expect(confirm.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "The configuration and its stored secret are deleted.",
      "People keep their link to their provider account. Configure the same tenant again and they can sign in as before.",
      "Until then they cannot sign in with Microsoft.",
    ]);
    const go = confirm.getByRole("button", { name: "Remove sign-in" }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    const field = confirm.getByLabelText("Type Microsoft to confirm");
    fireEvent.change(field, { target: { value: "Micro" } });
    expect(go.disabled).toBe(true);
    fireEvent.change(field, { target: { value: " microsoft " } });
    expect(go.disabled).toBe(false);
    fireEvent.click(go);
    await waitFor(() => expect(client.DELETE).toHaveBeenCalledOnce());
    expect(client.DELETE).toHaveBeenCalledWith(
      "/api/v1/organizations/{orgId}/sso/{provider}",
      { params: { path: { orgId: "org-1", provider: "microsoft" } } },
    );
    // The dialog closes, and the row says nothing is configured.
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const row = screen.getByTestId("sso-row-microsoft");
    expect(row.textContent).toContain("Not configured");
    expect(row.textContent).not.toContain("app-1111");
    expect(within(row).getByRole("button", { name: "Configure" })).toBeTruthy();
  });

  it("Back leaves everything as it was", async () => {
    const client = ssoClient({ data: view });
    mountSso(client);
    const dialog = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Remove" }));
    fireEvent.click(
      within(dialog.getByTestId("sso-remove-microsoft")).getByRole("button", { name: "Back" }),
    );
    expect(dialog.queryByTestId("sso-remove-microsoft")).toBeNull();
    expect(client.DELETE).not.toHaveBeenCalled();
    expect(dialog.getByRole("button", { name: "Remove" })).toBeTruthy();
  });

  it("each refusal is a sentence inside the dialog", async () => {
    for (const [code, sentence] of [
      ["sso_enabled", "Disable sign-in before removing it."],
      ["internal", "Could not remove the sign-in settings."],
    ]) {
      const client = ssoClient({ data: view });
      client.DELETE.mockResolvedValue(refusal(code, "pq: connection refused"));
      mountSso(client);
      const dialog = await openDialog();
      fireEvent.click(dialog.getByRole("button", { name: "Remove" }));
      const confirm = within(dialog.getByTestId("sso-remove-microsoft"));
      fireEvent.change(confirm.getByLabelText("Type Microsoft to confirm"), {
        target: { value: "Microsoft" },
      });
      fireEvent.click(confirm.getByRole("button", { name: "Remove sign-in" }));
      expect((await dialog.findByRole("alert")).textContent).toBe(sentence);
      expect(screen.getAllByRole("alert")).toHaveLength(1);
      expect(screen.queryByText(/pq:/)).toBeNull();
      cleanup();
    }
  });
});

const connection = {
  id: "22222222-2222-4222-8222-222222222222",
  org_id: "org-1",
  name: "Workforce",
  provider: "okta" as const,
  issuer_url: "https://company.okta.com",
  client_id: "client",
  enabled: false,
  revision: 3,
  verified: true,
  updated_at: "2026-09-06T00:00:00Z",
  callback_url: "https://vpn.example.com/api/v1/auth/sso-connections/callback",
  login_url: "https://vpn.example.com/login?connection=connection",
};
function connectionTransport(over: Partial<typeof connection> = {}) {
  let items = [{ ...connection, ...over }];
  return {
    list: vi.fn(async () => items),
    save: vi.fn(),
    test: vi.fn(),
    activate: vi.fn(),
    usage: vi.fn(async () => ({ linked_people: 12, without_password: 3 })),
    remove: vi.fn(async () => {
      items = [];
    }),
  } satisfies SsoConnectionTransport;
}

describe("D16: removing a connection", () => {
  async function manage(transport: SsoConnectionTransport) {
    render(<SsoConnections orgId="org-1" canEdit transport={transport} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    return screen.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement;
  }

  it("is refused while the connection is enabled, with what to do first", async () => {
    const remove = await manage(connectionTransport({ enabled: true }));
    expect(remove.disabled).toBe(true);
    expect(describedBy(remove)).toContain("Disable the connection before removing it.");
  });

  it("is offered on a disabled connection that was never verified too", async () => {
    const remove = await manage(connectionTransport({ verified: false }));
    expect(remove.disabled).toBe(false);
  });

  it("says how many people use it, asks for its name, and removes it", async () => {
    const transport = connectionTransport();
    fireEvent.click(await manage(transport));
    const confirm = within(await screen.findByTestId("sso-connection-remove"));
    expect(
      await confirm.findByText(
        "12 people sign in through this connection. 3 of them have no password and will need an invitation or a password reset.",
      ),
    ).toBeTruthy();
    expect(transport.usage).toHaveBeenCalledWith("org-1", connection.id);
    const go = confirm.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.change(confirm.getByLabelText("Type Workforce to confirm"), {
      target: { value: "Workforce" },
    });
    expect(go.disabled).toBe(false);
    fireEvent.click(go);
    await waitFor(() => expect(transport.remove).toHaveBeenCalledWith("org-1", connection.id));
    await screen.findByText(/No custom connections yet/);
    expect(screen.queryByText("Workforce")).toBeNull();
    expect(screen.queryByLabelText("SSO connection setup")).toBeNull();
  });

  it("says when nobody uses it", async () => {
    const transport = connectionTransport();
    transport.usage.mockResolvedValue({ linked_people: 0, without_password: 0 });
    fireEvent.click(await manage(transport));
    expect(
      await screen.findByText("Nobody signs in through this connection."),
    ).toBeTruthy();
  });

  it("does not remove before the count is known", async () => {
    const transport = connectionTransport();
    transport.usage.mockRejectedValue(new Error("Cannot count"));
    fireEvent.click(await manage(transport));
    const confirm = within(await screen.findByTestId("sso-connection-remove"));
    expect(
      await confirm.findByText(
        "The people who sign in through this connection could not be counted.",
      ),
    ).toBeTruthy();
    fireEvent.change(confirm.getByLabelText("Type Workforce to confirm"), {
      target: { value: "Workforce" },
    });
    expect(
      (confirm.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    // And it can be counted again.
    transport.usage.mockResolvedValue({ linked_people: 1, without_password: 1 });
    fireEvent.click(confirm.getByRole("button", { name: "Count again" }));
    expect(
      await confirm.findByText(
        "1 person signs in through this connection. They have no password and will need an invitation or a password reset.",
      ),
    ).toBeTruthy();
  });

  it("a connection that directory sync uses shows the server's sentence", async () => {
    const transport = connectionTransport();
    transport.remove.mockRejectedValue(
      new Error("Directory sync uses this connection. Remove directory sync for Okta first."),
    );
    fireEvent.click(await manage(transport));
    const confirm = within(await screen.findByTestId("sso-connection-remove"));
    await confirm.findByText(/12 people/);
    fireEvent.change(confirm.getByLabelText("Type Workforce to confirm"), {
      target: { value: "Workforce" },
    });
    fireEvent.click(confirm.getByRole("button", { name: "Remove connection" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Directory sync uses this connection. Remove directory sync for Okta first.",
    );
    // Still listed.
    expect(screen.getAllByText("Workforce").length).toBeGreaterThan(0);
  });

  it("a reader cannot remove", async () => {
    render(<SsoConnections orgId="org-1" canEdit={false} transport={connectionTransport()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    expect(
      (screen.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });
});

type Health = Record<string, unknown>;
const health: Health = {
  provider: "microsoft",
  enabled: true,
  client_id: "dir-app-2222",
  provisioning_allowed: true,
  sync_health: "ok",
  last_sync_ok: true,
  last_sync_at: new Date().toISOString(),
};
function directoryClient(start: Health, groups: unknown[] = [], directory: Answer = { data: { groups: [] } }) {
  let stored: Health | null = start;
  return {
    GET: vi.fn(async (path: string): Promise<Answer> =>
      path.endsWith("/health")
        ? stored
          ? { data: stored }
          : refusal("idp_sync_not_configured")
        : path.endsWith("/directory-groups")
          ? directory
          : path.endsWith("sso-connections")
            ? { data: { items: [] } }
            : { data: groups },
    ),
    PUT: vi.fn(async (): Promise<Answer> => ({ data: stored })),
    POST: vi.fn(async (): Promise<Answer> => ({ data: stored })),
    DELETE: vi.fn(async (_path: string): Promise<Answer> => {
      stored = null;
      return { data: undefined };
    }),
  };
}
function mountDirectory(
  client: ReturnType<typeof directoryClient>,
  provider: "google" | "microsoft" | "okta" = "microsoft",
) {
  return render(
    <IdpSyncSection
      orgId="org-1"
      provider={provider}
      role="owner"
      isEnterprise
      canEdit
      directoryAPI={client as unknown as typeof api}
    />,
  );
}
const mappedGroup = {
  id: "g-1",
  name: "Engineering",
  origin: "idp_sync",
  idp_provider: "microsoft",
  idp_group_id: "aaaa-1111",
};

describe("D16: removing directory sync", () => {
  it("is refused while a group is mapped, with what to do first", async () => {
    mountDirectory(directoryClient(health, [mappedGroup]));
    const dialog = await openDialog();
    await dialog.findByText("Engineering");
    const remove = dialog.getByRole("button", {
      name: "Remove directory sync",
    }) as HTMLButtonElement;
    expect(remove.disabled).toBe(true);
    expect(describedBy(remove)).toContain(
      "Un-map every group before removing directory sync.",
    );
  });

  it("asks for the directory's name, says what happens, and then removes", async () => {
    const client = directoryClient(health);
    mountDirectory(client);
    const dialog = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Remove directory sync" }));
    const confirm = within(dialog.getByTestId("idp-remove-microsoft"));
    expect(confirm.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "The stored credential and the configuration are deleted.",
      "People already added keep their membership. Someone who is later removed or disabled in the directory is no longer removed here.",
      "Groups that were un-mapped stay as ordinary groups.",
    ]);
    const go = confirm.getByRole("button", {
      name: "Remove directory sync",
    }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.change(confirm.getByLabelText("Type Microsoft Entra to confirm"), {
      target: { value: "Microsoft Entra" },
    });
    fireEvent.click(go);
    await waitFor(() => expect(client.DELETE).toHaveBeenCalledOnce());
    expect(client.DELETE).toHaveBeenCalledWith(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}",
      { params: { path: { orgId: "org-1", provider: "microsoft" } } },
    );
    await dialog.findByText(/Not configured\. Connect Microsoft Entra/);
    expect(dialog.queryByTestId("idp-remove-microsoft")).toBeNull();
    expect(dialog.queryByRole("button", { name: "Remove directory sync" })).toBeNull();
    expect(screen.queryByTestId("idp-tier-microsoft")).toBeNull();
  });

  it("Okta is told what the connection becomes", async () => {
    mountDirectory(
      directoryClient({
        ...health,
        provider: "okta",
        okta_org_url: "https://acme.okta.com",
        sso_connection_id: connection.id,
      }),
      "okta",
    );
    const dialog = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Remove directory sync" }));
    const items = within(dialog.getByTestId("idp-remove-okta"))
      .getAllByRole("listitem")
      .map((li) => li.textContent);
    expect(items).toHaveLength(4);
    expect(items[3]).toBe(
      "The Okta connection stops being managed by directory sync: if it is enabled, a person with a verified email who is not yet a member can then sign in and become a member.",
    );
    expect(
      within(dialog.getByTestId("idp-remove-okta")).getByLabelText("Type Okta to confirm"),
    ).toBeTruthy();
  });

  it("each refusal is a sentence inside the dialog", async () => {
    for (const [code, sentence] of [
      ["groups_mapped", "Un-map every group before removing directory sync."],
      ["internal", "Could not complete the request."],
    ]) {
      const client = directoryClient(health);
      client.DELETE.mockResolvedValue(refusal(code, "pq: connection refused"));
      mountDirectory(client);
      const dialog = await openDialog();
      fireEvent.click(dialog.getByRole("button", { name: "Remove directory sync" }));
      const confirm = within(dialog.getByTestId("idp-remove-microsoft"));
      fireEvent.change(confirm.getByLabelText("Type Microsoft Entra to confirm"), {
        target: { value: "Microsoft Entra" },
      });
      fireEvent.click(confirm.getByRole("button", { name: "Remove directory sync" }));
      expect((await dialog.findByRole("alert")).textContent).toBe(sentence);
      expect(screen.queryByText(/pq:/)).toBeNull();
      cleanup();
    }
  });
});

describe("D10: a search that is unavailable says so in the server's sentence", () => {
  it("shows the message of directory_search_unavailable", async () => {
    mountDirectory(
      directoryClient(
        health,
        [],
        refusal("directory_search_unavailable", "Search is unavailable right now. Try again."),
      ),
    );
    const dialog = await openDialog();
    expect(
      (await dialog.findByTestId("idp-group-search-error-microsoft")).textContent,
    ).toBe("Search is unavailable right now. Try again.");
  });
});
