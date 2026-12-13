// SSO-UX-1 D21: with a lapsed licence an administrator still sees what is configured and can turn it
// off or remove it, and is offered nothing that adds or changes.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import type { api } from "../src/lib/api";
import { SsoProvider, UnlicensedSso } from "../src/pages/Settings";
import {
  SsoConnections,
  type SsoConnectionTransport,
} from "../src/components/SsoConnections";

afterEach(cleanup);

type Answer = { data?: unknown; error?: unknown };
const refusal = (code: string, message = "server words") => ({
  error: { error: { code, message } },
});
const microsoft = {
  provider: "microsoft",
  client_id: "app-1111",
  tenant_id: "tenant-9999",
  enabled: true,
  secret_fingerprint: "fp-1",
  updated_at: new Date(Date.now() - 3600_000).toISOString(),
};
const google = {
  provider: "google",
  client_id: "web.apps.googleusercontent.com",
  enabled: true,
  allowed_domains: ["example.com", "corp.example"],
  secret_fingerprint: "fp-2",
  updated_at: new Date(Date.now() - 3600_000).toISOString(),
};
function ssoClient(read: Answer) {
  let stored = read;
  return {
    GET: vi.fn(async (): Promise<Answer> => stored),
    PUT: vi.fn(async (_path: string, request: { body: Record<string, unknown> }): Promise<Answer> => {
      const data = (stored as { data?: Record<string, unknown> }).data;
      if (data) stored = { data: { ...data, enabled: request.body.enabled } };
      return { data: {} };
    }),
    POST: vi.fn(),
    DELETE: vi.fn(async (): Promise<Answer> => {
      stored = refusal("sso_not_configured");
      return { data: undefined };
    }),
  };
}
function mountSso(
  client: ReturnType<typeof ssoClient>,
  provider: "google" | "microsoft",
  licensed: boolean,
  onStored = vi.fn(),
) {
  render(
    <SsoProvider
      orgId="org-1"
      provider={provider}
      canEdit
      licensed={licensed}
      onStored={onStored}
      publicBaseUrl="https://vpn.example.com"
      ssoAPI={client as unknown as typeof api}
    />,
  );
  return onStored;
}
async function openDialog() {
  fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
  const element = await screen.findByRole("dialog");
  return { element, dialog: within(element) };
}
const footerButtons = (dialog: HTMLElement) =>
  [...dialog.querySelectorAll(".tnx-modal-actions button")].map((b) => b.textContent);
const describedBy = (control: HTMLElement) =>
  (control.getAttribute("aria-describedby") ?? "")
    .split(/\s+/)
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent ?? "")
    .join(" ");
const NEVER_BACK = "It cannot be turned back on until a licence is installed.";

describe("Google and Microsoft sign-in without a licence", () => {
  it("what is configured is shown, as facts and not as a form", async () => {
    const stored = mountSso(ssoClient({ data: microsoft }), "microsoft", false);
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(row.textContent).toContain("Client ID: app-1111");
    expect(row.textContent).toContain("Enabled");
    expect(stored).toHaveBeenLastCalledWith(true);
    const { element, dialog } = await openDialog();
    // Nothing that adds or changes: no fields, no secret, no Save, no test.
    expect(dialog.queryByLabelText(/client ID/i)).toBeNull();
    expect(dialog.queryByLabelText(/client secret/i)).toBeNull();
    expect(dialog.queryByLabelText(/Tenant ID/)).toBeNull();
    expect(element.querySelectorAll("input").length).toBe(0);
    expect(dialog.queryByRole("button", { name: "Save" })).toBeNull();
    expect(dialog.queryByRole("button", { name: "Test sign-in" })).toBeNull();
    expect(dialog.queryByText("Redirect URI")).toBeNull();
    // What is stored is still readable.
    expect(dialog.getByText("app-1111")).toBeTruthy();
    expect(dialog.getByText("tenant-9999")).toBeTruthy();
    // Disable and Remove are what is offered; Remove waits for Disable, as with a licence.
    expect(footerButtons(element)).toEqual(["Remove", "Close", "Disable sign-in"]);
    const remove = dialog.getByRole("button", { name: "Remove" }) as HTMLButtonElement;
    expect(remove.disabled).toBe(true);
    expect(describedBy(remove)).toContain("Disable sign-in before removing it.");
  });

  it("disabling says it cannot be undone without a licence, and sends only what is stored", async () => {
    const client = ssoClient({ data: microsoft });
    mountSso(client, "microsoft", false);
    const { element, dialog } = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Disable sign-in" }));
    const confirm = within(dialog.getByTestId("sso-disable-microsoft"));
    expect(confirm.getByRole("heading", { name: "Disable Microsoft sign-in?" })).toBeTruthy();
    expect(confirm.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "People can no longer sign in with Microsoft.",
      NEVER_BACK,
    ]);
    expect(footerButtons(element)).toEqual([]);
    expect(client.PUT).not.toHaveBeenCalled();
    fireEvent.click(confirm.getByRole("button", { name: "Disable sign-in" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    // Exactly the stored client ID and tenant, the switch off, and no secret: anything else is a
    // change, which the server refuses without a licence.
    expect(client.PUT.mock.calls[0][1].body).toEqual({
      client_id: "app-1111",
      tenant_id: "tenant-9999",
      enabled: false,
    });
    // Back on the facts, now disabled: nothing to enable, and Remove is open.
    await waitFor(() => expect(footerButtons(element)).toEqual(["Remove", "Close"]));
    expect(dialog.queryByRole("button", { name: /Enable/ })).toBeNull();
    expect((dialog.getByRole("button", { name: "Remove" }) as HTMLButtonElement).disabled).toBe(false);
    expect(screen.getByTestId("sso-row-microsoft").textContent).toContain("Disabled");
  });

  it("Google's stored domain list goes back as it is", async () => {
    const client = ssoClient({ data: google });
    mountSso(client, "google", false);
    const { dialog } = await openDialog();
    expect(dialog.getByText("example.com, corp.example")).toBeTruthy();
    fireEvent.click(dialog.getByRole("button", { name: "Disable sign-in" }));
    fireEvent.click(
      within(dialog.getByTestId("sso-disable-google")).getByRole("button", { name: "Disable sign-in" }),
    );
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    expect(client.PUT.mock.calls[0][1].body).toEqual({
      client_id: "web.apps.googleusercontent.com",
      allowed_domains: ["example.com", "corp.example"],
      enabled: false,
    });
  });

  it("a disabled configuration can be removed, with the usual confirmation", async () => {
    const client = ssoClient({ data: { ...microsoft, enabled: false } });
    const stored = mountSso(client, "microsoft", false);
    const { dialog } = await openDialog();
    expect(dialog.queryByRole("button", { name: "Disable sign-in" })).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Remove" }));
    const confirm = within(dialog.getByTestId("sso-remove-microsoft"));
    fireEvent.change(confirm.getByLabelText("Type Microsoft to confirm"), {
      target: { value: "Microsoft" },
    });
    fireEvent.click(confirm.getByRole("button", { name: "Remove sign-in" }));
    await waitFor(() => expect(client.DELETE).toHaveBeenCalledOnce());
    // Nothing is stored any more, and without a licence nothing can be configured: the row goes.
    await waitFor(() => expect(screen.queryByTestId("sso-row-microsoft")).toBeNull());
    expect(stored).toHaveBeenLastCalledWith(false);
  });

  it("a provider with nothing stored is not offered at all", async () => {
    const stored = mountSso(ssoClient(refusal("sso_not_configured")), "google", false);
    await waitFor(() => expect(stored).toHaveBeenCalledWith(false));
    expect(screen.queryByTestId("sso-row-google")).toBeNull();
    expect(screen.queryByRole("button", { name: "Configure" })).toBeNull();
  });

  it("a refusal for want of a licence is said in the dialog, with nothing to retry", async () => {
    const client = ssoClient({ data: microsoft });
    client.PUT.mockResolvedValue(refusal("edition_required", "SSO is a Tunnex Enterprise feature"));
    mountSso(client, "microsoft", false);
    const { dialog } = await openDialog();
    fireEvent.click(dialog.getByRole("button", { name: "Disable sign-in" }));
    fireEvent.click(
      within(dialog.getByTestId("sso-disable-microsoft")).getByRole("button", { name: "Disable sign-in" }),
    );
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "This needs a licence. Install a licence key, then try again.",
    );
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(screen.queryByText(/Enterprise feature/)).toBeNull();
  });

  it("with a licence the dialog is the form it was", async () => {
    mountSso(ssoClient({ data: microsoft }), "microsoft", true);
    const { element, dialog } = await openDialog();
    expect(dialog.getByLabelText("Microsoft client ID")).toBeTruthy();
    expect(footerButtons(element)).toEqual(["Remove", "Test sign-in", "Cancel", "Save"]);
    expect(dialog.queryByRole("button", { name: "Disable sign-in" })).toBeNull();
  });
});

const connection = {
  id: "22222222-2222-4222-8222-222222222222",
  org_id: "org-1",
  name: "Workforce",
  provider: "okta" as const,
  issuer_url: "https://company.okta.com",
  client_id: "client",
  enabled: true,
  revision: 3,
  verified: true,
  updated_at: "2026-09-06T00:00:00Z",
  callback_url: "https://vpn.example.com/api/v1/auth/sso-connections/callback",
  login_url: "https://vpn.example.com/login?connection=connection",
};
function transport(items: (typeof connection)[]) {
  let list = items;
  return {
    list: vi.fn(async () => list),
    save: vi.fn(),
    test: vi.fn(),
    activate: vi.fn(async (_org: string, c: typeof connection, enabled: boolean) => {
      const next = { ...c, enabled };
      list = list.map((i) => (i.id === c.id ? next : i));
      return next;
    }),
    usage: vi.fn(async () => ({ linked_people: 2, without_password: 1 })),
    remove: vi.fn(async () => {
      list = [];
    }),
    directoryConnection: vi.fn(async () => null),
  } satisfies SsoConnectionTransport;
}

describe("connections without a licence", () => {
  it("are listed, with nothing that adds, edits, tests or enables", async () => {
    const t = transport([connection]);
    render(<SsoConnections orgId="org-1" canEdit licensed={false} transport={t} />);
    expect(await screen.findByText("Workforce")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Add connection/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    for (const name of [/Edit configuration/, /Test sign-in/, /Enable connection/, /Save and continue/])
      expect(screen.queryByRole("button", { name })).toBeNull();
    expect(screen.queryByLabelText("Client secret")).toBeNull();
    expect(screen.getByRole("button", { name: "Disable connection" })).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("disabling is confirmed with what it means, and calls activation with the switch off", async () => {
    const t = transport([connection]);
    render(<SsoConnections orgId="org-1" canEdit licensed={false} transport={t} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    fireEvent.click(screen.getByRole("button", { name: "Disable connection" }));
    const confirm = within(screen.getByTestId("sso-connection-disable"));
    expect(confirm.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "People can no longer sign in through this connection.",
      NEVER_BACK,
    ]);
    expect(t.activate).not.toHaveBeenCalled();
    fireEvent.click(confirm.getByRole("button", { name: "Disable connection" }));
    await waitFor(() => expect(t.activate).toHaveBeenCalledOnce());
    expect(t.activate.mock.calls[0][0]).toBe("org-1");
    expect(t.activate.mock.calls[0][1]).toMatchObject({ id: connection.id, revision: 3 });
    expect(t.activate.mock.calls[0][2]).toBe(false);
    // Disabled now: nothing to enable, and it can be removed.
    await waitFor(() => expect(screen.queryByTestId("sso-connection-disable")).toBeNull());
    expect(screen.queryByRole("button", { name: /Enable connection/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Disable connection" })).toBeNull();
    expect(
      (screen.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement).disabled,
    ).toBe(false);
  });

  it("a disabled connection is removed with the usual confirmation", async () => {
    const t = transport([{ ...connection, enabled: false }]);
    const count = vi.fn();
    render(
      <SsoConnections orgId="org-1" canEdit licensed={false} transport={t} onCount={count} />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove connection" }));
    const confirm = within(await screen.findByTestId("sso-connection-remove"));
    await confirm.findByText(/2 people/);
    fireEvent.change(confirm.getByLabelText("Type Workforce to confirm"), {
      target: { value: "Workforce" },
    });
    fireEvent.click(confirm.getByRole("button", { name: "Remove connection" }));
    await waitFor(() => expect(t.remove).toHaveBeenCalledWith("org-1", connection.id));
    // The last one is gone: without a licence there is nothing left to show, and nothing to add.
    await waitFor(() => expect(count).toHaveBeenLastCalledWith(0));
    expect(screen.queryByRole("region", { name: "Company single sign-on" })).toBeNull();
  });

  it("a refusal for want of a licence is said in the confirmation, with nothing to retry", async () => {
    const t = transport([connection]);
    t.activate.mockRejectedValue(new Error("SSO is a Tunnex Enterprise feature"));
    render(<SsoConnections orgId="org-1" canEdit licensed={false} transport={t} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    fireEvent.click(screen.getByRole("button", { name: "Disable connection" }));
    const confirm = within(screen.getByTestId("sso-connection-disable"));
    fireEvent.click(confirm.getByRole("button", { name: "Disable connection" }));
    expect((await confirm.findByRole("alert")).textContent).toBe(
      "SSO is a Tunnex Enterprise feature",
    );
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  it("with no connection there is nothing to show", async () => {
    const count = vi.fn();
    const { container } = render(
      <SsoConnections orgId="org-1" canEdit licensed={false} transport={transport([])} onCount={count} />,
    );
    await waitFor(() => expect(count).toHaveBeenCalledWith(0));
    expect(container.textContent).toBe("");
  });

  it("with a licence the panel is what it was", async () => {
    render(<SsoConnections orgId="org-1" canEdit transport={transport([connection])} />);
    expect(await screen.findByRole("button", { name: /Add connection/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    expect(screen.getByRole("button", { name: "Edit configuration" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Disable connection" })).toBeTruthy();
  });
});

describe("the one notice", () => {
  const NOTICE =
    "Company sign-in is not in this deployment's licence. It cannot be added, changed or turned on without a licence. Existing sign-ins keep working, and you can still turn them off or remove them.";
  function mount(read: { google: Answer; microsoft: Answer }, items: (typeof connection)[]) {
    const client = {
      GET: vi.fn(async (_path: string, request: { params: { path: { provider: "google" | "microsoft" } } }) =>
        read[request.params.path.provider],
      ),
      PUT: vi.fn(),
      POST: vi.fn(),
      DELETE: vi.fn(),
    };
    return render(
      <UnlicensedSso
        orgId="org-1"
        canEdit
        ssoAPI={client as unknown as typeof api}
        transport={transport(items)}
      />,
    );
  }

  it("is shown once, above what exists, with the way to a licence", async () => {
    mount({ google: refusal("sso_not_configured"), microsoft: { data: microsoft } }, [connection]);
    const notice = await screen.findByTestId("sso-licence-notice");
    expect(notice.textContent).toContain(NOTICE);
    expect(
      within(notice).getByRole("link", { name: "Install a licence key" }).getAttribute("href"),
    ).toBe("/settings?section=licence");
    await screen.findByTestId("sso-row-microsoft");
    await screen.findByText("Workforce");
    expect(screen.getAllByTestId("sso-licence-notice")).toHaveLength(1);
    expect(screen.queryByTestId("sso-row-google")).toBeNull();
    const row = screen.getByTestId("sso-row-microsoft");
    expect(Boolean(notice.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
  });

  it("is shown for connections alone", async () => {
    mount({ google: refusal("sso_not_configured"), microsoft: refusal("sso_not_configured") }, [connection]);
    expect(await screen.findByTestId("sso-licence-notice")).toBeTruthy();
  });

  it("is not shown where nothing was ever configured: the open edition is as it was", async () => {
    const { container } = mount(
      { google: refusal("sso_not_configured"), microsoft: refusal("edition_required") },
      [],
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.queryByTestId("sso-licence-notice")).toBeNull();
    expect(container.textContent).toBe("");
  });
});
