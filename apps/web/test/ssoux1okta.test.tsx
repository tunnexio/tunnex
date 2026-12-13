// SSO-UX-1: what the browser walk against a real Okta organization found.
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
vi.mock("../src/lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: get, POST: post } };
});

import type { api } from "../src/lib/api";
import { IdpSyncSection } from "../src/pages/Settings";
import { SsoSelfLink } from "../src/components/SsoSelfLink";
import {
  SsoConnections,
  type SsoConnectionTransport,
} from "../src/components/SsoConnections";
import { typeSecret } from "./support/secret";

beforeEach(() => {
  get.mockReset();
  post.mockReset();
  get.mockImplementation(async (path: string) =>
    path.endsWith("/sso-links")
      ? { data: { items: [{ provider: "google", linked: false }] } }
      : { data: { items: [] } },
  );
});
afterEach(() => {
  cleanup();
  window.history.replaceState({}, "", "/");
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
function transport(over: Partial<typeof connection> = {}, boundTo: string | null = null) {
  let item = { ...connection, ...over };
  return {
    list: vi.fn(async () => [item]),
    save: vi.fn(),
    test: vi.fn(),
    activate: vi.fn(async (_org: string, c: typeof connection, enabled: boolean) => {
      item = { ...c, enabled };
      return item;
    }),
    usage: vi.fn(async () => ({ linked_people: 2, without_password: 0 })),
    remove: vi.fn(async () => {}),
    directoryConnection: vi.fn(async () => boundTo),
  } satisfies SsoConnectionTransport;
}
const returnTo = (query: string) =>
  window.history.replaceState({}, "", `/settings?section=authentication&${query}`);
const verified = "Sign-in verified. Review the connection below before enabling it.";

describe("the result of a connection flow is shown once, by its owner", () => {
  function page(connectionsPanel: boolean | undefined, t = transport()) {
    return render(
      <>
        <SsoSelfLink orgId="org-1" connectionsPanel={connectionsPanel} />
        {connectionsPanel && <SsoConnections orgId="org-1" canEdit transport={t} />}
      </>,
    );
  }
  const links = () => within(screen.getByRole("region", { name: "Link company sign-in" }));
  const panel = () => within(screen.getByRole("region", { name: "Company single sign-on" }));

  it("a connection test belongs to the connections panel only, and the address is cleaned", async () => {
    returnTo(`sso_connection=${connection.id}&sso_org=org-1&sso_test=verified`);
    page(true);
    expect(await panel().findByText(verified)).toBeTruthy();
    await screen.findByTestId("sso-link-google");
    expect(screen.getAllByText(verified)).toHaveLength(1);
    expect(links().queryByRole("status")).toBeNull();
    // The wizard still opens on the connection that was tested.
    expect(await screen.findByLabelText("SSO connection setup")).toBeTruthy();
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
    // And it stays on screen after the address is cleaned.
    expect(panel().getByText(verified)).toBeTruthy();
  });

  it("a failed connection flow is the panel's when there is one", async () => {
    returnTo(`sso_connection=${connection.id}&sso_org=org-1&sso_test=sso_consent_denied`);
    page(true);
    expect(await panel().findByText(/cancelled or refused/)).toBeTruthy();
    await screen.findByTestId("sso-link-google");
    expect(screen.getAllByText(/cancelled or refused/)).toHaveLength(1);
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
  });

  it("and the link panel's for a person who has no connections panel", async () => {
    returnTo(`sso_connection=${connection.id}&sso_org=org-1&sso_test=sso_consent_denied`);
    page(false);
    expect(await links().findByText(/cancelled or refused/)).toBeTruthy();
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
    expect(links().getByText(/cancelled or refused/)).toBeTruthy();
  });

  it("until it is known whether there is a panel, the link panel claims nothing that may not be its own", async () => {
    returnTo(`sso_connection=${connection.id}&sso_org=org-1&sso_test=sso_consent_denied`);
    const { rerender } = render(<SsoSelfLink orgId="org-1" />);
    await screen.findByTestId("sso-link-google");
    expect(links().queryByRole("status")).toBeNull();
    expect(window.location.search).toContain("sso_test=sso_consent_denied");
    // Known now: no panel.
    rerender(<SsoSelfLink orgId="org-1" connectionsPanel={false} />);
    expect(await links().findByText(/cancelled or refused/)).toBeTruthy();
  });

  it("a link through a connection belongs to the link panel only", async () => {
    returnTo(`sso_connection=${connection.id}&sso_org=org-1&sso_test=linked`);
    page(true);
    expect(await links().findByText(/Your company identity is linked/)).toBeTruthy();
    await screen.findByText("Workforce");
    expect(screen.getAllByText(/Your company identity is linked/)).toHaveLength(1);
    expect(screen.queryByLabelText("SSO connection setup")).toBeNull();
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
  });

  it("a link of Google or Microsoft is not shown by the connections panel", async () => {
    returnTo("sso_provider=google&sso_org=org-1&sso_test=sso_consent_denied");
    page(true);
    expect(await links().findByText(/cancelled or refused/)).toBeTruthy();
    await screen.findByText("Workforce");
    expect(screen.getAllByText(/cancelled or refused/)).toHaveLength(1);
    await waitFor(() => expect(window.location.search).toBe("?section=authentication"));
  });

  it("a result for another organization is nobody's here and stays in the address", async () => {
    returnTo(`sso_connection=${connection.id}&sso_org=org-2&sso_test=verified`);
    page(true);
    await screen.findByText("Workforce");
    expect(screen.queryByText(verified)).toBeNull();
    expect(window.location.search).toContain("sso_test=verified");
  });
});

describe("the enable step says what is true now", () => {
  it("before and after the connection is enabled", async () => {
    const t = transport();
    render(<SsoConnections orgId="org-1" canEdit transport={t} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    expect(screen.getByText(/Enable it when you’re ready to share company sign-in\./)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Enable connection/ }));
    expect(
      await screen.findByText(/Company sign-in through this connection is on\./),
    ).toBeTruthy();
    expect(screen.queryByText(/Enable it when you’re ready/)).toBeNull();
    expect(screen.getByText(/Password sign-in stays available/)).toBeTruthy();
  });
});

describe("removing a connection that directory sync uses", () => {
  const reason = "Directory sync uses this connection. Remove directory sync for Okta first.";
  const describedBy = (control: HTMLElement) =>
    (control.getAttribute("aria-describedby") ?? "")
      .split(/\s+/)
      .filter(Boolean)
      .map((id) => document.getElementById(id)?.textContent ?? "")
      .join(" ");

  it("is not offered: the button is disabled with the reason", async () => {
    const t = transport({}, connection.id);
    render(<SsoConnections orgId="org-1" canEdit transport={t} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const remove = screen.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement;
    await waitFor(() => expect(remove.disabled).toBe(true));
    expect(describedBy(remove)).toContain(reason);
    expect(t.directoryConnection).toHaveBeenCalledWith("org-1");
  });

  it("a connection directory sync does not use can be removed", async () => {
    const t = transport({}, "another-connection");
    render(<SsoConnections orgId="org-1" canEdit transport={t} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    await waitFor(() => expect(t.directoryConnection).toHaveBeenCalled());
    const remove = screen.getByRole("button", { name: "Remove connection" }) as HTMLButtonElement;
    expect(remove.disabled).toBe(false);
    expect(screen.queryByText(reason)).toBeNull();
  });

  it("a refusal that still arrives is shown in the confirmation, with nothing to retry", async () => {
    const t = transport();
    t.remove.mockRejectedValue(new Error(reason));
    render(<SsoConnections orgId="org-1" canEdit transport={t} />);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove connection" }));
    const confirm = within(await screen.findByTestId("sso-connection-remove"));
    await confirm.findByText(/2 people/);
    fireEvent.change(confirm.getByLabelText("Type Workforce to confirm"), {
      target: { value: "Workforce" },
    });
    fireEvent.click(confirm.getByRole("button", { name: "Remove connection" }));
    expect((await confirm.findByRole("alert")).textContent).toBe(reason);
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });
});

type Answer = { data?: unknown; error?: unknown };
type Health = Record<string, unknown>;
const refusal = (code: string, message = "server words") => ({
  error: { error: { code, message } },
});
function directoryClient(start: Health | null, afterCheck?: Health) {
  let health = start;
  return {
    GET: vi.fn(async (path: string): Promise<Answer> =>
      path.endsWith("/health")
        ? health
          ? { data: health }
          : refusal("idp_sync_not_configured")
        : path.endsWith("/directory-groups")
          ? { data: { groups: [] } }
          : path.endsWith("sso-connections")
            ? { data: { items: [{ ...connection, enabled: true }] } }
            : { data: [] },
    ),
    PUT: vi.fn(async (): Promise<Answer> => ({ data: {} })),
    POST: vi.fn(async (): Promise<Answer> => {
      health = afterCheck ?? health;
      return { data: health };
    }),
    DELETE: vi.fn(),
  };
}
function mountDirectory(
  client: ReturnType<typeof directoryClient>,
  provider: "google" | "microsoft" | "okta",
) {
  render(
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
async function openDialog(name: string) {
  fireEvent.click(await screen.findByRole("button", { name }));
  const element = await screen.findByRole("dialog");
  return { element, dialog: within(element) };
}
const follows = (first: Element, second: Element) =>
  Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);
const oktaHealth: Health = {
  provider: "okta",
  enabled: true,
  client_id: "0oa-directory",
  okta_org_url: "https://company.okta.com",
  sso_connection_id: connection.id,
  provisioning_allowed: true,
  sync_health: "ok",
  last_sync_ok: true,
  last_sync_at: new Date().toISOString(),
};

describe("the Okta directory form", () => {
  it("a first configuration: the fields in the order they are filled, and nothing about replacing", async () => {
    mountDirectory(directoryClient(null), "okta");
    const { dialog } = await openDialog("Configure");
    // What Okta needs is named before the fields, open.
    const needs = dialog.getByTestId("provider-needs-okta-directory");
    expect(needs.textContent).toContain("okta.users.read and okta.groups.read");
    expect(needs.textContent).toContain("DPoP not required");
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    const select = await dialog.findByLabelText("Okta SSO connection");
    const clientId = dialog.getByLabelText("Okta directory client ID");
    const jwk = dialog.getByLabelText("Private JWK");
    const enable = dialog.getByLabelText(/Enable directory sync/);
    const consequences = dialog.getByText(/cannot be replaced after configuration/);
    const save = dialog.getByRole("button", { name: "Save credential" });
    for (const [first, second] of [
      [select, clientId],
      [clientId, jwk],
      [jwk, enable],
      [enable, consequences],
      [consequences, save],
    ] as const)
      expect(follows(first, second)).toBe(true);
    // Nothing is stored yet, so nothing is said about replacing a key.
    expect(dialog.queryByText(/never returned/)).toBeNull();
    expect(dialog.queryByText(/Replacing it preserves/)).toBeNull();
    // The paragraph the list replaced is gone.
    expect(dialog.queryByText(/Use a separate Okta API Services app/)).toBeNull();
  });

  it("the organization URL is derived from the connection and shown as text, not as a field", async () => {
    mountDirectory(directoryClient(null), "okta");
    const { dialog } = await openDialog("Configure");
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    const select = await dialog.findByLabelText("Okta SSO connection");
    await waitFor(() => expect(within(select).getByText("Workforce")).toBeTruthy());
    expect(dialog.queryByLabelText("Okta organization URL")).toBeNull();
    fireEvent.change(select, { target: { value: connection.id } });
    expect(dialog.getByTestId("okta-org-url").textContent).toBe(
      "Okta organization: https://company.okta.com",
    );
    expect(follows(select, dialog.getByTestId("okta-org-url"))).toBe(true);
    expect(
      follows(dialog.getByTestId("okta-org-url"), dialog.getByLabelText("Okta directory client ID")),
    ).toBe(true);
  });

  it("replacing a key says the key is never returned, and keeps the list collapsed", async () => {
    mountDirectory(directoryClient(oktaHealth), "okta");
    const { dialog } = await openDialog("Manage");
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    expect(dialog.getByText(/The private signing key is never returned/)).toBeTruthy();
    expect(
      dialog.getByRole("button", { name: "What the provider needs" }).getAttribute("aria-expanded"),
    ).toBe("false");
    expect(dialog.getByTestId("okta-org-url").textContent).toContain("https://company.okta.com");
  });

  it("still sends what the server needs", async () => {
    const client = directoryClient(null, oktaHealth);
    mountDirectory(client, "okta");
    const { dialog } = await openDialog("Configure");
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    const select = await dialog.findByLabelText("Okta SSO connection");
    await waitFor(() => expect(within(select).getByText("Workforce")).toBeTruthy());
    fireEvent.change(select, { target: { value: connection.id } });
    fireEvent.change(dialog.getByLabelText("Okta directory client ID"), {
      target: { value: "0oa-directory" },
    });
    fireEvent.change(dialog.getByLabelText("Private JWK"), { target: { value: "{\"kty\":\"RSA\"}" } });
    fireEvent.click(dialog.getByLabelText(/Enable directory sync/));
    fireEvent.click(dialog.getByRole("button", { name: "Save credential" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    const body = (client.PUT.mock.calls[0] as unknown as [string, { body: Record<string, unknown> }])[1].body;
    expect(body).toMatchObject({
      client_id: "0oa-directory",
      okta_org_url: "https://company.okta.com",
      sso_connection_id: connection.id,
      private_jwk: "{\"kty\":\"RSA\"}",
      enabled: true,
    });
  });
});

describe("a refused credential is said where the administrator is", () => {
  const refused = "Microsoft Entra refused the client ID or secret.";
  it("directly above Save credential, as an alert that takes focus", async () => {
    const client = directoryClient(null, {
      provider: "microsoft",
      enabled: true,
      client_id: "dir-app",
      provisioning_allowed: true,
      sync_health: "degraded",
      last_sync_ok: false,
      last_sync_error: refused,
      credential_check_failed: true,
    });
    mountDirectory(client, "microsoft");
    const { dialog } = await openDialog("Configure");
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    fireEvent.change(dialog.getByLabelText("Microsoft Entra directory client ID"), {
      target: { value: "dir-app" },
    });
    typeSecret(dialog.getByLabelText("Microsoft Entra directory client secret"), "wrong");
    fireEvent.click(dialog.getByRole("button", { name: "Save credential" }));
    const inForm = await dialog.findByTestId("idp-form-error-microsoft");
    expect(inForm.textContent).toBe(refused);
    expect(inForm.getAttribute("role")).toBe("alert");
    const save = dialog.getByRole("button", { name: "Save credential" });
    expect(follows(inForm, save)).toBe(true);
    expect(follows(dialog.getByLabelText("Microsoft Entra directory client secret"), inForm)).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(inForm));
  });

  it("is not repeated there when the form is opened on a directory that is fine", async () => {
    mountDirectory(directoryClient({ ...oktaHealth, provider: "microsoft" }), "microsoft");
    const { dialog } = await openDialog("Manage");
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    expect(dialog.queryByTestId("idp-form-error-microsoft")).toBeNull();
  });
});

describe("the group list scrolls by itself", () => {
  it("is its own short scrolling box, so Map group stays in view", async () => {
    const client = directoryClient({ ...oktaHealth, provider: "microsoft" });
    const read = client.GET.getMockImplementation()!;
    client.GET.mockImplementation(async (path: string) =>
      path.endsWith("/directory-groups")
        ? {
            data: {
              groups: Array.from({ length: 12 }, (_, i) => ({
                id: `id-${i}`,
                name: `Group ${i}`,
                mapped: false,
              })),
            },
          }
        : read(path),
    );
    mountDirectory(client, "microsoft");
    const { dialog } = await openDialog("Manage");
    const list = await dialog.findByTestId("idp-group-results-microsoft");
    expect(list.className).toContain("overflow-y-auto");
    expect(list.className).toContain("max-h-36");
  });
});
