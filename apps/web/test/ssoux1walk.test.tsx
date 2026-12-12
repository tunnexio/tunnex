// SSO-UX-1: what the browser walk against a real directory found. The dialogs kept their actions below
// the fold, and the group picker kept what it had shown before the credential or the mapping changed.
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
import { IdpSyncSection, SsoProvider } from "../src/pages/Settings";
import { typeSecret } from "./support/secret";

afterEach(cleanup);

type Answer = { data?: unknown; error?: unknown };
const refusal = (code: string, message = "server words") => ({
  error: { error: { code, message } },
});
const view = {
  provider: "microsoft",
  client_id: "app-1111",
  tenant_id: "tenant-9999",
  enabled: false,
  secret_fingerprint: "fp-1",
  updated_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
};
function mountSso(read: Answer) {
  const client = {
    GET: vi.fn(async () => read),
    PUT: vi.fn(async () => ({ data: {} })),
    POST: vi.fn(),
    DELETE: vi.fn(),
  };
  render(
    <SsoProvider
      orgId="org-1"
      provider="microsoft"
      canEdit
      publicBaseUrl="https://vpn.example.com"
      ssoAPI={client as unknown as typeof api}
    />,
  );
  return client;
}
async function openDialog(name: string) {
  fireEvent.click(await screen.findByRole("button", { name }));
  const element = await screen.findByRole("dialog");
  return { element, dialog: within(element) };
}
const footerButtons = (dialog: HTMLElement) =>
  [...dialog.querySelectorAll(".tnx-modal-actions button")].map((b) => b.textContent);
const inBody = (dialog: HTMLElement, node: Element) =>
  Boolean(dialog.querySelector(".tnx-modal-body")?.contains(node));
const follows = (first: Element, second: Element) =>
  Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);

describe("the sign-in dialog keeps its actions in the footer, not under the fold", () => {
  it("Remove, Test sign-in, Cancel, Save, in that order, outside the scrolling body", async () => {
    mountSso({ data: view });
    const { element, dialog } = await openDialog("Manage");
    expect(footerButtons(element)).toEqual(["Remove", "Test sign-in", "Cancel", "Save"]);
    for (const name of ["Remove", "Test sign-in", "Save"])
      expect(inBody(element, dialog.getByRole("button", { name }))).toBe(false);
    // The advice for a configuration that is not enabled sits above the buttons, also outside the body.
    const advice = dialog.getByText("Test it before you enable it.");
    expect(inBody(element, advice)).toBe(false);
    expect(follows(advice, dialog.getByRole("button", { name: "Test sign-in" }))).toBe(true);
    expect(follows(element.querySelector(".tnx-modal-body")!, advice)).toBe(true);
  });

  it("a first configuration has only Cancel and Save", async () => {
    mountSso(refusal("sso_not_configured"));
    const { element } = await openDialog("Configure");
    expect(footerButtons(element)).toEqual(["Cancel", "Save"]);
  });

  it("the reasons a button is disabled sit above the buttons too", async () => {
    mountSso({ data: { ...view, enabled: true } });
    const { element, dialog } = await openDialog("Manage");
    const why = dialog.getByText("Disable sign-in before removing it.");
    expect(inBody(element, why)).toBe(false);
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "app-2222" },
    });
    expect(inBody(element, dialog.getByText("Save your changes before testing."))).toBe(false);
  });

  it("a removal is its own step: the confirmation replaces the form, and Back returns to it", async () => {
    mountSso({ data: view });
    const { element, dialog } = await openDialog("Manage");
    fireEvent.click(dialog.getByRole("button", { name: "Remove" }));
    const confirm = dialog.getByTestId("sso-remove-microsoft");
    // Nothing of the form is left to scroll past, and the footer offers nothing else.
    expect(dialog.queryByLabelText("Microsoft client ID")).toBeNull();
    expect(dialog.queryByText("Redirect URI")).toBeNull();
    expect(footerButtons(element)).toEqual([]);
    expect(dialog.queryByText("Test it before you enable it.")).toBeNull();
    // Focus is on the question, which is a heading.
    const heading = within(confirm).getByRole("heading", { name: "Remove Microsoft sign-in?" });
    expect(document.activeElement).toBe(heading);
    expect(within(confirm).getByLabelText("Type Microsoft to confirm")).toBeTruthy();
    expect(within(confirm).getByRole("button", { name: "Remove sign-in" })).toBeTruthy();
    fireEvent.click(within(confirm).getByRole("button", { name: "Back" }));
    expect(dialog.queryByTestId("sso-remove-microsoft")).toBeNull();
    expect((dialog.getByLabelText("Microsoft client ID") as HTMLInputElement).value).toBe("app-1111");
    expect(footerButtons(element)).toEqual(["Remove", "Test sign-in", "Cancel", "Save"]);
  });

  it("what the provider needs is open for a first configuration", async () => {
    mountSso(refusal("sso_not_configured"));
    const { dialog } = await openDialog("Configure");
    const toggle = dialog.getByRole("button", { name: "What the provider needs" });
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(dialog.getByText(/Value, not its ID/)).toBeTruthy();
  });

  it("and collapsed to its header, with the guide still in reach, once one is saved", async () => {
    mountSso({ data: view });
    const { dialog } = await openDialog("Manage");
    const toggle = dialog.getByRole("button", { name: "What the provider needs" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(dialog.queryByText(/Value, not its ID/)).toBeNull();
    expect(dialog.getByRole("link", { name: "Setup guide" })).toBeTruthy();
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const list = document.getElementById(toggle.getAttribute("aria-controls")!)!;
    expect(list.textContent).toContain("Value, not its ID");
  });

  it("the secret note and the fingerprint are one paragraph, and Last changed shares the Enabled line", async () => {
    mountSso({ data: view });
    const { dialog } = await openDialog("Manage");
    const note = dialog.getByTestId("sso-secret-note-microsoft");
    const fingerprint = dialog.getByText(/stored secret fingerprint: fp-1/i);
    expect(note.parentElement).toBe(fingerprint.parentElement);
    expect(note.parentElement!.tagName).toBe("P");
    const changed = dialog.getByText("Last changed 2h ago");
    expect(changed.parentElement!.contains(dialog.getByTestId("sso-enabled-microsoft"))).toBe(true);
  });
});

type Health = Record<string, unknown>;
type Group = { id: string; name: string; mapped: boolean };
const accepted: Health = {
  provider: "microsoft",
  enabled: true,
  client_id: "dir-app-2222",
  provisioning_allowed: true,
  sync_health: "ok",
  last_sync_ok: true,
  last_sync_at: new Date().toISOString(),
};
const refused: Health = {
  ...accepted,
  sync_health: "degraded",
  last_sync_ok: false,
  last_sync_at: undefined,
  last_sync_error: "Microsoft Entra refused the client ID or secret.",
  credential_check_failed: true,
};
const directory: Group[] = [
  { id: "aaaa-1111", name: "Engineering", mapped: false },
  { id: "cccc-3333", name: "Sales", mapped: false },
];
/** A directory whose answers follow the stored credential: refused while it is wrong. */
function directoryStack(start: Health) {
  const state = { health: start as Health | null, next: start, groups: [...directory] };
  const client = {
    GET: vi.fn(
      async (path: string, request?: { params?: { query?: { q?: string } } }): Promise<Answer> => {
        if (path.endsWith("/health"))
          return state.health ? { data: state.health } : refusal("idp_sync_not_configured");
        if (path.endsWith("/directory-groups")) {
          if (state.health?.credential_check_failed)
            return refusal("directory_unavailable", String(state.health.last_sync_error));
          const q = (request?.params?.query?.q ?? "").toLowerCase();
          return {
            data: { groups: state.groups.filter((g) => g.name.toLowerCase().startsWith(q)) },
          };
        }
        if (path.endsWith("sso-connections")) return { data: { items: [] } };
        return { data: [] };
      },
    ),
    // Saving stores the credential; the sync that follows says whether it is accepted.
    PUT: vi.fn(async (): Promise<Answer> => ({ data: state.health })),
    POST: vi.fn(
      async (path: string, request?: { body?: { idp_group_id?: string } }): Promise<Answer> => {
        if (path.endsWith("/trigger")) {
          state.health = state.next;
          return { data: state.health };
        }
        state.groups = state.groups.map((g) =>
          g.id === request?.body?.idp_group_id ? { ...g, mapped: true } : g,
        );
        return { data: {} };
      },
    ),
    DELETE: vi.fn(),
  };
  return { client, state };
}
function mountDirectory(client: ReturnType<typeof directoryStack>["client"]) {
  render(
    <IdpSyncSection
      orgId="org-1"
      provider="microsoft"
      role="owner"
      isEnterprise
      canEdit
      directoryAPI={client as unknown as typeof api}
    />,
  );
}
const directoryQueries = (client: ReturnType<typeof directoryStack>["client"]) =>
  client.GET.mock.calls
    .filter(([path]) => path.endsWith("/directory-groups"))
    .map(([, request]) => request?.params?.query?.q ?? "");

describe("the directory dialog", () => {
  it("keeps Remove directory sync in the footer, and what the provider needs collapsed", async () => {
    mountDirectory(directoryStack(accepted).client);
    const { element, dialog } = await openDialog("Manage");
    expect(footerButtons(element)).toEqual(["Remove directory sync", "Close"]);
    expect(
      inBody(element, dialog.getByRole("button", { name: "Remove directory sync" })),
    ).toBe(false);
    // A healthy directory is not told what happens while sync is broken; a failing one is
    // (test/ssoux1.test.tsx).
    expect(dialog.queryByText(/kept from the last successful sync/i)).toBeNull();
    // Collapsed: nothing of the list is in the way of a configured directory.
    expect(dialog.queryByTestId("provider-needs-microsoft-directory")).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    const toggle = dialog.getByRole("button", { name: "What the provider needs" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
  });

  it("while the credential form is open, its own buttons are the only actions", async () => {
    mountDirectory(directoryStack(accepted).client);
    const { dialog } = await openDialog("Manage");
    expect(dialog.getByRole("button", { name: "Sync now" })).toBeTruthy();
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    expect(dialog.queryByRole("button", { name: "Sync now" })).toBeNull();
    expect(dialog.queryByRole("button", { name: "Replace credential" })).toBeNull();
    expect(dialog.getByRole("button", { name: "Save credential" })).toBeTruthy();
    fireEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(dialog.getByRole("button", { name: "Sync now" })).toBeTruthy();
    expect(dialog.getByRole("button", { name: "Replace credential" })).toBeTruthy();
  });

  it("a refused credential shows its reason once: there is no group picker to repeat it", async () => {
    const { client } = directoryStack(refused);
    mountDirectory(client);
    const { dialog } = await openDialog("Manage");
    expect(dialog.getByTestId("idp-sync-error-microsoft").textContent).toBe(
      "Microsoft Entra refused the client ID or secret.",
    );
    expect(dialog.queryByLabelText("Find a group in Microsoft Entra")).toBeNull();
    expect(dialog.queryByTestId("idp-group-search-error-microsoft")).toBeNull();
    expect(dialog.getAllByText("Microsoft Entra refused the client ID or secret.")).toHaveLength(1);
    expect(directoryQueries(client)).toEqual([]);
  });

  it("the right credential after a wrong one loads the groups, with nothing of the refusal left", async () => {
    const { client, state } = directoryStack(refused);
    mountDirectory(client);
    const { dialog } = await openDialog("Manage");
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    typeSecret(dialog.getByLabelText("Microsoft Entra directory client secret"), "the-right-one");
    fireEvent.change(dialog.getByLabelText("Tenant ID (Entra)"), {
      target: { value: "tenant-9999" },
    });
    state.next = accepted;
    fireEvent.click(dialog.getByRole("button", { name: "Save credential" }));
    await dialog.findByText("Credential accepted. Map a group to start syncing.");
    expect(await dialog.findByRole("button", { name: /Engineering/ })).toBeTruthy();
    expect(dialog.queryByText(/refused the client ID or secret/)).toBeNull();
    expect(directoryQueries(client)).toEqual([""]);
  });

  it("a credential saved over an accepted one reloads the picker from the start", async () => {
    const { client } = directoryStack(accepted);
    mountDirectory(client);
    const { dialog } = await openDialog("Manage");
    await dialog.findByRole("button", { name: /Engineering/ });
    fireEvent.change(dialog.getByLabelText("Find a group in Microsoft Entra"), {
      target: { value: "s" },
    });
    await waitFor(() => expect(dialog.queryByRole("button", { name: /Engineering/ })).toBeNull());
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    typeSecret(dialog.getByLabelText("Microsoft Entra directory client secret"), "another");
    fireEvent.click(dialog.getByRole("button", { name: "Save credential" }));
    await dialog.findByRole("button", { name: /Engineering/ });
    expect(
      (dialog.getByLabelText("Find a group in Microsoft Entra") as HTMLInputElement).value,
    ).toBe("");
    expect(directoryQueries(client).at(-1)).toBe("");
  });

  it("after a group is mapped the picker starts again: no query, first page, no name", async () => {
    const { client } = directoryStack(accepted);
    mountDirectory(client);
    const { dialog } = await openDialog("Manage");
    const search = dialog.getByLabelText("Find a group in Microsoft Entra") as HTMLInputElement;
    await dialog.findByRole("button", { name: /Sales/ });
    fireEvent.change(search, { target: { value: "e" } });
    await waitFor(() => expect(dialog.queryByRole("button", { name: /Sales/ })).toBeNull());
    fireEvent.click(dialog.getByRole("button", { name: /Engineering/ }));
    fireEvent.click(dialog.getByRole("button", { name: "Map group" }));
    // The whole first page again, with the group that was just mapped marked.
    await dialog.findByRole("button", { name: /Sales/ });
    expect(search.value).toBe("");
    expect((dialog.getByLabelText("Tunnex group name") as HTMLInputElement).value).toBe("");
    expect(dialog.getByRole("button", { name: /Engineering/ }).textContent).toContain(
      "Already mapped",
    );
    const queries = directoryQueries(client);
    expect(queries.at(-1)).toBe("");
    // One reload for the reset, not one now and another when the cleared query settles.
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(directoryQueries(client)).toEqual(queries);
  });

  it("removing directory sync is its own step too", async () => {
    mountDirectory(directoryStack(accepted).client);
    const { element, dialog } = await openDialog("Manage");
    await dialog.findByRole("button", { name: /Engineering/ });
    fireEvent.click(dialog.getByRole("button", { name: "Remove directory sync" }));
    const confirm = dialog.getByTestId("idp-remove-microsoft");
    expect(dialog.queryByLabelText("Find a group in Microsoft Entra")).toBeNull();
    expect(dialog.queryByRole("button", { name: "Sync now" })).toBeNull();
    expect(footerButtons(element)).toEqual([]);
    expect(document.activeElement).toBe(
      within(confirm).getByRole("heading", {
        name: "Remove directory sync for Microsoft Entra?",
      }),
    );
    fireEvent.click(within(confirm).getByRole("button", { name: "Back" }));
    expect(dialog.getByRole("button", { name: "Sync now" })).toBeTruthy();
    expect(footerButtons(element)).toEqual(["Remove directory sync", "Close"]);
  });

  it("un-mapping is its own step, with its sentences, and the picker is read again after it", async () => {
    const { client, state } = directoryStack(accepted);
    state.groups = state.groups.map((g) => (g.id === "aaaa-1111" ? { ...g, mapped: true } : g));
    const tunnexGroup = {
      id: "g-1",
      name: "Engineering",
      origin: "idp_sync",
      idp_provider: "microsoft",
      idp_group_id: "aaaa-1111",
    };
    let tunnexGroups: unknown[] = [tunnexGroup];
    const read = client.GET.getMockImplementation()!;
    client.GET.mockImplementation(async (path, request) =>
      path === "/api/v1/organizations/{orgId}/groups" ? { data: tunnexGroups } : read(path, request),
    );
    client.DELETE.mockImplementation(async () => {
      tunnexGroups = [];
      state.groups = state.groups.map((g) => ({ ...g, mapped: false }));
      return { data: undefined };
    });
    mountDirectory(client);
    const { element, dialog } = await openDialog("Manage");
    expect(
      (await dialog.findByRole("button", { name: /Engineering.*Already mapped/ })),
    ).toBeTruthy();
    fireEvent.click(dialog.getByRole("button", { name: "Un-map" }));
    const confirm = within(dialog.getByTestId("idp-unmap-microsoft"));
    expect(document.activeElement).toBe(
      confirm.getByRole("heading", { name: "Un-map Engineering?" }),
    );
    expect(confirm.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Every member is removed from this group.",
      "The group stays, as an empty manual group, it is not deleted.",
      "Any access rule using this group keeps existing but will match nobody.",
      "Nodes are re-pushed org-wide, so access changes immediately.",
    ]);
    expect(dialog.queryByLabelText("Find a group in Microsoft Entra")).toBeNull();
    expect(footerButtons(element)).toEqual([]);
    const go = confirm.getByRole("button", { name: "Un-map group" }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    fireEvent.change(confirm.getByLabelText("Type Engineering to confirm"), {
      target: { value: "Engineering" },
    });
    fireEvent.click(go);
    await waitFor(() => expect(client.DELETE).toHaveBeenCalledOnce());
    // Back on the form, and the directory's list says the group can be mapped again.
    const again = (await dialog.findByRole("button", { name: /Engineering/ })) as HTMLButtonElement;
    await waitFor(() => expect(again.textContent).not.toContain("Already mapped"));
    expect(directoryQueries(client).at(-1)).toBe("");
  });
});
