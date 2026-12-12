// SSO-UX-1: the components. Each is mounted by itself with a fake client; none goes through the Settings
// page harness.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { useState } from "react";

const { setUser, get, post } = vi.hoisted(() => ({
  setUser: vi.fn(),
  get: vi.fn(),
  post: vi.fn(),
}));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ setUser }) }));
// Only the sign-in page reads the module's client; the Settings components below are handed a fake.
vi.mock("../src/lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: get, POST: post } };
});

import type { api } from "../src/lib/api";
import Login from "../src/pages/Login";
import { IdpSyncSection, SsoProvider } from "../src/pages/Settings";
import { Button, SecretInput, SettingDialogRow } from "../src/components/ui";
import { asThePerson, beforeInput, typeSecret } from "./support/secret";
import { CeilingUpgrade } from "../src/components/CeilingUpgrade";
import {
  SsoConnections,
  type SsoConnectionTransport,
} from "../src/components/SsoConnections";

beforeEach(() => {
  get.mockReset();
  post.mockReset();
});
afterEach(cleanup);

const TENANT_SENTENCE =
  "Enter your organization's tenant ID. The shared endpoints (common, organizations, consumers) are not supported.";

describe("D3: a secret field accepts only what the person put there", () => {
  function Harness({ seen }: { seen: (value: string) => void }) {
    const [value, setValue] = useState("");
    return (
      <>
        <SecretInput
          aria-label="Client secret"
          name="google-oauth-client-secret"
          value={value}
          onChange={(e) => {
            seen(e.target.value);
            setValue(e.target.value);
          }}
        />
        <button onClick={() => setValue("")}>Reset from the parent</button>
      </>
    );
  }
  function mount() {
    const seen = vi.fn();
    render(<Harness seen={seen} />);
    return { seen, field: screen.getByLabelText("Client secret") as HTMLInputElement };
  }
  const change = (field: HTMLElement, value: string) =>
    fireEvent.change(field, { target: { value } });

  it("is a password field, with everything a password field protects", () => {
    const { field } = mount();
    expect(field.type).toBe("password");
    expect(field.getAttribute("autocomplete")).toBe("new-password");
    expect(field.getAttribute("spellcheck")).toBe("false");
    expect(field.getAttribute("autocapitalize")).toBe("off");
    expect(field.getAttribute("autocorrect")).toBe("off");
    expect(field.hasAttribute("data-1p-ignore")).toBe(true);
    expect(field.getAttribute("data-lpignore")).toBe("true");
    expect(field.hasAttribute("data-bwignore")).toBe(true);
    expect(field.getAttribute("data-form-type")).toBe("other");
    expect(field.hasAttribute("data-secret-input")).toBe(true);
  });

  it("is an ordinary editable field to assistive technology, before and after focus", () => {
    // It was read-only until first focus with aria-readonly="false" over it: two statements that
    // contradict each other. A fill before focus is refused by the rule below, so the trick is gone.
    const { field } = mount();
    expect(field.readOnly).toBe(false);
    expect(field.hasAttribute("aria-readonly")).toBe(false);
    expect(field.tabIndex).toBe(0);
    fireEvent.focus(field);
    expect(field.readOnly).toBe(false);
    expect(field.hasAttribute("aria-readonly")).toBe(false);
  });

  it("cannot be turned into another kind of field by a caller", () => {
    const props = { type: "text", autoComplete: "current-password" } as object;
    render(<SecretInput aria-label="Other secret" {...props} />);
    const field = screen.getByLabelText("Other secret") as HTMLInputElement;
    expect(field.type).toBe("password");
    expect(field.getAttribute("autocomplete")).toBe("new-password");
  });

  it("⛔ a value that arrives with nothing before it is rejected, and the parent never sees it", () => {
    const { seen, field } = mount();
    change(field, "filled-by-the-browser");
    expect(field.value).toBe("");
    expect(seen).not.toHaveBeenCalledWith("filled-by-the-browser");
    // Focus alone is not intent either: fill-on-focus is how most managers fill.
    fireEvent.focus(field);
    change(field, "filled-on-focus");
    expect(field.value).toBe("");
    expect(seen).not.toHaveBeenCalledWith("filled-on-focus");
  });

  it("⛔ a key event is not intent: Chrome's autofill and extensions dispatch one before they fill", () => {
    const { seen, field } = mount();
    fireEvent.focus(field);
    for (const key of ["Unidentified", "a", "v"]) {
      fireEvent.keyDown(field, { key });
      fireEvent.keyPress(field, { key });
      change(field, `after-${key}`);
      expect(seen).not.toHaveBeenCalledWith(`after-${key}`);
    }
    // Not even one the browser itself produced: a key says nothing about what changes the value.
    asThePerson(() => fireEvent.keyDown(field, { key: "a" }));
    change(field, "after-a-real-key");
    expect(seen).not.toHaveBeenCalledWith("after-a-real-key");
    expect(field.value).toBe("");
  });

  it("⛔ an untrusted beforeinput, paste, drop or composition is not the person", () => {
    // A script can dispatch every one of these.
    const { seen, field } = mount();
    fireEvent.focus(field);
    beforeInput(field, "insertText");
    change(field, "scripted-input");
    fireEvent.paste(field);
    change(field, "scripted-paste");
    fireEvent.drop(field);
    change(field, "scripted-drop");
    fireEvent.compositionStart(field);
    change(field, "scripted-composition");
    fireEvent.compositionEnd(field);
    change(field, "scripted-composition-end");
    for (const value of [
      "scripted-input",
      "scripted-paste",
      "scripted-drop",
      "scripted-composition",
      "scripted-composition-end",
    ])
      expect(seen).not.toHaveBeenCalledWith(value);
    expect(field.value).toBe("");
  });

  it("⛔ a trusted beforeinput that is a replacement, or names no kind of input, is a fill", () => {
    // Firefox fills with a trusted `beforeinput` of type insertReplacementText.
    const { seen, field } = mount();
    fireEvent.focus(field);
    for (const inputType of ["insertReplacementText", "", "formatBold", "insertFromYank"]) {
      asThePerson(() => beforeInput(field, inputType));
      change(field, `via-${inputType || "nothing"}`);
      expect(seen).not.toHaveBeenCalledWith(`via-${inputType || "nothing"}`);
    }
    expect(field.value).toBe("");
  });

  it("typing is accepted, and each key authorises exactly one change", () => {
    const { seen, field } = mount();
    fireEvent.focus(field);
    for (const value of ["s", "s3", "s3c"]) {
      asThePerson(() => beforeInput(field, "insertText"));
      change(field, value);
    }
    expect(field.value).toBe("s3c");
    expect(seen.mock.calls.map(([v]) => v)).toEqual(["s", "s3", "s3c"]);
    // A second change with no new mark is a fill, and empties the field.
    change(field, "s3c-and-a-fill");
    expect(seen).not.toHaveBeenCalledWith("s3c-and-a-fill");
    expect(field.value).toBe("");
    expect(seen).toHaveBeenLastCalledWith("");
  });

  it("⛔ a key that changes nothing authorises nothing later", () => {
    // Backspace in an empty field: the browser sends beforeinput, and no input follows.
    const { seen, field } = mount();
    fireEvent.focus(field);
    asThePerson(() => beforeInput(field, "deleteContentBackward"));
    fireEvent.keyUp(field, { key: "Backspace" });
    change(field, "fill-after-backspace");
    expect(seen).not.toHaveBeenCalledWith("fill-after-backspace");
    // And with no keyup at all (focus moved away mid-key), the mark does not last.
    const now = vi.spyOn(Date, "now");
    try {
      now.mockReturnValue(1_000_000);
      asThePerson(() => beforeInput(field, "insertText"));
      now.mockReturnValue(1_002_000);
      change(field, "much-later");
    } finally {
      now.mockRestore();
    }
    expect(seen).not.toHaveBeenCalledWith("much-later");
    expect(field.value).toBe("");
  });

  it("pasting and dropping are accepted when the browser says the person did it", () => {
    const { seen, field } = mount();
    fireEvent.focus(field);
    asThePerson(() => fireEvent.paste(field));
    change(field, "pasted-secret");
    expect(field.value).toBe("pasted-secret");
    typeSecret(field, "");
    asThePerson(() => fireEvent.drop(field));
    change(field, "dropped-secret");
    expect(field.value).toBe("dropped-secret");
    typeSecret(field, "");
    asThePerson(() => beforeInput(field, "insertFromPaste"));
    change(field, "pasted-again");
    expect(field.value).toBe("pasted-again");
    expect(seen).toHaveBeenCalledWith("pasted-secret");
    expect(seen).toHaveBeenCalledWith("dropped-secret");
  });

  it("composition input is accepted while it lasts and when it ends, and not after", () => {
    const { field } = mount();
    fireEvent.focus(field);
    asThePerson(() => fireEvent.compositionStart(field));
    change(field, "k");
    change(field, "ka");
    asThePerson(() => fireEvent.compositionEnd(field));
    change(field, "か");
    expect(field.value).toBe("か");
    change(field, "か-and-a-fill");
    expect(field.value).toBe("");
  });

  it("⛔ an untrusted composition never switches the checking off", () => {
    const { seen, field } = mount();
    fireEvent.focus(field);
    fireEvent.compositionStart(field);
    change(field, "fill-inside-a-fake-composition");
    expect(seen).not.toHaveBeenCalledWith("fill-inside-a-fake-composition");
    // Nor does an untrusted end close a real one early in a way that opens a window.
    asThePerson(() => fireEvent.compositionStart(field));
    fireEvent.compositionEnd(field);
    asThePerson(() => fireEvent.compositionEnd(field));
    change(field, "x");
    change(field, "x-fill");
    expect(seen).not.toHaveBeenCalledWith("x-fill");
  });

  it("deleting and clearing are always allowed", () => {
    const { field } = mount();
    typeSecret(field, "abcd");
    change(field, "abd");
    expect(field.value).toBe("abd");
    change(field, "");
    expect(field.value).toBe("");
  });

  it("a reset from the parent is not a fill, and typing works after it", () => {
    const { seen, field } = mount();
    typeSecret(field, "typed");
    seen.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "Reset from the parent" }));
    expect(field.value).toBe("");
    expect(seen).not.toHaveBeenCalled();
    typeSecret(field, "again");
    expect(field.value).toBe("again");
  });

  it("⛔ a value set with no event at all does not stay in the field", () => {
    // A fill that writes the value and dispatches nothing: the field would go on showing dots while
    // the form holds nothing. It is reconciled when the field is focused and when it is left.
    const { seen, field } = mount();
    field.value = "set-without-an-event";
    fireEvent.focus(field);
    expect(field.value).toBe("");
    field.value = "set-again";
    fireEvent.blur(field);
    expect(field.value).toBe("");
    expect(seen).not.toHaveBeenCalledWith("set-without-an-event");
    expect(seen).not.toHaveBeenCalledWith("set-again");
    // Over something the person typed, the form is told the field is now empty.
    typeSecret(field, "typed");
    field.value = "typed-and-overwritten";
    fireEvent.blur(field);
    expect(field.value).toBe("");
    expect(seen).toHaveBeenLastCalledWith("");
  });

  it("has a name form history cannot key on: different for every mounted field", () => {
    const { field } = mount();
    render(<SecretInput aria-label="Second secret" name="google-oauth-client-secret" />);
    const second = screen.getByLabelText("Second secret") as HTMLInputElement;
    expect(field.name).not.toBe("google-oauth-client-secret");
    expect(field.name.startsWith("google-oauth-client-secret-")).toBe(true);
    expect(second.name).not.toBe(field.name);
  });
});

describe("D7: a dialog row shows its error once", () => {
  function Row({ error }: { error: string | null }) {
    return (
      <SettingDialogRow
        label="Address pool"
        actionLabel="Resize"
        error={error}
        actions={(close) => <Button onClick={close}>Close</Button>}
      >
        {() => <p>Body</p>}
      </SettingDialogRow>
    );
  }
  it("on the row while the dialog is closed, in the dialog while it is open, never both", async () => {
    render(<Row error="Could not resize the pool." />);
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Resize" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    expect(dialog.getByRole("alert").textContent).toBe("Could not resize the pool.");
  });
});

type Answer = { data?: unknown; error?: unknown };
function ssoClient(read: Answer, write: Answer = { data: {} }) {
  return {
    GET: vi.fn(async () => read),
    PUT: vi.fn(async (_path: string, _request: { body: Record<string, unknown> }) => write),
  };
}
const notConfigured: Answer = {
  error: { error: { code: "sso_not_configured", message: "not configured" } },
};
const microsoftView = {
  provider: "microsoft",
  client_id: "app-1111",
  tenant_id: "tenant-9999",
  enabled: true,
  secret_fingerprint: "fp-1",
  updated_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
};

function mountSso(
  client: ReturnType<typeof ssoClient>,
  provider: "google" | "microsoft" = "microsoft",
  publicBaseUrl: string | undefined = "https://vpn.example.com/",
) {
  return render(
    <SsoProvider
      orgId="org-1"
      provider={provider}
      canEdit
      publicBaseUrl={publicBaseUrl}
      ssoAPI={client as unknown as typeof api}
    />,
  );
}

describe("D4, D5, D12: the Microsoft sign-in dialog", () => {
  it("shows the redirect URI built from the server's public address", async () => {
    mountSso(ssoClient(notConfigured));
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText("Redirect URI")).toBeTruthy();
    expect(dialog.getByTestId("sso-redirect-uri-microsoft").textContent).toBe(
      "https://vpn.example.com/api/v1/auth/sso/microsoft/callback",
    );
    expect(dialog.getByRole("button", { name: "Copy" })).toBeTruthy();
  });

  it("copies the redirect URI and says so", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    mountSso(ssoClient(notConfigured), "google");
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    fireEvent.click(await screen.findByRole("button", { name: "Copy" }));
    await screen.findByText("Copied to clipboard.");
    expect(writeText).toHaveBeenCalledWith(
      "https://vpn.example.com/api/v1/auth/sso/google/callback",
    );
  });

  it("uses the browser's address only when the server names none", async () => {
    mountSso(ssoClient(notConfigured), "microsoft", "");
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    expect(
      (await screen.findByTestId("sso-redirect-uri-microsoft")).textContent,
    ).toBe(`${window.location.origin}/api/v1/auth/sso/microsoft/callback`);
  });

  it("names what Entra needs and links to the guide", async () => {
    mountSso(ssoClient(notConfigured));
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const needs = await screen.findByTestId("provider-needs-microsoft-sso");
    expect(needs.textContent).toContain("Value, not its ID");
    const guide = screen.getByRole("link", { name: "Setup guide" });
    expect(guide.getAttribute("href")).toBe("https://tunnex.io/docs/sso-setup/");
    expect(guide.getAttribute("target")).toBe("_blank");
    expect(guide.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("requires the tenant, and says so inside the dialog without calling the server", async () => {
    const client = ssoClient(notConfigured);
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    const tenant = dialog.getByLabelText("Tenant ID (Entra)") as HTMLInputElement;
    expect(tenant.required).toBe(true);
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "app-1111" },
    });
    typeSecret(dialog.getByLabelText("Microsoft client secret"), "s3cr3t-value");
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(TENANT_SENTENCE);
    expect(client.PUT).not.toHaveBeenCalled();

    // The shared endpoints are not a tenant either.
    fireEvent.change(tenant, { target: { value: " Common " } });
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(TENANT_SENTENCE);
    expect(client.PUT).not.toHaveBeenCalled();
  });

  it("the secret is a SecretInput, and client ID and tenant are sent trimmed", async () => {
    const client = ssoClient(notConfigured);
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    const secret = dialog.getByLabelText("Microsoft client secret") as HTMLInputElement;
    expect(secret.type).toBe("password");
    expect(secret.hasAttribute("data-secret-input")).toBe(true);
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "  app-1111 " },
    });
    typeSecret(secret, "s3cr3t-value");
    fireEvent.change(dialog.getByLabelText("Tenant ID (Entra)"), {
      target: { value: " tenant-9999  " },
    });
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    expect(client.PUT.mock.calls[0][1].body).toMatchObject({
      client_id: "app-1111",
      client_secret: "s3cr3t-value",
      tenant_id: "tenant-9999",
    });
  });
});

describe("D7: a failed save is shown where the administrator is looking", () => {
  async function failWith(error: { code: string; message: string }) {
    const client = ssoClient(notConfigured, { error: { error } });
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "app-1111" },
    });
    typeSecret(dialog.getByLabelText("Microsoft client secret"), "s3cr3t-value");
    fireEvent.change(dialog.getByLabelText("Tenant ID (Entra)"), {
      target: { value: "tenant-9999" },
    });
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    return dialog;
  }

  it("inside the dialog, once, with the sentence for the code", async () => {
    const dialog = await failWith({
      code: "sso_tenant_required",
      message:
        "Microsoft SSO requires your organization's Entra tenant ID; shared endpoints are not supported",
    });
    expect((await dialog.findByRole("alert")).textContent).toBe(TENANT_SENTENCE);
    // Not also on the row behind the dialog.
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    expect(screen.queryByText(/Microsoft SSO requires/)).toBeNull();
    // The dialog stays open for the correction.
    expect(dialog.getByRole("button", { name: "Save" })).toBeTruthy();
  });

  it("a code with no sentence does not show the server's message", async () => {
    const dialog = await failWith({
      code: "internal",
      message: "pq: connection refused",
    });
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "Could not save the sign-in settings.",
    );
    expect(screen.queryByText(/pq:/)).toBeNull();
  });
});

describe("D8: a configured provider says what is configured", () => {
  it("the row shows the client ID and the tenant, and offers Manage", async () => {
    mountSso(ssoClient({ data: microsoftView }));
    const row = await screen.findByTestId("sso-row-microsoft");
    await within(row).findByRole("button", { name: "Manage" });
    expect(row.textContent).toContain("Client ID: app-1111");
    expect(row.textContent).toContain("Tenant ID: tenant-9999");
    expect(row.textContent).toContain("Enabled");
    expect(row.textContent).not.toMatch(/ ago/);
    expect(within(row).queryByRole("button", { name: /Replace config/ })).toBeNull();
  });

  it("the dialog says when it was last changed and its button is Save", async () => {
    mountSso(ssoClient({ data: microsoftView }));
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText("Last changed 2h ago")).toBeTruthy();
    expect(dialog.getByRole("button", { name: "Save" })).toBeTruthy();
    expect(dialog.getByTestId("sso-secret-note-microsoft").textContent).toBe(
      "Leave empty to keep the stored secret. The secret is stored encrypted and is not shown again. Enter a new one to replace it.",
    );
  });

  it("a Google row shows its client ID and no tenant", async () => {
    mountSso(
      ssoClient({
        data: {
          ...microsoftView,
          provider: "google",
          client_id: "web.apps.googleusercontent.com",
          tenant_id: undefined,
          allowed_domains: [],
        },
      }),
      "google",
    );
    const row = await screen.findByTestId("sso-row-google");
    await within(row).findByRole("button", { name: "Manage" });
    expect(row.textContent).toContain("Client ID: web.apps.googleusercontent.com");
    expect(row.textContent).not.toContain("Tenant ID");
    expect(row.textContent).toContain("members only");
  });
});

describe("D6: the secret is typed only to set or replace it", () => {
  it("a configured provider is saved without its secret, and the request leaves it out", async () => {
    const client = ssoClient({ data: microsoftView });
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    const secret = dialog.getByLabelText(/Microsoft client secret/) as HTMLInputElement;
    expect(secret.required).toBe(false);
    // The field never looks filled in: no dots, no placeholder at all.
    expect(secret.getAttribute("placeholder") ?? "").toBe("");
    expect(secret.value).toBe("");
    // Turn it off without typing the secret.
    fireEvent.click(dialog.getByTestId("sso-enabled-microsoft"));
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    const body = client.PUT.mock.calls[0][1].body;
    expect("client_secret" in body).toBe(false);
    expect(body).toMatchObject({
      client_id: "app-1111",
      tenant_id: "tenant-9999",
      enabled: false,
    });
  });

  it("a new secret is still sent when one is typed", async () => {
    const client = ssoClient({ data: microsoftView });
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    typeSecret(dialog.getByLabelText(/Microsoft client secret/), "a-new-secret");
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    expect(client.PUT.mock.calls[0][1].body.client_secret).toBe("a-new-secret");
  });

  it("a first save still needs the secret, and the field has no placeholder either", async () => {
    const client = ssoClient(notConfigured);
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    const secret = dialog.getByLabelText("Microsoft client secret") as HTMLInputElement;
    expect(secret.required).toBe(true);
    expect(secret.getAttribute("placeholder") ?? "").toBe("");
    expect(dialog.queryByText(/Leave empty to keep the stored secret/)).toBeNull();
    fireEvent.change(dialog.getByLabelText("Microsoft client ID"), {
      target: { value: "app-1111" },
    });
    fireEvent.change(dialog.getByLabelText("Tenant ID (Entra)"), {
      target: { value: "tenant-9999" },
    });
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "Enter the client secret.",
    );
    expect(client.PUT).not.toHaveBeenCalled();
  });

  it("the server's refusal of a missing secret reads the same", async () => {
    // A configuration removed by someone else between the read and the save.
    const client = ssoClient(
      { data: microsoftView },
      { error: { error: { code: "sso_secret_required", message: "a client secret is required the first time" } } },
    );
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "Enter the client secret.",
    );
  });
});

describe("D5: the tenant is required only while the configuration is enabled", () => {
  it("a stored configuration with no tenant can be turned off", async () => {
    const client = ssoClient({ data: { ...microsoftView, tenant_id: undefined } });
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    const tenant = dialog.getByLabelText("Tenant ID (Entra)") as HTMLInputElement;
    expect(tenant.required).toBe(true);
    // Enabled and no tenant: refused before the request.
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(TENANT_SENTENCE);
    expect(client.PUT).not.toHaveBeenCalled();

    fireEvent.click(dialog.getByTestId("sso-enabled-microsoft"));
    expect(tenant.required).toBe(false);
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(client.PUT).toHaveBeenCalledOnce());
    const body = client.PUT.mock.calls[0][1].body;
    expect(body.enabled).toBe(false);
    expect(body.tenant_id).toBeUndefined();
  });

  it("a shared endpoint is refused even when it is being turned off", async () => {
    const client = ssoClient({ data: { ...microsoftView, tenant_id: undefined } });
    mountSso(client);
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByTestId("sso-enabled-microsoft"));
    fireEvent.change(dialog.getByLabelText("Tenant ID (Entra)"), {
      target: { value: "organizations" },
    });
    fireEvent.click(dialog.getByRole("button", { name: "Save" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(TENANT_SENTENCE);
    expect(client.PUT).not.toHaveBeenCalled();
  });
});

describe("D14: the licence link opens Licence & plan", () => {
  it("navigates the way the settings rail does", async () => {
    mountSso(
      ssoClient({ error: { error: { code: "edition_required", message: "no" } } }),
    );
    const link = await screen.findByRole("link", { name: "Install a licence key" });
    expect(link.getAttribute("href")).toBe("/settings?section=licence");
  });
});

describe("D14: the licence links of a reached limit open Licence & plan too", () => {
  for (const compact of [false, true])
    it(`the ${compact ? "compact" : "full"} notice links to the section, not to an anchor`, () => {
      render(
        <MemoryRouter>
          <CeilingUpgrade message="Limit reached." kind="gateway" compact={compact} used={3} ceiling={3} />
        </MemoryRouter>,
      );
      const link = screen.getByRole("link", { name: /Install (a licence )?key/ });
      expect(link.getAttribute("href")).toBe("/settings?section=licence");
    });
});

type Health = Record<string, unknown>;
type DirectoryGroup = { id: string; name: string; mapped: boolean };
type DirectoryAnswer = (q: string) => Promise<Answer> | Answer;
function directoryClient(
  health: Health | null,
  groups: unknown[] = [],
  directory: DirectoryAnswer = () => ({ data: { groups: [] } }),
) {
  return {
    GET: vi.fn(
      async (
        path: string,
        request?: { params?: { query?: { q?: string } } },
      ): Promise<Answer> =>
        path.endsWith("/health")
          ? health
            ? { data: health }
            : { error: { error: { code: "idp_sync_not_configured", message: "none" } } }
          : path.endsWith("/directory-groups")
            ? directory(request?.params?.query?.q ?? "")
            : path.endsWith("sso-connections")
              ? { data: { items: [] } }
              : { data: groups },
    ),
    PUT: vi.fn(async () => ({ data: health })),
    POST: vi.fn(async (_path: string, _request?: { body?: Record<string, unknown> }) => ({
      data: health,
    })),
    DELETE: vi.fn(),
  };
}
function mountDirectory(
  client: ReturnType<typeof directoryClient>,
  provider: "google" | "microsoft" | "okta",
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
const neverSynced: Health = {
  provider: "microsoft",
  enabled: true,
  client_id: "dir-app-2222",
  provisioning_allowed: true,
  // What the server answers a minute after the credential is saved, and an hour after.
  sync_health: "escalated",
  last_sync_ok: false,
};

describe("D1, D2, D8: a directory that has never been synced", () => {
  it("the row reads Not synced yet and shows the client ID", async () => {
    mountDirectory(directoryClient(neverSynced), "microsoft");
    const tier = await screen.findByTestId("idp-tier-microsoft");
    expect(tier.textContent).toBe("Not synced yet");
    expect(screen.getByText("Client ID: dir-app-2222")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Manage" })).toBeTruthy();
  });

  it("the dialog names the next step and shows none of the failing text", async () => {
    mountDirectory(directoryClient(neverSynced), "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(
      dialog.getByText("No sync has run yet. Map a group, then choose Sync now."),
    ).toBeTruthy();
    expect(dialog.queryByText(/failing/i)).toBeNull();
    expect(dialog.queryByText(/kept from the last successful sync/i)).toBeNull();
    expect(dialog.queryByText(/never/i)).toBeNull();
    expect(dialog.getByRole("button", { name: "Sync now" })).toBeTruthy();
  });

  it("a sync that failed after an earlier success says it is failing, with the kept-membership note", async () => {
    mountDirectory(
      directoryClient({
        ...neverSynced,
        last_sync_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
        last_sync_error: "group 0f1e no longer exists upstream",
      }),
      "microsoft",
    );
    expect((await screen.findByTestId("idp-tier-microsoft")).textContent).toBe(
      "Sync failing for over 30 minutes",
    );
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText(/kept from the last successful sync/i)).toBeTruthy();
    // An ordinary failure is shown the ordinary way.
    expect(
      dialog.getByText("Last error: group 0f1e no longer exists upstream"),
    ).toBeTruthy();
    expect(dialog.queryByTestId("idp-sync-error-microsoft")).toBeNull();
    expect(dialog.getByText(/Last successful sync: 3h ago/)).toBeTruthy();
  });

  it("a failing directory that never synced does not speak of a last successful sync", async () => {
    // Escalated by the server's clock, with a reason, and no sync has ever succeeded.
    mountDirectory(
      directoryClient({ ...neverSynced, last_sync_error: "401 from the directory" }),
      "microsoft",
    );
    expect((await screen.findByTestId("idp-tier-microsoft")).textContent).toBe(
      "Sync failing",
    );
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    const reason = dialog.getByTestId("idp-sync-error-microsoft");
    expect(reason.textContent).toBe("401 from the directory");
    const text = dialog.getByText(
      "The directory has not been synced yet. Correct the credential and save it again.",
    );
    // The reason is above the sentence.
    expect(
      Boolean(reason.compareDocumentPosition(text) & Node.DOCUMENT_POSITION_FOLLOWING),
    ).toBe(true);
    expect(dialog.queryByText(/last successful sync/i)).toBeNull();
    expect(dialog.queryByText(/recent/i)).toBeNull();
    expect(dialog.queryByText(/30 minutes/)).toBeNull();
  });
});

describe("a paused Okta directory", () => {
  const paused: Health = {
    ...neverSynced,
    provider: "okta",
    okta_org_url: "https://acme.okta.com",
    sso_connection_id: "22222222-2222-4222-8222-222222222222",
    enabled: false,
  };
  async function openPaused(client: ReturnType<typeof directoryClient>) {
    mountDirectory(client, "okta");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    return within(await screen.findByRole("dialog"));
  }

  it("says it is paused, and does not suggest a sync that cannot run", async () => {
    const dialog = await openPaused(directoryClient(paused));
    const text = dialog.getByText("Directory sync is paused. Resume it to sync.");
    expect(dialog.queryByText(/Map a group, then choose Sync now/)).toBeNull();
    const sync = dialog.getByRole("button", { name: "Sync now" }) as HTMLButtonElement;
    expect(sync.disabled).toBe(true);
    // The reason is tied to the button for assistive technology.
    expect(sync.getAttribute("aria-describedby")).toBe(text.id);
    expect(text.id).not.toBe("");
  });

  it("maps a group without running a sync", async () => {
    const client = directoryClient(paused, [], () => ({ data: { groups: directoryGroups } }));
    const dialog = await openPaused(client);
    fireEvent.click(await dialog.findByRole("button", { name: /Engineering/ }));
    fireEvent.click(dialog.getByRole("button", { name: "Map group" }));
    await waitFor(() => expect(client.POST).toHaveBeenCalledOnce());
    expect(client.POST.mock.calls[0][0]).toMatch(/\/groups$/);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(client.POST).toHaveBeenCalledOnce();
    expect(dialog.queryByRole("alert")).toBeNull();
  });
});

describe("D12, D13: what the directory dialogs name", () => {
  it("Google lists the delegation scopes and links to the guide", async () => {
    mountDirectory(directoryClient(null), "google");
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    const needs = dialog.getByTestId("provider-needs-google-directory");
    expect(needs.textContent).toContain("admin.directory.group.readonly");
    expect(needs.textContent).toContain("admin.directory.user.readonly");
    expect(
      dialog.getByRole("link", { name: "Setup guide" }).getAttribute("href"),
    ).toBe("https://tunnex.io/docs/sso-setup/");
  });

  it("Entra lists the application permissions, and its secret is a SecretInput with no dots", async () => {
    mountDirectory(directoryClient(null), "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    const needs = dialog.getByTestId("provider-needs-microsoft-directory");
    expect(needs.textContent).toContain("GroupMember.Read.All");
    expect(needs.textContent).toContain("User.Read.All");
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    const secret = dialog.getByLabelText(
      "Microsoft Entra directory client secret",
    ) as HTMLInputElement;
    expect(secret.type).toBe("password");
    expect(secret.hasAttribute("data-secret-input")).toBe(true);
    expect(secret.getAttribute("placeholder") ?? "").toBe("");
    expect(
      dialog.getByText(
        "The secret is stored encrypted and is not shown again. Enter a new one to replace it.",
      ),
    ).toBeTruthy();
    expect(dialog.queryByText(/serves no read/)).toBeNull();
  });

  const membership =
    "A directory member is added to the group when they are a member of this organization, matched by email. Someone who has not signed in yet is added at the sync after they join.";

  it("Entra says who is added to a synced group", async () => {
    mountDirectory(directoryClient(neverSynced), "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText(membership)).toBeTruthy();
  });

  it("Okta keeps its own text", async () => {
    mountDirectory(
      directoryClient({
        ...neverSynced,
        provider: "okta",
        okta_org_url: "https://acme.okta.com",
        sso_connection_id: "22222222-2222-4222-8222-222222222222",
        sync_health: "ok",
        last_sync_ok: true,
        enabled: false,
      }),
      "okta",
    );
    expect((await screen.findByTestId("idp-tier-okta")).textContent).toBe("Paused");
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.queryByText(membership)).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Enter an ID instead" }));
    expect(dialog.getByText(/Okta group's ID/)).toBeTruthy();
  });
});

describe("D10: a group mapped by its ID needs a name", () => {
  it("refuses a mapping without a name, inside the dialog", async () => {
    const client = directoryClient(neverSynced);
    mountDirectory(client, "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.queryByText(/Mapping onto an existing group/)).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Enter an ID instead" }));
    const name = dialog.getByLabelText("Tunnex group name") as HTMLInputElement;
    expect(name.required).toBe(true);
    expect(name.getAttribute("placeholder") ?? "").not.toMatch(/defaults to/);
    fireEvent.change(dialog.getByLabelText("Directory group ID"), {
      target: { value: "0f1e2d3c-0000-4000-8000-000000000001" },
    });
    fireEvent.submit(dialog.getByTestId("idp-map-form-microsoft"));
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "Enter a name for the Tunnex group.",
    );
    expect(client.POST).not.toHaveBeenCalled();

    fireEvent.change(name, { target: { value: " Engineering " } });
    fireEvent.submit(dialog.getByTestId("idp-map-form-microsoft"));
    await waitFor(() => expect(client.POST).toHaveBeenCalledTimes(2));
    expect(client.POST.mock.calls[0][0]).toMatch(/\/groups$/);
    expect(client.POST.mock.calls[0][1]?.body).toEqual({
      idp_group_id: "0f1e2d3c-0000-4000-8000-000000000001",
      name: "Engineering",
    });
    // The new group is synced straight away, so it is not "Synced" with no members.
    expect(client.POST.mock.calls[1][0]).toMatch(/\/trigger$/);
  });

  it("a group that is already mapped has its sentence", async () => {
    const client = directoryClient(neverSynced);
    client.POST.mockResolvedValue({
      error: { error: { code: "conflict", message: "that directory group is already mapped" } },
    } as never);
    mountDirectory(client, "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Enter an ID instead" }));
    fireEvent.change(dialog.getByLabelText("Directory group ID"), {
      target: { value: "grp-1" },
    });
    fireEvent.change(dialog.getByLabelText("Tunnex group name"), {
      target: { value: "Engineering" },
    });
    fireEvent.submit(dialog.getByTestId("idp-map-form-microsoft"));
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "That directory group is already mapped to a Tunnex group.",
    );
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });
});

const directoryGroups: DirectoryGroup[] = [
  { id: "aaaa-1111", name: "Engineering", mapped: false },
  { id: "bbbb-2222", name: "Finance", mapped: true },
  { id: "cccc-3333", name: "Sales", mapped: false },
];
const synced: Health = {
  ...neverSynced,
  sync_health: "ok",
  last_sync_ok: true,
  last_sync_at: new Date().toISOString(),
};

describe("D10: a group is chosen from the directory", () => {
  async function openMapping(client: ReturnType<typeof directoryClient>) {
    mountDirectory(client, "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    return within(await screen.findByRole("dialog"));
  }
  const directoryCalls = (client: ReturnType<typeof directoryClient>) =>
    client.GET.mock.calls.filter(([path]) => path.endsWith("/directory-groups"));

  it("lists the directory's groups when the dialog opens, with names and IDs", async () => {
    const client = directoryClient(synced, [], () => ({ data: { groups: directoryGroups } }));
    const dialog = await openMapping(client);
    expect(dialog.getByLabelText("Find a group in Microsoft Entra")).toBeTruthy();
    const list = within(await dialog.findByTestId("idp-group-results-microsoft"));
    expect(list.getAllByRole("listitem")).toHaveLength(3);
    const engineering = list.getByRole("button", { name: /Engineering/ });
    expect(engineering.textContent).toContain("aaaa-1111");
    // The first request carries no query.
    expect(directoryCalls(client)[0][1]?.params?.query?.q ?? "").toBe("");
  });

  it("a group that is already mapped is marked and cannot be chosen", async () => {
    const client = directoryClient(synced, [], () => ({ data: { groups: directoryGroups } }));
    const dialog = await openMapping(client);
    const finance = (await dialog.findByRole("button", {
      name: /Finance/,
    })) as HTMLButtonElement;
    expect(finance.textContent).toContain("Already mapped");
    expect(finance.disabled).toBe(true);
  });

  it("choosing a group fills the ID and proposes its name, which can be changed", async () => {
    const client = directoryClient(synced, [], () => ({ data: { groups: directoryGroups } }));
    const dialog = await openMapping(client);
    const map = dialog.getByRole("button", { name: "Map group" }) as HTMLButtonElement;
    expect(map.disabled).toBe(true);
    const engineering = await dialog.findByRole("button", { name: /Engineering/ });
    // A plain button: reachable with Tab and chosen with Enter or Space, as any button is.
    expect(engineering.tagName).toBe("BUTTON");
    fireEvent.click(engineering);
    expect(engineering.getAttribute("aria-pressed")).toBe("true");
    const name = dialog.getByLabelText("Tunnex group name") as HTMLInputElement;
    expect(name.value).toBe("Engineering");
    fireEvent.change(name, { target: { value: " Platform team " } });
    expect(map.disabled).toBe(false);
    fireEvent.click(map);
    await waitFor(() => expect(client.POST).toHaveBeenCalledTimes(2));
    expect(client.POST.mock.calls[0][1]?.body).toEqual({
      idp_group_id: "aaaa-1111",
      name: "Platform team",
    });
    expect(client.POST.mock.calls[1][0]).toMatch(/\/trigger$/);
    // The list is read again, so the group just mapped is marked.
    await waitFor(() => expect(directoryCalls(client).length).toBeGreaterThan(1));
  });

  it("searches as the administrator types, after a pause, by the start of the name", async () => {
    const client = directoryClient(synced, [], (q) => ({
      data: { groups: directoryGroups.filter((g) => g.name.toLowerCase().startsWith(q)) },
    }));
    const dialog = await openMapping(client);
    await dialog.findByRole("button", { name: /Engineering/ });
    const field = dialog.getByLabelText("Find a group in Microsoft Entra");
    fireEvent.change(field, { target: { value: "s" } });
    fireEvent.change(field, { target: { value: "sa" } });
    await waitFor(() => expect(dialog.queryByRole("button", { name: /Engineering/ })).toBeNull());
    expect(dialog.getByRole("button", { name: /Sales/ })).toBeTruthy();
    // One request for what was typed, not one per key.
    const queries = directoryCalls(client).map(([, request]) => request?.params?.query?.q ?? "");
    expect(queries).toEqual(["", "sa"]);
  });

  it("an answer that arrives out of order is ignored", async () => {
    let releaseFirst!: (answer: Answer) => void;
    const client = directoryClient(synced, [], (q) =>
      q === ""
        ? new Promise<Answer>((resolve) => {
            releaseFirst = resolve;
          })
        : { data: { groups: [directoryGroups[2]] } },
    );
    const dialog = await openMapping(client);
    await waitFor(() => expect(releaseFirst).toBeTypeOf("function"));
    fireEvent.change(dialog.getByLabelText("Find a group in Microsoft Entra"), {
      target: { value: "sa" },
    });
    await dialog.findByRole("button", { name: /Sales/ });
    // The slow answer to the earlier, empty query lands last and must not replace the list.
    releaseFirst({ data: { groups: directoryGroups } });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(dialog.queryByRole("button", { name: /Engineering/ })).toBeNull();
    expect(dialog.getByRole("button", { name: /Sales/ })).toBeTruthy();
  });

  it("says when nothing starts with what was typed", async () => {
    const client = directoryClient(synced, [], (q) => ({
      data: { groups: q ? [] : directoryGroups },
    }));
    const dialog = await openMapping(client);
    await dialog.findByRole("button", { name: /Engineering/ });
    fireEvent.change(dialog.getByLabelText("Find a group in Microsoft Entra"), {
      target: { value: "zz" },
    });
    expect(await dialog.findByText('No group starts with "zz".')).toBeTruthy();
  });

  it("says when the list is only the first hundred", async () => {
    const hundred = Array.from({ length: 100 }, (_, i) => ({
      id: `id-${i}`,
      name: `Group ${String(i).padStart(3, "0")}`,
      mapped: false,
    }));
    const dialog = await openMapping(
      directoryClient(synced, [], () => ({ data: { groups: hundred } })),
    );
    expect(
      await dialog.findByText("Showing the first 100. Type more of the name to narrow it."),
    ).toBeTruthy();
  });

  it("says it is syncing the group, and shows what the sync answered", async () => {
    let release!: (answer: Answer) => void;
    const client = directoryClient(synced, [], () => ({ data: { groups: directoryGroups } }));
    client.POST.mockImplementation(async (path: string) =>
      path.endsWith("/trigger")
        ? new Promise<Answer>((resolve) => {
            release = resolve;
          })
        : { data: {} },
    );
    const dialog = await openMapping(client);
    fireEvent.click(await dialog.findByRole("button", { name: /Engineering/ }));
    fireEvent.click(dialog.getByRole("button", { name: "Map group" }));
    expect(await dialog.findByText("Syncing the group…")).toBeTruthy();
    release({
      data: { ...synced, last_sync_ok: false, sync_health: "degraded", last_sync_error: "members read failed" },
    });
    await waitFor(() => expect(dialog.queryByText("Syncing the group…")).toBeNull());
    expect(dialog.getByText("Last error: members read failed")).toBeTruthy();
  });

  it("a sync that could not be started keeps the mapping and says what to do", async () => {
    const client = directoryClient(synced, [], () => ({ data: { groups: directoryGroups } }));
    client.POST.mockImplementation(async (path: string) =>
      path.endsWith("/trigger")
        ? { error: { error: { code: "internal", message: "boom" } } }
        : { data: {} },
    );
    const dialog = await openMapping(client);
    fireEvent.click(await dialog.findByRole("button", { name: /Engineering/ }));
    fireEvent.click(dialog.getByRole("button", { name: "Map group" }));
    expect((await dialog.findByRole("alert")).textContent).toBe(
      "The group was mapped. Choose Sync now to sync it.",
    );
    // The picker was cleared as after any accepted mapping.
    expect((dialog.getByLabelText("Tunnex group name") as HTMLInputElement).value).toBe("");
  });

  it("too many searches has its sentence", async () => {
    for (const answer of [
      { error: { error: { code: "rate_limited", message: "slow down" } } },
      { error: { error: { code: "whatever", message: "slow down" } }, response: { status: 429 } },
    ]) {
      const dialog = await openMapping(directoryClient(synced, [], () => answer));
      expect(
        (await dialog.findByTestId("idp-group-search-error-microsoft")).textContent,
      ).toBe("Too many searches. Wait a moment and try again.");
      cleanup();
    }
  });

  it("a directory that cannot be listed shows the server's sentence and the way round it", async () => {
    const reason =
      "The application has no permission to read groups. Grant GroupMember.Read.All and User.Read.All (Application) and admin consent.";
    const dialog = await openMapping(
      directoryClient(synced, [], () => ({
        error: { error: { code: "directory_unavailable", message: reason } },
      })),
    );
    expect((await dialog.findByTestId("idp-group-search-error-microsoft")).textContent).toBe(
      reason,
    );
    fireEvent.click(dialog.getByRole("button", { name: "Enter an ID instead" }));
    expect(dialog.getByLabelText("Directory group ID")).toBeTruthy();
    expect(dialog.queryByLabelText("Find a group in Microsoft Entra")).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Choose from the directory" }));
    expect(dialog.getByLabelText("Find a group in Microsoft Entra")).toBeTruthy();
    expect(dialog.queryByLabelText("Directory group ID")).toBeNull();
  });

  it("any other failure of the search is a sentence, not the server's message", async () => {
    const dialog = await openMapping(
      directoryClient(synced, [], () => ({
        error: { error: { code: "internal", message: "pq: connection refused" } },
      })),
    );
    expect((await dialog.findByTestId("idp-group-search-error-microsoft")).textContent).toBe(
      "The directory's groups could not be listed.",
    );
    expect(dialog.queryByText(/pq:/)).toBeNull();
  });
});

describe("D9: a directory credential is checked when it is saved", () => {
  const refused = "Microsoft Entra refused the client ID or secret.";
  function checkingClient() {
    let health: Health | null = null;
    let release!: (answer: Answer) => void;
    const client = directoryClient(null);
    const groupsRead = client.GET.getMockImplementation()!;
    client.GET.mockImplementation(async (path, request) =>
      path.endsWith("/health")
        ? health
          ? { data: health }
          : { error: { error: { code: "idp_sync_not_configured", message: "none" } } }
        : groupsRead(path, request),
    );
    client.PUT.mockImplementation(async () => {
      health = { ...neverSynced, sync_health: "degraded" };
      return { data: health };
    });
    client.POST.mockImplementation(
      () =>
        new Promise<Answer>((resolve) => {
          release = resolve;
        }) as never,
    );
    return {
      client,
      answer(checked: Health) {
        health = checked;
        release({ data: checked });
      },
    };
  }
  async function saveCredential(client: ReturnType<typeof directoryClient>) {
    mountDirectory(client, "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    fireEvent.change(dialog.getByLabelText("Microsoft Entra directory client ID"), {
      target: { value: "dir-app-2222" },
    });
    typeSecret(dialog.getByLabelText("Microsoft Entra directory client secret"), "wrong-secret");
    fireEvent.change(dialog.getByLabelText("Tenant ID (Entra)"), {
      target: { value: "tenant-9999" },
    });
    fireEvent.click(dialog.getByRole("button", { name: "Save credential" }));
    return dialog;
  }

  it("runs the sync itself and says it is checking", async () => {
    const { client, answer } = checkingClient();
    const dialog = await saveCredential(client);
    expect(await dialog.findByText("Checking the credential…")).toBeTruthy();
    expect(client.PUT).toHaveBeenCalledOnce();
    expect(client.POST.mock.calls[0][0]).toMatch(/\/trigger$/);
    answer({ ...neverSynced, sync_health: "ok", last_sync_ok: true });
    await waitFor(() => expect(dialog.queryByText("Checking the credential…")).toBeNull());
  });

  it("a refused credential is the dialog's state, and the form stays for the correction", async () => {
    const { client, answer } = checkingClient();
    const dialog = await saveCredential(client);
    await dialog.findByText("Checking the credential…");
    answer({ ...neverSynced, sync_health: "degraded", last_sync_error: refused });
    expect((await dialog.findByTestId("idp-sync-error-microsoft")).textContent).toBe(refused);
    // Still on the credential form: the client ID as typed, the secret empty and never kept.
    expect(
      (dialog.getByLabelText("Microsoft Entra directory client ID") as HTMLInputElement).value,
    ).toBe("dir-app-2222");
    expect(
      (dialog.getByLabelText("Microsoft Entra directory client secret") as HTMLInputElement)
        .value,
    ).toBe("");
    expect(dialog.getByRole("button", { name: "Save credential" })).toBeTruthy();
    expect(screen.getByTestId("idp-tier-microsoft").textContent).toBe("Sync failing");
  });

  it("the server's flag keeps the form open whatever the sentence is", async () => {
    const { client, answer } = checkingClient();
    const dialog = await saveCredential(client);
    await dialog.findByText("Checking the credential…");
    answer({
      ...neverSynced,
      sync_health: "degraded",
      last_sync_error: "A new sentence about the credential.",
      credential_check_failed: true,
    });
    expect((await dialog.findByTestId("idp-sync-error-microsoft")).textContent).toBe(
      "A new sentence about the credential.",
    );
    expect(dialog.getByRole("button", { name: "Save credential" })).toBeTruthy();
  });

  it("any other failed sync closes the form, keeps the credential and shows the error the ordinary way", async () => {
    const { client, answer } = checkingClient();
    const dialog = await saveCredential(client);
    await dialog.findByText("Checking the credential…");
    answer({
      ...neverSynced,
      sync_health: "degraded",
      last_sync_at: new Date(Date.now() - 60_000).toISOString(),
      last_sync_error: "group 0f1e no longer exists upstream",
      credential_check_failed: false,
    });
    expect(
      await dialog.findByText("Last error: group 0f1e no longer exists upstream"),
    ).toBeTruthy();
    expect(dialog.queryByRole("button", { name: "Save credential" })).toBeNull();
    expect(dialog.queryByTestId("idp-sync-error-microsoft")).toBeNull();
    // One save, nothing undone.
    expect(client.PUT).toHaveBeenCalledOnce();
  });

  it("an accepted credential with no group mapped reads ready, not synced", async () => {
    const { client, answer } = checkingClient();
    const dialog = await saveCredential(client);
    await dialog.findByText("Checking the credential…");
    answer({
      ...neverSynced,
      sync_health: "ok",
      last_sync_ok: true,
      last_sync_at: new Date().toISOString(),
    });
    expect(
      await dialog.findByText("Credential accepted. Map a group to start syncing."),
    ).toBeTruthy();
    expect(screen.getByTestId("idp-tier-microsoft").textContent).toBe(
      "Ready, no group mapped",
    );
    // The form is closed, and the failing words are nowhere.
    expect(dialog.queryByRole("button", { name: "Save credential" })).toBeNull();
    expect(dialog.queryByText(/failing/i)).toBeNull();
    expect(dialog.queryByText(/kept from the last successful sync/i)).toBeNull();
  });

  it("with a group mapped the same health reads Synced", async () => {
    mountDirectory(
      directoryClient(synced, [
        { id: "g-1", name: "Engineering", origin: "idp_sync", idp_provider: "microsoft", idp_group_id: "aaaa-1111" },
      ]),
      "microsoft",
    );
    await waitFor(() =>
      expect(screen.getByTestId("idp-tier-microsoft").textContent).toBe("Synced"),
    );
  });

  it("a credential without its secret is refused in the dialog, before any request", async () => {
    // `required` is the browser's check and a form can be submitted round it; the console says it.
    const { client } = checkingClient();
    mountDirectory(client, "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Configure" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Configure" }));
    fireEvent.change(dialog.getByLabelText("Microsoft Entra directory client ID"), {
      target: { value: "dir-app-2222" },
    });
    fireEvent.submit(dialog.getByRole("button", { name: "Save credential" }).closest("form")!);
    expect((await dialog.findByRole("alert")).textContent).toBe("Enter the client secret.");
    expect(client.PUT).not.toHaveBeenCalled();
  });

  it("the Entra credential form starts with the stored client ID, and never a secret", async () => {
    mountDirectory(directoryClient(synced), "microsoft");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Replace credential" }));
    expect(
      (dialog.getByLabelText("Microsoft Entra directory client ID") as HTMLInputElement).value,
    ).toBe("dir-app-2222");
    expect(
      (dialog.getByLabelText("Microsoft Entra directory client secret") as HTMLInputElement)
        .value,
    ).toBe("");
  });
});

describe("D4: the connection wizard uses the server's public address before the first save", () => {
  it("shows the callback built from public_base_url", async () => {
    const transport: SsoConnectionTransport = {
      list: vi.fn().mockResolvedValue([]),
      save: vi.fn().mockResolvedValue({
        id: "c-1",
        org_id: "org-1",
        name: "Workforce",
        provider: "okta",
        issuer_url: "https://company.okta.com",
        client_id: "client",
        enabled: false,
        revision: 1,
        verified: false,
        updated_at: "2026-12-12T00:00:00Z",
        callback_url: "https://vpn.example.com/api/v1/auth/sso-connections/callback",
        login_url: "https://vpn.example.com/login?connection=c-1",
      }),
      test: vi.fn(),
      activate: vi.fn(),
      usage: vi.fn(),
      remove: vi.fn(),
    };
    render(
      <SsoConnections
        orgId="org-1"
        canEdit
        transport={transport}
        publicBaseUrl="https://vpn.example.com/"
      />,
    );
    await screen.findByText(/No custom connections yet/);
    fireEvent.click(screen.getByRole("button", { name: /Add connection/ }));
    fireEvent.click(screen.getByRole("button", { name: "Continue →" }));
    expect(
      screen.getByText(
        "https://vpn.example.com/api/v1/auth/sso-connections/callback",
      ),
    ).toBeTruthy();
    const secret = screen.getByLabelText("Client secret") as HTMLInputElement;
    expect(secret.type).toBe("password");
    expect(secret.hasAttribute("data-secret-input")).toBe(true);

    // A first save needs the secret, and the wizard says so itself.
    fireEvent.change(screen.getByLabelText("Connection name"), { target: { value: "Workforce" } });
    fireEvent.change(screen.getByLabelText(/Issuer URL/), {
      target: { value: "https://company.okta.com" },
    });
    fireEvent.change(screen.getByLabelText("Client ID"), { target: { value: "client" } });
    fireEvent.submit(secret.closest("form")!);
    expect((await screen.findByRole("alert")).textContent).toContain("Enter the client secret.");
    expect(transport.save).not.toHaveBeenCalled();
    typeSecret(secret, "s3cr3t");
    fireEvent.submit(secret.closest("form")!);
    await waitFor(() => expect(transport.save).toHaveBeenCalledOnce());
    expect((transport.save as ReturnType<typeof vi.fn>).mock.calls[0][2].client_secret).toBe("s3cr3t");
  });
});

describe("D11: the sign-in page says why", () => {
  function meta() {
    get.mockImplementation(async (path: string) => {
      if (path === "/api/v1/meta")
        return {
          data: {
            sso_providers: ["google", "microsoft"],
            sso_connections: [{ id: "c-1", name: "Workforce", provider: "okta" }],
          },
        };
      if (path === "/healthz") return { data: { status: "ok" } };
      return {
        error: {
          error: {
            code: "sso_tenant_required",
            message:
              "Microsoft SSO requires your organization's Entra tenant ID; shared endpoints are not supported",
          },
        },
      };
    });
  }
  function login(path: string) {
    return render(
      <MemoryRouter initialEntries={[path]}>
        <Login />
      </MemoryRouter>,
    );
  }
  const follows = (first: Element, second: Element) =>
    Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING);

  it("a refusal by the provider has its sentence, above the sign-in buttons", async () => {
    meta();
    login("/login?sso_error=sso_provider_refused");
    const message = screen.getByText(
      "Your identity provider refused this sign-in. Ask your administrator whether you are assigned to Tunnex there.",
    );
    expect(message.getAttribute("role")).toBe("alert");
    const google = await screen.findByRole("button", { name: /Continue with Google/ });
    const okta = screen.getByRole("button", { name: /Continue with Okta/ });
    expect(follows(message, google)).toBe(true);
    expect(follows(message, okta)).toBe(true);
    expect(follows(message, screen.getByLabelText("Password"))).toBe(true);
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });

  it("a failure to start never shows the server's message", async () => {
    meta();
    login("/login");
    fireEvent.click(
      await screen.findByRole("button", { name: /Continue with Microsoft/ }),
    );
    const message = await screen.findByText(
      "Company sign-in is not available right now. Ask an administrator.",
    );
    expect(screen.queryByText(/Entra tenant ID/)).toBeNull();
    expect(
      follows(message, screen.getByRole("button", { name: /Continue with Microsoft/ })),
    ).toBe(true);
  });

  it("a connection that cannot start reads the same way", async () => {
    meta();
    login("/login");
    fireEvent.click(await screen.findByRole("button", { name: /Continue with Okta/ }));
    await screen.findByText(
      "Company sign-in is not available right now. Ask an administrator.",
    );
    expect(screen.queryByText(/Entra tenant ID/)).toBeNull();
  });

  it("a password failure stays under the password form", async () => {
    meta();
    post.mockResolvedValue({
      error: { error: { code: "invalid_credentials", message: "Invalid email or password." } },
    });
    login("/login?sso_error=sso_provider_refused");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "a@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong horse" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    const message = await screen.findByText("Invalid email or password.");
    expect(follows(screen.getByLabelText("Password"), message)).toBe(true);
    // The earlier refusal is not left on screen beside it.
    expect(screen.queryByText(/refused this sign-in/)).toBeNull();
  });
});
