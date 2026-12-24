import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// NAME-FIX-1: the account menu (sidebar footer button, collapsed avatar and popover) shows the name the person
// chose, not one made up from the email.
const me = vi.hoisted(() => ({ user: { id: "u1", email: "rajan@gmail.com", email_verified: true, name: "Shawn" } as Record<string, unknown> }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    apiErrorMessage: (_e: unknown, f: string) => f,
    api: {
      GET: vi.fn(async (path: string) => {
        if (path === "/api/v1/auth/me") return { data: me.user };
        if (path === "/api/v1/organizations") return { data: [{ id: "org-1", name: "Acme" }] };
        if (path.endsWith("/members")) return { data: [{ user_id: "u1", role: "member", email: "rajan@gmail.com", name: "Shawn", status: "active" }] };
        return { data: [] };
      }),
      POST: vi.fn(async () => ({ data: {} })),
      PATCH: vi.fn(async () => ({ data: {} })),
      DELETE: vi.fn(async () => ({ data: {} })),
    },
  };
});
vi.mock("../src/components/UpgradeCenter", () => ({ UpgradeCenter: () => null }));
import { OrgProvider } from "../src/lib/useOrg";
import { AuthProvider } from "../src/lib/auth";
import { AppShell } from "../src/components/AppShell";
import { LayoutCapabilityProvider } from "../src/components/ComposeGate";
import { capabilityFor, type LayoutIntent } from "../src/lib/layout";
import { DeploymentMetaProvider } from "../src/lib/deploymentMeta";
import type { Meta } from "../src/lib/api";

afterEach(() => { cleanup(); window.localStorage.clear(); });
const meta: Meta = { edition: "open", protocol_version: 1, sso_providers: [], sandbox_module_state: "disabled" };
function shell(intent: LayoutIntent = "wide") {
  return render(<MemoryRouter initialEntries={["/dashboard"]}><LayoutCapabilityProvider value={capabilityFor(intent)}><AuthProvider><OrgProvider><DeploymentMetaProvider value={meta}><AppShell /></DeploymentMetaProvider></OrgProvider></AuthProvider></LayoutCapabilityProvider></MemoryRouter>);
}
async function openMenu() {
  const button = await screen.findByRole("button", { name: "User profile menu" });
  act(() => fireEvent.click(button));
  return { button, popover: document.getElementById("account-menu")! };
}

describe("NAME-FIX-1 account menu", () => {
  it("an invited user who chose a name sees that name and its initials, not the email's", async () => {
    me.user = { id: "u1", email: "rajan@gmail.com", email_verified: true, name: "Shawn" };
    shell();
    const { button, popover } = await openMenu();
    expect(within(button).getByText("Shawn")).toBeTruthy();
    expect(within(button).getByText("SH")).toBeTruthy();
    expect(within(popover).getByText("Shawn")).toBeTruthy();
    expect(within(popover).getByText("rajan@gmail.com")).toBeTruthy();
    expect(screen.queryByText("Rajan")).toBeNull();
    expect(screen.queryByText("RA")).toBeNull();
  });
  it("the collapsed avatar uses the same initials", async () => {
    me.user = { id: "u1", email: "rajan@gmail.com", email_verified: true, name: "Shawn Mendes" };
    shell("triage");
    const menu = await screen.findByRole("button", { name: /menu/i });
    act(() => fireEvent.click(menu));
    await waitFor(() => expect(screen.getAllByText("SM").length).toBeGreaterThan(0));
    expect(screen.queryByText("RA")).toBeNull();
  });
  it("falls back to the email label only when the server sends no usable name", async () => {
    me.user = { id: "u1", email: "rajan@gmail.com", email_verified: true };
    shell();
    const { button } = await openMenu();
    expect(within(button).getByText("Rajan")).toBeTruthy();
    expect(within(button).getByText("RA")).toBeTruthy();
    cleanup();
    me.user = { id: "u1", email: "rajan@gmail.com", email_verified: true, name: "rajan@gmail.com" };
    shell();
    const second = await openMenu();
    expect(within(second.button).getByText("Rajan")).toBeTruthy();
  });
});
