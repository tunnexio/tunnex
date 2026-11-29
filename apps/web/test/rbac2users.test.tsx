import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import type { Member, Org } from "../src/lib/api";

// RBAC-2 D2 (docs/RBAC-2-decisions.md): an invitation with an admin-grade role is confirmed like a role change.

const state = vi.hoisted(() => ({
  GET: vi.fn(), POST: vi.fn(), PUT: vi.fn(),
  org: { id: "org-a", name: "Organization A" } as Org,
  auth: {} as Record<string, unknown>,
  invitations: [] as Record<string, unknown>[],
}));
vi.mock("../src/lib/api", async () => ({ ...await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api"), api: state }));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: state.org, loading: false, failed: false }) }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ state: state.auth }), useOptionalAuth: () => ({ state: state.auth }) }));
vi.mock("../src/components/InlineTerminalMfa", () => ({
  InlineTerminalMfa: ({ action, onVerified }: { action: string; onVerified: () => void }) => <section aria-label={`MFA for ${action}`}><button type="button" onClick={onVerified}>Verify code</button></section>,
}));
import Users from "../src/pages/Users";

const member = (id: string, values: Partial<Member> = {}): Member => ({ user_id: id, name: id, email: `${id}@example.test`, role: "member", status: "active", email_verified: true, joined_at: "2026-10-08T08:00:00Z", ...values });
const invitePath = "/api/v1/organizations/{orgId}/invitations";

beforeEach(() => {
  vi.resetAllMocks();
  state.auth = { status: "authed", user: { id: "owner-1", email: "owner-1@example.test", email_verified: true, reauthentication: { password: true, mfa: true, available: true } } };
  state.invitations = [];
  state.GET.mockImplementation(async (path: string) => path.endsWith("/members") ? { data: [member("owner-1", { role: "owner" }), member("person-2")] } : path.endsWith("/invitations") ? { data: state.invitations } : path.endsWith("/meta") ? { data: { smtp_configured: true } } : { data: [] });
  state.POST.mockResolvedValue({ data: { message: "Invitation emailed.", delivered: true } });
});
afterEach(cleanup);

async function openInvite(role: string) {
  render(<MemoryRouter><Users view="users" /></MemoryRouter>);
  fireEvent.click(await screen.findByRole("button", { name: "Invite user" }));
  const dialog = screen.getByRole("dialog", { name: "Invite user" });
  fireEvent.change(within(dialog).getByRole("textbox", { name: "Email address" }), { target: { value: "new@example.test" } });
  fireEvent.change(within(dialog).getByRole("combobox", { name: "Role" }), { target: { value: role } });
  return dialog;
}

describe("RBAC-2 invitation step-up", () => {
  it.each(["owner", "admin", "network-admin", "agents-admin", "auditor", "ai-admin"])("asks for the current password when inviting %s and sends it", async (role) => {
    const dialog = await openInvite(role);
    fireEvent.change(within(dialog).getByLabelText("Your current password"), { target: { value: "hunter2-but-longer" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create invite" }));
    await waitFor(() => expect(state.POST).toHaveBeenCalledWith(invitePath, { params: { path: { orgId: "org-a" } }, body: { email: "new@example.test", role, current_password: "hunter2-but-longer" } }));
  });

  it.each(["member", "helpdesk", "ai-view"])("keeps inviting %s to one step", async (role) => {
    const dialog = await openInvite(role);
    expect(within(dialog).queryByLabelText("Your current password")).toBeNull();
    fireEvent.click(within(dialog).getByRole("button", { name: "Create invite" }));
    await waitFor(() => expect(state.POST).toHaveBeenCalledWith(invitePath, { params: { path: { orgId: "org-a" } }, body: { email: "new@example.test", role } }));
  });

  it("drops the password field again when the role is changed back", async () => {
    const dialog = await openInvite("admin");
    expect(within(dialog).getByLabelText("Your current password")).toBeTruthy();
    fireEvent.change(within(dialog).getByRole("combobox", { name: "Role" }), { target: { value: "member" } });
    expect(within(dialog).queryByLabelText("Your current password")).toBeNull();
  });

  it("shows the server's refusal and keeps the form when the password is wrong", async () => {
    state.POST.mockResolvedValueOnce({ error: { error: { code: "invalid_credentials", message: "The current password is incorrect." } } });
    const dialog = await openInvite("admin");
    fireEvent.change(within(dialog).getByLabelText("Your current password"), { target: { value: "wrong-password" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create invite" }));
    expect(await within(dialog).findByText("The current password is incorrect.")).toBeTruthy();
    expect((within(dialog).getByRole("textbox", { name: "Email address" }) as HTMLInputElement).value).toBe("new@example.test");
  });

  it("confirms a stale two-factor check inline and retries the same invitation", async () => {
    state.POST.mockResolvedValueOnce({ error: { error: { code: "mfa_step_up_required", message: "Verify MFA to invite someone with an administrator role." } } });
    const dialog = await openInvite("admin");
    fireEvent.change(within(dialog).getByLabelText("Your current password"), { target: { value: "hunter2-but-longer" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create invite" }));
    fireEvent.click(await within(await screen.findByRole("region", { name: "MFA for Invite an administrator" })).findByRole("button", { name: "Verify code" }));
    await waitFor(() => expect(state.POST).toHaveBeenCalledTimes(2));
    expect(state.POST.mock.calls[1]).toEqual([invitePath, { params: { path: { orgId: "org-a" } }, body: { email: "new@example.test", role: "admin", current_password: "hunter2-but-longer" } }]);
    expect(await screen.findByText(/An invitation was emailed to/)).toBeTruthy();
  });
});
