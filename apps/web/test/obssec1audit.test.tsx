vi.mock("../src/components/TerminalReplay", () => ({ TerminalReplay: () => null }));
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { auditActionLabel, auditChangeLabel, auditDetailText, resolveActor } from "../src/lib/auditview";

// OBS-SEC-1 D2 and D3 in the console: the deployment audit feed for deployment administrators, and
// sign-in activity in words.

afterEach(cleanup);

const calls: Array<{ path: string; query: Record<string, unknown> }> = [];
let cpAdmin = true;
let organizations: Array<{ id: string; name: string }> = [{ id: "org-1", name: "Acme" }];
let roles = ["member"];

const ORG_ROW = { id: "01900000-0000-7000-8000-000000000001", action: "device.created", created_at: "2026-11-29T10:00:00Z", actor_id: "u1", target_type: "device", target_id: "d1" };
const DEPLOYMENT_ROW = { id: "01900000-0000-7000-8000-000000000002", action: "gateway_endpoint.updated", created_at: "2026-11-29T11:00:00Z", actor_id: "operator-1", actor_email: "operator@deploy.test", target_type: "gateway_endpoint", target_id: "deployment", details: { previous_url: "", url: "https://gw.example.com:8443" } };

vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    apiErrorMessage: (_e: unknown, f: string) => f,
    api: {
      GET: vi.fn(async (path: string, opts?: { params?: { query?: Record<string, unknown> } }) => {
        if (path === "/api/v1/auth/me") return { data: { id: "u1", email: "a@b.c", email_verified: true, cp_admin: cpAdmin } };
        if (path === "/api/v1/organizations") return { data: organizations };
        if (path.endsWith("/members")) return { data: [{ user_id: "u1", email: "a@b.c", name: "Ada", role: roles[0], roles, status: "active", email_verified: true, joined_at: "2026-01-01T00:00:00Z" }] };
        if (path === "/api/v1/admin/audit-logs") { calls.push({ path, query: opts?.params?.query ?? {} }); return { data: [DEPLOYMENT_ROW] }; }
        if (path === "/api/v1/organizations/{orgId}/audit-logs") { calls.push({ path, query: opts?.params?.query ?? {} }); return { data: [ORG_ROW] }; }
        return { data: [] };
      }),
      POST: vi.fn(async () => ({ data: {} })),
    },
  };
});

import { MemoryRouter } from "react-router-dom";
import { OrgProvider } from "../src/lib/useOrg";
import AuditLog from "../src/pages/AuditLog";
import { AuthProvider } from "../src/lib/auth";

const page = () => render(<MemoryRouter initialEntries={["/audit"]}><AuthProvider><OrgProvider><AuditLog /></OrgProvider></AuthProvider></MemoryRouter>);
const NOTICE = /Showing events that belong to the deployment, not to one organization/;

beforeEach(() => { calls.length = 0; cpAdmin = true; organizations = [{ id: "org-1", name: "Acme" }]; roles = ["member"]; });

describe("OBS-SEC-1 D2: the deployment audit feed", () => {
  it("offers no scope choice to someone who is not a deployment administrator", async () => {
    cpAdmin = false; roles = ["owner"];
    page();
    await screen.findByRole("table", { name: "Audit events" });
    expect(screen.queryByRole("group", { name: "Audit log scope" })).toBeNull();
    expect(calls.every((call) => call.path === "/api/v1/organizations/{orgId}/audit-logs")).toBe(true);
  });

  it("lets a deployment administrator switch to the deployment feed and back", async () => {
    page();
    await screen.findByRole("table", { name: "Audit events" });
    const organization = screen.getByRole("button", { name: "This organization" });
    expect(organization.getAttribute("aria-pressed")).toBe("true");
    expect(screen.queryByText(NOTICE)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Deployment" }));
    await screen.findByText(NOTICE);
    expect((await screen.findByRole("button", { name: "Inspect gateway_endpoint.updated audit event" })).textContent).toContain("Gateway control address changed");
    // The feed names its own actor: this organization's roster does not hold them.
    expect(screen.getByTestId("audit-actor").textContent).toBe("operator@deploy.test");
    expect(screen.getByRole("button", { name: "Deployment" }).getAttribute("aria-pressed")).toBe("true");
    // A deployment administrator who is a plain member of this organization is not shown the
    // self-activity notice, and the actor filter does not list this organization's people.
    expect(screen.queryByText(/Showing your activity only/)).toBeNull();
    const actor = screen.getByRole("combobox", { name: "Actor" }) as HTMLSelectElement;
    expect(actor.disabled).toBe(false);
    expect(Array.from(actor.options).map((option) => option.textContent)).toEqual(["Anyone"]);
    expect(calls.at(-1)?.path).toBe("/api/v1/admin/audit-logs");
    expect(calls.at(-1)?.query.limit).toBe(21);
    expect(screen.queryByText("Created")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "This organization" }));
    await waitFor(() => expect(calls.at(-1)?.path).toBe("/api/v1/organizations/{orgId}/audit-logs"));
    await waitFor(() => expect(screen.queryByText(NOTICE)).toBeNull());
    await screen.findByText(/Showing your activity only/);
  });

  it("shows the deployment feed to a deployment administrator who belongs to no organization", async () => {
    organizations = [];
    page();
    expect((await screen.findByRole("button", { name: "Inspect gateway_endpoint.updated audit event" })).textContent).toContain("Gateway control address changed");
    await screen.findByText(NOTICE);
    expect(screen.queryByText("You are not a member of any organization yet.")).toBeNull();
    // There is nothing to switch to.
    expect(screen.queryByRole("group", { name: "Audit log scope" })).toBeNull();
    expect(calls.every((call) => call.path === "/api/v1/admin/audit-logs")).toBe(true);
  });

  it("keeps telling someone with no organization and no deployment role that they have none", async () => {
    cpAdmin = false; organizations = [];
    page();
    await screen.findByText("You are not a member of any organization yet.");
    expect(calls).toEqual([]);
  });
});

describe("BKP-UX-1 D9, D11, D14: backup activity reads as words", () => {
  it("labels each action", () => {
    expect(auditActionLabel("control_plane.backup_requested")).toBe("Backup requested");
    expect(auditActionLabel("control_plane.backup_schedule_updated")).toBe("Backup schedule changed");
    expect(auditActionLabel("backup.restored")).toBe("Database restored from a backup");
  });

  it("says what the schedule was and what it is now", () => {
    expect(auditChangeLabel({ action: "control_plane.backup_schedule_updated", details: { previous_schedule: "daily", previous_keep: 7, schedule: "weekly", keep: 4 } })).toBe("Backup schedule changed · Daily, keep 7 → Weekly, keep 4");
    expect(auditChangeLabel({ action: "control_plane.backup_schedule_updated", details: { previous_schedule: "weekly", previous_keep: 4, schedule: "off", keep: 4 } })).toBe("Backup schedule changed · Weekly, keep 4 → Off, keep 4");
    // An old or partial row keeps its title and invents nothing.
    expect(auditChangeLabel({ action: "control_plane.backup_schedule_updated", details: { schedule: "weekly" } })).toBe("Backup schedule changed");
    expect(auditChangeLabel({ action: "control_plane.backup_schedule_updated" })).toBe("Backup schedule changed");
  });

  it("names the dump a restore used, and the system actor", () => {
    expect(auditChangeLabel({ action: "backup.restored", details: { restored_at: "2026-12-10T08:00:00Z", dump: "tunnex-20261209T100000Z-scheduled.dump" } })).toBe("Database restored from a backup · tunnex-20261209T100000Z-scheduled.dump");
    expect(auditChangeLabel({ action: "backup.restored", details: {} })).toBe("Database restored from a backup");
    expect(auditChangeLabel({ action: "control_plane.backup_requested", details: { kind: "manual" } })).toBe("Backup requested");
    expect(resolveActor({ actor_system: "backup-restore", action: "backup.restored" }, []).label).toBe("backup-restore");
  });

  it("shows the schedule values of the detail view as the Settings page names them", () => {
    expect(auditDetailText("schedule", "weekly", "control_plane.backup_schedule_updated")).toBe("Weekly");
    expect(auditDetailText("previous_schedule", "off", "control_plane.backup_schedule_updated")).toBe("Off");
    expect(auditDetailText("schedule", "weekly", "something.else")).toBeNull();
  });
});

describe("OBS-SEC-1 D3: sign-in activity reads as words", () => {
  it("labels each action", () => {
    expect(auditActionLabel("auth.signed_in")).toBe("Signed in");
    expect(auditActionLabel("auth.signed_out")).toBe("Signed out");
    expect(auditActionLabel("auth.password_changed")).toBe("Password changed");
    expect(auditActionLabel("auth.password_reset")).toBe("Password reset with an emailed link");
    expect(auditActionLabel("gateway_endpoint.updated")).toBe("Gateway control address changed");
  });
  it("says how a sign-in was made and why one failed", () => {
    expect(auditChangeLabel({ action: "auth.signed_in", details: { method: "password_totp" } })).toBe("Signed in · password and two-factor code");
    expect(auditChangeLabel({ action: "auth.signed_in", details: { method: "sso" } })).toBe("Signed in · single sign-on");
    expect(auditChangeLabel({ action: "auth.sign_in_failed", details: { reason: "wrong_password" } })).toBe("Sign-in failed · wrong password");
    expect(auditChangeLabel({ action: "auth.sign_in_failed", details: { reason: "account_deactivated" } })).toBe("Sign-in failed · the account is deactivated");
    expect(auditChangeLabel({ action: "auth.sign_in_failed", details: { reason: "rate_limited" } })).toBe("Sign-in failed · too many failed sign-ins");
    // A method or reason this console does not know is not invented.
    expect(auditChangeLabel({ action: "auth.signed_in", details: { method: "passkey" } })).toBe("Signed in");
    expect(auditChangeLabel({ action: "auth.sign_in_failed", details: {} })).toBe("Sign-in failed");
  });
  it("names a deployment actor by the email the feed supplies, and a member by the roster", () => {
    expect(resolveActor({ action: "cp_admin.granted", actor_id: "x", actor_email: "op@deploy.test" }, [], false)).toMatchObject({ kind: "human", label: "op@deploy.test", gap: false });
    const member = { user_id: "x", email: "m@org.test", name: "Member Name" } as never;
    expect(resolveActor({ action: "cp_admin.granted", actor_id: "x", actor_email: "op@deploy.test" }, [member], true)).toMatchObject({ label: "Member Name" });
  });
});
