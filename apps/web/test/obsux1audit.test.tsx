vi.mock("../src/components/TerminalReplay", () => ({ TerminalReplay: () => null }));
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { auditActionLabel, auditChangeLabel, auditDetailLabel, auditTargetKind, auditTargetLabel } from "../src/lib/auditview";
import { EXPORT_ROW_LIMIT, collectForExport, csvCell, exportNote, toCSV } from "../src/lib/csvexport";

// OBS-UX-1 D6 to D9 in the console: named targets, titles that say what was acted on, details shown
// open, and export.

afterEach(cleanup);

const AGENT = "01a21b38-dc70-7d21-9c08-27721ac3b3cf";
const row = (n: number, extra: Record<string, unknown> = {}) => ({
  id: `01900000-0000-7000-8000-${String(n).padStart(12, "0")}`, action: "device.revoked", created_at: new Date(Date.UTC(2026, 10, 29, 10, 0, 0) - n * 1000).toISOString(),
  actor_id: "u1", target_type: "device", target_id: AGENT, details: {}, ...extra,
});
const NAMED = row(1, { action: "agent.mcp_tool_approval.denied", target_type: "agent", target_name: "billing-agent", details: { tool_name: "refund_order", server_name: "acme-backoffice" } });
const GONE = row(2, { action: "resource.deleted", target_type: "resource" });

let feed: Array<ReturnType<typeof row>> = [];
const calls: Array<Record<string, unknown>> = [];
const downloads: Array<{ name: string; text: string }> = [];

vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    apiErrorMessage: (_e: unknown, f: string) => f,
    api: {
      GET: vi.fn(async (path: string, opts?: { params?: { query?: Record<string, unknown> } }) => {
        if (path === "/api/v1/auth/me") return { data: { id: "u1", email: "a@b.c", email_verified: true, cp_admin: false } };
        if (path === "/api/v1/organizations") return { data: [{ id: "org-1", name: "Acme" }] };
        if (path.endsWith("/members")) return { data: [{ user_id: "u1", email: "a@b.c", name: "Ada", role: "owner", roles: ["owner"], status: "active", email_verified: true, joined_at: "2026-01-01T00:00:00Z" }] };
        if (path === "/api/v1/organizations/{orgId}/audit-logs") {
          const query = opts?.params?.query ?? {};
          calls.push(query);
          const from = query.cursor_id ? feed.findIndex((entry) => entry.id === query.cursor_id) + 1 : 0;
          return { data: feed.slice(from, from + Number(query.limit ?? 50)) };
        }
        return { data: [] };
      }),
      POST: vi.fn(async () => ({ data: {} })),
    },
  };
});
vi.mock("../src/lib/csvexport", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/csvexport")>("../src/lib/csvexport");
  return { ...actual, downloadCSV: (name: string, text: string) => { downloads.push({ name, text }); } };
});

import { MemoryRouter } from "react-router-dom";
import { OrgProvider } from "../src/lib/useOrg";
import AuditLog from "../src/pages/AuditLog";
import { AuthProvider } from "../src/lib/auth";

const page = () => render(<MemoryRouter initialEntries={["/audit"]}><AuthProvider><OrgProvider><AuditLog /></OrgProvider></AuthProvider></MemoryRouter>);

beforeEach(() => { feed = [NAMED, GONE]; calls.length = 0; downloads.length = 0; });

describe("OBS-UX-1 D7: a title says what was acted on", () => {
  it("adds the subject to a title that would be one verb", () => {
    expect(auditChangeLabel({ action: "agent.mcp_tool_approval.denied" })).toBe("MCP tool approval denied");
    expect(auditChangeLabel({ action: "agent.mcp_tool_call.denied" })).toBe("MCP tool call denied");
    expect(auditChangeLabel({ action: "device.revoked" })).toBe("Device revoked");
    expect(auditChangeLabel({ action: "invite.accepted" })).toBe("Invitation accepted");
    expect(auditChangeLabel({ action: "org.created" })).toBe("Organization created");
    expect(auditChangeLabel({ action: "node.enrolled" })).toBe("Gateway enrolled");
  });

  it("keeps a title that already names its subject, with the product's spelling", () => {
    expect(auditChangeLabel({ action: "policy.rule_created" })).toBe("Rule created");
    expect(auditChangeLabel({ action: "agent.mcp_server_connected" })).toBe("MCP server connected");
    expect(auditChangeLabel({ action: "server.ai_transport_settings_updated" })).toBe("AI transport settings updated");
    expect(auditActionLabel("cli.credential_issued")).toBe("Credential issued");
  });

  it("leaves hand-written titles alone", () => {
    expect(auditChangeLabel({ action: "auth.signed_in", details: { method: "password" } })).toBe("Signed in · password");
    expect(auditActionLabel("vault.revealed")).toBe("Secret revealed");
    expect(auditActionLabel("gateway_endpoint.updated")).toBe("Gateway control address changed");
    expect(auditChangeLabel({ action: "mfa.admin_reset" })).toBe("Two-factor authentication reset by an administrator");
  });
});

describe("OBS-UX-1 D6: targets are named", () => {
  it("shows the kind in words and the name the server sent", () => {
    expect(auditTargetLabel({ target_type: "agent", target_id: AGENT, target_name: "billing-agent" })).toBe("Agent · billing-agent");
    expect(auditTargetKind("ai_policy")).toBe("AI policy");
    expect(auditTargetKind("agent_mcp_profile")).toBe("MCP profile");
    expect(auditTargetKind("policy_rule")).toBe("Access rule");
    expect(auditTargetKind("k8s_namespace_rule")).toBe("Kubernetes namespace rule");
  });

  it("keeps the shortened id when there is no name, and says when there is no target", () => {
    expect(auditTargetLabel({ target_type: "resource", target_id: AGENT })).toBe("Resource · 01a2…1ac3b3cf");
    expect(auditTargetLabel({ target_type: "gateway_endpoint", target_id: "deployment" })).toBe("Gateway endpoint · deployment");
    expect(auditTargetLabel({})).toBe("No target recorded");
  });

  it("lists named targets on the page", async () => {
    page();
    const table = await screen.findByRole("table", { name: "Audit events" });
    expect(within(table).getByText("Agent · billing-agent")).toBeTruthy();
    expect(within(table).getByText("Resource · 01a2…1ac3b3cf")).toBeTruthy();
    expect(within(table).getByText("MCP tool approval denied")).toBeTruthy();
  });
});

describe("OBS-UX-1 D8: an event opens with what was recorded", () => {
  it("shows the details outside the disclosure and keeps the ids inside it", async () => {
    page();
    fireEvent.click(await screen.findByRole("button", { name: "Inspect agent.mcp_tool_approval.denied audit event" }));
    const tool = await screen.findByText("refund_order");
    expect(tool.closest("details")).toBeNull();
    expect(screen.getByText("Tool name")).toBeTruthy();
    expect(auditDetailLabel("server_name")).toBe("Server name");
    const ids = screen.getByText("Recorded IDs").closest("details")!;
    expect(ids.open).toBe(false);
    expect(within(ids).getByText(NAMED.id)).toBeTruthy();
    expect(within(ids).queryByText("refund_order")).toBeNull();
  });
});

describe("OBS-UX-1 D9: export", () => {
  it("writes formula-looking cells as text and quotes what needs quoting", () => {
    expect(csvCell("=HYPERLINK(\"http://x\")")).toBe("\"'=HYPERLINK(\"\"http://x\"\")\"");
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("-2")).toBe("'-2");
    expect(csvCell("@cmd")).toBe("'@cmd");
    expect(csvCell("a,b")).toBe("\"a,b\"");
    expect(csvCell("plain")).toBe("plain");
    expect(csvCell(null)).toBe("");
    expect(toCSV(["A", "B"], [[1, "x\ny"]])).toBe("A,B\r\n1,\"x\ny\"\r\n");
  });

  it("stops at the limit and says more exist only when the server returned more", async () => {
    const reader = (total: number) => async (cursor: number | null) => {
      const from = cursor ?? 0, rows = Array.from({ length: Math.min(100, total - from) }, (_, i) => from + i);
      return { ok: true as const, rows, next: rows.length === 100 ? from + 100 : null };
    };
    const exact = await collectForExport(reader(300), 300);
    expect(exact).toMatchObject({ ok: true, truncated: false });
    const more = await collectForExport(reader(301), 300);
    expect(more.ok && more.rows.length).toBe(300);
    expect(more).toMatchObject({ truncated: true });
    const short = await collectForExport(reader(42), 300);
    expect(short.ok && short.rows.length).toBe(42);
    expect(await collectForExport(async () => ({ ok: false as const, error: "down" }))).toEqual({ ok: false, error: "down" });
    expect(exportNote(EXPORT_ROW_LIMIT, true)).toBe("Exported the newest 5,000 events. More match these filters; narrow the dates to export the rest.");
    expect(exportNote(2, false)).toBe("Exported 2 events.");
    expect(exportNote(0, false)).toBe("No events match these filters, so nothing was exported.");
  });

  it("exports every page that matches the filters in effect", async () => {
    feed = Array.from({ length: 150 }, (_, i) => row(i + 1, i === 0 ? { target_name: "=cmd", details: { note: "a,b" } } : {}));
    page();
    await screen.findByRole("table", { name: "Audit events" });
    fireEvent.change(screen.getByRole("combobox", { name: "Action" }), { target: { value: "device.revoked" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await screen.findByRole("table", { name: "Audit events" });
    calls.length = 0;
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(screen.getByTestId("audit-export-status").textContent).toBe("Exported 150 events."));
    expect(calls.map((query) => [query.limit, query.action, query.cursor_id ?? null])).toEqual([[100, "device.revoked", null], [100, "device.revoked", feed[99].id]]);
    expect(downloads).toHaveLength(1);
    expect(downloads[0].name).toBe("audit-log");
    const lines = downloads[0].text.trimEnd().split("\r\n");
    expect(lines).toHaveLength(151);
    expect(lines[0]).toBe("Recorded (UTC),Change,Action,Actor,Actor kind,Target kind,Target name,Target ID,Details,Event ID");
    expect(lines[1]).toBe(`${feed[0].created_at},Device revoked,device.revoked,Ada,human,Device,'=cmd,${AGENT},"{""note"":""a,b""}",${feed[0].id}`);
  });

  it("downloads nothing when nothing matches, and says so", async () => {
    feed = [];
    page();
    await screen.findByText("No audit events yet.");
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(screen.getByTestId("audit-export-status").textContent).toBe("No events match these filters, so nothing was exported."));
    expect(downloads).toHaveLength(0);
  });
});
