import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// OBS-UX-1 D1 to D5 and D9 on Access Events: what is not recorded, names, a date range, how long
// events are kept, and export.

const f = vi.hoisted(() => ({
  get: vi.fn(),
  mode: "enforcing" as "off" | "enforcing" | "unreadable",
  namesReadable: true,
  events: [] as Array<Record<string, unknown>>,
  appEvents: [] as Array<Record<string, unknown>>,
  downloads: [] as Array<{ name: string; text: string }>,
}));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: { id: "org-a", name: "A" }, loading: false, failed: false }) }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ state: { status: "authed", user: { id: "user-a", email_verified: true } } }) }));
vi.mock("../src/lib/api", async () => ({ ...await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api"), api: { GET: f.get } }));
vi.mock("../src/lib/csvexport", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/csvexport")>("../src/lib/csvexport");
  return { ...actual, downloadCSV: (name: string, text: string) => { f.downloads.push({ name, text }); } };
});
import AccessEvents from "../src/pages/AccessEvents";
import AppAccessEvents from "../src/pages/AppAccessEvents";
import { ZERO_TRUST_OFF_EMPTY, ZERO_TRUST_OFF_NOTE, dayRangeError, dayRangeStart, gatewayLabel, namedDestinationFor, reasonFor, retentionWindowNote, withinDayRange, type AccessEvent } from "../src/lib/flowlogview";

const RESOURCE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RULE = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", GATEWAY = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const APP = "11111111-1111-4111-8111-111111111111", PERSON = "22222222-2222-4222-8222-222222222222";
const at = (n: number) => new Date(Date.UTC(2026, 10, 29, 12, 0, 0) - n * 3_600_000).toISOString();
const event = (n: number, extra: Record<string, unknown> = {}) => ({
  id: `01900000-0000-7000-8000-${n.toString().padStart(12, "0")}`, created_at: at(n), occurred_at: at(n), seq: n,
  src_ip: "10.99.0.2", dst_ip: "10.0.0.8", dst_port: 5432, protocol: "tcp", decision: "allow", ...extra,
});
type Request = { params?: { query?: Record<string, unknown> } };
const eventCalls = () => f.get.mock.calls.filter(([path]) => String(path).endsWith("/access-events")) as Array<[string, Request]>;
const show = () => render(<MemoryRouter initialEntries={["/access-events?source=network"]}><AccessEvents /></MemoryRouter>);
const table = () => screen.findByRole("table", { name: "Access events" });

afterEach(cleanup);
beforeEach(() => {
  f.mode = "enforcing"; f.namesReadable = true; f.downloads.length = 0; f.appEvents = [];
  f.events = [event(0, { rule_id: RULE, dst_resource_id: RESOURCE, node_id: GATEWAY, decision_reason: "matched_grant" }), event(1, { decision: "deny", decision_reason: "no_matching_grant" })];
  f.get.mockReset().mockImplementation(async (path: string, request?: Request) => {
    const failed = { error: { error: { message: "unavailable" } } };
    if (path.endsWith("/zero-trust-mode")) return f.mode === "unreadable" ? failed : { data: { mode: f.mode } };
    if (path.endsWith("/resources")) return f.namesReadable ? { data: [{ id: RESOURCE, name: "billing-db", cidr: "10.0.0.8/32", protocol: "tcp" }] } : failed;
    if (path.endsWith("/policies")) return f.namesReadable ? { data: [{ id: RULE }] } : failed;
    if (path.endsWith("/access-event-retention")) return { data: { retention_days: 30, row_cap: 100000, cleanup_interval_minutes: 60, revision: 1 } };
    if (path.endsWith("/access-log/health")) return { data: { gateway_collectors: [{ node_id: GATEWAY, name: "gw-mumbai", state: "active" }], retention_dropped: 0, retention_failed: false } };
    if (path.endsWith("/app-access/applications")) return { data: { items: [{ id: APP, draft: { name: "Grafana" } }], limit: 100, offset: 0 } };
    if (path.endsWith("/app-access/events")) return { data: { items: f.appEvents, telemetry: { available: true, emitted: 1, dropped: 0, storage_failures: 0 } } };
    if (path.endsWith("/members")) return { data: [{ user_id: PERSON, email: "ada@acme.test", name: "Ada", role: "member" }] };
    if (path.endsWith("/devices")) return { data: [] };
    if (path.endsWith("/agents")) return { data: { items: [] } };
    if (path.endsWith("/access-events")) {
      const q = request?.params?.query ?? {};
      let rows = f.events;
      if (q.cursor_ts) rows = rows.filter(row => String(row.created_at) < String(q.cursor_ts) || (String(row.created_at) === String(q.cursor_ts) && !!q.cursor_id && String(row.id) < String(q.cursor_id)));
      return { data: rows.slice(0, Number(q.limit)) };
    }
    return { data: [] };
  });
});

describe("OBS-UX-1 D1: what is not recorded with Zero Trust off", () => {
  it("says so above the list, and the empty list does not read as if nothing connected", async () => {
    f.mode = "off"; f.events = [];
    show();
    await table();
    await waitFor(() => expect(screen.getByTestId("access-zero-trust-off").textContent).toBe(ZERO_TRUST_OFF_NOTE));
    expect(within(await table()).getByText(ZERO_TRUST_OFF_EMPTY)).toBeTruthy();
    expect(screen.getAllByText(ZERO_TRUST_OFF_NOTE)).toHaveLength(1);
    expect(screen.queryByText("No access events were recorded in the retained window.")).toBeNull();
  });

  it("says nothing when Zero Trust is on or its mode cannot be read", async () => {
    f.events = [];
    for (const mode of ["enforcing", "unreadable"] as const) {
      f.mode = mode;
      show();
      await table();
      await waitFor(() => expect(f.get.mock.calls.some(([path]) => String(path).endsWith("/zero-trust-mode"))).toBe(true));
      expect(await screen.findByText("No access events were recorded in the retained window.")).toBeTruthy();
      expect(screen.queryByTestId("access-zero-trust-off")).toBeNull();
      cleanup(); f.get.mockClear();
    }
  });
});

describe("OBS-UX-1 D2: names on network events", () => {
  const ruled = event(0, { rule_id: RULE, dst_resource_id: RESOURCE, node_id: GATEWAY }) as unknown as AccessEvent;
  const names = { resources: new Map([[RESOURCE, "billing-db"]]), rules: new Set([RULE]), gateways: new Map([[GATEWAY, "gw-mumbai"]]) };

  it("names the resource, the rule's destination and the gateway", () => {
    expect(namedDestinationFor(ruled, names)).toBe("billing-db · 10.0.0.8:5432");
    expect(reasonFor(ruled, names)).toBe("Allowed by the access rule to billing-db");
    expect(gatewayLabel(GATEWAY, names)).toBe(`gw-mumbai (${GATEWAY})`);
  });

  it("says when the rule was removed since, and claims nothing when the lists were not read", () => {
    expect(reasonFor(ruled, { ...names, rules: new Set() })).toBe("Allowed by an access rule that was removed since");
    expect(reasonFor(ruled, {})).toBe("Allowed by an access rule");
    expect(namedDestinationFor(ruled, {})).toBe("10.0.0.8:5432");
    expect(gatewayLabel(GATEWAY, {})).toBe(GATEWAY);
    expect(gatewayLabel(undefined, names)).toBe("not recorded");
  });

  it("keeps the other reasons as they were", () => {
    expect(reasonFor(event(1, { decision: "deny" }) as unknown as AccessEvent, names)).toBe("no matching grant");
    expect(reasonFor(event(2, { decision: "deny_aggregate", deny_count: 7, rule_id: RULE }) as unknown as AccessEvent, names)).toBe("7 denies aggregated");
    expect(reasonFor(event(3, { decision: "deny", rule_id: RULE }) as unknown as AccessEvent, names)).toBe("Matched an access rule");
  });

  it("shows them on the page and in the event", async () => {
    show();
    const list = await table();
    await within(list).findByText("→ billing-db · 10.0.0.8:5432");
    expect(within(list).getByText("Allowed by the access rule to billing-db")).toBeTruthy();
    expect(within(list).getByText("→ 10.0.0.8:5432")).toBeTruthy();
    fireEvent.click(within(list).getAllByRole("button", { name: "View ALLOW event details" })[0]);
    expect(screen.getByText("Destination").nextElementSibling?.textContent).toBe("billing-db · 10.0.0.8:5432");
    fireEvent.click(screen.getByRole("button", { name: "Evidence" }));
    const detail = within(document.querySelector(".event-detail") as HTMLElement);
    expect(detail.getByText("Gateway").nextElementSibling?.textContent).toBe(`gw-mumbai (${GATEWAY})`);
    expect(detail.getByText("Rule ID").nextElementSibling?.textContent).toBe(RULE);
  });

  it("shows addresses and a plain reason when resources and rules cannot be read", async () => {
    f.namesReadable = false;
    show();
    const list = await table();
    expect(within(list).getAllByText("→ 10.0.0.8:5432")).toHaveLength(2);
    expect(within(list).getByText("Allowed by an access rule")).toBeTruthy();
  });
});

describe("OBS-UX-1 D4: a date range", () => {
  it("validates days and cuts a page at the start of the first day", () => {
    expect(dayRangeError({ from: "2026-11-30", to: "2026-11-29" })).toBe("Choose an end date on or after the start date.");
    expect(dayRangeError({ from: "2026-02-31", to: "" })).toBe("Choose valid calendar dates.");
    expect(dayRangeError({ from: "2026-11-28", to: "2026-11-29" })).toBeNull();
    expect(dayRangeStart({ from: "", to: "" })).toBeNull();
    expect(dayRangeStart({ from: "", to: "2026-11-29" })).toEqual({ cursor_ts: new Date(new Date("2026-11-29T23:59:59.999").getTime() + 1).toISOString() });
    const start = new Date("2026-11-29T00:00:00").getTime();
    const rows = [{ created_at: new Date(start + 5).toISOString() }, { created_at: new Date(start).toISOString() }, { created_at: new Date(start - 1).toISOString() }];
    expect(withinDayRange(rows, { from: "2026-11-29", to: "" })).toEqual({ rows: rows.slice(0, 2), ended: true });
    expect(withinDayRange(rows, { from: "", to: "2026-11-29" })).toEqual({ rows, ended: false });
  });

  it("reads from the end of the last day and stops at the start of the first", async () => {
    f.events = Array.from({ length: 120 }, (_, n) => event(n));
    const local = (iso: string) => { const d = new Date(iso); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
    const day = local(at(60));
    const expected = f.events.filter(row => local(String(row.created_at)) === day);
    expect(expected.length).toBeGreaterThan(0);
    show();
    await table();
    fireEvent.change(screen.getByLabelText("Received from"), { target: { value: day } });
    fireEvent.change(screen.getByLabelText("Received to"), { target: { value: day } });
    fireEvent.click(screen.getByRole("button", { name: "Apply dates" }));
    await waitFor(() => expect(eventCalls().at(-1)?.[1].params?.query).toMatchObject({ cursor_ts: dayRangeStart({ from: day, to: day })!.cursor_ts }));
    const shown = Math.min(expected.length, 20);
    await waitFor(async () => expect(within(await table()).getAllByRole("row")).toHaveLength(shown + 1));
    if (expected.length <= 20) expect((screen.getByRole("button", { name: "Next page" }) as HTMLButtonElement).disabled).toBe(true);
    // Clearing the filters clears the range.
    fireEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0]);
    await waitFor(() => expect(eventCalls().at(-1)?.[1].params?.query?.cursor_ts).toBeUndefined());
    expect((screen.getByLabelText("Received from") as HTMLInputElement).value).toBe("");
  });

  it("refuses a range that ends before it starts", async () => {
    show();
    await table();
    fireEvent.change(screen.getByLabelText("Received from"), { target: { value: "2026-11-30" } });
    fireEvent.change(screen.getByLabelText("Received to"), { target: { value: "2026-11-29" } });
    expect(screen.getByText("Choose an end date on or after the start date.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Apply dates" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("OBS-UX-1 D5: how long events are kept", () => {
  it("states the saved days and row limit under Collection health", async () => {
    expect(retentionWindowNote(1, 500)).toBe("Events are kept for 1 day, up to 500 events. Above that, the oldest are removed first.");
    show();
    await table();
    await waitFor(() => expect(screen.getByTestId("access-retention-window").textContent).toBe("Events are kept for 30 days, up to 100,000 events. Above that, the oldest are removed first."));
  });
});

describe("OBS-UX-1 D9: export network events", () => {
  it("exports every page matching the filters in effect, with names", async () => {
    f.events = Array.from({ length: 250 }, (_, n) => event(n, n === 0 ? { rule_id: RULE, dst_resource_id: RESOURCE, node_id: GATEWAY } : { decision: "deny" }));
    show();
    await table();
    fireEvent.click(screen.getByRole("button", { name: "Denies only" }));
    await waitFor(() => expect(eventCalls().at(-1)?.[1].params?.query).toMatchObject({ denies_only: true }));
    await table();
    const before = eventCalls().length;
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(screen.getByTestId("access-export-status").textContent).toBe("Exported 250 events."));
    const reads = eventCalls().slice(before).map(([, request]) => request.params?.query ?? {});
    expect(reads.map(query => [query.limit, query.denies_only, query.cursor_id ?? null])).toEqual([[200, true, null], [200, true, f.events[199].id]]);
    expect(f.downloads).toHaveLength(1);
    expect(f.downloads[0].name).toBe("access-events");
    const lines = f.downloads[0].text.trimEnd().split("\r\n");
    expect(lines).toHaveLength(251);
    expect(lines[0]).toBe("Observed (UTC),Received (UTC),Outcome,Source,Source address,Destination,Destination address,Port,Protocol,Reason,Denies counted,Gateway,Rule ID,Event ID");
    expect(lines[1]).toBe(`${at(0)},${at(0)},Allowed,10.99.0.2,10.99.0.2,billing-db,10.0.0.8,5432,tcp,Allowed by the access rule to billing-db,,gw-mumbai,${RULE},${f.events[0].id}`);
  });

  it("is not offered on Local Sharing access", async () => {
    render(<MemoryRouter initialEntries={["/access-events?source=beam"]}><AccessEvents /></MemoryRouter>);
    await table();
    expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
  });
});

describe("OBS-UX-1 D3: application events name the application and the person", () => {
  const appEvent = (n: number, extra: Record<string, unknown> = {}) => ({ id: `01900000-0000-7000-8000-${n.toString().padStart(12, "0")}`, app_id: APP, installation_generation: APP, created_at: at(n), kind: "request_denied", outcome: "denied", reason: "session_invalid", ...extra });
  const showApps = () => render(<MemoryRouter initialEntries={["/access-events?source=applications"]}><AppAccessEvents /></MemoryRouter>);

  it("shows names, and the shortened id for what no longer exists", async () => {
    const goneApp = "33333333-3333-4333-8333-333333333333", gonePerson = "44444444-4444-4444-8444-444444444444";
    f.appEvents = [appEvent(0, { user_id: PERSON }), appEvent(1, { app_id: goneApp, user_id: gonePerson }), appEvent(2)];
    showApps();
    const list = await screen.findByRole("table", { name: "Application access event history" });
    expect(within(list).getByRole("columnheader", { name: "Person" })).toBeTruthy();
    await waitFor(() => expect(within(list).getAllByRole("link", { name: "Grafana" })).toHaveLength(2));
    expect(within(list).getAllByRole("link", { name: "Grafana" })[0].getAttribute("href")).toBe(`/app-access/applications/${APP}`);
    expect(within(list).getByText("Ada")).toBeTruthy();
    expect(within(list).getByRole("link", { name: "3333…33333333" })).toBeTruthy();
    expect(within(list).getByText("4444…44444444")).toBeTruthy();
    expect(within(list).getByText("Not recorded")).toBeTruthy();
    fireEvent.click(within(list).getAllByRole("button", { name: "View request denied event" })[0]);
    const detail = within(document.querySelector(".event-detail") as HTMLElement);
    expect(detail.getByText("Person").nextElementSibling?.textContent).toBe("Ada");
    expect(detail.getByRole("link", { name: "Grafana" })).toBeTruthy();
  });
});
