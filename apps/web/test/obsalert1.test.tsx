import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// OBS-ALERT-1 in the console: Active says when alerts are sent nowhere (D7), AI Gateway signals are
// listed with the thing they are about (D2), and "Device offline" is not offered (D3).

const f = vi.hoisted(() => ({ role: "owner", enabled: false, destinations: [] as unknown[], settingsFail: false, rows: [] as unknown[], get: vi.fn() }));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: { id: "org-a", name: "A" }, loading: false, failed: false }) }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ state: { status: "authed", user: { id: "user-a", email_verified: true } } }) }));
vi.mock("../src/lib/api", async () => ({ ...await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api"), api: { GET: f.get, POST: vi.fn(), PUT: vi.fn(), DELETE: vi.fn() } }));
import Alerts from "../src/pages/Alerts";

const destination = (archived: boolean) => ({ id: "11111111-1111-4111-8111-111111111111", name: "On-call", kind: "webhook", endpoint_host: "hooks.example.com", endpoint_fingerprint: "a1", severity_floor: "warning", cooldown_seconds: 900, allow_private: false, archived, created_at: "2026-09-01T00:00:00Z", updated_at: "2026-09-01T00:00:00Z" });
const occurrence = (over: Record<string, unknown>) => ({ id: "01900000-0000-7000-8000-000000000001", event_key: "gateway.offline", dedup_key: "gateway:1:offline", resource_type: "gateway", resource_id: "gateway-1", resource_name: "Gateway 1", severity: "critical", subject: "Gateway 1 is not reporting", fields: {}, state: "firing", first_observed_at: "2026-11-29T10:00:00Z", last_observed_at: "2026-11-29T10:05:00Z", occurrence_count: 1, ...over });
const NOTICE = "alerts-delivery-notice";
const show = () => render(<MemoryRouter><Alerts /></MemoryRouter>);

afterEach(cleanup);
beforeEach(() => {
  f.role = "owner"; f.enabled = false; f.destinations = []; f.settingsFail = false; f.rows = [occurrence({})];
  f.get.mockReset().mockImplementation(async (path: string) => {
    if (path.endsWith("/members")) return { data: [{ user_id: "user-a", role: f.role }] };
    if (path.endsWith("/alert-occurrences")) return { data: f.rows };
    if (path.endsWith("/alerting-settings")) return f.settingsFail ? { error: { error: { message: "offline" } } } : { data: { enabled: f.enabled } };
    if (path.endsWith("/alert-destinations")) return { data: f.destinations };
    return { data: [] };
  });
});

it("says on Active that automatic delivery is off, and takes an owner to Management", async () => {
  show(); await screen.findByRole("table", { name: "Active alerts" });
  const notice = await screen.findByTestId(NOTICE);
  expect(notice.textContent).toContain("Automatic delivery is off. Alerts are listed here and are not sent anywhere.");
  // Off is the whole answer: the destinations are not read to say it.
  expect(f.get.mock.calls.some(([path]) => path.endsWith("/alert-destinations"))).toBe(false);
  fireEvent.click(within(notice).getByRole("button", { name: "Set up delivery in Management" }));
  await waitFor(() => expect(screen.getByRole("tab", { name: "Management" }).getAttribute("aria-selected")).toBe("true"));
});

it("says so when delivery is on and no destination is set up, counting archived ones as none", async () => {
  f.enabled = true; f.destinations = [destination(true)];
  show();
  expect((await screen.findByTestId(NOTICE)).textContent).toContain("No destination is set up. Alerts are listed here and are not sent anywhere.");
});

it("says nothing when alerts are being sent", async () => {
  f.enabled = true; f.destinations = [destination(false)];
  show(); await screen.findByRole("table", { name: "Active alerts" });
  await waitFor(() => expect(f.get.mock.calls.some(([path]) => path.endsWith("/alert-destinations"))).toBe(true));
  expect(screen.queryByTestId(NOTICE)).toBeNull();
});

it("says nothing when the delivery state cannot be read", async () => {
  f.settingsFail = true;
  show(); await screen.findByRole("table", { name: "Active alerts" });
  await waitFor(() => expect(f.get.mock.calls.some(([path]) => path.endsWith("/alerting-settings"))).toBe(true));
  expect(screen.queryByTestId(NOTICE)).toBeNull();
});

it("gives an auditor the notice with a read-only way in", async () => {
  f.role = "auditor";
  show();
  const notice = await screen.findByTestId(NOTICE);
  expect(within(notice).getByRole("button", { name: "See Management" })).toBeTruthy();
});

it("keeps the notice off History", async () => {
  show(); await screen.findByTestId(NOTICE);
  fireEvent.click(screen.getByRole("tab", { name: "History" }));
  await waitFor(() => expect(screen.queryByTestId(NOTICE)).toBeNull());
});

it("lists AI Gateway and agent signals with what they are about", async () => {
  f.rows = [
    occurrence({ id: "01900000-0000-7000-8000-000000000002", event_key: "ai.budget_threshold", dedup_key: "ai_budget:1", resource_type: "user_group", resource_id: "group-1", resource_name: "Engineering", severity: "warning", subject: "User group Engineering reached 80% of its daily cost limit", fields: { active_until: "2026-11-30T00:00:00Z" } }),
    occurrence({ id: "01900000-0000-7000-8000-000000000003", event_key: "ai_workload.static_key_expiring", dedup_key: "ai_workload_static_key:1", resource_type: "ai_workload", resource_id: "workload-1", resource_name: "support-bot", subject: "Static API key expires in 3 days" }),
    occurrence({ id: "01900000-0000-7000-8000-000000000004", event_key: "ai.price_unknown", dedup_key: "ai_price:1", resource_type: "agent_group", resource_id: "agents-1", resource_name: "support-agents", severity: "warning", subject: "Model without a price used under a daily limit: m" }),
    occurrence({ id: "01900000-0000-7000-8000-000000000005", event_key: "agent.offline", dedup_key: "agent:1:offline", resource_type: "agent", resource_id: "agent-1", resource_name: "support-bot-agent", subject: "Agent support-bot-agent has been offline for at least one minute" }),
  ];
  show();
  const table = await screen.findByRole("table", { name: "Active alerts" });
  expect(within(table).getAllByRole("row")).toHaveLength(5);
  for (const name of ["Engineering", "support-bot", "support-agents", "support-bot-agent"]) expect(within(table).getByText(name)).toBeTruthy();
  expect(within(table).getByText("User group Engineering reached 80% of its daily cost limit")).toBeTruthy();
  expect(screen.queryByText("The alert response could not be read.")).toBeNull();
});

it("does not offer Device offline as a signal", async () => {
  f.enabled = true; f.destinations = [destination(false)];
  show();
  fireEvent.click(await screen.findByRole("tab", { name: "Management" }));
  fireEvent.click(await screen.findByRole("button", { name: "New routing policy" }));
  const dialog = screen.getByRole("dialog", { name: "New routing policy" });
  fireEvent.change(within(dialog).getByRole("textbox", { name: "Policy name" }), { target: { value: "Devices" } });
  fireEvent.change(within(dialog).getByRole("textbox", { name: "Endpoint" }), { target: { value: "https://hooks.example.com/x" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
  fireEvent.click(within(dialog).getByRole("button", { name: "Devices" }));
  expect(within(dialog).getByLabelText("Device posture blocked")).toBeTruthy();
  expect(within(dialog).queryByLabelText("Device offline")).toBeNull();
});
