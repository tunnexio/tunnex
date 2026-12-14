import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { DatabaseStatus } from "../src/lib/api";
import { TRANSACTION_POOLING_FIX, databaseAddress } from "../src/lib/databaseview";

// BYODB-UX-1 D4, D5, D6 in the console: Settings, Database, and the database alerts in Alerts.

const mocks = vi.hoisted(() => ({
  cpAdmin: true,
  status: null as unknown,
  fail: false,
  rows: [] as unknown[],
  get: vi.fn(),
}));
vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "u-1", email: "admin@example.com", email_verified: true, cp_admin: mocks.cpAdmin } } }),
}));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: { id: "org-a", name: "A" }, loading: false, failed: false }) }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, apiErrorMessage: (_e: unknown, fallback: string) => fallback, api: { GET: mocks.get, POST: vi.fn(), PUT: vi.fn(), DELETE: vi.fn() } };
});

import { DatabaseSettings } from "../src/components/DatabaseSettings";
import { isAlertEventKey } from "../src/components/AlertManagement";
import Alerts from "../src/pages/Alerts";

const status = (over: Partial<DatabaseStatus> = {}): DatabaseStatus => ({
  mode: "bundled", host: "postgres", database: "tunnex", reachable: true, server_version: "17.2", tls_verified: false,
  pooling: "direct_or_session", scheduler_state: "leading", scheduler_elected: true, pool_max: 25, connections_in_use: 3,
  connections_open: 8, checked_at: "2026-12-15T10:00:00Z", ...over,
});

afterEach(cleanup);
beforeEach(() => {
  mocks.cpAdmin = true;
  mocks.status = status();
  mocks.fail = false;
  mocks.rows = [];
  mocks.get.mockReset().mockImplementation(async (path: string) => {
    if (path === "/api/v1/admin/database-status") return mocks.fail ? { error: { error: { code: "internal", message: "x" } }, response: { status: 500 } } : { data: mocks.status };
    if (path.endsWith("/members")) return { data: [{ user_id: "u-1", role: "owner" }] };
    if (path.endsWith("/alert-occurrences")) return { data: mocks.rows };
    if (path.endsWith("/alerting-settings")) return { data: { enabled: true } };
    if (path.endsWith("/alert-destinations")) return { data: [] };
    return { data: [] };
  });
});

const show = async () => {
  render(<DatabaseSettings />);
  return screen.findByRole("heading", { name: "Database status" });
};
const text = (id: string) => screen.getByTestId(id).textContent;
const tone = (id: string) => screen.getByTestId(id).getAttribute("data-tone");

describe("BYODB-UX-1 D5: Settings, Database", () => {
  it("shows the bundled database without a TLS warning", async () => {
    await show();
    expect(text("database-mode")).toBe("Bundled database");
    expect(text("database-address")).toBe("postgres / tunnex");
    expect(text("database-version")).toBe("17.2");
    expect(text("database-tls")).toBe("Not used");
    expect(tone("database-tls")).toBe("muted");
    expect(text("database-pooling")).toBe("Direct or session pooling");
    expect(text("database-scheduler")).toBe("Running on this API server");
    expect(text("database-connections")).toBe("3 in use, 8 open, 25 at most");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows an external server with its port and verified TLS, and never a credential", async () => {
    mocks.status = status({ mode: "external", host: "db.internal.example.com", port: "6543", database: "tunnex_prod", tls_verified: true, scheduler_state: "following" });
    await show();
    expect(text("database-mode")).toBe("External PostgreSQL");
    expect(text("database-address")).toBe("db.internal.example.com:6543 / tunnex_prod");
    expect(text("database-tls")).toBe("TLS verified");
    expect(tone("database-tls")).toBe("live");
    expect(text("database-scheduler")).toBe("Running on another API server");
    expect(screen.getByTestId("database-settings").textContent).not.toMatch(/password|postgres:\/\//i);
  });

  it("warns when an external server's TLS is not verified", async () => {
    mocks.status = status({ mode: "external", host: "10.0.0.5", tls_verified: false });
    await show();
    expect(text("database-tls")).toBe("Not verified");
    expect(tone("database-tls")).toBe("warn");
    expect(screen.getByText(/sslmode=verify-full/)).toBeTruthy();
  });

  it("says transaction pooling pauses scheduled work, with the fix", async () => {
    mocks.status = status({ mode: "external", host: "pooler.example.com", tls_verified: true, pooling: "transaction", scheduler_state: "paused_transaction_pooling", scheduler_elected: false });
    await show();
    expect(text("database-pooling")).toBe("Transaction pooling: scheduled work is paused");
    expect(tone("database-pooling")).toBe("danger");
    const detail = screen.getByTestId("database-pooling-detail");
    expect(detail.getAttribute("role")).toBe("alert");
    expect(detail.textContent).toContain(TRANSACTION_POOLING_FIX);
    expect(detail.textContent).toMatch(/directly.*session mode/);
    expect(text("database-scheduler")).toBe("Paused: the connection uses transaction pooling");
    expect(tone("database-scheduler")).toBe("danger");
  });

  it("says unknown pooling and an unreachable database plainly", async () => {
    mocks.status = status({ reachable: false, server_version: undefined, pooling: "unknown", scheduler_state: "database_unavailable", scheduler_elected: false });
    await show();
    expect(text("database-pooling")).toBe("Unknown");
    expect(tone("database-pooling")).toBe("warn");
    expect(screen.getByTestId("database-unreachable").textContent).toMatch(/cannot reach the database/);
    expect(text("database-version")).toBe("Not known: the database cannot be reached");
    expect(text("database-scheduler")).toBe("Paused: the database cannot be reached");
  });

  it("says a load error and retries, then refreshes", async () => {
    mocks.fail = true;
    render(<DatabaseSettings />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load database status.");
    mocks.fail = false;
    fireEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    await screen.findByRole("heading", { name: "Database status" });
    expect(text("database-mode")).toBe("Bundled database");
    mocks.status = status({ connections_in_use: 5 });
    fireEvent.click(screen.getByRole("button", { name: "Refresh database status" }));
    await waitFor(() => expect(text("database-connections")).toBe("5 in use, 8 open, 25 at most"));
    expect(mocks.get.mock.calls.filter(([path]) => path === "/api/v1/admin/database-status")).toHaveLength(3);
  });

  it("does not read the status for someone who is not a server administrator", async () => {
    mocks.cpAdmin = false;
    render(<DatabaseSettings />);
    await Promise.resolve();
    expect(screen.queryByTestId("database-settings")).toBeNull();
    expect(mocks.get).not.toHaveBeenCalled();
  });

  it("brackets an IPv6 host", () => {
    expect(databaseAddress({ host: "fd00::5", port: "5432", database: "tunnex" })).toBe("[fd00::5]:5432 / tunnex");
  });
});

describe("BYODB-UX-1 D4, D6: database alerts in Alerts", () => {
  const occurrence = (over: Record<string, unknown>) => ({
    id: "01900000-0000-7000-8000-000000000201", event_key: "database.transaction_pooling", dedup_key: "deployment:database:transaction_pooling",
    resource_type: "control_plane", resource_id: "database", resource_name: "Database", severity: "critical",
    subject: `Scheduled work is paused: the database connection uses transaction pooling. ${TRANSACTION_POOLING_FIX}`,
    fields: { what_to_do: TRANSACTION_POOLING_FIX }, state: "firing",
    first_observed_at: "2026-12-15T10:00:00Z", last_observed_at: "2026-12-15T10:05:00Z", occurrence_count: 1, ...over,
  });

  it("knows the two signals", () => {
    for (const key of ["database.transaction_pooling", "database.unreachable"]) expect(isAlertEventKey(key)).toBe(true);
  });

  it("lists a database alert under Database and links to Settings, Database", async () => {
    mocks.rows = [occurrence({})];
    render(<MemoryRouter><Alerts /></MemoryRouter>);
    const table = await screen.findByRole("table", { name: "Active alerts" });
    const link = within(table).getByRole("link", { name: "Database" });
    expect(link.getAttribute("href")).toBe("/settings?section=database");
    expect(within(table).queryByText("Backups")).toBeNull();
    fireEvent.click(within(table).getByRole("button", { name: /^Scheduled work is paused/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("What to do")).toBeTruthy();
    expect(within(dialog).getByRole("link", { name: "Open database" }).getAttribute("href")).toBe("/settings?section=database");
  });

  it("offers the signals in a Database group of a routing policy", async () => {
    render(<MemoryRouter><Alerts /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("tab", { name: "Management" }));
    fireEvent.click(await screen.findByRole("button", { name: "New routing policy" }));
    const dialog = screen.getByRole("dialog", { name: "New routing policy" });
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Policy name" }), { target: { value: "Database" } });
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Endpoint" }), { target: { value: "https://hooks.example.com/x" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Database" }));
    for (const label of ["Scheduled work paused: transaction pooling", "Database was unreachable"])
      expect(within(dialog).getByLabelText(label)).toBeTruthy();
  });
});
