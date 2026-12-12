import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";

// UPG-UX-4 D6 (UPG-UX-3 D5): the overview waits quietly while the control plane is being upgraded.

const state = vi.hoisted(() => ({ overviewFails: false, overviewReads: 0, setRunning: null as ((running: boolean) => void) | null }));

vi.mock("../src/components/UpgradeCenter", () => ({
  UpgradeCenter: ({ onRunningChange }: { onRunningChange?: (running: boolean) => void }) => { state.setRunning = onRunningChange ?? null; return null; },
}));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    apiErrorMessage: (_error: unknown, fallback: string) => fallback,
    api: {
      GET: vi.fn(async (path: string) => {
        if (path === "/api/v1/auth/me") return { data: { id: "u1", email: "a@b.c", email_verified: true } };
        if (path === "/api/v1/meta") return { data: { edition: "enterprise" } };
        if (path === "/api/v1/organizations") return { data: [{ id: "org-1", name: "Acme" }] };
        if (path.endsWith("/overview")) {
          state.overviewReads += 1;
          return state.overviewFails ? { data: undefined, error: { code: "boom", message: "nope" } } : { data: { members: 4, devices: 7, nodes: 2, online: 1, recent_activity: [] } };
        }
        if (path.endsWith("/zero-trust-mode")) return { data: { mode: "off" } };
        if (path.endsWith("/agents")) return { data: { items: [], next_cursor: null } };
        if (path.endsWith("/hub-set")) return { data: { generation: 1, failover: { stale_after_seconds: 240, demote_after_seconds: 90, restore_after_seconds: 150 }, members: [] } };
        return { data: [] };
      }),
      POST: vi.fn(async () => ({ data: {} })),
      PATCH: vi.fn(async () => ({ data: {} })),
      DELETE: vi.fn(async () => ({ data: {} })),
    },
  };
});

import { MemoryRouter } from "react-router-dom";
import { OrgProvider } from "../src/lib/useOrg";
import { AuthProvider } from "../src/lib/auth";
import Dashboard from "../src/pages/Dashboard";

const show = () => render(<MemoryRouter><OrgProvider><AuthProvider><Dashboard /></AuthProvider></OrgProvider></MemoryRouter>);

afterEach(cleanup);
beforeEach(() => { window.localStorage.clear(); state.overviewFails = false; state.overviewReads = 0; state.setRunning = null; });

describe("UPG-UX-4 D6: the overview during an upgrade", () => {
  it("says it returns after the restart instead of an error, and reads again when the upgrade ends", async () => {
    state.overviewFails = true;
    show();
    await waitFor(() => expect(state.setRunning).toBeTruthy());
    await waitFor(() => expect(state.overviewReads).toBeGreaterThan(0));
    act(() => state.setRunning?.(true));
    expect((await screen.findByTestId("overview-during-upgrade")).textContent).toBe("The overview returns when the control plane has restarted.");
    expect(screen.queryByRole("alert")).toBeNull();

    const before = state.overviewReads;
    state.overviewFails = false;
    act(() => state.setRunning?.(false));
    await waitFor(() => expect(state.overviewReads).toBeGreaterThan(before));
    await waitFor(() => expect(screen.queryByTestId("overview-during-upgrade")).toBeNull());
  });

  it("shows the error when no upgrade is running", async () => {
    state.overviewFails = true;
    show();
    await waitFor(() => expect(state.overviewReads).toBeGreaterThan(0));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByTestId("overview-during-upgrade")).toBeNull();
  });
});
