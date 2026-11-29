import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";

const { get, put } = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: get, PUT: put, POST: vi.fn(), PATCH: vi.fn(), DELETE: vi.fn() } };
});

import { TeamMembersAccess } from "../src/components/TeamMembersAccess";

const names: Record<string, string> = { a: "support-bot", b: "billing-bot", c: "old-bot", d: "paused-bot" };
const members = [{ device_id: "a", status: "active" }, { device_id: "b", status: "active" }, { device_id: "c", status: "revoked" }, { device_id: "d", status: "active" }];
const show = (assignments: { device_id: string; team_id: string; enabled: boolean }[], onChanged = vi.fn()) =>
  render(<TeamMembersAccess orgId="org" teamID="team" assignments={assignments} agentName={(id) => names[id] ?? id} onChanged={onChanged} />);

beforeEach(() => { get.mockReset(); put.mockReset(); get.mockResolvedValue({ data: members }); put.mockResolvedValue({ data: {} }); });
afterEach(() => cleanup());

// AI-UX-2 D5: a saved group policy says which members still have no model access.
describe("members with model access", () => {
  it("counts active members and names the ones without an assignment", async () => {
    show([{ device_id: "a", team_id: "team", enabled: true }, { device_id: "d", team_id: "team", enabled: false }]);
    expect(await screen.findByText("1 of 3 active members of this group can use these models.")).toBeTruthy();
    // billing-bot has no assignment; paused-bot was disabled on purpose and is left alone; old-bot is not active.
    expect(screen.getByText(/This agent is in the group but has no model access yet: billing-bot\./)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Give 1 agent access" })).toBeTruthy();
  });

  it("gives every unassigned active member the group's models and reloads", async () => {
    const onChanged = vi.fn();
    show([], onChanged);
    fireEvent.click(await screen.findByRole("button", { name: "Give 3 agents access" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(put.mock.calls.map(([path, init]) => [path, init.params.path.deviceId, init.body])).toEqual(["a", "b", "d"].map((id) => [
      "/api/v1/organizations/{orgId}/ai-gateway/agents/{deviceId}", id, { team_id: "team", enabled: true, models_override: [], expected_revision: 0 },
    ]));
  });

  it("offers nothing when every active member already has an assignment", async () => {
    show(["a", "b", "d"].map((device_id) => ({ device_id, team_id: "team", enabled: true })));
    expect(await screen.findByText("3 of 3 active members of this group can use these models.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Give/ })).toBeNull();
  });

  it("names the agents the server refused", async () => {
    put.mockImplementation(async (_path: string, init: { params: { path: { deviceId: string } } }) => init.params.path.deviceId === "b" ? { error: { error: { code: "conflict" } } } : { data: {} });
    show([]);
    fireEvent.click(await screen.findByRole("button", { name: "Give 3 agents access" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Access could not be given to billing-bot.");
  });

  it("explains an empty group and a failed membership read", async () => {
    get.mockResolvedValueOnce({ data: [] });
    show([]);
    expect(await screen.findByText(/This group has no active agents yet/)).toBeTruthy();
    cleanup();
    get.mockResolvedValueOnce({ error: { error: { code: "internal_error" } } });
    show([]);
    expect(await screen.findByText(/Could not check which members have model access/)).toBeTruthy();
    expect(put).not.toHaveBeenCalled();
  });
});
