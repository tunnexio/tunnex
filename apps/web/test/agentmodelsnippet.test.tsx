import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

const { get } = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: get, PUT: vi.fn(), POST: vi.fn(), PATCH: vi.fn(), DELETE: vi.fn() } };
});

import { AGENT_MODEL_BASE_URL, AgentModelSnippet, agentModelExample } from "../src/components/AgentModelSnippet";

const team = { team_id: "team", models: ["gemini/gemini-flash-lite-latest", "groq/openai/gpt-oss-20b"] };
let assignments: unknown[] = [];
const show = () => render(<MemoryRouter><AgentModelSnippet orgId="org" deviceId="agent" /></MemoryRouter>);

beforeEach(() => {
  assignments = [];
  get.mockReset();
  get.mockImplementation(async (path: string) => path.endsWith("/ai-gateway/agents") ? { data: assignments } : { data: [team] });
});
afterEach(() => cleanup());

// AI-UX-2 D6: the agent page says how code on the agent host calls a model.
describe("agent Use a model", () => {
  it("shows the local address, the agent's model ids and an example without a secret", async () => {
    assignments = [{ device_id: "agent", team_id: "team", enabled: true, status: "applied", models_override: [] }];
    show();
    expect(await screen.findByRole("heading", { name: "Use a model" })).toBeTruthy();
    expect(screen.getByText(AGENT_MODEL_BASE_URL)).toBeTruthy();
    expect(screen.getByText("gemini/gemini-flash-lite-latest")).toBeTruthy();
    expect(screen.getByText("groq/openai/gpt-oss-20b")).toBeTruthy();
    const example = document.querySelector("pre")?.textContent ?? "";
    expect(example).toBe(agentModelExample("gemini/gemini-flash-lite-latest"));
    expect(example).toContain('base_url="http://127.0.0.1:17100/ai/v1"');
    expect(example).toContain('api_key="unused"');
    expect(example).not.toMatch(/tnx_|Bearer/);
    expect(screen.getByText(/use Update runtime on the Runtime tab/)).toBeTruthy();
  });

  it("uses the agent's narrower model list when it has one", async () => {
    assignments = [{ device_id: "agent", team_id: "team", enabled: true, status: "applied", models_override: ["groq/openai/gpt-oss-20b"] }];
    show();
    expect(await screen.findByText("Model ID")).toBeTruthy();
    expect(screen.queryByText("gemini/gemini-flash-lite-latest")).toBeNull();
    expect(document.querySelector("pre")?.textContent).toContain('model="groq/openai/gpt-oss-20b"');
  });

  it.each([
    ["no assignment", []],
    ["another agent's assignment", [{ device_id: "other", team_id: "team", enabled: true, status: "applied", models_override: [] }]],
    ["a disabled assignment", [{ device_id: "agent", team_id: "team", enabled: false, status: "disabled", models_override: [] }]],
  ])("points to Model access with %s", async (_label, rows) => {
    assignments = rows;
    show();
    expect(await screen.findByText(/This agent has no model access/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Give it access under Model access" }).getAttribute("href")).toBe("/agents/model-access");
    expect(document.querySelector("pre")).toBeNull();
  });

  it("says when access is saved but not applied yet", async () => {
    assignments = [{ device_id: "agent", team_id: "team", enabled: true, status: "pending", models_override: [] }];
    show();
    expect(await screen.findByText(/not applied yet/)).toBeTruthy();
    expect(document.querySelector("pre")).toBeNull();
  });

  it("stays silent when the person cannot read model policy", async () => {
    get.mockResolvedValue({ error: { error: { code: "forbidden" } } });
    const { container } = show();
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    expect(container.textContent).toBe("");
  });
});
