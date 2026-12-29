import { createElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AIProviderWorkspace } from "../src/components/AIProviderWorkspace";
const api = vi.hoisted(() => ({ GET: vi.fn(), POST: vi.fn(), PUT: vi.fn(), DELETE: vi.fn() }));
vi.mock("../src/lib/api", async () => ({ ...await vi.importActual("../src/lib/api"), api }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ state: { status: "authed", user: { id: "user", email_verified: true } } }) }));
vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ orgs: [{ id: "org", name: "Demo" }], loading: false, failed: false }) }));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("../src/components/Toasts", () => ({ toast }));
const c = { id: "c-a", key_id: "tnx-managed-a", provider: "openrouter", name: "Engineering", models: ["openrouter/openai/gpt-4o-mini"], enabled: true, revision: 3, applied_revision: 3, status: "applied", last_test_status: "untested" };
const definitions = [
  { id: "openrouter", name: "OpenRouter", credential_label: "OpenRouter API key", model_placeholder: "openrouter/openai/gpt-4o-mini" },
  { id: "openai", name: "OpenAI", credential_label: "OpenAI API key", model_placeholder: "openai/gpt-4o-mini" },
  { id: "anthropic", name: "Anthropic", credential_label: "Anthropic API key", model_placeholder: "anthropic/claude-sonnet-4" },
  { id: "gemini", name: "Gemini", credential_label: "Gemini API key", model_placeholder: "gemini/gemini-2.5-flash" },
];
const inventory = { management_available: true, test_available: true, definitions, items: [c], legacy_key_ids: ["operator-key"] };
const response = (status = 200) => new Response(null, { status });
const openAddModel = () => fireEvent.click(screen.getByRole("button", { name: "Add Model" }));
const selectProvider = (name = "OpenRouter") => {
  while (!screen.queryByRole("combobox", { name: "Provider" }) && screen.queryByRole("button", { name: "Back" })) fireEvent.click(screen.getByRole("button", { name: "Back" }));
  const input = screen.getByRole("combobox", { name: "Provider" });
  fireEvent.focus(input); fireEvent.change(input, { target: { value: name } });
  fireEvent.keyDown(input, { key: "Enter" });
};
// The wizard also posts to /model-catalog after a debounce. On a slow CI runner that call can land at
// any point in a test, so one-shot answers meant for a model test go to the next /test-connection call
// only, and counts of model tests ignore catalog calls.
function onNextTestConnection(answer: () => Promise<unknown>) {
  const previous = api.POST.getMockImplementation();
  let used = false;
  api.POST.mockImplementation((path: string, init: unknown) => {
    if (!used && String(path).endsWith("/test-connection")) { used = true; return answer(); }
    return previous ? previous(path, init) : Promise.resolve({ data: undefined, response: response() });
  });
}
const testConnectionCalls = () => api.POST.mock.calls.filter(([path]) => String(path).endsWith("/test-connection"));
const passTest = async () => {
  advanceWizard(3);
  const button = screen.queryByRole("button", { name: "Test Connect" });
  if (button && !(button as HTMLButtonElement).disabled) {
    fireEvent.click(button); await screen.findByText(/Test succeeded for/);
  }
};
const saveModel = () => { advanceWizard(3); return within(screen.getByRole("dialog", { name: "Add Model" })).queryByRole("button", { name: "Add Model" }) ?? screen.getByRole("button", { name: "Continue" }); };
const show = (orgId = "org-a") => createElement(AIProviderWorkspace, { orgId });
beforeEach(() => {
  vi.resetAllMocks();
  api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/my-models") ? [] : path.endsWith("/models") ? { items: [{ id: c.models[0], name: "GPT-4o mini" }], total: 1, limit: 50, offset: 0 } : inventory, response: response() }));
  api.POST.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/test-connection") ? { status: "success", duration_ms: 20 } : path.endsWith("/model-catalog") ? { items: [{ id: c.models[0], name: "GPT-4o mini" }], total: 1, limit: 50, offset: 0 } : { ...c, models: [] }, response: response() })); api.PUT.mockResolvedValue({ data: c, response: response() }); api.DELETE.mockResolvedValue({ response: response(204) });
});
afterEach(() => { cleanup(); vi.useRealTimers(); });
describe("AI provider transport prerequisite", () => {
  const refused = { error: { error: { code: "ai_https_required" } }, response: response(403) };
  const transportRequired = { data: { enabled: false, available: false, revision: 1, unavailable_reason: "https_required" }, response: response() };
  const blocked = (path: string) => Promise.resolve(path.endsWith("/ai-gateway") ? transportRequired : refused);
  const banner = () => screen.findByRole("status", { name: "AI Gateway is not ready" });

  it.each(["models", "connections"] as const)("offers server administrators the transport choice in place from %s", async (view) => {
    api.GET.mockImplementation(blocked);
    render(createElement(AIProviderWorkspace, { orgId: "org-a", view, canManageTransport: true }), { wrapper: MemoryRouter });
    expect((await banner()).textContent).toContain("AI Gateway needs a transport choice first");
    expect(within(await banner()).getByRole("button", { name: "Choose transport" })).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect((screen.getByRole("button", { name: view === "models" ? "Add Model" : "Add Credentials" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("tells an organization administrator who can choose the transport, with no control they cannot use", async () => {
    api.GET.mockImplementation(blocked);
    render(createElement(AIProviderWorkspace, { orgId: "org-a", view: "models", canManage: true }), { wrapper: MemoryRouter });
    expect((await banner()).textContent).toContain("Ask a server administrator to open Settings, then AI Gateway transport");
    expect(screen.queryByRole("button", { name: "Choose transport" })).toBeNull();
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });

  it("names the reason from the refusal itself when the settings cannot be read", async () => {
    api.GET.mockImplementation((path: string) => Promise.resolve(path.endsWith("/ai-gateway") ? { error: { error: { code: "internal" } }, response: response(500) } : refused));
    render(createElement(AIProviderWorkspace, { orgId: "org-a", view: "models", canManageTransport: true }), { wrapper: MemoryRouter });
    expect((await banner()).textContent).toContain("AI Gateway needs a transport choice first");
  });

  it.each(["forbidden", "network"])("keeps %s failures distinct from the transport reason", async (failure) => {
    if (failure === "network") api.GET.mockRejectedValue(new Error("offline"));
    else api.GET.mockResolvedValue({ error: { error: { code: "forbidden" } }, response: response(403) });
    render(createElement(AIProviderWorkspace, { orgId: "org-a", view: "models", canManageTransport: true }), { wrapper: MemoryRouter });
    expect((await screen.findByRole("alert")).textContent).toContain("Could not load provider connections.");
    expect(screen.queryByRole("status", { name: "AI Gateway is not ready" })).toBeNull();
  });

  it("clears the banner after the transport is chosen and a refresh succeeds", async () => {
    let fixed = false;
    api.GET.mockImplementation((path: string) => fixed
      ? Promise.resolve({ data: path.endsWith("/ai-gateway") ? { enabled: true, available: true, revision: 2 } : inventory, response: response() })
      : blocked(path));
    render(createElement(AIProviderWorkspace, { orgId: "org-a", view: "models", canManageTransport: true }), { wrapper: MemoryRouter });
    await banner();
    fixed = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await screen.findByText("Engineering");
    await waitFor(() => expect(screen.queryByRole("status", { name: "AI Gateway is not ready" })).toBeNull());
    expect(screen.queryByRole("alert")).toBeNull();
    expect((screen.getByRole("button", { name: "Add Model" }) as HTMLButtonElement).disabled).toBe(false);
  });
});

describe("AI provider onboarding", () => {
  it.each([
    { failure: { kind: "http_error", source: "provider", http_status: 403 }, title: "Connection test failed · Provider HTTP 403", detail: /Access denied/ },
    { failure: { kind: "http_error", source: "proxy", http_status: 403 }, title: "Connection test failed · Network proxy HTTP 403", detail: /network proxy rejected/i },
    { failure: { kind: "network_error", source: "provider" }, title: "Connection test failed · Network unreachable", detail: /No HTTP response/ },
    { failure: { kind: "timeout", source: "provider" }, title: "Connection test failed · Timeout", detail: /No complete response/ },
    { failure: { kind: "invalid_response", source: "provider" }, title: "Connection test failed · Incomplete or invalid response", detail: /response was interrupted/i },
    { failure: { kind: "http_error", source: "gateway", http_status: 503 }, title: "Connection test failed · Test gateway HTTP 503", detail: /test gateway rejected/i },
  ])("shows safe diagnostic $title for saved credentials", async ({ failure, title, detail }) => {
    render(show()); await screen.findByText("Engineering"); openAddModel();
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } });
    fireEvent.change(manualModelInput(), { target: { value: "openrouter/new-model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    onNextTestConnection(async () => ({ data: { status: "error", duration_ms: 10, failure: { ...failure, message: "PRIVATE-KEY-MARKER" } }, response: response() }));
    advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    await screen.findAllByText(new RegExp(title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    expect(screen.getAllByText(detail).length).toBeGreaterThan(0);
    expect(screen.getAllByText(new RegExp(title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")))).toBeTruthy();
    expect(JSON.stringify(toast.error.mock.calls)).not.toContain("PRIVATE-KEY-MARKER");
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
  });
  it("suggests saved Azure credentials before choosing a provider and tests a new model without resending the key or endpoint", async () => {
    const id = "12345678-1234-1234-1234-123456789abc";
    const saved = { ...c, id, name: "azure", provider: "azure_foundry", endpoint_url: "https://resource.services.ai.azure.com/openai", models: [`custom-${id}/gpt-5`] };
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/models") ? { items: [], total: 0 } : { ...inventory, public_endpoints_available: true, items: [saved], definitions: [...definitions, { id: "azure_foundry", name: "Azure AI Foundry", credential_label: "Azure API key", model_placeholder: "deployment" }] }, response: response() }));
    render(show()); await screen.findByText("azure"); openAddModel();
    expect(screen.getByRole("option", { name: "azure · Azure AI Foundry · applied", hidden: true })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "discard-this-draft" } });
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: id } });
    expect((screen.getByRole("combobox", { name: "Provider" }) as HTMLInputElement).value).toBe("Azure AI Foundry");
    expect(screen.queryByLabelText("Upstream API Base")).toBeNull(); expect(screen.queryByLabelText("API key")).toBeNull(); expect(screen.queryByLabelText("Credential name (optional)")).toBeNull();
    fireEvent.change(manualModelInput(), { target: { value: "llama-deployment" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    await passTest();
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "azure_foundry", connection_id: id, expected_revision: 3, model: "llama-deployment", mode: "chat" } }));
    expect(screen.getByText(/Test succeeded for/)).toBeTruthy();
    fireEvent.click(saveModel());
    await waitFor(() => expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { provider: "azure_foundry", endpoint_url: saved.endpoint_url, name: "azure", models: [...saved.models, "llama-deployment"], model_modes: { [saved.models[0]]: "chat", "llama-deployment": "chat" }, enabled: true, expected_revision: 3 } })));
  });
  it.each([{ status: 200, result: "error" }, { status: 503, result: "success" }])("never toasts success for failed test $status/$result", async ({ status, result }) => {
    render(show()); await screen.findByText("Engineering"); openAddModel();
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } });
    fireEvent.change(manualModelInput(), { target: { value: "openrouter/new-model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    onNextTestConnection(async () => ({ data: { status: result, duration_ms: 10 }, response: response(status) }));
    advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" })); await screen.findAllByText(/Connection test failed/);
    expect(toast.success).not.toHaveBeenCalled(); expect(screen.getAllByText(/Connection test failed/).length).toBeGreaterThan(0); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
  });
  it("ignores a saved-key test result after switching back to new credentials", async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel();
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } });
    fireEvent.change(manualModelInput(), { target: { value: "openrouter/new-model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    let finish!: (value: unknown) => void; onNextTestConnection(() => new Promise((resolve) => { finish = resolve; }));
    advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: "" } });
    await act(async () => finish({ data: { status: "success", duration_ms: 10 }, response: response() }));
    expect(toast.success).not.toHaveBeenCalled(); expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe(""); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
  });
  it("starts without a provider and offers searchable provider options before credentials", async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel();
    const picker = screen.getByRole("combobox", { name: "Provider" }) as HTMLInputElement;
    expect(picker.value).toBe(""); expect(screen.getByLabelText("API key")).toBeTruthy();
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByText("Select a provider to configure its API endpoint.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.focus(picker); expect(within(screen.getByRole("listbox")).getAllByRole("option")).toHaveLength(4);
    expect(within(screen.getByRole("listbox")).getAllByRole("option").map((option) => option.textContent)).toEqual(definitions.map((definition) => definition.name));
    fireEvent.keyDown(picker, { key: "Escape" }); expect(screen.getByRole("dialog", { name: "Add Model" })).toBeTruthy();
    selectProvider("Gemini"); expect(picker.value).toBe("Gemini");
    expect((manualModelInput() as HTMLTextAreaElement).placeholder).toBe("gemini/gemini-2.5-flash");
  });
  it("offers only approved expanded provider definitions and submits their exact provider", async () => {
    const extras = ["groq", "mistral", "cerebras", "xai", "deepseek"].map((id) => ({ id, name: id, credential_label: "API key", model_placeholder: `${id}/model` }));
    api.GET.mockResolvedValue({ data: { ...inventory, definitions: [...definitions, ...extras] }, response: response() });
    render(show()); await screen.findByText("Engineering"); openAddModel();
    expect((screen.getByLabelText("Credential name (optional)") as HTMLInputElement).placeholder).toBe("Generated from provider and model");
    fireEvent.focus(screen.getByRole("combobox", { name: "Provider" }));
    expect(within(screen.getByRole("listbox")).getAllByRole("option")).toHaveLength(9);
    for (const provider of extras) {
      selectProvider(provider.name);
      expect((manualModelInput() as HTMLTextAreaElement).placeholder).toBe(provider.model_placeholder);
    }
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Research" } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-fixture" } });
    fireEvent.change(manualModelInput(), { target: { value: "deepseek/deepseek-chat" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    await passTest(); fireEvent.click(saveModel());
    await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: expect.objectContaining({ provider: "deepseek", models: ["deepseek/deepseek-chat"] }) })));
  });
  it("adds and removes model chips and closes the compact catalog without dismissing the drawer", async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "catalog-fixture" } }); advanceWizard(2);
    fireEvent.focus(screen.getByLabelText("Search model catalog"));
    expect(document.querySelector("textarea")).toBeNull();

    await screen.findByRole("region", { name: "Model suggestions" });
    fireEvent.click(screen.getByLabelText(/GPT-4o mini/));
    expect(screen.getByRole("button", { name: `Remove model ${c.models[0]}` })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Done selecting models" }));
    expect(screen.queryByRole("region", { name: "Model suggestions" })).toBeNull();
    expect(screen.getByRole("dialog", { name: "Add Model" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: `Remove model ${c.models[0]}` }));
    expect(screen.queryByRole("button", { name: `Remove model ${c.models[0]}` })).toBeNull();
  });
  it("creates inline, discards secrets and late tests on tab navigation, and cancels a fresh draft", async () => {
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider();
    expect(screen.getByRole("dialog", { name: "Add Model" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "discarded-fixture-key" } });
    fireEvent.change(manualModelInput(), { target: { value: c.models[0] } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    let finish!: (v: unknown) => void;
    onNextTestConnection(() => new Promise((resolve) => { finish = resolve; }));
    advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
    expect(screen.queryByLabelText("API key")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Models" }));
    openAddModel(); selectProvider();
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    await act(async () => finish({ data: { status: "success", duration_ms: 20 }, response: response() }));
    expect(screen.queryByText(/Test succeeded/)).toBeNull(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog", { name: "Add Model" })).toBeNull();
    expect(screen.getByRole("tab", { name: "Models" }).getAttribute("aria-selected")).toBe("true");
    expect(testConnectionCalls()).toHaveLength(1);
  });

  it("saves standalone credentials without testing or adding models and returns to LLM Credentials", async () => {
    render(show()); await screen.findByText("Engineering"); fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
    fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); selectProvider("OpenAI");
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Production OpenAI" } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-credential-fixture" } });
    expect(screen.queryByRole("button", { name: "Test Connect" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Search model catalog" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
    await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({ body: { provider: "openai", name: "Production OpenAI", models: [], model_modes: {}, enabled: true, api_key: "new-credential-fixture" } })));
    expect(screen.queryByLabelText("API key")).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "Later" }));
    await waitFor(() => expect(screen.getByRole("tab", { name: /LLM Credentials/ }).getAttribute("aria-selected")).toBe("true"));
  });
  it("offers Add Model with a newly saved credential preselected so its live catalog is searched", async () => {
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/my-models") ? [] : path.endsWith("/models") ? { items: [{ id: "openrouter/live-only", name: "Live only" }], total: 1, limit: 50, offset: 0, source: "provider" } : inventory, response: response() }));
    render(show()); await screen.findByText("Engineering"); fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
    fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); selectProvider();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-credential-fixture" } });
    fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add models from this credential" }));
    const dialog = await screen.findByRole("dialog", { name: "Add Model" });
    expect((within(dialog).getByLabelText("Existing Credentials") as HTMLSelectElement).value).toBe(c.id);
    expect(within(dialog).queryByLabelText("API key")).toBeNull();
    fireEvent.focus(within(dialog).getByLabelText("Search model catalog"));
    await within(dialog).findByText(/^Provider catalog/);
    expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/ai-gateway\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ provider: "openrouter", connection_id: c.id }) }) }));
    expect(JSON.stringify(api.GET.mock.calls)).not.toContain("new-credential-fixture");
  });
  it("carries the new credential through a routed view change that remounts the workspace", async () => {
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/my-models") ? [] : path.endsWith("/models") ? { items: [{ id: "openrouter/live-only", name: "Live only" }], total: 1, limit: 50, offset: 0, source: "provider" } : inventory, response: response() }));
    const routes: unknown[][] = [];
    // The routed page keys the workspace by page, so the credentials and Add Model routes are separate instances.
    const routed = (view: "connections" | "models" | "add", credential?: string) => createElement(AIProviderWorkspace, { key: view === "connections" ? "credentials" : "models", orgId: "org-a", view, initialCredential: credential, onViewChange: (next: "connections" | "models" | "add", id?: string) => { routes.push([next, id]); view$.rerender(routed(next, id)); } });
    const view$ = render(routed("connections")); await screen.findByText("Engineering");
    fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); selectProvider();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-credential-fixture" } });
    fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add models from this credential" }));
    expect(routes).toContainEqual(["add", c.id]);
    const dialog = await screen.findByRole("dialog", { name: "Add Model" });
    await waitFor(() => expect((within(dialog).getByLabelText("Existing Credentials") as HTMLSelectElement).value).toBe(c.id));
    fireEvent.focus(within(dialog).getByLabelText("Search model catalog"));
    await within(dialog).findByText(/^Provider catalog/);
    expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/ai-gateway\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ connection_id: c.id }) }) }));
  });
  it("closes the Add Model offer when Later is chosen", async () => {
    render(show()); await screen.findByText("Engineering"); fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
    fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); selectProvider();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-credential-fixture" } });
    fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
    await screen.findByRole("button", { name: "Add models from this credential" });
    fireEvent.click(screen.getByRole("button", { name: "Later" }));
    expect(screen.queryByRole("button", { name: "Add models from this credential" })).toBeNull();
    expect(screen.queryByRole("dialog", { name: "Add Model" })).toBeNull();
  });
  it("discards direct credential drafts on cancel and tab navigation", async () => {
    render(show()); await screen.findByText("Engineering"); fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
    fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); selectProvider();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "discard-on-cancel" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" })); expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); selectProvider();
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "discard-on-tab" } });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(screen.getByRole("tab", { name: "Models" })); expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(screen.getByRole("button", { name: "Add Credentials" }));
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe(""); expect(api.POST).not.toHaveBeenCalled();
  });

  it("requires deployment setup and preserves legacy references", async () => {
    api.GET.mockResolvedValue({ data: { ...inventory, management_available: false }, response: response() }); render(show());
    await screen.findByRole("heading", { name: "Provider credentials cannot be changed here" });
    expect(screen.getByText(/Only a server administrator can change that/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Add Model" }) as HTMLButtonElement).disabled).toBe(true);
    openDisclosure("Operator-managed references · 1");
    expect(screen.getByText("operator-key")).toBeTruthy(); expect(api.POST).not.toHaveBeenCalled();
  });
  it("creates from catalog suggestions and clears the write-only key before response", async () => {
    let finish!: (v: unknown) => void; api.POST.mockImplementation((path: string) => path.endsWith("/model-catalog") ? Promise.resolve({ data: { items: [{ id: c.models[0], name: "GPT-4o mini" }], total: 1, limit: 50, offset: 0 }, response: response() }) : path.endsWith("/test-connection") ? Promise.resolve({ data: { status: "success", duration_ms: 20 }, response: response() }) : new Promise((resolve) => { finish = resolve; }));
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider();
    expect(screen.getByRole("dialog", { name: "Add Model" })).toBeTruthy();
    expect(screen.queryByLabelText("Connection name")).toBeNull();
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).value).toBe("https://openrouter.ai/api/v1");
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).readOnly).toBe(true);
    expect(within(screen.getByLabelText("Catalog mode")).getAllByRole("option", { hidden: true })).toHaveLength(8);
    expect((screen.getByLabelText("Catalog mode") as HTMLSelectElement).value).toBe("chat");
    const key = screen.getByLabelText("API key") as HTMLInputElement; expect(key.type).toBe("password");
    fireEvent.change(key, { target: { value: "fixture-key-not-real" } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await screen.findByLabelText(/GPT-4o mini/); fireEvent.click(screen.getByLabelText(/GPT-4o mini/));
    openDisclosure("Model mappings");
    const mapping = within(screen.getByRole("table", { name: "Model mapping preview" }));
    expect(mapping.getByTitle(c.models[0])).toBeTruthy(); expect(mapping.getAllByText("openai/gpt-4o-mini")).toHaveLength(2);
    await passTest(); fireEvent.click(saveModel());
    expect(screen.queryByLabelText("API key")).toBeNull(); expect(document.body.textContent).not.toContain("fixture-key-not-real");
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: { provider: "openrouter", name: "OpenRouter", models: c.models, model_modes: { [c.models[0]]: "chat" }, enabled: true, api_key: "fixture-key-not-real" } }));
    await act(async () => finish({ data: { ...c, models: [] }, response: response() }));
    expect(screen.getByRole("tab", { name: "Models" }).getAttribute("aria-selected")).toBe("true");
    expect(api.POST.mock.calls.every(([path]) => !path.includes("/chat/completions"))).toBe(true);
  });
  it("defaults the credential name to the chosen provider independently of a long model name", async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel();
    selectProvider("OpenRouter"); selectProvider("OpenAI");
    const model = `openai/${"long-model".repeat(12)}`;
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "fixture-key" } });
    fireEvent.change(manualModelInput(), { target: { value: model } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    const label = screen.getByLabelText("Credential name (optional)") as HTMLInputElement;
    expect(label.value).toBe(""); expect(label.placeholder).toBe("OpenAI"); expect(label.maxLength).toBe(80);
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).value).toBe("https://api.openai.com/v1");
     await passTest(); fireEvent.click(saveModel());
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ name: label.placeholder, models: [model], provider: "openai" }) }));
  });
  it("uses revisions for connection tests, disable and rotation without secret readback", async () => {
    render(show()); await screen.findByText("Engineering"); fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(credentialAction("Check catalog"));
    await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test$/), expect.objectContaining({ body: { expected_revision: 3 } })));
    expect(screen.getByRole("columnheader", { name: "Catalog check" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Engineering" }));
    openDisclosure("Configuration details");
    expect(screen.getByText(/catalog checks do not confirm inference access/)).toBeTruthy();
    fireEvent.click(within(screen.getByRole("navigation", { name: "AI Gateway breadcrumb" })).getByRole("button", { name: "LLM credentials" }));
    await waitFor(() => expect((credentialAction("Disable") as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(credentialAction("Disable"));
    await waitFor(() => expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { provider: "openrouter", name: "Engineering", models: c.models, enabled: false, expected_revision: 3 } })));
    await waitFor(() => expect((credentialAction("Edit") as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(credentialAction("Edit")); expect(screen.getByRole("dialog", { name: "Edit credentials" }).parentElement?.getAttribute("data-placement")).toBe("right"); const key = screen.getByLabelText("Replacement API key (optional)") as HTMLInputElement; expect(key.value).toBe("");
    fireEvent.change(key, { target: { value: "fixture-rotated-key" } }); await passTest(); fireEvent.click(wizardSave());
    await waitFor(() => expect(api.PUT).toHaveBeenLastCalledWith(expect.any(String), expect.objectContaining({ body: expect.objectContaining({ expected_revision: 3, api_key: "fixture-rotated-key" }) })));
    expect(screen.queryByLabelText("Replacement API key (optional)")).toBeNull();
  });
  it("explains referenced delete refusal without leaking raw errors", async () => {
    api.DELETE.mockResolvedValue({ error: { unsafe: "DO_NOT_DISPLAY" }, response: response(409) }); render(show()); await screen.findByText("Engineering");
    fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(credentialAction("Delete")); expect(screen.getByText(/Usage history is retained/)).toBeTruthy(); fireEvent.click(screen.getByRole("button", { name: "Confirm deletion" }));
    const dialog = screen.getByRole("dialog", { name: "Delete Engineering?" });
    const refusal = await within(dialog).findByRole("alert"); expect(refusal.textContent).toContain("referenced by a team policy"); expect(document.body.textContent).not.toContain("DO_NOT_DISPLAY");
    await waitFor(() => expect((within(dialog).getByRole("button", { name: "Confirm deletion" }) as HTMLButtonElement).disabled).toBe(false));
    expect(within(dialog).getByRole("alert").textContent).toContain("referenced by a team policy");
    expect(api.DELETE).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { expected_revision: 3 } }));
  });
  it("clears unsent secrets on organization switch", async () => {
    const page = render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "fixture-unsent-key" } });
    page.rerender(show("org-b")); await screen.findByText("Engineering"); expect(screen.queryByLabelText("API key")).toBeNull(); openAddModel(); selectProvider();
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe(""); expect(api.POST).not.toHaveBeenCalled();
  });
  it("keeps exact model entry when live and bundled suggestions both fail", async () => {
    api.POST.mockRejectedValue(Error());
    api.GET.mockImplementation((path: string) => path.endsWith("/models") ? Promise.reject(Error()) : Promise.resolve({ data: path.endsWith("/my-models") ? [] : inventory, response: response() }));
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "catalog-fixture" } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog")); await screen.findByText(/Model suggestions are unavailable/); expect(manualModelInput()).toBeTruthy();
  });
  it("falls back to the bundled catalog when the provider's live list fails", async () => {
    api.POST.mockImplementation((path: string) => path.endsWith("/model-catalog") ? Promise.resolve({ error: { code: "ai_gateway_unavailable" }, response: response(503) }) : Promise.resolve({ data: { status: "success", duration_ms: 20 }, response: response() }));
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "catalog-fixture" } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await screen.findByText(/live model list could not be read/);
    expect(screen.getByText(/Unverified catalog suggestions/)).toBeTruthy();
    expect(screen.getByRole("checkbox", { name: /GPT-4o mini/ })).toBeTruthy();
    expect(screen.queryByText(/Model suggestions are unavailable/)).toBeNull();
    const reference = api.GET.mock.calls.find((call: unknown[]) => String(call[0]).endsWith("/ai-gateway/models"));
    expect(reference?.[1]).toEqual(expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ provider: "openrouter", mode: "chat" }) }) }));
    expect(JSON.stringify(reference)).not.toContain("catalog-fixture");
  });
  it("labels a live provider list as the provider catalog", async () => {
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "catalog-fixture" } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await screen.findByText(/^Provider catalog/);
    expect(screen.queryByText(/live model list could not be read/)).toBeNull();
  });
  it("searches a saved credential's live provider list with its connection and labels it the provider catalog", async () => {
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/my-models") ? [] : path.endsWith("/models") ? { items: [{ id: "openrouter/live-only", name: "Live only" }], total: 1, limit: 50, offset: 0, source: "provider" } : inventory, response: response() }));
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await screen.findByText(/^Provider catalog/);
    expect(screen.getByRole("checkbox", { name: /Live only/ })).toBeTruthy();
    expect(screen.queryByText(/live model list could not be read/)).toBeNull();
    expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/ai-gateway\/models$/), { params: { path: { orgId: "org-a" }, query: { provider: "openrouter", connection_id: c.id, query: "", mode: "chat", limit: 50, offset: 0 } } });
    expect(api.POST).not.toHaveBeenCalledWith(expect.stringMatching(/\/model-catalog$/), expect.anything());
  });
  it("marks a saved credential's reference fallback as unverified and pages it without the connection", async () => {
    api.GET.mockImplementation((path: string, options: { params: { query: { offset: number; limit: number } } }) => Promise.resolve({ data: path.endsWith("/my-models") ? [] : path.endsWith("/models") ? { items: options.params.query.offset ? [{ id: "openrouter/second", name: "Second" }] : [{ id: "openrouter/first", name: "First" }], total: 51, limit: options.params.query.limit, offset: options.params.query.offset, ...(options.params.query.offset ? {} : { source: "reference" }) } : inventory, response: response() }));
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await screen.findByText(/live model list could not be read/);
    expect(screen.getByText(/Unverified catalog suggestions/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Next model suggestions" }));
    await screen.findByLabelText(/Second/);
    expect(screen.getByText(/Unverified catalog suggestions/)).toBeTruthy();
    expect(api.GET).toHaveBeenLastCalledWith(expect.stringMatching(/\/ai-gateway\/models$/), { params: { path: { orgId: "org-a" }, query: { provider: "openrouter", query: "", mode: "chat", limit: 50, offset: 50 } } });
  });
  it("does not mix a saved credential's live pages with reference pages", async () => {
    api.GET.mockImplementation((path: string, options: { params: { query: { offset: number; limit: number } } }) => Promise.resolve({ data: path.endsWith("/my-models") ? [] : path.endsWith("/models") ? { items: options.params.query.offset ? [{ id: "openrouter/second", name: "Second" }] : [{ id: "openrouter/first", name: "First" }], total: 51, limit: options.params.query.limit, offset: options.params.query.offset, source: options.params.query.offset ? "reference" : "provider" } : inventory, response: response() }));
    render(show()); await screen.findByText("Engineering");
    openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await screen.findByText(/^Provider catalog/);
    fireEvent.click(screen.getByRole("button", { name: "Next model suggestions" }));
    await screen.findByText(/Model suggestions are unavailable/);
    expect(screen.queryByLabelText(/Second/)).toBeNull();
    expect(api.GET).toHaveBeenLastCalledWith(expect.stringMatching(/\/ai-gateway\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ connection_id: c.id, offset: 50 }) }) }));
  });
  it("uses backend provider definitions and clears secret/model drafts and stale catalog on provider changes", async () => {
    let finish!: (v: unknown) => void;
    api.GET.mockImplementation((path: string) => path.endsWith("/models") ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve({ data: inventory, response: response() }));
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "discard-me" } });
    fireEvent.change(manualModelInput(), { target: { value: c.models[0] } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    selectProvider();
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("discard-me");
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } });

    await waitFor(() => expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ provider: "openrouter" }) }) })));
    selectProvider("Anthropic");
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    expect((manualModelInput() as HTMLTextAreaElement).value).toBe("");
    await act(async () => finish({ data: { items: [{ id: c.models[0], name: "Stale OpenRouter model" }], total: 1, offset: 0, limit: 50 } }));
    expect(screen.queryByText("Stale OpenRouter model")).toBeNull();
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Research" } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "anthropic/claude-sonnet-4" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    await passTest(); fireEvent.click(saveModel());
    await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: expect.objectContaining({ provider: "anthropic", models: ["anthropic/claude-sonnet-4"] }) })));
  });
  it("reuses a same-provider connection for new models with its revision and preserves existing models without a secret", async () => {
    const other = { ...c, id: "c-b", name: "Direct OpenAI", provider: "openai", models: ["openai/gpt-4o-mini"] };
    api.GET.mockResolvedValue({ data: { ...inventory, items: [c, other, { ...c, id: "pending", name: "Pending key", status: "pending" }, { ...c, id: "failed", name: "Failed key", status: "error" }] }, response: response() });
    render(show()); await screen.findByRole("table", { name: "Configured models" }); fireEvent.click(screen.getByRole("tab", { name: /Models/ }));
    expect(screen.getByRole("table", { name: "Configured models" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Filter models by provider"), { target: { value: "openai" } });
    expect(screen.queryByText(c.models[0])).toBeNull(); expect(screen.getByTitle("openai/gpt-4o-mini")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Search configured models"), { target: { value: "does not exist" } });
    expect(screen.getByRole("heading", { name: "No matching models" })).toBeTruthy();
    openAddModel(); selectProvider();
    expect(screen.queryByRole("option", { name: /Direct OpenAI/ })).toBeNull();
    expect(screen.queryByRole("option", { name: /Pending key|Failed key/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } });
    expect(screen.queryByLabelText("API key")).toBeNull();
    expect(screen.queryByLabelText("Upstream API Base")).toBeNull();
    expect(screen.queryByRole("button", { name: "Use custom endpoint" })).toBeNull();
    fireEvent.change(manualModelInput(), { target: { value: "openrouter/anthropic/claude-sonnet-4" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    await passTest(); fireEvent.click(saveModel());
    await waitFor(() => expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { provider: "openrouter", name: c.name, models: [...c.models, "openrouter/anthropic/claude-sonnet-4"], model_modes: { [c.models[0]]: "chat", "openrouter/anthropic/claude-sonnet-4": "chat" }, enabled: true, expected_revision: 3 } })));
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: expect.objectContaining({ connection_id: expect.any(String) }) }));
  });
  it("does not invent new provider options on an older API and keeps connection provider immutable", async () => {
    api.GET.mockResolvedValue({ data: { management_available: true, items: [c], legacy_key_ids: [] }, response: response() });
    render(show()); await screen.findByText("Engineering");
    expect((screen.getByRole("button", { name: "Add Model" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(credentialAction("Edit"));
    expect(screen.queryByRole("combobox", { name: "Provider" })).toBeNull();
    expect(screen.getByText(/provider cannot be changed/)).toBeTruthy();
    expect((wizardSave() as HTMLButtonElement).disabled).toBe(false);
  });

});

describe("custom provider approved endpoints", () => {
  const custom = { id: "12345678-1234-1234-1234-123456789abc", key_id: "tnx-managed-custom", provider: "custom", name: "Private inference", models: ["custom-12345678-1234-1234-1234-123456789abc/model-a"], enabled: true, revision: 4, applied_revision: 4, status: "applied", last_test_status: "untested", endpoint_url: "https://inference.internal/v1" };
  const customInventory = { ...inventory, custom_available: true, custom_endpoints: [{ name: "Internal inference", url: custom.endpoint_url }], definitions: [...definitions, { id: "custom", name: "Custom", credential_label: "API key", model_placeholder: "model-name" }], items: [custom] };
  it("allows provider selection and explains unavailable custom connectivity", async () => {
    api.GET.mockResolvedValue({ data: { ...customInventory, custom_available: false } }); render(show()); await screen.findByText(custom.name);
    openAddModel(); selectProvider("Custom");
    expect((screen.getByRole("combobox", { name: "Provider" }) as HTMLInputElement).value).toBe("Custom");
    expect(screen.getByText(/This endpoint may need installation network setup/)).toBeTruthy();
    expect(screen.getByLabelText("Upstream API Base")).toBeTruthy(); advanceWizard(1); expect((screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement).disabled).toBe(true); expect(api.POST).not.toHaveBeenCalled();
  });
  it("explicitly switches native credentials to Custom and clears keys, models and test proof", async () => {
    api.GET.mockResolvedValue({ data: customInventory }); render(show()); await screen.findByText(custom.name);
    openAddModel(); selectProvider("OpenAI");
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "native-key-must-not-move" } });
    fireEvent.change(manualModelInput(), { target: { value: "openai/gpt-4o-mini" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); await passTest();
    advanceWizard(1); fireEvent.click(screen.getByRole("button", { name: "Use custom endpoint" }));
    expect((screen.getByRole("combobox", { name: "Provider", hidden: true }) as HTMLInputElement).value).toBe("Custom");
    expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    expect(screen.queryByRole("button", { name: "Remove model openai/gpt-4o-mini" })).toBeNull(); expect(screen.queryByText(/Test succeeded/)).toBeNull();
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true); expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).readOnly).toBe(false);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: custom.endpoint_url } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "custom-key-only" } });
    fireEvent.change(manualModelInput(), { target: { value: "model-x" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); await passTest(); fireEvent.click(saveModel());
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ provider: "custom", endpoint_url: custom.endpoint_url, api_key: "custom-key-only", models: ["model-x"] }) }));
    expect(api.POST.mock.calls.filter(([, options]) => options.body.provider === "custom").every(([, options]) => options.body.api_key !== "native-key-must-not-move")).toBe(true);
  });
  it("creates only an approved custom endpoint using raw names and no precreation catalog request", async () => {
    api.GET.mockResolvedValue({ data: customInventory }); render(show()); await screen.findByText(custom.name);
    openAddModel(); selectProvider("Custom");
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "New private" } });
    expect(screen.queryByLabelText("Approved upstream endpoint")).toBeNull();
    expect(screen.getByLabelText("Upstream API Base").compareDocumentPosition(screen.getByLabelText("API key")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: custom.endpoint_url } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-custom-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "custom-00000000-0000-4000-8000-000000000001/model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(manualModelInput(), { target: { value: "custom-model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
    openDisclosure("Model mappings");
    const mapping = within(screen.getByRole("table", { name: "Model mapping preview" }));
    expect(mapping.getByText("Assigned when saved")).toBeTruthy(); expect(mapping.getByText("custom-model")).toBeTruthy();
    await passTest(); fireEvent.click(saveModel());
    await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { provider: "custom", endpoint_url: custom.endpoint_url, name: "New private", enabled: true, models: ["custom-model"], model_modes: { "custom-model": "chat" }, api_key: "synthetic-custom-key" } })));
    expect(api.GET.mock.calls.some(([path]) => path.endsWith("/models"))).toBe(false);
  });
  it("tests a typed API base URL, invalidates edits and refuses unapproved destinations", async () => {
    const base = "https://inference.internal";
    api.GET.mockResolvedValue({ data: { ...customInventory, custom_endpoints: [{ name: "Internal inference", url: base }] } });
    render(show()); await screen.findByText(custom.name); openAddModel(); selectProvider("Custom");
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Typed endpoint" } });
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: base + "/v1/" } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-custom-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "model-a" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));

    expect(screen.getByText(base + "/v1/chat/completions")).toBeTruthy(); await passTest();
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "custom", model: "model-a", mode: "chat", api_key: "synthetic-custom-key", endpoint_url: base } }));
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://unapproved.internal" } });
    expect(screen.getAllByText(/This endpoint may need installation network setup/).length).toBeGreaterThan(0); expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    expect(screen.queryByText(/Test succeeded/)).toBeNull(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-secret" } }); advanceWizard(3);
    onNextTestConnection(async () => ({ error: { error: { code: "ai_provider_endpoint_denied" } }, response: response(403) }));
    fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    await screen.findByRole("alert"); expect(testConnectionCalls()).toHaveLength(2);
    expect(screen.getByRole("alert").textContent).toContain("Endpoint network policy denied");
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://user:secret@inference.internal" } }); expect(screen.getByText(/without embedded credentials/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: base } }); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-custom-key" } }); await passTest();
    fireEvent.click(saveModel()); await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ endpoint_url: base }) })));
  });
  it.each(["openrouter", "custom"])("hides saved %s endpoint/key and restores new fields without stale test proof", async (provider) => {
    api.GET.mockResolvedValue({ data: { ...customInventory, items: [c, custom] } });
    render(show()); await screen.findByText("Engineering"); openAddModel();
    selectProvider(provider === "custom" ? "Custom" : "OpenRouter");
    if (provider === "custom") fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: custom.endpoint_url } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-draft-key" } });
    fireEvent.change(manualModelInput(), { target: { value: provider === "custom" ? "model-b" : c.models[0] } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); await passTest();
    const saved = provider === "custom" ? custom : c;
    advanceWizard(0);
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: saved.id } });
    advanceWizard(1);
    expect(screen.queryByLabelText("Upstream API Base")).toBeNull(); expect(screen.queryByLabelText("API key")).toBeNull();
    const savedCredential = within(screen.getByText("Stored securely").closest("dl")!);
    expect(savedCredential.getByText(saved.name, { selector: "dd" })).toBeTruthy();
    expect(savedCredential.getByText("Stored securely")).toBeTruthy();
    expect(screen.getByText("Existing models stay included. The stored API key stays private.")).toBeTruthy();
    expect(screen.queryByText(/Test succeeded/)).toBeNull();
    advanceWizard(0);
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: "" } });
    advanceWizard(1);
    expect(screen.getByLabelText("Upstream API Base")).toBeTruthy(); expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    expect(screen.queryByText(/Test succeeded/)).toBeNull(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" })); fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(credentialAction("Edit", saved.name));
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).readOnly).toBe(true);
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).value).toBe(provider === "custom" ? custom.endpoint_url : "https://openrouter.ai/api/v1");
  });
  it("reuses custom credentials with immutable endpoint and scopes catalog to the connection", async () => {
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/models") ? { items: [], total: 0, limit: 50, offset: 0 } : customInventory }));
    render(show()); await screen.findByText(custom.name); fireEvent.click(screen.getByRole("tab", { name: /Models/ })); openAddModel(); selectProvider("Custom");
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: custom.id } });
    expect(screen.queryByLabelText("Upstream API Base")).toBeNull();
    expect(screen.queryByLabelText("API key")).toBeNull();
    await waitFor(() => expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ provider: "custom", connection_id: custom.id }) }) })));
    fireEvent.change(manualModelInput(), { target: { value: "model-b" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); await passTest(); fireEvent.click(saveModel());
    await waitFor(() => expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { provider: "custom", endpoint_url: custom.endpoint_url, name: custom.name, enabled: true, models: [...custom.models, "model-b"], model_modes: { [custom.models[0]]: "chat", "model-b": "chat" }, expected_revision: 4 } })));
  });
});

describe("pre-save inference check", () => {
  const prepare = async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider();
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Tested connection" } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key" } });

    fireEvent.change(manualModelInput(), { target: { value: c.models[0] } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
  };
  it("gates incomplete credentials and unselected models without exposing the key", async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(); advanceWizard(1);
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key " } });
    expect((screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement).disabled).toBe(true);
    expect(document.body.textContent).not.toContain("synthetic-key");
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key" } });
    fireEvent.change(manualModelInput(), { target: { value: c.models[0] } });
    expect((screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); advanceWizard(3);
    expect((screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement).disabled).toBe(false);
    expect(api.POST).not.toHaveBeenCalled();
  });
  it("requires result success, rejects HTTP200 error and invalidates changed credentials", async () => {
    await prepare(); const save = saveModel() as HTMLButtonElement; expect(save.disabled).toBe(true);
    onNextTestConnection(async () => ({ data: { status: "error", duration_ms: 20 }, response: response() }));
    advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" })); await screen.findAllByText(/Connection test failed/); expect(save.disabled).toBe(true);
    await passTest(); expect(save.disabled).toBe(false);
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "openrouter", model: c.models[0], mode: "chat", api_key: "synthetic-key" } }));
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "changed-key" } }); expect(save.disabled).toBe(true); expect(screen.queryByText(/Test succeeded for/)).toBeNull();
  });
  it("prevents editing during a test and invalidates success after model changes", async () => {
    await prepare(); let finish!: (v: unknown) => void; onNextTestConnection(() => new Promise((resolve) => { finish = resolve; }));
    advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    expect((screen.getByRole("button", { name: "Back" }) as HTMLButtonElement).disabled).toBe(true);
    await act(async () => finish({ data: { status: "success", duration_ms: 20 }, response: response() }));
    fireEvent.change(manualModelInput(), { target: { value: "openrouter/another-model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    expect(screen.queryByText(/Test succeeded for/)).toBeNull(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
  });
  it("expires success at five minutes and permits testing when setup inventory is unavailable", async () => {
    await prepare(); await passTest(); const now = Date.now(); const clock = vi.spyOn(Date, "now").mockReturnValue(now + 300001);
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Same settings" } });
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true); clock.mockRestore(); cleanup();
    api.GET.mockResolvedValue({ data: { ...inventory, test_available: false } }); render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider();
    expect((screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement).disabled).toBe(false); expect(screen.getByText(/Test Connect will report its current availability/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key" } });
    fireEvent.change(manualModelInput(), { target: { value: c.models[0] } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    onNextTestConnection(async () => ({ error: { error: { code: "ai_unavailable" } }, response: response(503) }));
    advanceWizard(3); const test = screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement; expect(test.disabled).toBe(false);
    fireEvent.click(test); await screen.findAllByText(/Tunnex HTTP 503/); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
  });
  it("tests and creates SageMaker with an approved bridge, gateway key and raw alias", async () => {
    api.GET.mockResolvedValue({ data: { ...inventory, sagemaker_available: true, sagemaker_endpoints: [{ name: "AWS bridge", url: "https://aws-bridge.internal" }], definitions: [...definitions, { id: "sagemaker", name: "AWS SageMaker", credential_label: "Gateway API key", model_placeholder: "production-model" }] } });
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider("AWS SageMaker");
    expect(screen.queryByLabelText("Approved upstream endpoint")).toBeNull();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://aws-bridge.internal" } });
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "AWS models" } }); fireEvent.change(screen.getByLabelText("Gateway API key"), { target: { value: "synthetic-gateway-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "production-model" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    await passTest(); expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "sagemaker", model: "production-model", mode: "chat", api_key: "synthetic-gateway-key", endpoint_url: "https://aws-bridge.internal" } }));
    fireEvent.click(saveModel());
    await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ provider: "sagemaker", models: ["production-model"], endpoint_url: "https://aws-bridge.internal" }) })));
    expect(screen.queryByLabelText("AWS Secret Access Key")).toBeNull();
  });
});

describe("Azure AI Foundry OpenAI v1", () => {
  const foundryDefinition = { id: "azure_foundry", name: "Azure AI Foundry", credential_label: "Azure API key", model_placeholder: "my-gpt-deployment" };
  const bases = ["https://sample.services.ai.azure.com/openai", "https://sample.openai.azure.com/openai"];
  const foundryInventory = { ...inventory, definitions: [...definitions, foundryDefinition], foundry_available: true, foundry_endpoints: bases.map((url) => ({ name: "Azure deployment", url })) };
  it("explains deployment and mode conflicts without testing a different target", async () => {
    api.GET.mockResolvedValue({ data: { ...foundryInventory, public_endpoints_available: true, supported_modes: ["chat", "embedding"] } });
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(foundryDefinition.name);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: `${bases[0]}/deployments/gpt-5/chat/completions?api-version=2025-01-01-preview` } });
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "synthetic-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "other-deployment" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));

    const test = screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement;
    expect(test.disabled).toBe(true); expect(screen.getAllByText(/The pasted URL targets deployment gpt-5/)[0]).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove model other-deployment" }));
    fireEvent.change(manualModelInput(), { target: { value: "gpt-5" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    expect(test.disabled).toBe(false);
    fireEvent.change(screen.getByLabelText("Mode for gpt-5"), { target: { value: "embedding" } });
    expect(test.disabled).toBe(true); expect(screen.getAllByText(/The pasted URL uses Chat/)[0]).toBeTruthy();
    expect(api.POST).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: bases[0] } });
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "synthetic-key" } });
    expect(test.disabled).toBe(false); await passTest();
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/test-connection$/), expect.objectContaining({ body: expect.objectContaining({ model: "gpt-5", mode: "embedding", endpoint_url: bases[0] }) }));
  });
  it.each(["model", "credentials"])("accepts a pasted Azure portal deployment URL in Add %s and sends the canonical resource", async (form) => {
    api.GET.mockResolvedValue({ data: { ...foundryInventory, public_endpoints_available: true } });
    render(show()); await screen.findByText("Engineering");
    if (form === "model") openAddModel();
    else { fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(screen.getByRole("button", { name: "Add Credentials" })); }
    selectProvider(foundryDefinition.name);
    const base = "https://example.cognitiveservices.azure.com/openai";
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: `${base}/deployments/gpt-5/chat/completions?api-version=2025-01-01-preview` } });
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "synthetic-key" } });
    if (form === "credentials") {
      fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
      expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({ body: expect.objectContaining({ endpoint_url: base, models: [], api_key: "synthetic-key" }) }));
      expect(api.POST.mock.calls.some(([path]) => path.endsWith("/test-connection"))).toBe(false);
      return;
    }
    fireEvent.change(manualModelInput(), { target: { value: "gpt-5" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    advanceWizard(3);
    expect((screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement).disabled).toBe(false);
    expect(screen.getByText(`${base}/v1/chat/completions`)).toBeTruthy();
    expect(screen.getByText(/The api-version query is replaced by v1 implicit versioning/)).toBeTruthy();
    await passTest();
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/test-connection$/), expect.objectContaining({ body: { provider: "azure_foundry", endpoint_url: base, model: "gpt-5", mode: "chat", api_key: "synthetic-key" } }));
    fireEvent.click(form === "model" ? saveModel() : screen.getByRole("button", { name: "Create credentials" }));
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({ body: expect.objectContaining({ endpoint_url: base, models: ["gpt-5"] }) }));
  });
  it.each(["model", "credential"])("accepts a Foundry Claude portal endpoint in the %s form", async (form) => {
    api.GET.mockResolvedValue({ data: { ...foundryInventory, public_endpoints_available:true, supported_modes:["chat","embedding"] } });
    render(show()); await screen.findByText("Engineering");
    if (form === "model") openAddModel();
    else { fireEvent.click(screen.getByRole("tab", {name:/LLM Credentials/})); fireEvent.click(screen.getByRole("button", {name:"Add Credentials"})); }
    selectProvider(foundryDefinition.name);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), {target:{value:"https://bst-azure-ai-services.services.ai.azure.com/anthropic/v1/messages"}});
    fireEvent.change(screen.getByLabelText("Azure API key"), {target:{value:"synthetic-claude-key"}});
    if (form === "credential") {
      fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
      expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({ body: expect.objectContaining({ endpoint_url: "https://bst-azure-ai-services.services.ai.azure.com/anthropic", models: [], api_key: "synthetic-claude-key" }) }));
      expect(api.POST.mock.calls.some(([path]) => path.endsWith("/test-connection"))).toBe(false);
      return;
    }
    fireEvent.change(manualModelInput(), {target:{value:"claude-opus-5"}}); fireEvent.click(screen.getByRole("button", {name:"Add exact model"}));
    expect(screen.getByText("https://bst-azure-ai-services.services.ai.azure.com/anthropic/v1/messages")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Catalog mode"), {target:{value:"embedding"}});
    expect((screen.getByRole("button", {name: "Continue"}) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Catalog mode"), {target:{value:"chat"}});
    await passTest();
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/test-connection$/), expect.objectContaining({body:{provider:"azure_foundry",model:"claude-opus-5",mode:"chat",endpoint_url:"https://bst-azure-ai-services.services.ai.azure.com/anthropic",api_key:"synthetic-claude-key"}}));
    fireEvent.click(form === "model" ? saveModel() : screen.getByRole("button", {name:"Create credentials"}));
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({body:expect.objectContaining({endpoint_url:"https://bst-azure-ai-services.services.ai.azure.com/anthropic",models:["claude-opus-5"]})}));
  });
  it("keeps a fully filled Azure model testable after mode changes and explains key re-entry after endpoint edits", async () => {
    api.GET.mockResolvedValue({ data: { ...foundryInventory, public_endpoints_available: true, supported_modes: ["chat", "embedding"] } });
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(foundryDefinition.name);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://sample.cognitiveservices.azure.com/openai/v1/" } });
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "synthetic-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "my-deployment" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));

    advanceWizard(3); const test = screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement;
    expect(test.disabled).toBe(false); fireEvent.change(screen.getByLabelText("Mode for my-deployment"), { target: { value: "embedding" } }); expect(test.disabled).toBe(false);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://next.cognitiveservices.azure.com/openai/v1/" } });
    expect(test.disabled).toBe(true); expect((screen.getByLabelText("Azure API key") as HTMLInputElement).value).toBe("");
    expect(screen.getByText(/If you changed the endpoint, enter the key again/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "next-synthetic-key" } });
    expect(test.disabled).toBe(false); expect(api.POST).not.toHaveBeenCalled(); await passTest();
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "azure_foundry", endpoint_url: "https://next.cognitiveservices.azure.com/openai", model: "my-deployment", mode: "embedding", api_key: "next-synthetic-key" } }));
  });
  it.each(bases)("tests and creates the exact deployment through %s with an Azure key", async (base) => {
    api.GET.mockResolvedValue({ data: foundryInventory }); render(show()); await screen.findByText("Engineering");
    openAddModel();
    fireEvent.focus(screen.getByRole("combobox", { name: "Provider" }));
    expect(within(screen.getByRole("listbox")).getByRole("option", { name: foundryDefinition.name })).toBeTruthy();
    selectProvider(foundryDefinition.name);
    expect(screen.getByRole("button", { name: "Azure setup help" })).toBeTruthy(); expect(screen.queryByLabelText("Gateway API key")).toBeNull();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: `${base}/v1` } });
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "synthetic-azure-api-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "my-gpt-deployment" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    advanceWizard(3);
    const save = screen.getByRole("button", { name: "Add Model" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true); expect(screen.getByText(`${base}/v1/chat/completions`)).toBeTruthy();
    await passTest(); expect(save.disabled).toBe(false);
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "azure_foundry", endpoint_url: base, model: "my-gpt-deployment", mode: "chat", api_key: "synthetic-azure-api-key" } }));
    fireEvent.click(save);
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: { provider: "azure_foundry", endpoint_url: base, models: ["my-gpt-deployment"], model_modes: { "my-gpt-deployment": "chat" }, api_key: "synthetic-azure-api-key", enabled: true, name: "Azure AI Foundry" } }));
    expect(screen.queryByLabelText("Azure API key")).toBeNull();
  });
  it("invalidates an Azure endpoint change, submits unapproved endpoints and refuses malformed URLs", async () => {
    api.GET.mockResolvedValue({ data: foundryInventory }); render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(foundryDefinition.name);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: bases[0] + "/v1" } }); fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "old-azure-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "deployment" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); await passTest();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: bases[1] + "/v1" } });
    expect((screen.getByLabelText("Azure API key") as HTMLInputElement).value).toBe(""); expect(screen.queryByText(/Test succeeded/)).toBeNull(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://other.services.ai.azure.com/openai/v1" } }); fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "new-azure-key" } });
    onNextTestConnection(async () => ({ error: { error: { code: "ai_provider_endpoint_denied" } }, response: response(403) }));
    advanceWizard(3); expect((screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Test Connect" })); await screen.findAllByText(/Endpoint network policy denied/);
    expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    for (const url of ["https://sample.services.ai.azure.com/models", "https://sample.openai.azure.com/openai/deployments/deployment?api-version=2024-10-21", "http://sample.openai.azure.com/openai/v1", "https://sample.openai.azure.com.evil.example/openai/v1"]) {
      fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: url } }); fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "new-azure-key" } });
      advanceWizard(3); expect((screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement).disabled).toBe(true); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    }
    expect(testConnectionCalls()).toHaveLength(2);
  });
  it("reuses saved Foundry credentials with hidden endpoint/key and preserves the exact namespace", async () => {
    const id = "12345678-1234-1234-1234-123456789abc";
    const saved = { ...c, id, provider: "azure_foundry", name: "Saved Azure", endpoint_url: bases[0], models: [`custom-${id}/deployment-a`] };
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/models") ? { items: [], total: 0, limit: 50, offset: 0 } : { ...foundryInventory, items: [saved] } })); render(show()); await screen.findByText("Saved Azure"); openAddModel(); selectProvider(foundryDefinition.name);
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: id } });
    expect(screen.queryByLabelText("Upstream API Base")).toBeNull(); expect(screen.queryByLabelText("Azure API key")).toBeNull(); expect(screen.queryByLabelText("API key")).toBeNull();
     await waitFor(() => expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ provider: "azure_foundry", connection_id: id }) }) })));
    fireEvent.change(manualModelInput(), { target: { value: "deployment-b" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); await passTest(); fireEvent.click(saveModel());
    expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: { provider: "azure_foundry", endpoint_url: bases[0], models: [...saved.models, "deployment-b"], model_modes: { [saved.models[0]]: "chat", "deployment-b": "chat" }, expected_revision: 3, name: saved.name, enabled: true } })); expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: expect.objectContaining({ connection_id: expect.any(String) }) }));
  });
  it.each([
    { provider: "azure_foundry", name: "Azure AI Foundry", endpoint: "https://resource.services.ai.azure.com/anthropic", keyLabel: "Azure API key" },
    { provider: "custom", name: "Custom", endpoint: "http://inference.internal:8080", keyLabel: "API key" },
    { provider: "sagemaker", name: "AWS SageMaker", endpoint: "https://runtime.us-east-1.amazonaws.com", keyLabel: "Gateway API key" },
  ])("lets $provider report missing network setup through Test Connect", async ({ provider, name, endpoint, keyLabel }) => {
    const definition = { id: provider, name, credential_label: keyLabel, model_placeholder: "deployment" };
    api.GET.mockResolvedValue({ data: { ...inventory, definitions: [...definitions, definition], test_available: false, public_endpoints_available: false, foundry_available: false, custom_available: false, sagemaker_available: false, foundry_endpoints: [], custom_endpoints: [], sagemaker_endpoints: [] } });
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(name);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: endpoint } });
    fireEvent.change(screen.getByLabelText(keyLabel), { target: { value: "synthetic-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "deployment" } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
    advanceWizard(3);
    const test = screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement;
    expect(test.disabled).toBe(false); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    onNextTestConnection(async () => ({ error: { error: { code: "ai_provider_egress_unavailable", message: "RAW_PRIVATE_MARKER" } }, response: response(503) }));
    fireEvent.click(test);
    await screen.findByRole("alert");
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider, endpoint_url: endpoint, model: "deployment", mode: "chat", api_key: "synthetic-key" } }));
    expect(screen.getByRole("alert").textContent).toContain("Endpoint network setup required");
    expect(screen.getByRole("alert").textContent).toContain("No request was sent to the provider");
    expect(document.body.textContent).not.toContain("RAW_PRIVATE_MARKER");
    expect(test.disabled).toBe(false); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    expect(api.PUT).not.toHaveBeenCalled(); expect(testConnectionCalls()).toHaveLength(1);
  });
});

describe("self-service endpoints and draft model catalogs", () => {
  const customDef = { id: "custom", name: "Custom", credential_label: "API key", model_placeholder: "model" };
  const azureDef = { id: "azure_foundry", name: "Azure AI Foundry", credential_label: "Azure API key", model_placeholder: "deployment" };
  const sageDef = { id: "sagemaker", name: "AWS SageMaker", credential_label: "Gateway API key", model_placeholder: "alias" };
  const customBase = "https://inference.example.com";
  const azureBase = "https://resource.cognitiveservices.azure.com/openai";
  const sageBase = "http://aws-bridge.internal";
  const saved = { ...c, id: "12345678-1234-1234-1234-123456789abc", provider: "custom", endpoint_url: customBase, models: ["custom-12345678-1234-1234-1234-123456789abc/saved-model"], name: "Saved custom" };
  const publicInventory = { ...inventory, public_endpoints_available: true, custom_available: false, foundry_available: false, custom_endpoints: [], foundry_endpoints: [], sagemaker_available: true, sagemaker_endpoints: [{ name: "Private bridge", url: sageBase }], definitions: [...definitions, customDef, azureDef, sageDef], items: [c, saved] };
  const catalog = { items: [{ id: "deployment-first", name: "Deployment first" }], total: 1, limit: 50, offset: 0 };
  const openDraft = async (name = "Custom") => {
    api.GET.mockResolvedValue({ data: publicInventory }); render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(name);
  };
  it.each([
    ["custom", "Custom", customBase, "API key"],
    ["sagemaker", "AWS SageMaker", sageBase, "Gateway API key"],
  ])("searches a %s draft using endpoint/key without saving credentials or choosing a model", async (provider, name, base, keyLabel) => {
    await openDraft(name);
    expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: base + "/v1" } });
    expect(screen.getByText(/Enter the provider API key to search models/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(keyLabel), { target: { value: "draft-only-synthetic-key" } });
    expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
    expect(screen.getByText("Select models to preview their names.")).toBeTruthy();
    advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    api.POST.mockResolvedValueOnce({ data: catalog, response: response() }); fireEvent.change(screen.getByLabelText("Search model catalog"), { target: { value: "deploy" } });
    await screen.findByLabelText(/Deployment first/);
    expect(api.POST).toHaveBeenCalledTimes(1); expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers\/model-catalog$/), expect.objectContaining({ body: { provider, endpoint_url: base, api_key: "draft-only-synthetic-key", query: "deploy", mode: "chat", limit: 50, offset: 0 } }));
    expect(api.PUT).not.toHaveBeenCalled(); expect(document.body.textContent).not.toContain("draft-only-synthetic-key");
    fireEvent.click(screen.getByLabelText(/Deployment first/)); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    await passTest(); fireEvent.click(saveModel());
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ provider, endpoint_url: base, models: ["deployment-first"], api_key: "draft-only-synthetic-key" }) }));
  });
  it.each(["key", "endpoint", "provider", "credential"])("discards a late draft catalog after %s changes", async (field) => {
    await openDraft(); fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: customBase + "/v1" } }); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "old-key" } });
    let finish!: (v: unknown) => void; api.POST.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    await waitFor(() => expect(api.POST).toHaveBeenCalledTimes(1));
    if (field === "key") fireEvent.change(screen.getByLabelText("API key"), { target: { value: "new-key" } });
    if (field === "endpoint") fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://other.example.com/v1" } });
    if (field === "provider") selectProvider("OpenAI");
    if (field === "credential") fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: saved.id } });
    await act(async () => finish({ data: catalog, response: response() }));
    expect(screen.queryByRole("region", { name: "Model suggestions" })).toBeNull(); expect(screen.queryByLabelText(/Deployment first/)).toBeNull(); expect(api.POST).toHaveBeenCalledTimes(1);
  });
  it("keeps manual deployment entry after a sanitized failed draft catalog", async () => {
    await openDraft(); fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: customBase + "/v1" } }); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "private-key-fixture" } });
    api.POST.mockResolvedValueOnce({ error: { detail: "RAW_UPSTREAM_SECRET" }, response: response(502) });
    await screen.findByText(/Model suggestions are unavailable. Enter the exact model or Azure deployment name manually/);
    expect(manualModelInput()).toBeTruthy(); expect(document.body.textContent).not.toContain("RAW_UPSTREAM_SECRET"); expect(document.body.textContent).not.toContain("private-key-fixture"); expect(api.POST).toHaveBeenCalledTimes(1);
  });
  it("pages Azure reference suggestions without sending credentials", async () => {
    const suggestions = { items: [{ id: "gpt-4o-mini", name: "GPT-4o mini" }], total: 51, limit: 50, offset: 0 };
    api.GET.mockImplementation((path: string, options: { params?: { query?: { offset?: number } } }) => Promise.resolve({ data: path.endsWith("/models") ? { ...suggestions, offset: options.params?.query?.offset ?? 0 } : { ...publicInventory, public_endpoints_available: false, foundry_available: false } }));
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(azureDef.name);
    expect((screen.getByLabelText("Upstream API Base") as HTMLInputElement).value).toBe(""); expect((screen.getByLabelText("Azure API key") as HTMLInputElement).value).toBe("");
    expect(screen.getByText("Select models to preview their names.")).toBeTruthy(); expect(screen.getByRole("button", { name: "Azure setup help" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: azureBase + "/v1" } });
    fireEvent.change(screen.getByLabelText("Azure API key"), { target: { value: "reference-only-key" } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Search model catalog"), { target: { value: "gpt" } }); await screen.findByLabelText(/GPT-4o mini/);
    expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/ai-gateway\/models$/), { params: { path: { orgId: "org-a" }, query: { provider: "azure_foundry", query: "gpt", mode: "chat", limit: 50, offset: 0 } } });
    fireEvent.click(screen.getByRole("button", { name: "Next model suggestions" })); await waitFor(() => expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: { provider: "azure_foundry", query: "gpt", mode: "chat", limit: 50, offset: 50 } }) })));
    expect(api.POST).not.toHaveBeenCalled(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
  });
  it("does not bypass a registered provider kind or public HTTPS port restrictions", async () => {
    api.GET.mockResolvedValue({ data: { ...publicInventory, foundry_endpoints: [{ name: "Azure only", url: azureBase }] } }); render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider("Custom");
    for (const base of [azureBase, "http://inference.example.com", "https://inference.example.com:8443"]) {
      fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: base } }); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key" } });
      expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
    }
    expect(api.POST).not.toHaveBeenCalled();
  });
});

describe("automatic catalog search", () => {
  const advance = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };
  it("debounces rapid typing, ignores late old queries and replaces pending searches on provider switch", async () => {
    render(show()); await screen.findByText("Engineering"); vi.useFakeTimers(); openAddModel(); selectProvider();
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); advanceWizard(2);
    const input = screen.getByLabelText("Search model catalog");
    fireEvent.focus(input);
    const calls = () => api.GET.mock.calls.filter(([path]) => path.endsWith("/models"));
    fireEvent.change(input, { target: { value: "g" } }); await advance(200);
    fireEvent.change(input, { target: { value: "gp" } }); await advance(200);
    fireEvent.change(input, { target: { value: "gpt" } }); await advance(499); expect(calls()).toHaveLength(0);
    await advance(1); expect(calls()).toHaveLength(1); expect(calls()[0][1].params.query.query).toBe("gpt");
    let finish!: (value: unknown) => void;
    api.GET.mockImplementation((_path: string, options: { params: { query?: { query?: string } } }) => options.params.query?.query === "old" ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve({ data: { items: [{ id: "openrouter/latest", name: "Latest catalog" }], total: 1, offset: 0, limit: 50 } }));
    fireEvent.change(input, { target: { value: "old" } }); await advance(500); expect(screen.getByText("Searching models…")).toBeTruthy();
    fireEvent.change(input, { target: { value: "latest" } });
    await act(async () => finish({ data: { items: [{ id: "openrouter/old", name: "Outdated catalog" }], total: 1, offset: 0, limit: 50 } }));
    expect(screen.queryByText("Outdated catalog")).toBeNull(); await advance(500); expect(screen.getByText("Latest catalog")).toBeTruthy();
    const prior = calls().length; fireEvent.change(input, { target: { value: "discarded" } }); await advance(250); selectProvider("Anthropic"); await advance(499); expect(calls()).toHaveLength(prior);
    await advance(1); expect(calls()).toHaveLength(prior); expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
    expect(calls().some(([, opts]) => opts.params.query.query === "discarded")).toBe(false); expect(api.POST).not.toHaveBeenCalled();
  });
  it("waits for complete draft credentials and never automatically retries a rate-limited catalog", async () => {
    api.GET.mockResolvedValue({ data: { ...inventory, public_endpoints_available: true, definitions: [...definitions, { id: "custom", name: "Custom", credential_label: "API key", model_placeholder: "model" }] } });
    render(show()); await screen.findByText("Engineering"); vi.useFakeTimers(); openAddModel(); selectProvider("Custom");
    fireEvent.change(screen.getByLabelText("Search model catalog"), { target: { value: "deployment" } }); await advance(1000); expect(api.POST).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://inference.example.com/v1" } }); await advance(1000); expect(api.POST).not.toHaveBeenCalled();
    api.POST.mockResolvedValueOnce({ error: { code: "rate_limited" }, response: response(429) }); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-key" } }); await advance(499); expect(api.POST).not.toHaveBeenCalled();
    await advance(1); expect(api.POST).toHaveBeenCalledTimes(1); expect(screen.getByText(/Model suggestions are unavailable/)).toBeTruthy();
    await advance(60000); expect(api.POST).toHaveBeenCalledTimes(1); expect(api.POST.mock.calls[0][0]).toMatch(/\/model-catalog$/); expect(screen.queryByRole("button", { name: "Search models" })).toBeNull();
  });
});

describe("catalog dismissal", () => {
  it.each(["azure_foundry", "custom"])("keeps the %s catalog dismissed during endpoint/key edits until another search interaction", async (provider) => {
    const name = provider === "custom" ? "Custom" : "Azure AI Foundry";
    const keyLabel = provider === "custom" ? "API key" : "Azure API key";
    const firstBase = provider === "custom" ? "https://first.example.com/v1" : "https://first.openai.azure.com/openai/v1";
    const nextBase = provider === "custom" ? "https://next.example.com/v1" : "https://next.openai.azure.com/openai/v1";
    const catalog = { items: [{ id: "deployment", name: "Deployment" }], total: 1, limit: 50, offset: 0 };
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/models") ? catalog : { ...inventory, public_endpoints_available: true, definitions: [...definitions, { id: provider, name, credential_label: keyLabel, model_placeholder: "deployment" }] } }));
    api.POST.mockResolvedValue({ data: catalog, response: response() });
    render(show()); await screen.findByText("Engineering"); vi.useFakeTimers(); openAddModel(); selectProvider(name);
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: firstBase } }); fireEvent.change(screen.getByLabelText(keyLabel), { target: { value: "first-fixture-key" } });
    advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await act(async () => { await vi.advanceTimersByTimeAsync(500); }); expect(screen.getByRole("region", { name: "Model suggestions" })).toBeTruthy();
    const requests = () => api.POST.mock.calls.length + api.GET.mock.calls.filter(([path]) => path.endsWith("/models")).length;
    expect(requests()).toBe(1); fireEvent.click(screen.getByRole("button", { name: "Done selecting models" }));
    fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: nextBase } }); fireEvent.change(screen.getByLabelText(keyLabel), { target: { value: "next-fixture-key" } });
    fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Different display name" } });
    await act(async () => { await vi.advanceTimersByTimeAsync(1000); }); expect(screen.queryByRole("region", { name: "Model suggestions" })).toBeNull(); expect(requests()).toBe(1);
    fireEvent.change(screen.getByLabelText("Search model catalog"), { target: { value: "dep" } }); await act(async () => { await vi.advanceTimersByTimeAsync(500); });
    expect(screen.getByRole("region", { name: "Model suggestions" })).toBeTruthy(); expect(requests()).toBe(2);
    fireEvent.click(screen.getByRole("button", { name: "Done selecting models" })); fireEvent.focus(screen.getByLabelText("Search model catalog")); await act(async () => { await vi.advanceTimersByTimeAsync(500); });
    expect(screen.getByRole("region", { name: "Model suggestions" })).toBeTruthy(); expect(requests()).toBe(3);
  });
});

describe("model mode routing", () => {
  const modes = ["chat", "completion", "embedding", "audio_speech", "audio_transcription", "image_generation", "video_generation", "rerank"];
  const addExact = (model: string) => { fireEvent.change(manualModelInput(), { target: { value: model } }); fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); };
  beforeEach(() => {
    api.GET.mockImplementation((path: string) => Promise.resolve({ data: path.endsWith("/models") ? { items: [], total: 0, limit: 50, offset: 0 } : { ...inventory, supported_modes: modes } }));
  });
  it.each(modes)("probes and creates %s with an explicit per-model mode", async (mode) => {
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider("OpenAI");
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-mode-key" } });
    fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: mode } }); addExact("openai/mode-fixture");

    expect((saveModel() as HTMLButtonElement).disabled).toBe(true); await passTest();
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: { provider: "openai", model: "openai/mode-fixture", mode, api_key: "synthetic-mode-key" } }));
    if (mode === "video_generation") expect(screen.getByText(/Video job accepted; generation is not yet complete/)).toBeTruthy();
    fireEvent.click(saveModel());
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ models: ["openai/mode-fixture"], model_modes: { "openai/mode-fixture": mode } }) }));
  });
  it("leaves unqualified operation choices disabled on an older installation", async () => {
    api.GET.mockResolvedValue({ data: inventory }); render(show()); await screen.findByText("Engineering"); openAddModel();
    selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "fixture" } }); advanceWizard(2);
    const options = within(screen.getByLabelText("Catalog mode")).getAllByRole("option") as HTMLOptionElement[];
    expect(options.filter((o) => !o.disabled).map((o) => o.value)).toEqual(["chat"]);
  });
  it("preserves selected model modes and typed input while invalidating proof on catalog mode changes", async () => {
    render(show()); await screen.findByText("Engineering"); openAddModel(); selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "synthetic-mode-key" } });
    addExact(c.models[0]);

    let finish!: (v: unknown) => void; onNextTestConnection(() => new Promise((resolve) => { finish = resolve; })); advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    await act(async () => finish({ data: { status: "success" }, response: response() }));
    fireEvent.change(manualModelInput(), { target: { value: "openrouter/another-model" } });
    fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "embedding" } });
    expect(screen.getByRole("button", { name: `Remove model ${c.models[0]}` })).toBeTruthy();
    expect((manualModelInput() as HTMLInputElement).value).toBe("openrouter/another-model");
     expect(screen.queryByText(/Test succeeded/)).toBeNull(); expect((saveModel() as HTMLButtonElement).disabled).toBe(true);
    await passTest();
    expect(api.POST).toHaveBeenLastCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: expect.objectContaining({ model: c.models[0], mode: "chat" }) }));
    fireEvent.click(saveModel());
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/providers$/), expect.objectContaining({ body: expect.objectContaining({ models: c.models, model_modes: { [c.models[0]]: "chat" } }) }));
  });
  it("filters reference catalogs by mode and refuses late results from the old mode", async () => {
    let finish!: (v: unknown) => void;
    api.GET.mockImplementation((path: string, options: { params?: { query?: { mode?: string } } }) => path.endsWith("/models") && options.params?.query?.mode === "chat" ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve({ data: path.endsWith("/models") ? { items: [{ id: "openrouter/embed-fixture", name: "Embedding fixture", mode: "embedding" }], total: 1, limit: 50, offset: 0 } : { ...inventory, supported_modes: modes } }));
    render(show()); await screen.findByText("Engineering"); vi.useFakeTimers(); openAddModel(); selectProvider("OpenRouter"); fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    await act(async () => { await vi.advanceTimersByTimeAsync(500); }); fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "embedding" } });
    await act(async () => { finish({ data: { items: [{ id: "openrouter/old", name: "Old chat result" }], total: 1, offset: 0, limit: 50 } }); await vi.advanceTimersByTimeAsync(500); });
    expect(screen.queryByText("Old chat result")).toBeNull(); expect(screen.getByLabelText(/Embedding fixture/)).toBeTruthy();
    expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/models$/), expect.objectContaining({ params: expect.objectContaining({ query: expect.objectContaining({ mode: "embedding" }) }) }));
  });
  it("preserves retained modes when reusing credentials and changing the draft mode", async () => {
    const saved = { ...c, model_modes: { [c.models[0]]: "completion" } };
    api.GET.mockResolvedValue({ data: { ...inventory, items: [saved], supported_modes: modes } }); render(show()); await screen.findByText("Engineering");
    expect(screen.getByText("Completion")).toBeTruthy(); openAddModel(); selectProvider();
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); addExact(c.models[0]); addExact("openrouter/draft");
    fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "embedding" } }); addExact("openrouter/embed-fixture"); await passTest(); fireEvent.click(saveModel());
    expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: expect.objectContaining({ models: [c.models[0], "openrouter/draft", "openrouter/embed-fixture"], model_modes: { [c.models[0]]: "completion", "openrouter/draft": "chat", "openrouter/embed-fixture": "embedding" }, expected_revision: 3 }) }));
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/test-connection$/), expect.objectContaining({ body: expect.objectContaining({ connection_id: expect.any(String) }) }));
  });
  it("sends draft catalog mode and merges canonical Custom modes without duplicating retained names", async () => {
    const id = "12345678-1234-1234-1234-123456789abc", retained = `custom-${id}/embed`;
    const saved = { ...c, id, provider: "custom", endpoint_url: "https://public.example", models: [retained], model_modes: { [retained]: "embedding" } };
    api.GET.mockResolvedValue({ data: { ...inventory, public_endpoints_available: true, items: [saved], supported_modes: modes, definitions: [...definitions, { id: "custom", name: "Custom", credential_label: "API key", model_placeholder: "model" }] } });
    render(show()); await screen.findByText("Engineering"); vi.useFakeTimers(); openAddModel(); selectProvider("Custom");

    fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "embedding" } }); fireEvent.change(screen.getByLabelText("Upstream API Base"), { target: { value: "https://public.example/v1" } });
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "draft-fixture" } }); advanceWizard(2); fireEvent.focus(screen.getByLabelText("Search model catalog"));
    api.POST.mockResolvedValue({ data: { items: [], total: 0, limit: 50, offset: 0 } }); await act(async () => { await vi.advanceTimersByTimeAsync(500); });
    expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/\/model-catalog$/), expect.objectContaining({ body: expect.objectContaining({ mode: "embedding", endpoint_url: "https://public.example", api_key: "draft-fixture" }) }));
    fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: id } }); fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "rerank" } }); addExact("embed"); addExact("rank"); vi.useRealTimers(); api.POST.mockResolvedValue({ data: { status: "success", duration_ms: 20 }, response: response() }); await passTest(); fireEvent.click(saveModel());
    expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: expect.objectContaining({ models: [retained, "rank"], model_modes: { [retained]: "embedding", rank: "rerank" } }) }));
  });
  it("rotates credentials while preserving every existing model mode without inference", async () => {
    const second = "openrouter/embed-fixture";
    const saved = { ...c, models: [...c.models, second], model_modes: { [c.models[0]]: "completion", [second]: "embedding" } };
    api.GET.mockResolvedValue({ data: { ...inventory, items: [saved], supported_modes: modes } }); render(show()); await screen.findByText("Completion");
    fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ })); fireEvent.click(credentialAction("Edit"));
    fireEvent.change(screen.getByLabelText("Replacement API key (optional)"), { target: { value: "rotated-mode-key" } });
    expect(screen.queryByRole("button", { name: "Test Connect" })).toBeNull();
    fireEvent.click(wizardSave());
    expect(api.PUT).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: expect.objectContaining({ api_key: "rotated-mode-key", model_modes: saved.model_modes }) }));
    expect(api.POST).not.toHaveBeenCalled();
  });
});


describe("model selection toolbar", () => {
  it("checks the chosen model's credentials once with their current revision", async () => {
    api.GET.mockResolvedValue({ data: { ...inventory, items: [{ ...c, models: ["openai/first", "openai/second"] }] }, response: response() });
    api.POST.mockResolvedValue({ data: {}, response: response() });
    render(show());
    await screen.findByRole("table", { name: "Configured models" });
    fireEvent.click(modelAction("Check catalog", "openai/second"));
    await waitFor(() => expect(api.POST).toHaveBeenCalledTimes(1));
    expect(api.POST.mock.calls[0][1].params.path.connectionId).toBe(c.id);
    expect(api.POST.mock.calls[0][1].body).toEqual({ expected_revision: 3 });
  });
});

function modelAction(action: string, model = c.models[0], name = "Engineering") {
  const label = `Model actions for ${model} · ${name}`;
  if (!screen.queryByRole("menu", { name: label })) fireEvent.click(screen.getByRole("button", { name: label }));
  return within(screen.getByRole("menu", { name: label })).getByRole("menuitem", { name: action });
}

function credentialAction(action: string, name = "Engineering") {
  const label = `Credential actions for ${name}`;
  if (!screen.queryByRole("menu", { name: label })) fireEvent.click(screen.getByRole("button", { name: label }));
  return within(screen.getByRole("menu", { name: label })).getByRole("menuitem", { name: action === "Edit" ? "Edit credentials" : action === "Delete" ? "Delete credentials" : action });
}

it("keeps credential actions scoped to the selected row and opens its in-page detail", async () => {
  api.GET.mockResolvedValue({ data: { ...inventory, items: [c, { ...c, id: "other", name: "Other" }] }, response: response() });
  render(show()); await screen.findByText("Engineering");
  fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
  expect(screen.queryByRole("button", { name: "Edit credentials" })).toBeNull();
  expect(screen.getByRole("button", { name: "Credential actions for Engineering" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Credential actions for Other" })).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Search credentials"), { target: { value: "Engineering" } });
  expect(screen.queryByRole("button", { name: "Credential actions for Other" })).toBeNull();
  fireEvent.click(credentialAction("View credentials"));
  expect(screen.getByRole("region", { name: "Engineering credentials" })).toBeTruthy();
  expect(screen.queryByRole("dialog")).toBeNull();
  fireEvent.click(within(screen.getByRole("navigation", { name: "AI Gateway detail sections" })).getByRole("button", { name: "Models" }));
  expect(screen.getByRole("list", { name: "Credential models" })).toBeTruthy();
  expect(api.POST).not.toHaveBeenCalled();
  expect(api.PUT).not.toHaveBeenCalled();
});

function openDisclosure(label: string) {
  const summary = screen.getByText(label, { selector: "summary" });
  if (!(summary.parentElement as HTMLDetailsElement).open) fireEvent.click(summary);
}

function manualModelInput() {
  advanceWizard(2);
  const disclosure = screen.getByText("Model not listed? Add manually").closest("details")!;
  if (!disclosure.open) fireEvent.click(screen.getByText("Model not listed? Add manually"));
  return screen.getByLabelText("Exact model name");
}
it("keeps manual model entry optional", async () => {
  render(show()); await screen.findByText("Engineering");
  openAddModel();
  selectProvider(); fireEvent.change(screen.getByLabelText("API key"), { target: { value: "fixture" } }); advanceWizard(2);
  expect(screen.getByText("Model not listed? Add manually").closest("details")!.open).toBe(false);
  fireEvent.click(screen.getByText("Model not listed? Add manually"));
  expect(screen.getByRole("button", { name: "Add exact model" })).toBeTruthy();
});

function advanceWizard(target: number) {
  const progress = screen.queryByRole("list", { name: "Credential setup progress" });
  if (!progress) return;
  for (let i = 0; i < 4; i++) {
    const current = Array.from(progress.children).findIndex(item => item.querySelector("button")?.getAttribute("aria-current") === "step");
    if (current === target) break;
    if (current > target) { fireEvent.click(screen.getByRole("button", { name: "Back" })); continue; }
    const next = screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement;
    if (next.disabled) break;
    fireEvent.click(next);
  }
}
function wizardSave() { advanceWizard(3); return screen.getByRole("button", { name: "Save credentials" }); }

it("walks credential setup through gated steps and preserves input on Back", async () => {
  render(show()); await screen.findByText("Engineering");
  openAddModel();
  expect((screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.queryByRole("textbox", { name: "Credential name (optional)" })).toBeNull();
  selectProvider("OpenAI"); fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.change(screen.getByLabelText("Credential name (optional)"), { target: { value: "Production" } });
  expect((screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("API key"), { target: { value: "fixture-key" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(screen.getByRole("textbox", { name: "Search model catalog" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  expect((screen.getByLabelText("Credential name (optional)") as HTMLInputElement).value).toBe("Production");
  expect(api.POST).not.toHaveBeenCalled();
});
it("opens catalog on focus, retains selections across replacement pages and applies real page limits", async () => {
  api.GET.mockImplementation((path: string, options: { params: { query: { offset: number; limit: number } } }) => Promise.resolve({ data: path.endsWith("/models") ? { items: options.params.query.offset ? [{ id: "openrouter/second", name: "Second" }] : [{ id: "openrouter/first", name: "First" }], total: 51, limit: options.params.query.limit, offset: options.params.query.offset } : inventory, response: response() }));
  render(show()); await screen.findByText("Engineering");
  openAddModel(); selectProvider();
  fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } }); advanceWizard(2);
  await waitFor(() => expect(api.GET).toHaveBeenCalledWith(expect.stringMatching(/\/models$/), expect.anything()));
  expect(screen.queryByRole("region", { name: "Model suggestions" })).toBeNull();
  const search = screen.getByLabelText("Search model catalog");
  fireEvent.focus(search);
  const first = await screen.findByLabelText(/First/);
  fireEvent.click(first);
  fireEvent.click(screen.getByRole("button", { name: "Next model suggestions" }));
  await screen.findByLabelText(/Second/);
  expect(screen.queryByLabelText(/First/)).toBeNull();
  expect(screen.getByRole("button", { name: "Remove model openrouter/first" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Next model suggestions" })).toHaveProperty("disabled", true);
  fireEvent.click(screen.getByRole("button", { name: "Previous model suggestions" }));
  expect(await screen.findByLabelText(/First/)).toHaveProperty("checked", true);
  fireEvent.change(screen.getByRole("combobox", { name: "Rows per page" }), { target: { value: "10" } });
  await waitFor(() => expect(api.GET).toHaveBeenLastCalledWith(expect.stringMatching(/\/models$/), { params: { path: { orgId: "org-a" }, query: { provider: "openrouter", connection_id: c.id, query: "", mode: "chat", limit: 10, offset: 0 } } }));
  expect(screen.getByRole("button", { name: "Remove model openrouter/first" })).toBeTruthy();
  fireEvent.blur(search, { relatedTarget: screen.getByRole("button", { name: "Cancel" }) });
  expect(screen.queryByRole("region", { name: "Model suggestions" })).toBeNull();
});

it("saves one credential with independent model modes", async () => {
  api.GET.mockResolvedValue({ data: { ...inventory, supported_modes: ["chat", "image_generation", "embedding"] }, response: response() });
  render(show()); await screen.findByText("Engineering");
  openAddModel();
  selectProvider("OpenAI");
  fireEvent.change(screen.getByLabelText("API key"), { target: { value: "fixture-key" } });
  fireEvent.change(manualModelInput(), { target: { value: "openai/chat-model" } });
  fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
  fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "image_generation" } });
  fireEvent.change(manualModelInput(), { target: { value: "openai/image-model" } });
  fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
  fireEvent.change(screen.getByLabelText("Catalog mode"), { target: { value: "embedding" } });
  expect((screen.getByLabelText("Mode for openai/chat-model") as HTMLSelectElement).value).toBe("chat");
  expect((screen.getByLabelText("Mode for openai/image-model") as HTMLSelectElement).value).toBe("image_generation");
  await passTest();
  fireEvent.click(screen.getByRole("button", { name: "Add Model" }));
  await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({ body: expect.objectContaining({ model_modes: { "openai/chat-model": "chat", "openai/image-model": "image_generation" } }) })));
});

it("retains a model draft but clears its key when dismissed and reopened", async () => {
  render(show()); await screen.findByText("Engineering");
  openAddModel();
  selectProvider("OpenAI");
  fireEvent.change(screen.getByLabelText("API key"), { target: { value: "draft-fixture" } });
  fireEvent.change(manualModelInput(), { target: { value: "openai/chat-model" } });
  fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  openAddModel();
  expect((screen.getByLabelText("API key") as HTMLInputElement).value).toBe("");
  expect(screen.getByRole("button", { name: "Remove model openai/chat-model" })).toBeTruthy();
  expect(screen.getByRole("list", { name: "Credential setup progress" }).querySelector('[aria-current="step"]')?.textContent).toContain("Models");
});

it("requires every model to pass and retries only failed models", async () => {
  render(show()); await screen.findByText("Engineering");
  openAddModel();
  selectProvider("OpenAI");
  fireEvent.change(screen.getByLabelText("API key"), { target: { value: "test-fixture" } });
  for (const model of ["openai/one", "openai/two"]) {
    fireEvent.change(manualModelInput(), { target: { value: model } });
    fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
  }
  advanceWizard(3);
  // Answer by URL: the wizard also posts to /model-catalog in the background, and those calls must
  // not consume the test-connection answers or be counted as model tests.
  const fallback = api.POST.getMockImplementation();
  let results: Record<string, unknown> = {
    "openai/one": { status: "success" },
    "openai/two": { status: "error", failure: { kind: "http_error", source: "provider", http_status: 404 } },
  };
  api.POST.mockImplementation(async (url: string, init: { body?: { model?: string } }) => {
    if (String(url).endsWith("/test-connection")) return { data: results[init?.body?.model ?? ""], response: response() };
    return fallback ? fallback(url, init) : { data: undefined, response: response() };
  });
  const testedModels = () => api.POST.mock.calls.filter(call => String(call[0]).endsWith("/test-connection")).map(call => call[1].body.model);
  advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
  await waitFor(() => expect(within(screen.getByRole("list", { name: "Model test results" })).getByText(/Provider HTTP 404/)).toBeTruthy());
  expect((screen.getByRole("button", { name: "Add Model" }) as HTMLButtonElement).disabled).toBe(true);
  // Let the first run finish completely (button back to "Test Connect", enabled) before counting
  // the retry's requests. On slow CI runners the retry click could otherwise land on a render
  // that still had the first run's state, and the count picked up the wrong requests.
  await waitFor(() => expect((screen.getByRole("button", { name: "Test Connect" }) as HTMLButtonElement).disabled).toBe(false));
  await waitFor(() => expect(within(screen.getByRole("list", { name: "Model test results" })).getByText(/Passed/)).toBeTruthy());
  api.POST.mockClear();
  results = { "openai/one": { status: "success" }, "openai/two": { status: "success" } };
  advanceWizard(3); fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
  await screen.findByText(/Test succeeded for all 2/);
  // Only the failed model is tested again.
  expect(testedModels()).toEqual(["openai/two"]);
});

it("saves credentials without models or an inference test", async () => {
  render(show()); await screen.findByText("Engineering");
  fireEvent.click(screen.getByRole("tab", { name: /LLM Credentials/ }));
  fireEvent.click(screen.getByRole("button", { name: "Add Credentials" }));
  selectProvider("OpenAI");
  fireEvent.change(screen.getByLabelText("API key"), { target: { value: "credential-fixture" } });
  expect(screen.queryByRole("list", { name: "Credential setup progress" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Test Connect" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Create credentials" }));
  await waitFor(() => expect(api.POST).toHaveBeenCalledWith(expect.stringMatching(/providers$/), expect.objectContaining({body: expect.objectContaining({models: [], model_modes: {}, api_key: "credential-fixture"})})));
  expect(api.POST.mock.calls.some(([path]) => path.endsWith("/test-connection"))).toBe(false);
});

it("uses the wizard in Add Model and reuses a credential", async () => {
  render(show()); await screen.findByText("Engineering");
  openAddModel();
  selectProvider();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.change(screen.getByLabelText("Existing Credentials"), { target: { value: c.id } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.change(manualModelInput(), { target: { value: "openrouter/new" } });
  fireEvent.click(screen.getByRole("button", { name: "Add exact model" }));
  await passTest();
  fireEvent.click(saveModel());
  await waitFor(() => expect(api.PUT).toHaveBeenCalled());
  expect(api.PUT.mock.calls[0][1].body.api_key).toBeUndefined();
  expect(api.PUT.mock.calls[0][1].body.models).toEqual([...c.models, "openrouter/new"]);
});

describe("provider inventory navigation and authority", () => {
  it.each(["models", "connections"] as const)("slices %s and resets page after searching or changing page size", async (view) => {
    const items = Array.from({ length: 55 }, (_, index) => ({ ...c, id: `credential-${index + 1}`, name: `Credential ${String(index + 1).padStart(2, "0")}`, models: [`openrouter/model-${String(index + 1).padStart(2, "0")}`] }));
    api.GET.mockResolvedValue({ data: { ...inventory, items }, response: response() });
    render(createElement(AIProviderWorkspace, { orgId: "org-a", view }));
    const caption = view === "models" ? "Configured models" : "Saved LLM credentials";
    const search = view === "models" ? "Search configured models" : "Search credentials";
    const table = () => screen.getByRole("table", { name: caption });
    await screen.findByRole("table", { name: caption });
    expect(within(table()).getAllByRole("row")).toHaveLength(21);
    expect(screen.queryByRole("button", { name: "Credential 21" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByRole("button", { name: "Credential 21" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Credential 01" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(within(table()).getAllByRole("row")).toHaveLength(16);
    expect(screen.getByRole("button", { name: "Next page" })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: "Previous page" })).toHaveProperty("disabled", false);
    fireEvent.change(screen.getByRole("textbox", { name: search }), { target: { value: "Credential 01" } });
    expect(within(table()).getAllByRole("row")).toHaveLength(2);
    expect(screen.getByRole("button", { name: "Credential 01" })).toBeTruthy();
    expect(screen.queryByRole("navigation", { name: "Table pagination" })).toBeNull();
    fireEvent.change(screen.getByRole("textbox", { name: search }), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    fireEvent.change(screen.getByRole("combobox", { name: "Rows per page" }), { target: { value: "50" } });
    expect(within(table()).getAllByRole("row")).toHaveLength(51);
    expect(screen.getByRole("button", { name: "Credential 01" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Previous page" })).toHaveProperty("disabled", true);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(within(table()).getAllByRole("row")).toHaveLength(6);
    expect(screen.getByRole("button", { name: "Credential 55" })).toBeTruthy();
    expect(api.POST).not.toHaveBeenCalled(); expect(api.PUT).not.toHaveBeenCalled();
  });

  it("opens a model's exact identity and connection stage without mutating its credential", async () => {
    render(show());
    fireEvent.click(await screen.findByRole("button", { name: `View model ${c.models[0]}` }));
    const detail = screen.getByRole("region", { name: `${c.models[0]} model` });
    expect(within(detail).getByText(c.models[0])).toBeTruthy();
    const rail = within(screen.getByRole("navigation", { name: "AI Gateway detail sections" }));
    expect(rail.getByRole("button", { name: "Overview" }).getAttribute("aria-current")).toBe("step");
    fireEvent.click(rail.getByRole("button", { name: "Connection" }));
    expect(rail.getByRole("button", { name: "Connection" }).getAttribute("aria-current")).toBe("step");
    await screen.findByText(/needs a model access grant/);
    expect(screen.queryByLabelText(/API key/)).toBeNull();
    fireEvent.click(within(screen.getByRole("navigation", { name: "AI Gateway breadcrumb" })).getByRole("button", { name: "Models" }));
    expect(screen.getByRole("table", { name: "Configured models" })).toBeTruthy();
    expect(screen.queryByRole("navigation", { name: "AI Gateway detail sections" })).toBeNull();
    expect(api.POST).not.toHaveBeenCalled(); expect(api.PUT).not.toHaveBeenCalled(); expect(api.DELETE).not.toHaveBeenCalled();
  });

  it.each([
    { status: "applied", enabled: true, applied_revision: 3, allowed: true },
    { status: "pending", enabled: true, applied_revision: 3, allowed: false },
    { status: "applied", enabled: true, applied_revision: 2, allowed: false },
    { status: "applied", enabled: false, applied_revision: 3, allowed: false },
  ])("gates a grant using saved status=$status enabled=$enabled applied_revision=$applied_revision", async ({ allowed, ...state }) => {
    const grant = vi.fn();
    api.GET.mockResolvedValue({ data: { ...inventory, items: [{ ...c, ...state }] }, response: response() });
    render(createElement(AIProviderWorkspace, { orgId: "org-a", onGrantAccess: grant }));
    await screen.findByRole("table", { name: "Configured models" });
    const action = modelAction("Grant access");
    expect(action).toHaveProperty("disabled", !allowed); fireEvent.click(action);
    if (allowed) expect(grant).toHaveBeenCalledExactlyOnceWith(c.id, c.models[0]);
    else expect(grant).not.toHaveBeenCalled();
    expect(api.POST).not.toHaveBeenCalled();
  });

  it("withdraws an editor's secret and ignores a late test after management authority is removed", async () => {
    const page = render(show());
    await screen.findByText("Engineering"); openAddModel(); selectProvider("OpenAI");
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: "private-unsent-key" } });
    fireEvent.change(manualModelInput(), { target: { value: "openai/example" } });
    fireEvent.click(screen.getByRole("button", { name: "Add exact model" })); advanceWizard(3);
    let complete!: (value: unknown) => void;
    onNextTestConnection(() => new Promise((resolve) => { complete = resolve; }));
    fireEvent.click(screen.getByRole("button", { name: "Test Connect" }));
    expect(testConnectionCalls()).toHaveLength(1);
    page.rerender(createElement(AIProviderWorkspace, { orgId: "org-a", canManage: false }));
    expect(screen.queryByRole("dialog")).toBeNull(); expect(screen.queryByLabelText("API key")).toBeNull();
    await act(async () => complete({ data: { status: "success", duration_ms: 20 }, response: response() }));
    expect(toast.success).not.toHaveBeenCalled(); expect(screen.queryByText(/Test succeeded/)).toBeNull();
    expect(document.body.textContent).not.toContain("private-unsent-key");
    expect(api.POST.mock.calls.some(([path]) => path.endsWith("/providers"))).toBe(false);
  });

  it("ignores a late provider inventory from a previous organization", async () => {
    let complete!: (value: unknown) => void;
    api.GET.mockImplementationOnce(() => new Promise((resolve) => { complete = resolve; })).mockResolvedValue({ data: { ...inventory, items: [] }, response: response() });
    const page = render(show()); page.rerender(show("org-b"));
    await screen.findByRole("heading", { name: "Add your first model" });
    await act(async () => complete({ data: { ...inventory, items: [{ ...c, name: "Private old credential" }] }, response: response() }));
    expect(screen.queryByText("Private old credential")).toBeNull();
    expect(screen.queryByRole("table", { name: "Configured models" })).toBeNull(); expect(api.POST).not.toHaveBeenCalled();
  });
});
