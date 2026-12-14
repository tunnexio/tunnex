import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import {
  render,
  screen,
  waitFor,
  cleanup,
  fireEvent,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// SLICE 4 — Access. Last of the four ranked screens, and the only one whose case is CONSEQUENCE-based rather
// than finding-based. So the consequence is stated here, because it is the decision under test:
//
//   A RULE SHOWN AS ACTIVE BUT NOT COMPILED IS A SILENT AUTHORIZATION GAP —
//   the UI asserting access the gateway does not enforce.
//
// That is not the rule list's RENDERING. It is the relationship between what this screen claims about
// enforcement and what is actually being enforced, and it fails in two directions:
//
//   (a) rules listed while the org's mode is OFF        -> the UI implies enforcement that does not exist
//   (b) a FAILED load rendered as a count or an empty    -> the UI asserts a posture it never read
//
// Both are encoded in `rulesSummary`, which is why the assertions below drive it through the real page rather
// than restating its branches.
//
// QUERY RULES 1-4 BIND (docs/UI-REDESIGN-registration.md consequence 2): role + accessible name; mocked at the
// NETWORK boundary; decisions not rendering; and NO ASSERTION MAY ASSUME A VIEWPORT — nothing below depends on
// layout, column order, or an element visible only at one width.

afterEach(cleanup); // docs/laws.md — no globals/setup file, so auto-cleanup never registers

let mode: "off" | "enforcing" = "enforcing";
let rulesFail = false;
let memberRole = "admin";
let modeFail = false;
let deferRulesAndMode = false;
let resolveDeferredRules: (() => void) | null = null;
let resolveDeferredMode: (() => void) | null = null;

const RULES = [
  {
    id: "r-enabled",
    enabled: true,
    src_kind: "group",
    dst_kind: "resource",
    src_group_id: "g1",
    dst_resource_id: "res1",
  },
  {
    id: "r-disabled",
    enabled: false,
    src_kind: "group",
    dst_kind: "resource",
    src_group_id: "g1",
    dst_resource_id: "res1",
  },
  // ⛔ A TEMPORARY GRANT, so the dashed encoding has a subject. Without one the dash assertion passes
  // vacuously against a panel that draws no dashes at all — which is exactly how the defect survived.
  {
    id: "r-temp",
    enabled: true,
    src_kind: "group",
    dst_kind: "site",
    src_group_id: "g2",
    dst_site_id: "site1",
    expires_at: "2099-01-01T00:00:00Z",
  },
];
let rulesForTest: Array<Record<string, unknown>> = RULES;
let groupsForTest = [
  { id: "g1", name: "Engineering" },
  { id: "g2", name: "Operations" },
];
let resourcesForTest: Array<{ id: string; name: string; cidr?: string; protocol?: string; port_low?: number | null; port_high?: number | null }> = [{ id: "res1", name: "10.0.0.0/24" }];
let fqdnResourcesForTest: Array<Record<string, unknown>> = [];
let fqdnSettingEnabled = true;
let servicesForTest: Array<Record<string, unknown>> = [];
let resourceReadsFail = false;
let sitesForTest: Array<{ id: string; name: string }> = [];
let agentsForTest: Array<{
  device_id: string;
  name: string;
  gateway_name: string;
}> = [];
let postedBodies: unknown[] = [];
let agentReads = 0;
let agentTemplatesEnabled = false;
let agentGroupReads = 0;
let agentGroupReadsFail = false;

vi.mock("../src/lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    api: {
      GET: vi.fn(async (path: string) => {
        if (path === "/api/v1/auth/me")
          return { data: { id: "u1", email: "a@b.c", email_verified: true } };
        if (path === "/api/v1/meta") return { data: { edition: "enterprise" } };
        if (path === "/api/v1/organizations")
          return {
            data: [
              {
                id: "org-1",
                name: "Acme",
                agent_policy_templates_enabled: agentTemplatesEnabled,
              },
            ],
          };
        if (path.endsWith("/members"))
          return {
            data: [{ user_id: "u1", role: memberRole, roles: [memberRole], email_verified: true }],
          };
        if (path.endsWith("/zero-trust-mode")) {
          if (deferRulesAndMode) return new Promise((resolve) => { resolveDeferredMode = () => resolve({ data: { mode } }); });
          if (modeFail)
            return {
              data: undefined,
              error: { error: { code: "mode_unavailable", message: "mode unavailable" } },
            };
          return { data: { mode } };
        }
        if (path.endsWith("/policies")) {
          if (deferRulesAndMode) return new Promise((resolve) => { resolveDeferredRules = () => resolve({ data: rulesForTest }); });
          if (rulesFail)
            return {
              data: undefined,
              error: { error: { code: "boom", message: "nope" } },
            };
          return { data: rulesForTest };
        }
        if (path.endsWith("/agent-groups")) {
          agentGroupReads += 1;
          if (agentGroupReadsFail)
            return {
              error: {
                error: {
                  code: "agent_templates_unavailable",
                  message: "agent groups unavailable",
                },
              },
            };
          return { data: [] };
        }
        if (path.endsWith("/groups")) return { data: groupsForTest };
        if (path.endsWith("/resources")) return resourceReadsFail ? { error: { error: { message: "resource inventory unavailable" } } } : { data: resourcesForTest };
        if (path.endsWith("/k8s/services")) return { data: servicesForTest };
        if (path.endsWith("/fqdn-resources/setting")) return { data: { enabled: fqdnSettingEnabled } };
        if (path.endsWith("/fqdn-resources")) return { data: fqdnResourcesForTest };
        if (path.endsWith("/sites")) return { data: sitesForTest };
        if (path.endsWith("/agents")) {
          agentReads += 1;
          return { data: agentsForTest };
        }
        return { data: [] };
      }),
      POST: vi.fn(async (_path: string, request?: { body?: unknown }) => {
        postedBodies.push(request?.body);
        return { data: { id: `created-${postedBodies.length}` } };
      }),
      PATCH: vi.fn(async () => ({ data: {} })),
      PUT: vi.fn(async (_path: string, request?: { body?: { mode?: "off" | "enforcing" } }) => {
        if (request?.body?.mode) mode = request.body.mode;
        return { data: { mode } };
      }),
      DELETE: vi.fn(async () => ({ data: {} })),
    },
  };
});

import { OrgProvider } from "../src/lib/useOrg";
import Access, { ModeSection } from "../src/pages/Access";
import { AuthProvider } from "../src/lib/auth";
import { api } from "../src/lib/api";

// Find and click "Add rule" in the same tick, and click again until the builder is open: the page
// re-renders the button while its data loads, so a button found in one tick can be detached by the
// next, and a click on it opens nothing.
async function openAddRule() {
  await waitFor(() => {
    if (screen.queryByRole("dialog", { name: "Add rule" })) return;
    const button = screen.getByRole("button", { name: "Add rule" }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    expect(screen.queryByRole("dialog", { name: "Add rule" })).not.toBeNull();
  }, { timeout: 5000 });
  return screen.getByRole("dialog", { name: "Add rule" });
}


// The REAL AuthProvider. Stubbing the context would put the TEST's copy of the role gate under assertion
// instead of the PRODUCT's — fixture-restates-production at the seam that most invites it (docs/laws.md).
const withAuth = (ui: React.ReactElement) =>
  // ⛔ THE ORG PROVIDER IS PART OF THE AUTHENTICATED SHELL (S12.5), so it is part of the harness that
  // stands in for it. A page rendered without it throws — deliberately: `useOrg()` refuses to guess, and a
  // test that quietly rendered without an org would be exercising a state production never reaches.
  render(
    <AuthProvider>
      <OrgProvider><MemoryRouter>{ui}</MemoryRouter></OrgProvider>
    </AuthProvider>,
  );

beforeEach(() => {
  memberRole = "admin";
  mode = "enforcing";
  rulesFail = false;
  modeFail = false;
  deferRulesAndMode = false;
  resolveDeferredRules = null;
  resolveDeferredMode = null;
  rulesForTest = RULES;
  groupsForTest = [
    { id: "g1", name: "Engineering" },
    { id: "g2", name: "Operations" },
  ];
  resourcesForTest = [{ id: "res1", name: "10.0.0.0/24" }];
  fqdnResourcesForTest = [];
  fqdnSettingEnabled = true;
  servicesForTest = [];
  resourceReadsFail = false;
  sitesForTest = [];
  agentsForTest = [];
  postedBodies = [];
  agentReads = 0;
  agentTemplatesEnabled = false;
  agentGroupReads = 0;
  agentGroupReadsFail = false;
  vi.mocked(api.PUT).mockClear();
  vi.mocked(api.POST).mockClear();
  vi.mocked(api.DELETE).mockClear();
  vi.mocked(api.PATCH).mockClear();
});

function setDistinctFlowRules() {
  groupsForTest = Array.from({ length: 6 }, (_, index) => ({ id: `g${index + 1}`, name: `Source ${index + 1}` }));
  resourcesForTest = [{ id: "res1", name: "10.0.0.0/24" }];
  const sourceIndexes = [0, 0, 1, 1, 2, 2, 3, 3, 4, 5];
  rulesForTest = sourceIndexes.map((sourceIndex, index) => ({
    id: `r-distinct-${index}`,
    enabled: true,
    src_kind: "group",
    src_group_id: `g${sourceIndex + 1}`,
    dst_kind: "resource",
    dst_resource_id: "res1",
  }));
}

describe("Access enforcement changes require current evidence and confirmation", () => {
  const changed = vi.fn();
  const centralEnforcement = () => withAuth(<ModeSection orgId="org-1" central canManage onPolicyChange={changed} />).container;

  it("keeps enforcement readable in Access Policies and sends activation to its central feature", async () => {
    withAuth(<Access />);
    const enforcement = await screen.findByRole("region", { name: "Policy enforcement" });
    await within(enforcement).findByText("On · Default-deny");
    expect(within(enforcement).getByRole("link", { name: "Manage in Features" }).getAttribute("href")).toBe("/settings?section=features&feature=zero-trust");
    expect(within(enforcement).queryByRole("button", { name: /Disable|Enable enforcing/ })).toBeNull();
    expect(api.PUT).not.toHaveBeenCalled();
  });

  it("does not disable enforcement until the explicit security-impact confirmation", async () => {
    changed.mockClear();
    const enforcement = centralEnforcement();
    fireEvent.click(await within(enforcement).findByRole("button", { name: "Disable" }));
    const dialog = screen.getByRole("dialog", { name: "Disable enforcement?" });
    expect(within(dialog).getByText(/every other device without an allow rule/)).toBeTruthy();
    expect(api.PUT).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(api.PUT).not.toHaveBeenCalled();
    fireEvent.click(within(enforcement).getByRole("button", { name: "Disable" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: "Disable enforcement?" })).getByRole("button", { name: "Disable enforcement" }));
    await waitFor(() => expect(api.PUT).toHaveBeenCalledTimes(1));
    expect(api.PUT).toHaveBeenCalledWith("/api/v1/organizations/{orgId}/zero-trust-mode", {
      params: { path: { orgId: "org-1" } }, body: { mode: "off" },
    });
    await within(enforcement).findByText("Off · Open mesh");
    expect(changed).toHaveBeenCalledTimes(1);
  });

  it("refuses to confirm enabling when a fresh rule count fails", async () => {
    mode = "off";
    const enforcement = centralEnforcement();
    const enable = await within(enforcement).findByRole("button", { name: "Enable enforcing" });
    rulesFail = true;
    fireEvent.click(enable);
    await within(enforcement).findByText("Couldn't verify the current rule count. retry.");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.PUT).not.toHaveBeenCalled();
    expect(within(enforcement).getByText("Off · Open mesh")).toBeTruthy();
  });

  it("requires an explicit zero-rule warning and does not treat a missing response as enforcement", async () => {
    mode = "off";
    rulesForTest = [];
    const enforcement = centralEnforcement();
    fireEvent.click(await within(enforcement).findByRole("button", { name: "Enable enforcing" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/denies ALL traffic\. including your own access/)).toBeTruthy();
    vi.mocked(api.PUT).mockResolvedValueOnce({ data: undefined } as never);
    fireEvent.click(within(dialog).getByRole("button", { name: "Enable anyway" }));
    await screen.findAllByText("The server did not confirm enforcement. Refresh its state before trying again.");
    expect(within(enforcement).getByText("Off · Open mesh")).toBeTruthy();
    expect(within(enforcement).queryByText("On · Default-deny")).toBeNull();
    expect(api.PUT).toHaveBeenCalledTimes(1);
  });

  it("keeps transport uncertainty visible and never changes the known enforcement state", async () => {
    const enforcement = centralEnforcement();
    fireEvent.click(await within(enforcement).findByRole("button", { name: "Disable" }));
    vi.mocked(api.PUT).mockRejectedValueOnce(new Error("connection lost"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Disable enforcement" }));
    await screen.findAllByText("Could not confirm enforcement. Refresh its state before trying again.");
    expect(within(enforcement).getByText("On · Default-deny")).toBeTruthy();
    expect(within(enforcement).queryByText("Off · Open mesh")).toBeNull();
  });
});

describe("Access replacement edits preserve active-rule warnings", () => {
  it.each([
    { field: "src_group_id", label: "Source", current: /Engineering/, unavailable: "Source unavailable" },
    { field: "dst_resource_id", label: "Destination", current: /10\.0\.0\.0\/24/, unavailable: "Destination unavailable" },
  ])("requires a readable current identity before reviewing a saved $label", async ({ field, label, current, unavailable }) => {
    rulesForTest = [{ ...RULES[0], [field]: "missing-identity" }];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit rule" });
    expect(within(dialog).getByText(unavailable)).toBeTruthy();
    expect(within(dialog).getByText("Scope not reported. Choose a current source and destination before reviewing this rule.")).toBeTruthy();
    const review = within(dialog).getByRole("button", { name: "Review rule" }) as HTMLButtonElement;
    expect(review.disabled).toBe(true);
    fireEvent.click(review);
    expect(api.POST).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
    fireEvent.focus(within(dialog).getByRole("combobox", { name: label }));
    fireEvent.click(await within(dialog).findByRole("button", { name: current }));
    expect(review.disabled).toBe(false);
    fireEvent.click(review);
    expect((within(dialog).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(false);
    expect(api.POST).not.toHaveBeenCalled();
  });

  it("continues to review a valid literal source CIDR without needing a saved identity", async () => {
    rulesForTest = [{ ...RULES[0], src_kind: "cidr", src_group_id: undefined, src_cidr: "10.99.0.0/24" }];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit rule" });
    fireEvent.keyDown(within(dialog).getByRole("combobox", { name: "Source" }), { key: "Escape" });
    expect((within(dialog).getByRole("combobox", { name: "Source" }) as HTMLInputElement).value).toBe("10.99.0.0/24");
    const review = within(dialog).getByRole("button", { name: "Review rule" }) as HTMLButtonElement;
    expect(review.disabled).toBe(false);
    fireEvent.click(review);
    expect(within(dialog).getByText("10.99.0.0/24")).toBeTruthy();
    expect((within(dialog).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(false);
    expect(api.POST).not.toHaveBeenCalled();
  });

  it.each(["missing id", "transport rejection"])("does not remove the original after an unconfirmed replacement: %s", async outcome => {
    rulesForTest = [RULES[0]];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select Engineering" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit rule" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Review rule" }));
    if (outcome === "missing id") vi.mocked(api.POST).mockResolvedValueOnce({ data: {} } as never);
    else vi.mocked(api.POST).mockRejectedValueOnce(new Error("connection lost"));
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await within(dialog).findByText("Could not confirm rule creation. The original rule was not removed. Refresh the rule list before trying again.");
    expect(api.POST).toHaveBeenCalledTimes(1);
    expect(api.DELETE).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog", { name: "Edit rule" })).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "Back to builder" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("checkbox", { name: "Select Engineering" })).toBeTruthy();
  });

  it.each([
    { low: 443, high: null, expected: "TCP · port 443" },
    { low: 443, high: 445, expected: "TCP · ports 443–445" },
    { low: null, high: null, expected: "TCP · all ports" },
  ])("reviews the actual saved destination scope: $expected", async ({ low, high, expected }) => {
    resourcesForTest = [{ id: "res1", name: "Production TLS", cidr: "10.90.0.0/24", protocol: "tcp", port_low: low, port_high: high }];
    withAuth(<Access />);
    const dialog = await openAddRule();
    fireEvent.focus(within(dialog).getByRole("combobox", { name: "Destination" }));
    fireEvent.click(await within(dialog).findByRole("button", { name: /Production TLS/ }));
    expect(within(dialog).queryByRole("button", { name: "Create" })).toBeNull();
    fireEvent.click(within(dialog).getByRole("button", { name: "Review rule" }));
    expect(within(dialog).getByText("10.90.0.0/24")).toBeTruthy();
    expect(within(dialog).getByText(expected)).toBeTruthy();
    expect(api.POST).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    await waitFor(() => expect(postedBodies).toHaveLength(1));
    expect(postedBodies[0]).toMatchObject({ src_kind: "group", src_group_id: "g1", dst_kind: "resource", dst_resource_id: "res1" });
  });

  it("keeps the original active rule and a durable partial-swap warning when removal fails", async () => {
    rulesForTest = [RULES[0]];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select Engineering" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit rule" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Review rule" }));
    expect(api.POST).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
    vi.mocked(api.DELETE).mockResolvedValueOnce({ error: { error: { message: "remove refused" } } } as never);
    rulesFail = true;
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await screen.findByText(/New rule created, but the old rule \(r-enable\) could not be removed\. it is still active/);
    expect(api.POST).toHaveBeenCalledTimes(1);
    expect(api.DELETE).toHaveBeenCalledWith("/api/v1/organizations/{orgId}/policies/{ruleId}", { params: { path: { orgId: "org-1", ruleId: "r-enabled" } } });
    expect(screen.queryByRole("dialog")).toBeNull();
    await screen.findByRole("button", { name: "Retry" });
    expect(screen.queryByText(/No rules yet/)).toBeNull();
    expect(screen.getByText(/old rule \(r-enable\) could not be removed/)).toBeTruthy();
    rulesFail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByRole("checkbox", { name: "Select Engineering" });
    expect(screen.getByText(/old rule \(r-enable\) could not be removed/)).toBeTruthy();
  });
});

describe("Access rule paging preserves authoritative inventory and selection", () => {
  it("inspects the saved Kubernetes service address and exact port without a navigation request", async () => {
    rulesForTest = [{ ...RULES[0], dst_kind: "k8s_service", dst_resource_id: undefined, dst_k8s_service_id: "svc-1" }];
    servicesForTest = [{ id: "svc-1", name: "dns", namespace: "platform", fqdn: "dns.platform.svc.example.test", vip: "100.64.0.8", protocol: "udp", port_low: 53, port_high: 53 }];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "View details" }));
    const reads = vi.mocked(api.GET).mock.calls.length;
    fireEvent.click(within(screen.getByRole("navigation", { name: "Rule sections" })).getByRole("button", { name: "Impact" }));
    const impact = screen.getByRole("region", { name: "Impact" });
    expect(within(impact).getByText("Service endpoint").nextElementSibling?.textContent).toBe("dns.platform.svc.example.test");
    expect(within(impact).getByText("Service VIP").nextElementSibling?.textContent).toBe("100.64.0.8");
    expect(within(impact).getByText("UDP · port 53")).toBeTruthy();
    expect(vi.mocked(api.GET).mock.calls).toHaveLength(reads);
    expect(api.POST).not.toHaveBeenCalled();
    expect(api.PATCH).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it("does not infer all-port authority when the destination inventory failed", async () => {
    rulesForTest = [RULES[0]];
    resourceReadsFail = true;
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "View details" }));
    fireEvent.click(within(screen.getByRole("navigation", { name: "Rule sections" })).getByRole("button", { name: "Impact" }));
    const impact = screen.getByRole("region", { name: "Impact" });
    expect(within(impact).getByText("Destination CIDR").nextElementSibling?.textContent).toMatch(/^Not reported/);
    expect(within(impact).getByText("Protocol & ports").nextElementSibling?.textContent).toMatch(/^Not reported/);
    expect(within(impact).getByText("Resource inventory unavailable.")).toBeTruthy();
    expect(within(impact).queryByText(/all ports/)).toBeNull();
    expect(api.POST).not.toHaveBeenCalled();
  });

  it.each(["managed_by_operator", "managed_by_agent_template", "managed_by_agent_access"])("withholds ordinary row mutations for %s rules", async managedField => {
    rulesForTest = [{ ...RULES[0], [managedField]: true }];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    const menu = screen.getByRole("menu", { name: "Rule actions for r-enabled" });
    for (const name of ["Edit", "Extend", "Disable", "Delete"]) {
      const action = within(menu).getByRole("menuitem", { name }) as HTMLButtonElement;
      expect(action.disabled).toBe(true);
      fireEvent.click(action);
    }
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.POST).not.toHaveBeenCalled();
    expect(api.PATCH).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it("slices real 20/10/50 pages, preserves off-page selections, and resets a filter to its first page", async () => {
    groupsForTest = Array.from({ length: 55 }, (_, i) => ({ id: `source-${i + 1}`, name: `Source ${String(i + 1).padStart(2, "0")}` }));
    rulesForTest = groupsForTest.map((group, i) => ({ ...RULES[0], id: `rule-${i + 1}`, src_group_id: group.id }));
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select Source 01" }));
    expect(screen.getByRole("checkbox", { name: "Select Source 20" })).toBeTruthy();
    expect(screen.queryByRole("checkbox", { name: "Select Source 21" })).toBeNull();
    const reads = vi.mocked(api.GET).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Next rules page" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select Source 21" }));
    expect(screen.getByText("2 selected")).toBeTruthy();
    expect(screen.getByText("1 outside this page")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Next rules page" }));
    expect(screen.getByRole("checkbox", { name: "Select Source 55" })).toBeTruthy();
    expect(screen.getByRole("checkbox", { name: "Select all 15 on this page" })).toBeTruthy();
    expect((screen.getByRole("button", { name: "Next rules page" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Previous rules page" }) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.change(screen.getByRole("combobox", { name: "Rows per page" }), { target: { value: "10" } });
    expect((screen.getByRole("checkbox", { name: "Select Source 01" }) as HTMLInputElement).checked).toBe(true);
    expect(screen.getByRole("checkbox", { name: "Select Source 10" })).toBeTruthy();
    expect(screen.queryByRole("checkbox", { name: "Select Source 11" })).toBeNull();
    fireEvent.change(screen.getByRole("combobox", { name: "Rows per page" }), { target: { value: "50" } });
    expect((screen.getByRole("checkbox", { name: "Select Source 21" }) as HTMLInputElement).checked).toBe(true);
    expect(screen.getByRole("checkbox", { name: "Select Source 50" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Next rules page" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Search rules" }), { target: { value: "Source 55" } });
    expect(screen.getByRole("checkbox", { name: "Select Source 55" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Previous rules page" })).toBeNull();
    expect(screen.getByText("2 outside this page")).toBeTruthy();
    expect(vi.mocked(api.GET).mock.calls).toHaveLength(reads);
    expect(api.POST).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it("keeps map eligibility based on all matching rules when the table displays only ten", async () => {
    rulesForTest = Array.from({ length: 21 }, (_, i) => ({ ...RULES[0], id: `rule-${i + 1}` }));
    withAuth(<Access />);
    await screen.findByRole("button", { name: "Rule actions for rule-1" });
    fireEvent.change(screen.getByRole("combobox", { name: "Rows per page" }), { target: { value: "10" } });
    expect(screen.getByTestId("visualization-count").textContent).toContain("21 matching rules");
    expect((screen.getByRole("button", { name: "View access map" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "Rule actions for rule-11" })).toBeNull();
    expect(screen.queryByTestId("access-flow-panel")).toBeNull();
  });

  it("opens a disabled rule's impact without implying access or performing a write", async () => {
    rulesForTest = [RULES[1]];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-disabled" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "View details" }));
    fireEvent.click(within(screen.getByRole("navigation", { name: "Rule sections" })).getByRole("button", { name: "Impact" }));
    expect(screen.getByText("This rule is disabled and does not grant access.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back to overview" }));
    fireEvent.click(screen.getByRole("button", { name: "Back to rules" }));
    expect(screen.getByRole("button", { name: "Rule actions for r-disabled" })).toBeTruthy();
    expect(api.POST).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
    expect(api.PUT).not.toHaveBeenCalled();
  });
});

describe("Access — F06 agent sources are first-class", () => {
  const agentRule = {
    id: "r-agent",
    enabled: true,
    src_kind: "agent",
    src_device_id: "agent-1",
    dst_kind: "resource",
    dst_resource_id: "res1",
  };

  function arrangeAgentOnlyOrg() {
    rulesForTest = [agentRule];
    groupsForTest = [];
    sitesForTest = [];
    agentsForTest = [
      { device_id: "agent-1", name: "build-bot", gateway_name: "aws-gw" },
    ];
  }

  it("creates and refetches an agent grant in an org with no group or site", async () => {
    arrangeAgentOnlyOrg();
    withAuth(<Access />);
    await waitFor(() =>
      expect(screen.getAllByText("build-bot").length).toBeGreaterThan(0),
    );
    const createDialog = await openAddRule();
    // SSI-3: a new rule opens with NO destination, so there is nothing to review until the operator
    // chooses one. It used to open on the first resource and reach Create in two clicks.
    const review = within(createDialog).getByRole("button", { name: "Review rule" });
    expect((review as HTMLButtonElement).disabled).toBe(true);
    expect((within(createDialog).getByRole("combobox", { name: "Destination" }) as HTMLInputElement).value).toBe("");
    expect(within(createDialog).getByText("Choose a destination")).toBeTruthy();
    expect(within(createDialog).getByText("Choose a destination to see what this rule allows.")).toBeTruthy();
    fireEvent.focus(within(createDialog).getByRole("combobox", { name: "Destination" }));
    fireEvent.click(await within(createDialog).findByRole("button", { name: /10\.0\.0\.0\/24/ }));
    expect((review as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(review);
    expect(postedBodies).toHaveLength(0);
    const create = within(createDialog).getByRole("button", { name: "Create" });
    expect((create as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(create);
    await waitFor(() => expect(postedBodies).toHaveLength(1));
    expect(postedBodies[0]).toMatchObject({
      src_kind: "agent",
      src_device_id: "agent-1",
      dst_kind: "resource",
      dst_resource_id: "res1",
    });
    await waitFor(() => expect(agentReads).toBeGreaterThan(1));
  });

  it("hydrates Edit from the existing agent source and preserves it on Save", async () => {
    arrangeAgentOnlyOrg();
    withAuth(<Access />);
    const select = await screen.findByRole("checkbox", {
      name: "Select build-bot",
    });
    fireEvent.click(select);
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const editDialog = screen.getByRole("dialog", { name: "Edit rule" });
    fireEvent.click(within(editDialog).getByRole("button", { name: "Review rule" }));
    const save = within(editDialog).getByRole("button", { name: "Save" });
    expect((save as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(postedBodies).toHaveLength(1));
    expect(postedBodies[0]).toMatchObject({
      src_kind: "agent",
      src_device_id: "agent-1",
    });
  });
});

describe("Access — FQDN-UX-1 D15 rule builder guidance", () => {
  it("warns when FQDN access or Zero Trust enforcement is off and leaves archived resources out of the picker", async () => {
    mode = "off";
    fqdnSettingEnabled = false;
    fqdnResourcesForTest = [
      { id: "fqdn-1", name: "Orders API", fqdn: "orders.example.com", state: "healthy" },
      { id: "fqdn-2", name: "Retired API", fqdn: "retired.example.com", state: "healthy", archived_at: "2026-12-14T10:00:00Z" },
    ];
    withAuth(<Access />);
    const dialog = await openAddRule();
    fireEvent.focus(within(dialog).getByRole("combobox", { name: "Destination" }));
    const option = await within(dialog).findByRole("button", { name: /Orders API/ });
    expect(option.textContent).toContain("orders.example.com · Ready");
    expect(option.textContent).not.toMatch(/healthy/);
    fireEvent.click(option);
    const warning = await within(dialog).findByTestId("fqdn-rule-warning");
    await waitFor(() => expect(warning.textContent).toMatch(/FQDN access is off/));
    await waitFor(() => expect(warning.textContent).toMatch(/Zero Trust enforcement is off/));
    expect(warning.textContent).not.toMatch(/generation/i);
    fireEvent.focus(within(dialog).getByRole("combobox", { name: "Destination" }));
    expect(within(dialog).queryByRole("button", { name: /Retired API/ })).toBeNull();
  });
});

describe("Access — FQDN destination status is the server projection", () => {
  it("renders the FQDN name and generation-pending no-traffic status from the server projection", async () => {
    rulesForTest = [{
      id: "fqdn-rule",
      enabled: true,
      src_kind: "group",
      src_group_id: "g1",
      dst_kind: "fqdn_resource",
      dst_fqdn_resource_id: "fqdn-1",
      fqdn_destination_status: "generation_pending" as any,
    }];
    fqdnResourcesForTest = [{ id: "fqdn-1", name: "Orders API", fqdn: "orders.example.com", state: "healthy" }];
    withAuth(<Access />);
    expect(await screen.findByText("Orders API")).toBeTruthy();
    expect(screen.getByText("FQDN WAITING FOR FIRST LOOKUP · NO TRAFFIC")).toBeTruthy();
  });

  it("renders active generation distinct from no-traffic and unknown projections", async () => {
    rulesForTest = [{
      id: "active-fqdn-rule",
      enabled: true,
      src_kind: "group",
      src_group_id: "g1",
      dst_kind: "fqdn_resource",
      dst_fqdn_resource_id: "fqdn-1",
      fqdn_destination_status: "active_generation" as any,
    }, {
      id: "unknown-fqdn-rule",
      enabled: true,
      src_kind: "group",
      src_group_id: "g1",
      dst_kind: "fqdn_resource",
      dst_fqdn_resource_id: "fqdn-2",
      fqdn_destination_status: "projection_unavailable" as any,
    }];
    fqdnResourcesForTest = [
      { id: "fqdn-1", name: "Orders API", fqdn: "orders.example.com", state: "healthy" },
      { id: "fqdn-2", name: "Billing API", fqdn: "billing.example.com", state: "failed" },
    ];
    withAuth(<Access />);
    expect(await screen.findByText("FQDN READY")).toBeTruthy();
    expect(screen.getByText("FQDN STATUS UNKNOWN")).toBeTruthy();
    expect(screen.queryByText(/FQDN READY.*NO TRAFFIC/)).toBeNull();
  });

  it("selects an FQDN destination in Add rule and submits its identity, not a CIDR resource", async () => {
    fqdnResourcesForTest = [{ id: "fqdn-1", name: "Orders API", fqdn: "orders.example.com", state: "healthy" }];
    withAuth(<Access />);
    await openAddRule();
    fireEvent.focus(screen.getByRole("combobox", { name: "Destination" }));
    fireEvent.click(await screen.findByRole("button", { name: /Orders API/ }));
    expect(await screen.findByText(/Traffic is allowed only to the addresses this hostname resolves to/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Review rule" }));
    fireEvent.click(screen.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(postedBodies).toHaveLength(1));
    expect(postedBodies[0]).toMatchObject({ dst_kind: "fqdn_resource", dst_fqdn_resource_id: "fqdn-1" });
    expect(postedBodies[0]).not.toMatchObject({ dst_resource_id: "fqdn-1" });
  });

  it("hydrates an FQDN destination in Edit and preserves its typed identity through the swap", async () => {
    rulesForTest = [{
      id: "fqdn-rule",
      enabled: true,
      src_kind: "group",
      src_group_id: "g1",
      dst_kind: "fqdn_resource",
      dst_fqdn_resource_id: "fqdn-1",
      fqdn_destination_status: "generation_pending" as any,
    }];
    fqdnResourcesForTest = [{ id: "fqdn-1", name: "Orders API", fqdn: "orders.example.com", state: "healthy" }];

    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select Engineering" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog", { name: "Edit rule" });
    expect(within(dialog).getAllByText(/hostname is looked up after you save/i).length).toBeGreaterThan(0);
    expect(dialog.textContent).not.toMatch(/projects generation|generation status/i);
    fireEvent.click(within(dialog).getByRole("button", { name: "Review rule" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));

    await waitFor(() => expect(postedBodies).toHaveLength(1));
    expect(postedBodies[0]).toMatchObject({
      src_kind: "group",
      src_group_id: "g1",
      dst_kind: "fqdn_resource",
      dst_fqdn_resource_id: "fqdn-1",
    });
    expect(postedBodies[0]).not.toMatchObject({ dst_resource_id: expect.anything() });
  });
});

describe("Access — dedicated Kubernetes scope mutation boundary", () => {
  it("hard-disables generic edit for a leaked scope row and makes zero replacement creates", async () => {
    rulesForTest = [{
      id: "scope-rule",
      enabled: true,
      src_kind: "group",
      src_group_id: "g1",
      dst_kind: "k8s_cluster_scope",
      dst_k8s_cluster_id: "cluster-1",
    }];

    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select Engineering" }));
    const edit = screen.getByRole("button", { name: "Edit" }) as HTMLButtonElement;
    expect(edit.disabled).toBe(true);
    fireEvent.click(edit);
    expect(screen.queryByRole("dialog", { name: "Edit rule" })).toBeNull();
    expect(postedBodies).toHaveLength(0);
  });
});

describe("Access — wiring: the screen must not claim enforcement it does not have", () => {
  it("does not report disabled agent groups as a failed policy inventory", async () => {
    withAuth(<Access />);

    await waitFor(() => expect(screen.getByText("Disabled")).toBeTruthy());
    expect(agentGroupReads).toBe(0);
    expect(
      screen.queryByText(
        /Some groups\/resources\/FQDN resources\/members\/sites\/services\/agents failed to load/,
      ),
    ).toBeNull();
  });

  it("keeps a real enabled agent-group load failure visible", async () => {
    agentTemplatesEnabled = true;
    agentGroupReadsFail = true;
    withAuth(<Access />);

    expect(
      await screen.findByText(
        /Some groups\/resources\/FQDN resources\/members\/sites\/services\/agents failed to load/,
      ),
    ).toBeTruthy();
    expect(agentGroupReads).toBeGreaterThan(0);
  });

  it("with mode OFF, the posture says NOT ENFORCED — rules present must not imply they are in force", async () => {
    mode = "off";
    withAuth(<Access />);

    // The gap in direction (a): two rules exist and are listed, but nothing is enforcing them. The screen has
    // to say so, or an admin reads a rule list as an access-control posture that the gateway is not applying.
    await waitFor(() =>
      expect(
        screen.getByText(
          "Policy not enforced. Open mesh: every device reaches every device.",
        ),
      ).toBeTruthy(),
    );
    expect(screen.queryByText(/Default-deny active/)).toBeNull();
  });

  it("with mode ENFORCING, the posture names default-deny", async () => {
    mode = "enforcing";
    withAuth(<Access />);
    await waitFor(() =>
      expect(screen.getByText(/Default-deny active/)).toBeTruthy(),
    );
  });

  it("keeps successful populated Rules visible when only the Zero Trust posture read fails", async () => {
    modeFail = true;
    withAuth(<Access />);

    await waitFor(() =>
      expect(screen.getByText("Rule status unavailable. Refresh to try again.")).toBeTruthy(),
    );
    // The distinct rules request succeeded. A posture failure must not turn that authoritative inventory into
    // a failed table or erase it.
    expect(screen.getAllByText("Engineering").length).toBeGreaterThan(0);
    expect(screen.queryByText("Rules could not be loaded. refresh to try again.")).toBeNull();
  });

  it("a DISABLED rule is shown distinctly, never hidden — the list must not lie about what is enforcing", async () => {
    withAuth(<Access />);
    // F3's rule. Hiding a disabled rule would make the list read as the complete set of what is in force,
    // which is the same lie as (a) one row down.
    await waitFor(() => expect(screen.getByText("Disabled")).toBeTruthy());
  });
});

describe("Access — failure path: the most consequential one in the product", () => {
  // D1(b), and it matters most here. The loadOne law's violation mode is a REASSURING EMPTY STATE — and on this
  // surface "no rules" is not a neutral emptiness. Under default-deny it reads as "nothing is permitted"; under
  // mode-off it reads as "nothing is restricted". Either way the screen would be asserting an authorization
  // posture it never successfully read.
  it("a failed rules load renders a retry, NEVER 'no rules'", async () => {
    rulesFail = true;
    withAuth(<Access />);

    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy(),
    );
  });

  it("⛔ CONVERTING THE LIST TO A TABLE MUST NOT SWALLOW THE FAILURE SENTENCE", async () => {
    // DataTable renders NOTHING when `failed` — deliberately, because only the page knows what to retry.
    // So the page has to say it. Without this the rules area would go BLANK on a failed read: the screen
    // saying nothing at all about a load that failed, which is the reassuring-empty defect wearing its
    // quietest possible face, and it would pass every other test in this file.
    rulesFail = true;
    withAuth(<Access />);
    await waitFor(() =>
      expect(
        screen.getByText("Rules could not be loaded. refresh to try again."),
      ).toBeTruthy(),
    );
    // ⚠ And it must never be the table's own emptiness, which claims none EXIST.
    expect(screen.queryByText(/No rules yet/)).toBeNull();
    expect(screen.queryByText(/0 rules while enforcing/)).toBeNull();
  });

  it("a failed load never renders a defaulted rule COUNT — it says the status is unavailable", async () => {
    rulesFail = true;
    withAuth(<Access />);

    await waitFor(() =>
      expect(
        screen.getByText("Rule status unavailable. Refresh to try again."),
      ).toBeTruthy(),
    );
    // The specific lie this prevents: "0 rules — ALL traffic denied." on a load that never returned. A count
    // derived from a failure is an authorization claim invented by the client.
    expect(screen.queryByText(/ALL traffic denied/)).toBeNull();
  });
});

describe("Access Rules — authoritative loading and empty states", () => {
  it("resolves deferred initial reads to a truthful zero-rule/off visualization state", async () => {
    deferRulesAndMode = true;
    withAuth(<Access />);
    expect((await screen.findByRole("status")).textContent).toContain("Loading rules…");
    expect(screen.queryByText("Rules could not be loaded. refresh to try again.")).toBeNull();
    expect(screen.queryByTestId("visualization-count")).toBeNull();
    expect(screen.queryByText(/No matching rules to map/)).toBeNull();
    expect((await screen.findByRole("button", { name: "Add rule" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "View access map" })).toBeNull();
    await waitFor(() => {
      expect(resolveDeferredRules).not.toBeNull();
      expect(resolveDeferredMode).not.toBeNull();
    });
    rulesForTest = [];
    mode = "off";
    resolveDeferredRules?.();
    resolveDeferredMode?.();
    deferRulesAndMode = false;
    expect((await screen.findByTestId("visualization-count")).textContent).toContain("0 matching rules · visualization limit 20");
    expect(screen.queryByRole("status")).toBeNull();
    expect((screen.getByRole("button", { name: "Add rule" }) as HTMLButtonElement).disabled).toBe(false);
    expect(screen.getByText("No matching rules to map.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "View access map" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("keeps successful zero-rule consequences distinct for enforcing and off mode", async () => {
    rulesForTest = [];
    mode = "enforcing";
    withAuth(<Access />);
    expect(await screen.findByText(/0 rules while enforcing/i)).toBeTruthy();
    cleanup();
    mode = "off";
    withAuth(<Access />);
    expect(await screen.findByText(/No rules yet\. Enforcement is off/i)).toBeTruthy();
  });
});

describe("Access Rules visualization eligibility", () => {
  it("disables visualization for zero matching rules and says why", async () => {
    withAuth(<Access />);
    fireEvent.change(await screen.findByRole("textbox", { name: "Search rules" }), { target: { value: "does-not-exist" } });
    expect((await screen.findByTestId("visualization-count")).textContent).toContain("0 matching rules · visualization limit 20");
    expect(screen.getByText("No matching rules to map.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "View access map" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("renders all exactly-20 representable rules and then hides the complete graph", async () => {
    rulesForTest = Array.from({ length: 20 }, (_, index) => ({ ...RULES[0], id: `r-${index}` }));
    withAuth(<Access />);
    expect((await screen.findByTestId("visualization-count")).textContent).toContain("20 matching rules · visualization limit 20");
    fireEvent.click(screen.getByRole("button", { name: "View access map" }));
    expect((await screen.findByRole("img", { name: /20 of 20 rules drawn/ })).getAttribute("aria-label")).toContain("20 of 20 rules drawn");
    expect(screen.getByRole("button", { name: "Hide access map" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Hide access map" }));
    await waitFor(() => expect(document.querySelector('svg[role="img"]')).toBeNull());
    expect(screen.getByRole("button", { name: "View access map" })).toBeTruthy();
  });

  it("refuses more than 20 filtered rules without relabelling the inactive control", async () => {
    rulesForTest = Array.from({ length: 21 }, (_, index) => ({ ...RULES[0], id: `r-${index}` }));
    withAuth(<Access />);
    expect(await screen.findByText("Narrow the search to 20 rules or fewer to view the map.")).toBeTruthy();
    const button = screen.getByRole("button", { name: "View access map" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(button.getAttribute("aria-describedby")).toBe("rules-visualization-status");
    expect(document.querySelector('svg[role="img"]')).toBeNull();
  });

  it("refuses every incomplete layout, including one that would otherwise cover more than half the flows", async () => {
    setDistinctFlowRules();
    withAuth(<Access />);
    expect(await screen.findByText("This selection is too connected for a truthful compact map. Narrow the search.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "View access map" }) as HTMLButtonElement).disabled).toBe(true);
    expect(document.querySelector('svg[role="img"]')).toBeNull();
  });

  it("closes an open graph when a filter changes to an ineligible inventory", async () => {
    rulesForTest = [
      { ...RULES[0], id: "r-operations", src_group_id: "g2" },
      ...Array.from({ length: 20 }, (_, index) => ({ ...RULES[0], id: `r-engineering-${index}` })),
    ];
    withAuth(<Access />);
    const filter = await screen.findByRole("textbox", { name: "Search rules" });
    fireEvent.change(filter, { target: { value: "Operations" } });
    fireEvent.click(screen.getByRole("button", { name: "View access map" }));
    await screen.findByRole("img", { name: /1 of 1 rules drawn/ });
    fireEvent.change(filter, { target: { value: "" } });
    await waitFor(() => expect(document.querySelector('svg[role="img"]')).toBeNull());
    expect(screen.getByText("Narrow the search to 20 rules or fewer to view the map.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "View access map" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

// ⛔ THE TWO CLAIMS A SCREENSHOT WOULD PROVE AND A SECOND HUMAN PASS WOULD MISS.
//
// The wrong-type-tag defect was LIVE FOR A FULL REVIEW CYCLE and the founder caught it by eye. The next one
// may not be visible — a glyph is small, and "USER" beside a resource name reads as plausible. These assert
// at the DOM what the eye was doing.
//
// Backed out once already, because they could not reach the panel: a DOM assertion that cannot reach its
// subject is NO evidence, and tuning it until it passes is the tautological-guard shape. Re-added only after
// the mock actually renders the section.
describe("Access flow panel — the geometry contract and the type tags", () => {
  it("draws only the current filtered inventory and never silently restores omitted rules", async () => {
    withAuth(<Access />);
    fireEvent.change(await screen.findByRole("textbox", { name: "Search rules" }), {
      target: { value: "Operations" },
    });
    fireEvent.click(await screen.findByRole("button", { name: "View access map" }));
    const svg = await waitFor(() => {
      const el = document.querySelector('svg[role="img"]');
      if (!el) throw new Error("filtered flow SVG not rendered");
      return el;
    });
    expect(svg.getAttribute("aria-label")).toContain("1 of 1 rules drawn");
    expect(svg.textContent).toContain("Operations");
    expect(svg.textContent).not.toContain("Engineering");
  });

  it("⛔ the SVG is a FIXED 600x312 — one user unit is one pixel", async () => {
    // `className="w-full"` over a viewBox let the container stretch 152x36 boxes to ~490x130 and truncate
    // every name. THE SCALE IS A CONTRACT. Second occurrence after the Sites map.
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "View access map" }));
    const svg = await waitFor(() => {
      const el = document.querySelector('svg[role="img"]');
      if (!el) throw new Error("flow SVG not rendered");
      return el;
    });
    expect(svg.getAttribute("width")).toBe("600");
    expect(svg.getAttribute("height")).toBe("312");
    expect(svg.getAttribute("viewBox")).toBe("0 0 600 312");
    // ⛔ CLASS TOKENS, NOT SUBSTRINGS. `max-w-full` CONTAINS "w-full" and is CORRECT — it caps the element
    // on a narrow viewport without stretching it. My first regex matched the substring and reported the
    // right code as wrong, which is the inverted-finding shape one law down.
    const cls = (svg.getAttribute("class") ?? "").split(/\s+/);
    expect(cls).not.toContain("w-full");
    expect(cls).toContain("max-w-full"); // and the correct cap IS present
  });

  it("⛔ a RESOURCE destination renders R / RESOURCE, never U / USER", async () => {
    // The shipped defect: the kind was guessed by matching the label against member names, and
    // `label.startsWith(m.name)` is ALWAYS TRUE when a member has an empty name — which users.name
    // (NOT NULL DEFAULT '') produces for 144 rows. Every resource read USER.
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "View access map" }));
    const svg = await waitFor(() => {
      const el = document.querySelector('svg[role="img"]');
      if (!el) throw new Error("flow SVG not rendered");
      return el;
    });
    const texts = Array.from(svg.querySelectorAll("text")).map(
      (t) => t.textContent,
    );
    // The fixture's rules are group -> resource, so both arms must be present and neither may be USER.
    expect(texts).toContain("RESOURCE");
    expect(texts).toContain("GROUP");
    expect(texts.filter((t) => t === "USER")).toHaveLength(0);
    expect(texts.filter((t) => t === "U")).toHaveLength(0);
  });

  it("⛔ a TEMPORARY grant renders DASHED, and the entry animation must not steal the property", async () => {
    // THE DEFECT: the reveal animated `stroke-dashoffset` with `stroke-dasharray: 1600`, and a CSS
    // declaration beats an SVG PRESENTATION ATTRIBUTE — so `strokeDasharray="5 6"` was silently overridden
    // and every temporary edge drew SOLID while the legend promised "- - - temporary".
    //   AN ANIMATION AND A SEMANTIC ENCODING MUST NOT SHARE A PROPERTY.
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "View access map" }));
    const svg = await waitFor(() => {
      const el = document.querySelector('svg[role="img"]');
      if (!el) throw new Error("flow SVG not rendered");
      return el;
    });
    const paths = Array.from(svg.querySelectorAll("path"));
    const dashed = paths.filter(
      (p) => p.getAttribute("stroke-dasharray") === "5 6",
    );
    const solid = paths.filter((p) => !p.getAttribute("stroke-dasharray"));
    // BOTH arms: the fixture has a temporary rule and permanent ones, so each encoding must appear.
    expect(dashed.length).toBeGreaterThan(0);
    expect(solid.length).toBeGreaterThan(0);
    // And no path may carry the animation's old dasharray, which is what did the overriding.
    expect(
      paths.some((p) => p.getAttribute("stroke-dasharray") === "1600"),
    ).toBe(false);
    // The reveal lives on the GROUP, on a property nothing else encodes.
    expect(svg.querySelector("g.tnx-flow-edges")).toBeTruthy();
  });
});

// RBAC-1 (founder, 2026-11-28): a network admin enables, disables, extends and deletes rules it may create
// (policy_rule:manage), and still cannot switch Zero Trust enforcement (policy:manage).
describe("Access — network admin rule lifecycle", () => {
  it("offers Disable and Delete on a group rule but no enforcement switch", async () => {
    memberRole = "network-admin";
    rulesForTest = [RULES[0]];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    expect((screen.getByRole("menuitem", { name: "Disable" }) as HTMLButtonElement).disabled).toBe(false);
    expect((screen.getByRole("menuitem", { name: "Delete" }) as HTMLButtonElement).disabled).toBe(false);
    expect(screen.queryByRole("button", { name: /^Disable$|Enable enforcing/ })).toBeNull();
  });
  it("the auditor reads rules without any rule or enforcement control", async () => {
    memberRole = "auditor";
    rulesForTest = [RULES[0]];
    withAuth(<Access />);
    fireEvent.click(await screen.findByRole("button", { name: "Rule actions for r-enabled" }));
    expect(screen.getByRole("menuitem", { name: "View details" })).toBeTruthy();
    for (const name of ["Edit", "Disable", "Extend", "Delete"]) expect(screen.queryByRole("menuitem", { name })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Select Engineering" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Add rule|New rule|Create rule/ })).toBeNull();
  });
});
