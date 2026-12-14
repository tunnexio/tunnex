import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { Node, Site } from "../src/lib/api";

// FQDN-UX-1 console decisions (docs/FQDN-UX-1-decisions.md): D1, D3, D6, D13, D14, D15.
let role = "admin";
let rows: Array<Record<string, unknown>> = [];
let fqdnEnabled = false;
let ztMode: "off" | "enforcing" = "off";
let licence: unknown = { state: "valid", tier: "growth", features: ["fqdn_resources"], gateway_ceiling: null, org_ceiling: null };
let impact: Record<string, unknown> = {};
let sites: Array<Record<string, unknown>> = [];
let nodes: Array<Record<string, unknown>> = [];
let connections: Array<Record<string, unknown>> = [];
let resolver: unknown = null;
let policies: Array<Record<string, unknown>> = [];
let putGate: Promise<unknown> | null = null;
const deleteResult = vi.hoisted(() => ({ value: { data: { archived: true } } as unknown }));

vi.mock("../src/lib/useOrg", () => ({ useOrg: () => ({ org: { id: "org-a", name: "Org A" } }) }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ state: { status: "authed", user: { id: "user-a", email_verified: true } } }) }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: {
    GET: vi.fn(async (path: string) => {
      if (path === "/api/v1/license") return { data: licence };
      if (path.endsWith("/members")) return { data: [{ user_id: "user-a", role, roles: [role], status: "active", name: "Asha", email: "asha@example.com" }, { user_id: "rajan", role: "member", status: "active", name: "Rajan", email: "rajan@example.com" }] };
      if (path.endsWith("/groups")) return { data: [{ id: "eng", name: "Engineering" }] };
      if (path.endsWith("/fqdn-resources/setting/impact")) return { data: { enabled: fqdnEnabled, enforcement_ready_rule_count: 1, enforcement_ready_rule_ids: ["rule-uuid-1"], rule_ids_truncated: false, entitlement_available: true, expected_impact_token: "t" } };
      if (path.endsWith("/fqdn-resources/setting")) return { data: { enabled: fqdnEnabled } };
      if (path.endsWith("/impact")) return { data: impact };
      if (path.endsWith("/fqdn-resources")) return { data: rows };
      if (path.endsWith("/zero-trust-mode")) return { data: { mode: ztMode } };
      if (path.endsWith("/sites")) return { data: sites };
      if (path.endsWith("/nodes")) return { data: nodes };
      if (path.endsWith("/policies")) return { data: policies };
      if (path.endsWith("/ipsec/eligibility")) return { data: { desktop_fqdn_supported: true } };
      if (path.endsWith("/ipsec/connections")) return { data: { items: connections, next_cursor: null } };
      if (path.endsWith("/configuration")) return { data: { profile_id: "aws-bgp-ipv4-v1", configuration_revision: 1, configuration: { mode: "ipv4-bgp", remote_prefixes: ["10.20.0.0/16"] } } };
      if (path.includes("/fqdn-resolver-contexts/")) return resolver ? { data: resolver } : { error: { error: { code: "fqdn_resolver_config_not_found" } } };
      return { data: [] };
    }),
    POST: vi.fn(async () => ({ data: {} })),
    PATCH: vi.fn(async () => ({ data: {} })),
    PUT: vi.fn(async () => { if (putGate) await putGate; return { data: { id: "dns-a" } }; }),
    DELETE: vi.fn(async () => deleteResult.value),
  } };
});
import { api } from "../src/lib/api";
import AccessResources, { FQDNResourceDetail } from "../src/pages/AccessResources";
import { HostnameAccessDialog } from "../src/components/HostnameAccessDialog";
import { FQDNEnforcementSetting } from "../src/components/FQDNEnforcementSetting";
import { PrivateDNSResolvers } from "../src/components/PrivateDNSResolvers";

const resource = (over: Record<string, unknown> = {}) => ({ id: "fqdn-1", org_id: "org-a", destination_kind: "fqdn", name: "Orders", fqdn: "orders.internal.example.com", protocol: "tcp", port_low: 443, port_high: 443, state: "healthy", answer_count: 1, resolver_context: { site_id: "site-a", site_name: "Site A", gateway_id: "gw-a", gateway_name: "Gateway A" }, generation: 3, effective_ttl_seconds: 300, refreshed_at: "2026-12-14T10:00:00Z", last_good_at: "2026-12-14T10:00:00Z", dropped_addresses: [], archived_at: null, has_history: true, updating: false, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-14T10:00:00Z", ...over });
const list = (entry = "/access/resources?type=fqdn") => render(<MemoryRouter initialEntries={[entry]}><Routes><Route path="/access/resources" element={<AccessResources />} /><Route path="/access/resources/fqdn/:resourceId" element={<FQDNResourceDetail />} /></Routes></MemoryRouter>);
const site = { id: "site-a", name: "Office" } as Site;
const gateway = { id: "gw-a", name: "Office gateway", site_id: "site-a", status: "active" } as Node;
const dialog = (r = role) => render(<MemoryRouter><HostnameAccessDialog orgId="org-a" role={r as never} site={site} gateway={gateway} connectionId="connection-a" onClose={() => {}} onSaved={() => {}} /></MemoryRouter>);

beforeEach(() => {
  role = "admin"; rows = []; fqdnEnabled = false; ztMode = "off"; policies = [];
  licence = { state: "valid", tier: "growth", features: ["fqdn_resources"], gateway_ceiling: null, org_ceiling: null };
  impact = { resource_id: "fqdn-1", referencing_rule_count: 0, referencing_rule_ids: [], rule_ids_truncated: false, generation_withdrawal_required: true };
  sites = [{ id: "site-a", name: "Site A" }]; nodes = [{ id: "gw-a", name: "Gateway A", site_id: "site-a", status: "active" }];
  connections = [{ id: "connection-a", name: "AWS production", site_id: "site-a", gateway_node_id: "gw-a", desired_intent: "enabled", cleanup_state: "not_required", deleted_at: null, finalized_at: null }];
  resolver = { id: "dns-a", version: 1, site_id: "site-a", gateway_id: "gw-a", profiles: [{ id: "p", name: "Internal", provider_hint: "aws", zone_suffixes: ["internal.example.com"], endpoints: [{ address: "10.0.0.53", port: 53, transport: "udp" }], legacy_default: false }] };
  putGate = null; deleteResult.value = { data: { archived: true } };
  vi.mocked(api.DELETE).mockClear(); vi.mocked(api.PUT).mockClear(); vi.mocked(api.POST).mockClear();
});
afterEach(cleanup);

describe("D6 waiting for FQDN access", () => {
  it("names the state, gives the next step, and opens the enable dialog whose preview mentions the first resolve", async () => {
    rows = [resource({ state: "waiting_for_feature", generation: null, answer_count: 0, refreshed_at: null, last_good_at: null })];
    list();
    const table = await screen.findByRole("table", { name: "FQDN resources inventory" });
    expect(within(table).getByText("Waiting for FQDN access to be turned on")).toBeTruthy();
    expect(within(table).getByText(/Turn on FQDN access; rules become ready after the first lookup/)).toBeTruthy();
    fireEvent.click((await screen.findAllByRole("button", { name: "Turn on FQDN access" }))[0]);
    const review = await screen.findByRole("dialog", { name: "Turn on FQDN access?" });
    expect(await within(review).findByText(/ready after the first lookup/i)).toBeTruthy();
  });
});

describe("D1 outside approved ranges", () => {
  it("lists the dropped addresses with the next step on the detail page", async () => {
    rows = [resource({ state: "outside_approved_ranges", answer_count: 0, dropped_addresses: ["203.0.113.7", "198.51.100.2"] })];
    list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByText("Outside approved ranges")).toBeTruthy();
    expect(screen.getByText(/203\.0\.113\.7, 198\.51\.100\.2/)).toBeTruthy();
    expect(screen.getByText(/Add the range to the site's routed ranges, or fix the DNS record/)).toBeTruthy();
  });
});

describe("D3 archive instead of delete", () => {
  it("offers Archive for a resource with history, confirms in the page, and archives through DELETE", async () => {
    rows = [resource()];
    const confirmSpy = vi.spyOn(window, "confirm");
    list();
    fireEvent.click(await screen.findByRole("button", { name: "Actions for Orders" }));
    expect(screen.queryByRole("menuitem", { name: "Delete Orders" })).toBeNull();
    fireEvent.click(screen.getByRole("menuitem", { name: "Archive Orders" }));
    const modal = await screen.findByRole("dialog", { name: "Archive Orders?" });
    expect(within(modal).getByText(/history stays in the audit log/i)).toBeTruthy();
    const button = within(modal).getByRole("button", { name: "Archive resource" }) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false));
    rows = [resource({ archived_at: "2026-12-14T11:00:00Z" })];
    fireEvent.click(button);
    await waitFor(() => expect(api.DELETE).toHaveBeenCalledTimes(1));
    expect(confirmSpy).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByRole("button", { name: "Actions for Orders" })).toBeNull());
  });

  it("refuses while rules use the resource and names those rules instead of ids", async () => {
    rows = [resource()];
    impact = { ...impact, referencing_rule_count: 1, referencing_rule_ids: ["rule-uuid-1"] };
    policies = [{ id: "rule-uuid-1", enabled: true, src_kind: "group", src_group_id: "eng", dst_kind: "fqdn_resource", dst_fqdn_resource_id: "fqdn-1" }];
    list();
    fireEvent.click(await screen.findByRole("button", { name: "Actions for Orders" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Archive Orders" }));
    const modal = await screen.findByRole("dialog", { name: "Archive Orders?" });
    expect(await within(modal).findByText("Engineering → Orders")).toBeTruthy();
    expect(within(modal).queryByText(/rule-uuid-1/)).toBeNull();
    expect((within(modal).getByRole("button", { name: "Archive resource" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("hides archived resources from the list", async () => {
    rows = [resource({ archived_at: "2026-12-14T11:00:00Z" }), resource({ id: "fqdn-2", name: "Billing" })];
    list();
    expect(await screen.findByRole("button", { name: "Actions for Billing" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Actions for Orders" })).toBeNull();
  });
});

describe("D13 roles", () => {
  it("shows the Zero Trust control read-only to a network admin with who turns it on", async () => {
    role = "network_admin";
    dialog();
    expect((await screen.findAllByText("An owner or admin turns this on.")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Enable enforcing" })).toBeNull();
  });

  it("lets an admin turn Zero Trust on from the dialog", async () => {
    dialog("admin");
    expect(await screen.findByRole("button", { name: "Enable enforcing" })).toBeTruthy();
  });

  it("no longer says only owners and admins can manage FQDN resources", async () => {
    role = "member";
    list();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).not.toMatch(/Owners and admins currently receive/);
    expect(alert.textContent).toMatch(/network admin/i);
    expect(alert.textContent).not.toMatch(/fqdn_resource:view/);
  });
});

describe("D14 limits", () => {
  it("caps the create form name at 100 and label at 60 and shows the limits", async () => {
    list();
    fireEvent.click(await screen.findByRole("button", { name: "Create resource" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: /^Create FQDN resource/ }));
    const form = within(await screen.findByRole("dialog", { name: "Create FQDN resource" }));
    expect((form.getByLabelText(/^Name/) as HTMLInputElement).maxLength).toBe(100);
    expect((form.getByLabelText(/^Description/) as HTMLInputElement).maxLength).toBe(60);
    expect(form.getByText("Up to 100 characters.")).toBeTruthy();
    expect(form.getByText("Up to 60 characters.")).toBeTruthy();
  });

  it("caps the hostname dialog display name at 100, including the copy from a long hostname", async () => {
    dialog();
    const name = await screen.findByLabelText(/^Display name/) as HTMLInputElement;
    expect(name.maxLength).toBe(100);
    const long = `${"a".repeat(60)}.${"b".repeat(60)}.internal.example.com`;
    fireEvent.change(screen.getByLabelText("Private hostname"), { target: { value: long } });
    expect((screen.getByLabelText(/^Display name/) as HTMLInputElement).value.length).toBeLessThanOrEqual(100);
  });
});

describe("D15 wording and guidance", () => {
  it("says which plans include FQDN access instead of offering enable without the licence", async () => {
    licence = { state: "unlicensed", tier: "community", features: [], gateway_ceiling: 1, org_ceiling: 1 };
    render(<MemoryRouter><FQDNEnforcementSetting orgId="org-a" role="admin" central canEdit /></MemoryRouter>);
    expect(await screen.findByText(/Trial, Starter, Growth and Scale/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Turn on FQDN access/ })).toBeNull();
  });

  it("reads as one name on the Features row and shows rule names in the enable preview", async () => {
    policies = [{ id: "rule-uuid-1", enabled: true, src_kind: "group", src_group_id: "eng", dst_kind: "fqdn_resource", dst_fqdn_resource_id: "fqdn-1" }];
    rows = [resource()];
    render(<MemoryRouter><FQDNEnforcementSetting orgId="org-a" role="admin" central canEdit /></MemoryRouter>);
    expect(await screen.findByText("FQDN access")).toBeTruthy();
    expect(screen.queryByText("FQDN enforcement")).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "Turn on FQDN access" }));
    const review = await screen.findByRole("dialog", { name: "Turn on FQDN access?" });
    expect(await within(review).findByText("Engineering → Orders")).toBeTruthy();
    expect(review.textContent).not.toMatch(/rule-uuid-1|generation|projection/i);
  });

  it("shows Zero Trust enforcement as required with its state where hostname access is set up", async () => {
    render(<MemoryRouter><PrivateDNSResolvers orgId="org-a" role="admin" /></MemoryRouter>);
    expect(await screen.findByText(/Zero Trust enforcement is required for hostname access/)).toBeTruthy();
    expect(screen.getByText(/It is off/)).toBeTruthy();
  });

  it("says a site has no gateway and links to enroll one", async () => {
    sites = [{ id: "site-a", name: "Site A" }]; nodes = [];
    render(<MemoryRouter><PrivateDNSResolvers orgId="org-a" role="admin" scope={{ siteId: "site-a" }} /></MemoryRouter>);
    expect(await screen.findByText(/Site A has no gateway yet/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Enroll a gateway" }).getAttribute("href")).toBe("/gateways?enroll=1");
  });

  it("says Add hostname access needs an AWS IPsec connection and disables it without one", async () => {
    connections = [];
    render(<MemoryRouter><PrivateDNSResolvers orgId="org-a" role="admin" /></MemoryRouter>);
    const button = await screen.findByRole("button", { name: "Add hostname access" }) as HTMLButtonElement;
    expect(screen.getByText(/only over an AWS site-to-site IPsec connection/i)).toBeTruthy();
    await waitFor(() => expect(button.disabled).toBe(true));
    expect(screen.getByText(/no enabled IPsec connection/i)).toBeTruthy();
  });

  it("locks the DNS modal while saving", async () => {
    let release!: () => void; putGate = new Promise(resolve => { release = () => resolve(null); });
    render(<MemoryRouter><PrivateDNSResolvers orgId="org-a" role="admin" /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: "Edit profiles" }));
    const modal = within(screen.getByRole("dialog"));
    fireEvent.click(modal.getByRole("button", { name: "Activate profiles" }));
    await waitFor(() => expect(api.PUT).toHaveBeenCalled());
    expect((modal.getByRole("button", { name: "Cancel" }) as HTMLButtonElement).disabled).toBe(true);
    expect((modal.getByLabelText("Profile 1 DNS zone suffixes") as HTMLInputElement).closest("fieldset[disabled]")).toBeTruthy();
    release();
  });

  it("gives the detail page Edit, Archive, readable times, the rules by name and no internal words", async () => {
    rows = [resource()];
    impact = { ...impact, referencing_rule_count: 1, referencing_rule_ids: ["rule-uuid-1"] };
    policies = [{ id: "rule-uuid-1", enabled: true, src_kind: "group", src_group_id: "eng", dst_kind: "fqdn_resource", dst_fqdn_resource_id: "fqdn-1" }];
    list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByRole("heading", { name: "Orders" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Edit" }).getAttribute("href")).toContain("edit=fqdn-1");
    expect(screen.getByRole("link", { name: "Archive" }).getAttribute("href")).toContain("archive=fqdn-1");
    expect(await screen.findByText("Engineering → Orders")).toBeTruthy();
    expect(screen.queryByText("2026-12-14T10:00:00Z")).toBeNull();
    expect(document.body.textContent).not.toMatch(/generation|projection/i);
  });

  it("opens the edit form when the list is reached from the detail page Edit link", async () => {
    rows = [resource()];
    list("/access/resources?type=fqdn&edit=fqdn-1");
    expect(await screen.findByRole("dialog", { name: "Edit FQDN resource" })).toBeTruthy();
  });

  it("gives every list state a next step and uses no internal words on the list", async () => {
    rows = [resource({ state: "stale" })];
    list();
    const table = await screen.findByRole("table", { name: "FQDN resources inventory" });
    expect(within(table).getByText("Out of date")).toBeTruthy();
    expect(within(table).getByText(/Check that the gateway is online/)).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/generation|projection/i);
  });
});

describe("FQDN-UX-1 reconcile with the generated contract", () => {
  it("uses has_history for Archive vs Delete instead of guessing", async () => {
    rows = [resource({ id: "fqdn-new", name: "Fresh", has_history: false, generation: 3 }), resource({ id: "fqdn-old", name: "Old", has_history: true, generation: null, refreshed_at: null, last_good_at: null })];
    list();
    fireEvent.click(await screen.findByRole("button", { name: "Actions for Fresh" }));
    expect(screen.getByRole("menuitem", { name: "Delete Fresh" })).toBeTruthy();
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Actions for Old" }));
    expect(screen.getByRole("menuitem", { name: "Archive Old" })).toBeTruthy();
  });

  it("counts the name limit in characters, not bytes", async () => {
    list();
    fireEvent.click(await screen.findByRole("button", { name: "Create resource" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: /^Create FQDN resource/ }));
    const form = within(await screen.findByRole("dialog", { name: "Create FQDN resource" }));
    fireEvent.change(form.getByLabelText(/^Name/), { target: { value: "é".repeat(100) } });
    expect(form.queryByText(/The name can be up to 100 characters/)).toBeNull();
    fireEvent.change(form.getByLabelText(/^Description/), { target: { value: "ü".repeat(60) } });
    expect(form.queryByText(/The description can be up to 60 characters/)).toBeNull();
  });

  it("warns about dropped answers while the resource stays ready", async () => {
    rows = [resource({ dropped_addresses: ["203.0.113.9"] })];
    list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByRole("heading", { name: "Orders" })).toBeTruthy();
    expect(screen.getAllByText("Ready").length).toBeGreaterThan(0);
    expect(screen.getByText(/Some answers were outside the approved ranges and allow no traffic: 203\.0\.113\.9/)).toBeTruthy();
  });

  it("explains the grace period after a resolver failure with the time and next step", async () => {
    rows = [resource({ last_good_at: "2026-12-14T09:58:00Z", refreshed_at: "2026-12-14T10:00:00Z", effective_ttl_seconds: 3600 })];
    list("/access/resources/fqdn/fqdn-1");
    const note = await screen.findByText(/The DNS server did not answer; the last good addresses stay allowed until/);
    const until = new Date(Date.parse("2026-12-14T10:05:00Z")).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
    expect(note.textContent).toContain(until);
    expect(note.textContent).toMatch(/Check that the gateway can reach its DNS server/);
  });

  it("names the archived state if a direct read returns one", async () => {
    const { stateLabel } = await import("../src/lib/fqdnResourceView");
    expect(stateLabel("archived")).toBe("Archived");
  });
});


describe("FQDN-UX-1 D17 resolver failover", () => {
  it("says a failover gateway resolved it on the list and detail page", async () => {
    rows = [resource({ resolved_by_gateway: { id: "gw-b", name: "Gateway B" } })];
    list();
    const table = await screen.findByRole("table", { name: "FQDN resources inventory" });
    expect(within(table).getByText("Resolved through Gateway B while Gateway A is offline")).toBeTruthy();
    cleanup(); list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByText("Resolved through Gateway B while Gateway A is offline")).toBeTruthy();
  });

  it("falls back when the failover gateway was deleted", async () => {
    rows = [resource({ resolved_by_gateway: { id: "gw-b", name: "" } })];
    list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByText("Resolved through another gateway of this site while Gateway A is offline")).toBeTruthy();
  });

  it("shows nothing extra on the list and the gateway on the detail page when it is the selected one", async () => {
    rows = [resource({ resolved_by_gateway: { id: "gw-a", name: "Gateway A" } })];
    list();
    const table = await screen.findByRole("table", { name: "FQDN resources inventory" });
    expect(within(table).queryByText(/Resolved through/)).toBeNull();
    cleanup(); list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByText("Resolved through Gateway A")).toBeTruthy();
  });
});

describe("FQDN-UX-1 walk findings D20-D22", () => {
  it("names a DNS-records profile as records, not as a resolver with 0 endpoints", async () => {
    resolver = { id: "dns-a", version: 1, site_id: "site-a", gateway_id: "gw-a", profiles: [{ id: "p", name: "Acme Sydney DNS", provider_hint: "on_premises", zone_suffixes: ["corp.internal"], endpoints: [], legacy_default: false, static_records: [{ name: "app.corp.internal", type: "A", value: "10.0.0.5", ttl: 300 }] }] };
    list();
    fireEvent.click(await screen.findByRole("button", { name: "Create resource" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: /^Create FQDN resource/ }));
    const form = within(await screen.findByRole("dialog", { name: "Create FQDN resource" }));
    fireEvent.change(form.getByLabelText("Exact hostname"), { target: { value: "app.corp.internal" } });
    expect(await form.findByText("DNS records profile Acme Sydney DNS · matches corp.internal · 1 record")).toBeTruthy();
    expect(form.queryByText(/resolver selected automatically/)).toBeNull();
    expect(form.queryByText(/0 endpoints/)).toBeNull();
  });

  it("says first lookup only when the resource has never resolved", async () => {
    const { nextStep } = await import("../src/lib/fqdnResourceView");
    expect(nextStep({ ...resource({ state: "resolving", has_history: false }) } as never)).toMatch(/^The first lookup is running/);
    expect(nextStep({ ...resource({ state: "resolving", has_history: true }) } as never)).toMatch(/^A new lookup is running/);
  });
});

describe("FQDN-UX-1 D25 updating", () => {
  it("keeps Ready with an Updating note while an administrator change is applied", async () => {
    rows = [resource({ updating: true })];
    list();
    const table = await screen.findByRole("table", { name: "FQDN resources inventory" });
    expect(within(table).getByText("Ready")).toBeTruthy();
    expect(within(table).getByText(/Updating… Applying your change; current addresses stay allowed until the new lookup finishes/)).toBeTruthy();
  });

  it("shows Resolving with Applying your change, and nothing for other states", async () => {
    rows = [resource({ state: "resolving", updating: true, answer_count: 0 }), resource({ id: "fqdn-2", name: "Billing", state: "stale", updating: true })];
    list();
    const table = await screen.findByRole("table", { name: "FQDN resources inventory" });
    const resolvingRow = within(table).getByRole("button", { name: "Orders" }).closest("tr")!;
    expect(within(resolvingRow).getByText("Resolving")).toBeTruthy();
    expect(resolvingRow.textContent).toMatch(/Applying your change/);
    const staleRow = within(table).getByRole("button", { name: "Billing" }).closest("tr")!;
    expect(staleRow.textContent).not.toMatch(/Applying your change|Updating/);
  });

  it("shows the Updating note on the detail page", async () => {
    rows = [resource({ updating: true })];
    list("/access/resources/fqdn/fqdn-1");
    expect(await screen.findByText(/Updating… Applying your change/)).toBeTruthy();
  });
});

describe("FQDN-UX-1 D24 edit names the affected rules", () => {
  it("lists the rules by source before Save when the resolved addresses will be replaced", async () => {
    const scrolled = vi.fn(); Element.prototype.scrollIntoView = scrolled;
    rows = [resource()];
    vi.mocked(api.POST).mockResolvedValueOnce({ data: { resource_id: "fqdn-1", enforcement_inputs_changed: true, expected_impact_token: "tok", referencing_rule_count: 34, referencing_rule_ids: [], referencing_rules: [{ id: "r1", source_kind: "group", source_name: "Engineering", enabled: true }, { id: "r2", source_kind: "user", source_name: "Rajan", enabled: true }], rule_ids_truncated: true, generation_withdrawal_required: true, mutation_allowed: true, refusal_reason: null } } as never);
    vi.mocked(api.PATCH).mockClear();
    list("/access/resources?type=fqdn&edit=fqdn-1");
    const form = within(await screen.findByRole("dialog", { name: "Edit FQDN resource" }));
    await form.findByText(/resolver selected automatically/);
    fireEvent.change(form.getByLabelText("Exact hostname"), { target: { value: "orders2.internal.example.com" } });
    fireEvent.click(form.getByRole("button", { name: "Save resource" }));
    expect(await form.findByText("group Engineering → Orders")).toBeTruthy();
    await waitFor(() => expect(document.activeElement?.textContent).toMatch(/This change replaces the resolved addresses/));
    expect(scrolled).toHaveBeenCalled();
    expect(form.getByText("user Rajan → Orders")).toBeTruthy();
    expect(form.getByText("and 32 more")).toBeTruthy();
    expect(api.PATCH).not.toHaveBeenCalled();
    fireEvent.click(form.getByRole("button", { name: "Confirm and save" }));
    await waitFor(() => expect(api.PATCH).toHaveBeenCalledTimes(1));
    expect((vi.mocked(api.PATCH).mock.calls as unknown as Array<[string, { body: object }]>)[0][1].body).toMatchObject({ expected_impact_token: "tok", fqdn: "orders2.internal.example.com" });
  });

  it("saves at once when no rule is affected", async () => {
    rows = [resource()];
    vi.mocked(api.POST).mockResolvedValueOnce({ data: { resource_id: "fqdn-1", enforcement_inputs_changed: false, expected_impact_token: null, referencing_rule_count: 0, referencing_rule_ids: [], referencing_rules: [], rule_ids_truncated: false, generation_withdrawal_required: false, mutation_allowed: true, refusal_reason: null } } as never);
    vi.mocked(api.PATCH).mockClear();
    list("/access/resources?type=fqdn&edit=fqdn-1");
    const form = within(await screen.findByRole("dialog", { name: "Edit FQDN resource" }));
    await form.findByText(/resolver selected automatically/);
    fireEvent.click(form.getByRole("button", { name: "Save resource" }));
    await waitFor(() => expect(api.PATCH).toHaveBeenCalledTimes(1));
  });
});

