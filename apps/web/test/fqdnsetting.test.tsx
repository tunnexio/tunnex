import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

let enabled = false;
let entitled = true;
let role: "admin" | "member" = "admin";
let impactError = "";
let impactToken = "impact-token-a";
let putError = "";

vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return {
    ...actual,
    api: {
      GET: vi.fn(async (path: string) => {
        if (path.endsWith("/setting/impact")) {
          return impactError
            ? { error: { error: { message: impactError } } }
            : {
                data: {
                  enabled,
                  entitlement_available: entitled,
                  enforcement_ready_rule_count: 1,
                  enforcement_ready_rule_ids: ["rule-a"],
                  rule_ids_truncated: false,
                  expected_impact_token: impactToken,
                },
              };
        }
        if (path.endsWith("/setting")) return { data: { enabled } };
        return { data: [] };
      }),
      PUT: vi.fn(async (_path: string, options: { body: { enabled: boolean } }) => {
        if (putError) return { error: { error: { message: putError } } };
        enabled = options.body.enabled;
        return { data: { enabled } };
      }),
    },
  };
});

import { FQDNEnforcementSetting } from "../src/components/FQDNEnforcementSetting";
import { api } from "../src/lib/api";

function panel(central = true) {
  return render(<MemoryRouter><FQDNEnforcementSetting orgId="org-a" role={role} central={central} canEdit /></MemoryRouter>);
}

beforeEach(() => {
  enabled = false;
  entitled = true;
  role = "admin";
  impactError = "";
  impactToken = "impact-token-a";
  putError = "";
  vi.mocked(api.GET).mockClear();
  vi.mocked(api.PUT).mockClear();
});
afterEach(cleanup);

describe("organization FQDN enforcement setting", () => {
  it("loads disabled state, previews impact, and enables with the server token", async () => {
    panel();
    expect(await screen.findByText("Off · hostname rules allow no traffic")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Turn on FQDN access" }));
    expect(await screen.findByText(/can start allowing traffic/)).toBeTruthy();
    expect(screen.queryByText("rule-a")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Confirm and turn on" }));
    await waitFor(() => expect(vi.mocked(api.PUT)).toHaveBeenCalledWith(
      "/api/v1/organizations/{orgId}/fqdn-resources/setting",
      {
        params: { path: { orgId: "org-a" } },
        body: { enabled: true, expected_impact_token: "impact-token-a" },
      },
    ));
    expect(await screen.findByText("On")).toBeTruthy();
  });

  it("previews a disable and sends an explicit false setting", async () => {
    enabled = true;
    panel();
    expect(await screen.findByText("On")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Turn off FQDN access" }));
    expect(await screen.findByText(/will stop allowing traffic to hostnames/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Confirm and turn off" }));
    await waitFor(() => expect(vi.mocked(api.PUT)).toHaveBeenCalledWith(
      "/api/v1/organizations/{orgId}/fqdn-resources/setting",
      {
        params: { path: { orgId: "org-a" } },
        body: { enabled: false, expected_impact_token: null },
      },
    ));
  });

  it("fails closed when the entitlement or impact preview is unavailable", async () => {
    entitled = false;
    panel();
    await screen.findByText("Off · hostname rules allow no traffic");
    fireEvent.click(screen.getByRole("button", { name: "Turn on FQDN access" }));
    expect(await screen.findByText(/included in the Trial, Starter, Growth and Scale plans/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Confirm and turn on" }) as HTMLButtonElement).disabled).toBe(true);
    expect(vi.mocked(api.PUT)).not.toHaveBeenCalled();

    cleanup();
    entitled = true;
    impactError = "preview unavailable";
    panel();
    await screen.findByText("Off · hostname rules allow no traffic");
    fireEvent.click(screen.getByRole("button", { name: "Turn on FQDN access" }));
    expect(await screen.findByText("preview unavailable")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Retry preview" })).toBeTruthy();
  });

  it("requires a fresh preview after a stale-token mutation failure", async () => {
    putError = "the setting impact preview is missing or stale";
    panel();
    await screen.findByText("Off · hostname rules allow no traffic");
    fireEvent.click(screen.getByRole("button", { name: "Turn on FQDN access" }));
    await screen.findByText(/can start allowing traffic/);
    fireEvent.click(screen.getByRole("button", { name: "Confirm and turn on" }));
    expect(await screen.findByText(/missing or stale/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Confirm and turn on" }) as HTMLButtonElement).disabled).toBe(true);

    impactToken = "impact-token-b";
    putError = "";
    fireEvent.click(screen.getByRole("button", { name: "Retry preview" }));
    await waitFor(() => expect((screen.getByRole("button", { name: "Confirm and turn on" }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: "Confirm and turn on" }));
    await waitFor(() => expect(vi.mocked(api.PUT).mock.calls.at(-1)?.[1]).toMatchObject({
      body: { enabled: true, expected_impact_token: "impact-token-b" },
    }));
  });

  it("shows the authoritative setting without mutation controls to read-only roles", async () => {
    role = "member";
    const rendered = panel();
    expect(rendered.container.textContent).toBe("");
    expect(vi.mocked(api.GET)).not.toHaveBeenCalled();
  });

  it("keeps the product workspace read-only and points to the exact central feature", async () => {
    panel(false);
    await screen.findByText("FQDN access: Off · hostname rules allow no traffic");
    expect(screen.getByRole("link", { name: "Manage in Features" }).getAttribute("href")).toBe("/settings?section=features&feature=fqdn");
    expect(screen.queryByRole("button", { name: /Turn on FQDN access|Turn off FQDN access/ })).toBeNull();
    expect(vi.mocked(api.PUT)).not.toHaveBeenCalled();
  });
});
