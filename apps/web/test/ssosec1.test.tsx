// SSO-SEC-1: what a person reads after a refused Google or Microsoft sign-in, the link action for the
// two providers in Settings, and the Google domain list.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

const { setUser, get, post } = vi.hoisted(() => ({
  setUser: vi.fn(),
  get: vi.fn(),
  post: vi.fn(),
}));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ setUser }) }));
vi.mock("../src/lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: get, POST: post } };
});

import Login from "../src/pages/Login";
import { SsoSelfLink } from "../src/components/SsoSelfLink";
import { ssoResultMessages } from "../src/components/SsoConnections";
import { ACCOUNT_DEACTIVATED } from "../src/lib/ssoerrors";
import { SsoAllowedDomains } from "../src/components/SsoAllowedDomains";
import {
  allowedDomainsNote,
  parseAllowedDomains,
  ssoProviderName,
} from "../src/lib/ssoview";

beforeEach(() => {
  get.mockReset();
  post.mockReset();
});
// One test stands in for window.location to see the hand-off to the provider; the real one is put back.
const realLocation = window.location;
afterEach(() => {
  cleanup();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: realLocation,
  });
  window.history.replaceState({}, "", "/");
});

function loginWith(code: string) {
  get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/meta") return { data: { sso_providers: ["google"] } };
    return { data: { status: "ok" } };
  });
  return render(
    <MemoryRouter initialEntries={[`/login?sso_error=${code}`]}>
      <Login />
    </MemoryRouter>,
  );
}

describe("SSO-SEC-1 D9: a refused sign-in says what to do", () => {
  const generic =
    "Single sign-on failed. Please try again or sign in with your password.";
  // Every code the Google and Microsoft callback puts in the address (ssoRejectCodes on the server).
  const cases: Record<string, RegExp> = {
    sso_link_required:
      /already exists\. Sign in with your password or your existing method, then open Settings → Authentication → Link company sign-in\. No password yet\? Use Forgot password/,
    sso_membership_required:
      /for members of the organization\. Ask an administrator to invite you/,
    sso_domain_not_allowed:
      /not in a domain this organization allows for Google sign-in/,
    // SSO-UX-1 D11: a sentence with the next step, in place of the server's lower-case message.
    account_deactivated: /^This account has been deactivated\. Ask an administrator\.$/,
    unverified_local_exists: /not verified yet\. Sign in with your password, verify the email/,
    idp_email_unverified: /has not verified this email address\. Verify it there and try again/,
    // SSO-UX-1 D11: at the callback this is a lapsed licence, and the person is told what it means for them.
    edition_required: /New people cannot be added to this organization right now/,
    sso_provider_refused: /refused this sign-in\. Ask your administrator whether you are assigned/,
    sso_verification_failed: /could not be verified\. Try again/,
    sso_not_configured: /changed or turned off while you were signing in/,
    sso_test_stale: /changed or turned off while you were signing in/,
    sso_discovery_failed: /could not be reached\. Try again in a few minutes/,
    // SSO-UX-1 D18: the session could not be created after the provider's answer.
    sso_unavailable: /^Company sign-in is not available right now\. Ask an administrator\.$/,
    invalid_state: /expired or belongs to another browser/,
    sso_consent_denied: /was cancelled or refused by your identity provider/,
  };
  for (const [code, text] of Object.entries(cases)) {
    it(`${code} has its own sentence`, () => {
      loginWith(code);
      const shown = screen.getByText(text);
      expect(shown.textContent).not.toBe(generic);
    });
  }

  it("an unknown code is the generic sentence, never the code itself", () => {
    loginWith("something_internal");
    expect(screen.getByText(generic)).toBeTruthy();
    expect(screen.queryByText(/something_internal/)).toBeNull();
  });

  it("the deactivated sentence is the one password sign-in gives, plus whom to ask", async () => {
    // Both are built from one constant, so company sign-in says nothing about the account that
    // password sign-in does not: the SSO sentence is exactly that constant and "Ask an administrator."
    get.mockImplementation(async (path: string) =>
      path === "/api/v1/meta" ? { data: {} } : { data: { status: "ok" } },
    );
    post.mockResolvedValue({
      error: {
        error: {
          code: "account_deactivated",
          message: "this account has been deactivated",
        },
      },
    });
    render(
      <MemoryRouter initialEntries={["/login"]}>
        <Login />
      </MemoryRouter>,
    );
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "a@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "correct horse" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    const byPassword = (await screen.findByText(ACCOUNT_DEACTIVATED)).textContent;
    expect(byPassword).toBe("This account has been deactivated.");
    cleanup();
    loginWith("account_deactivated");
    expect(screen.getByRole("alert").textContent).toBe(
      `${byPassword} Ask an administrator.`,
    );
  });
});

describe("SSO-SEC-1 D5: linking Google or Microsoft in Settings", () => {
  function selfLink(links: unknown, connections: unknown = { data: { items: [] } }) {
    get.mockImplementation(async (path: string) =>
      path === "/api/v1/organizations/{orgId}/sso-links" ? links : connections,
    );
    return render(<SsoSelfLink orgId="org-1" />);
  }

  it("lists the organization's providers with their state and starts a link", async () => {
    const assign = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...window.location, search: "", assign },
    });
    post.mockResolvedValue({
      data: { redirect_url: "https://accounts.google.com/o/oauth2/v2/auth?x=1" },
    });
    selfLink({
      data: {
        items: [
          { provider: "google", linked: false },
          { provider: "microsoft", linked: true },
        ],
      },
    });
    const google = await screen.findByTestId("sso-link-google");
    expect(google.textContent).toContain("Google");
    expect(google.textContent).toContain(
      "Not linked. Google sign-in will not open this account until you link it.",
    );
    const microsoft = screen.getByTestId("sso-link-microsoft");
    expect(microsoft.textContent).toContain(
      "Linked. You can sign in with Microsoft.",
    );
    expect(microsoft.querySelector("button")?.textContent).toBe("Link again ↗");

    fireEvent.click(google.querySelector("button")!);
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        "https://accounts.google.com/o/oauth2/v2/auth?x=1",
      ),
    );
    expect(post).toHaveBeenCalledWith(
      "/api/v1/organizations/{orgId}/sso/{provider}/link",
      { params: { path: { orgId: "org-1", provider: "google" } } },
    );
  });

  it("shows why a link could not start", async () => {
    post.mockResolvedValue({
      error: { error: { code: "email_unverified", message: "Verify your email first." } },
    });
    selfLink({ data: { items: [{ provider: "google", linked: false }] } });
    fireEvent.click(
      (await screen.findByTestId("sso-link-google")).querySelector("button")!,
    );
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Verify your email first.",
    );
  });

  it("renders nothing when the organization has no provider and no connection", async () => {
    const { container } = selfLink({ data: { items: [] } });
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    expect(container.textContent).toBe("");
  });

  it("a deployment without SSO is not an error", async () => {
    const { container } = selfLink({
      error: { error: { code: "edition_required", message: "SSO is a Tunnex Enterprise feature" } },
    });
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    expect(container.textContent).toBe("");
  });

  it("a failed read is shown, not rendered as nothing", async () => {
    selfLink({ error: { error: { code: "internal", message: "Database unavailable." } } });
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Database unavailable.",
    );
  });

  it("shows the outcome of a link flow for this organization", async () => {
    for (const [status, text] of [
      ["linked", "Your company identity is linked"],
      ["sso_link_required", "Use an identity matching your verified account email"],
      ["sso_domain_not_allowed", "not in a domain this organization allows"],
      ["idp_email_unverified", "has not verified its email address"],
    ]) {
      window.history.replaceState(
        {},
        "",
        `/settings?section=authentication&sso_org=org-1&sso_provider=google&sso_test=${status}`,
      );
      selfLink({ data: { items: [{ provider: "google", linked: status === "linked" }] } });
      expect((await screen.findByRole("status")).textContent).toContain(text);
      expect(ssoResultMessages[status]).toBeTruthy();
      cleanup();
    }
  });
});

describe("SSO-SEC-1 D7: the Google domain list", () => {
  it("reads what was typed", () => {
    expect(parseAllowedDomains("")).toEqual([]);
    expect(parseAllowedDomains(" , ")).toEqual([]);
    expect(
      parseAllowedDomains("Example.com, @corp.example\nexample.com;  other.example"),
    ).toEqual(["example.com", "corp.example", "other.example"]);
  });

  it("an empty list is said to admit nobody new, never 'anyone'", () => {
    const empty = allowedDomainsNote([]);
    expect(empty).toContain("only people who are already members");
    expect(empty).toContain("Nobody new is added");
    expect(empty.toLowerCase()).not.toContain("anyone");
    expect(allowedDomainsNote(["example.com", "corp.example"])).toBe(
      "People with a Google address at example.com, corp.example can sign in, and are added to the organization the first time. Everyone else is refused.",
    );
  });

  it("the field says what the typed list will do", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <SsoAllowedDomains value="" onChange={onChange} disabled={false} />,
    );
    const field = screen.getByLabelText("Google allowed email domains");
    expect(screen.getByTestId("sso-domains-note").textContent).toContain(
      "Nobody new is added",
    );
    fireEvent.change(field, { target: { value: "Example.com" } });
    expect(onChange).toHaveBeenCalledWith("Example.com");
    rerender(
      <SsoAllowedDomains value="Example.com" onChange={onChange} disabled />,
    );
    expect(screen.getByTestId("sso-domains-note").textContent).toContain(
      "People with a Google address at example.com can sign in",
    );
    expect(
      (screen.getByLabelText("Google allowed email domains") as HTMLInputElement)
        .disabled,
    ).toBe(true);
  });

  it("names the providers", () => {
    expect(ssoProviderName("google")).toBe("Google");
    expect(ssoProviderName("microsoft")).toBe("Microsoft");
  });
});
