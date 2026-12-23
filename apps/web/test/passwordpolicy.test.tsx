import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PasswordPolicySettings } from "../src/components/PasswordPolicySettings";
import { checkPasswordRules, DEFAULT_PASSWORD_RULES, resetPasswordRulesCache } from "../src/lib/passwordRules";
import Signup from "../src/pages/Signup";
import ResetPassword from "../src/pages/ResetPassword";

// PWD-POL-1. Rules shown before submit (D8) and the server administrator's card (D10).
const mocks = vi.hoisted(() => ({ GET: vi.fn(), PUT: vi.fn(), POST: vi.fn() }));
vi.mock("../src/lib/api", async () => ({ ...await vi.importActual("../src/lib/api"), api: mocks }));

const saved = { min_length: 12, max_length: 128, require_letters_and_numbers: false, revision: 0 };
afterEach(cleanup);
beforeEach(() => { vi.clearAllMocks(); resetPasswordRulesCache(); });

describe("checkPasswordRules", () => {
  it("counts characters, not UTF-16 units or bytes", () => {
    const eleven = "😀".repeat(11);
    expect(checkPasswordRules(eleven, DEFAULT_PASSWORD_RULES)[0].met).toBe(false);
    expect(checkPasswordRules(eleven + "😀", DEFAULT_PASSWORD_RULES)[0].met).toBe(true);
  });
  it("adds letters-and-numbers only when the policy asks", () => {
    expect(checkPasswordRules("lantern river quiet", DEFAULT_PASSWORD_RULES).map(c => c.id)).toEqual(["length"]);
    const on = { ...DEFAULT_PASSWORD_RULES, require_letters_and_numbers: true };
    expect(checkPasswordRules("lantern river quiet", on)[1]).toMatchObject({ id: "letters-numbers", met: false });
    expect(checkPasswordRules("lantern river 7", on)[1].met).toBe(true);
  });
  it("marks length unmet above the maximum", () => {
    expect(checkPasswordRules("a".repeat(129), DEFAULT_PASSWORD_RULES)[0].met).toBe(false);
  });
});

describe("password forms show the server's rules before submit", () => {
  it("signup reads the public rules and marks them while typing; the server message is shown on refusal", async () => {
    mocks.GET.mockResolvedValue({ data: { min_length: 16, max_length: 128, require_letters_and_numbers: true } });
    mocks.POST.mockResolvedValue({ error: { error: { code: "weak_password", message: "This password is too common or easy to guess. Choose a less predictable one." } } });
    render(<MemoryRouter><Signup /></MemoryRouter>);
    await screen.findByText(/At least 16 characters/);
    expect(mocks.GET).toHaveBeenCalledWith("/api/v1/auth/password-policy");
    expect(screen.getByText("Letters and numbers")).toBeTruthy();
    expect(screen.getByText("Avoid common passwords and your name or email.")).toBeTruthy();
    const pw = screen.getByLabelText("Password") as HTMLInputElement;
    expect(pw.minLength).toBe(16);
    fireEvent.change(pw, { target: { value: "lantern-river-q7" } });
    expect(screen.getByText(/At least 16 characters/).textContent).toContain("(met)");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Asha" } });
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "asha@example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));
    await screen.findByText(/too common or easy to guess/);
  });
  it("falls back to the defaults when the rules cannot be read", async () => {
    mocks.GET.mockRejectedValue(new Error("offline"));
    window.history.replaceState(null, "", "/reset-password?token=abc");
    render(<MemoryRouter initialEntries={["/reset-password?token=abc"]}><ResetPassword /></MemoryRouter>);
    await waitFor(() => expect(mocks.GET).toHaveBeenCalled());
    expect(await screen.findByText(/At least 12 characters/)).toBeTruthy();
    expect(screen.queryByText("Letters and numbers")).toBeNull();
  });
});

describe("server password policy card", () => {
  it("loads the defaults, saves with the revision and confirms", async () => {
    mocks.GET.mockResolvedValue({ data: saved });
    mocks.PUT.mockResolvedValue({ data: { ...saved, min_length: 16, require_letters_and_numbers: true, revision: 1 } });
    render(<PasswordPolicySettings canEdit />);
    const min = await screen.findByLabelText("Minimum length") as HTMLInputElement;
    expect(screen.getByText(/Using the defaults/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(min, { target: { value: "16" } });
    fireEvent.click(screen.getByRole("switch", { name: "Require letters and numbers" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await screen.findByText(/Password policy saved/);
    expect(mocks.PUT).toHaveBeenCalledWith("/api/v1/admin/password-policy", { body: { min_length: 16, require_letters_and_numbers: true, revision: 0 } });
  });
  it("refuses a minimum outside 12 to 64 before sending", async () => {
    mocks.GET.mockResolvedValue({ data: saved });
    render(<PasswordPolicySettings canEdit />);
    fireEvent.change(await screen.findByLabelText("Minimum length"), { target: { value: "8" } });
    expect(screen.getByText("The minimum length must be between 12 and 64.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement).disabled).toBe(true);
    expect(mocks.PUT).not.toHaveBeenCalled();
  });
  it("on a stale revision says so and reloads the current policy", async () => {
    mocks.GET.mockResolvedValueOnce({ data: saved }).mockResolvedValueOnce({ data: { ...saved, min_length: 20, revision: 2 } });
    mocks.PUT.mockResolvedValue({ error: { error: { code: "password_policy_changed", message: "changed" } } });
    render(<PasswordPolicySettings canEdit />);
    fireEvent.change(await screen.findByLabelText("Minimum length"), { target: { value: "14" } });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect((screen.getByLabelText("Minimum length") as HTMLInputElement).value).toBe("20"));
    expect(mocks.GET).toHaveBeenCalledTimes(2);
  });
  it("is read-only without the edit permission", async () => {
    mocks.GET.mockResolvedValue({ data: saved });
    render(<PasswordPolicySettings canEdit={false} />);
    expect(((await screen.findByLabelText("Minimum length")) as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByText(/change your initial password to edit/)).toBeTruthy();
  });
});

const authState = vi.hoisted(() => ({ value: { status: "anon" } as { status: string; user?: Record<string, unknown> } }));
vi.mock("../src/lib/auth", async () => ({ ...await vi.importActual("../src/lib/auth"), useAuth: () => ({ state: authState.value, setUser: vi.fn() }) }));
import AcceptInvite from "../src/pages/AcceptInvite";
import ChangePassword from "../src/pages/ChangePassword";

describe("every password surface shows the rules (D8)", () => {
  it("accept invitation shows them on the password form", async () => {
    mocks.GET.mockResolvedValue({ data: { min_length: 14, max_length: 128, require_letters_and_numbers: false } });
    authState.value = { status: "anon" };
    render(<MemoryRouter initialEntries={["/accept-invite?token=t1"]}><AcceptInvite /></MemoryRouter>);
    await screen.findByText(/At least 14 characters/);
    expect((screen.getByLabelText("Password") as HTMLInputElement).minLength).toBe(14);
  });
  it("change password: forced first change and a voluntary change both show the rules, with their own intro", async () => {
    mocks.GET.mockResolvedValue({ data: { min_length: 12, max_length: 128, require_letters_and_numbers: true } });
    authState.value = { status: "authed", user: { id: "u1", email: "a@example.test", must_change_password: true } };
    render(<MemoryRouter><ChangePassword /></MemoryRouter>);
    await screen.findByText("Letters and numbers");
    expect(screen.getByText(/one-time password printed in the server logs/)).toBeTruthy();
    cleanup();
    authState.value = { status: "authed", user: { id: "u1", email: "a@example.test", must_change_password: false } };
    render(<MemoryRouter><ChangePassword /></MemoryRouter>);
    await screen.findByText("Letters and numbers");
    expect(screen.queryByText(/one-time password printed in the server logs/)).toBeNull();
    expect(screen.getByText("Enter your current password, then choose a new one.")).toBeTruthy();
  });
});
