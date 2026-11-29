import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

const { setUser, post } = vi.hoisted(() => ({ setUser: vi.fn(), post: vi.fn() }));
vi.mock("../src/lib/auth", () => ({ useAuth: () => ({ setUser }) }));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: vi.fn(async () => ({ data: { sso_providers: [] } })), POST: post } };
});

import Login from "../src/pages/Login";

afterEach(cleanup);

// AUTH-SEC-1 D2: a spent sign-in budget is not shown as a wrong password.
describe("sign-in limit", () => {
  it("says how long to wait instead of 'invalid email or password'", async () => {
    post.mockReset();
    post.mockResolvedValueOnce({ error: { error: { code: "sign_in_rate_limited", message: "Too many failed sign-ins. Try again in 15 minutes." } } });
    render(<MemoryRouter initialEntries={["/login"]}><Login /></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "a@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByText("Too many failed sign-ins. Try again in 15 minutes.")).toBeTruthy();
    expect(screen.queryByText(/invalid email or password/i)).toBeNull();
    expect(setUser).not.toHaveBeenCalled();
    // The form stays usable for the next attempt.
    expect((screen.getByRole("button", { name: /sign in/i }) as HTMLButtonElement).disabled).toBe(false);
  });
});
