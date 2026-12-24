import { describe, expect, it } from "vitest";
import { accountDisplayName, accountInitials } from "../src/lib/accountIdentity";

// NAME-FIX-1 D2/D3: the account menu shows the person's own name; the email-derived label is a fallback only.
describe("NAME-FIX-1 account identity", () => {
  it("uses the stored name, not the email local part", () => {
    expect(accountDisplayName("Shawn", "rajan@gmail.com")).toBe("Shawn");
    expect(accountInitials("Shawn", "rajan@gmail.com")).toBe("SH");
  });
  it("takes the first letters of the first two words of a multi-word name", () => {
    expect(accountDisplayName("Shawn Mendes", "rajan@gmail.com")).toBe("Shawn Mendes");
    expect(accountInitials("Shawn Mendes", "rajan@gmail.com")).toBe("SM");
    expect(accountInitials("Control Plane Admin", "admin@tunnex.local")).toBe("CP");
    expect(accountInitials("  ada   lovelace ", "x@y.z")).toBe("AL");
  });
  it("trims the stored name", () => {
    expect(accountDisplayName("  Shawn  ", "rajan@gmail.com")).toBe("Shawn");
  });
  it("falls back to the email label when there is no usable name", () => {
    for (const name of [undefined, null, "", "   ", "rajan.kumar@gmail.com", "RAJAN.KUMAR@gmail.com"]) {
      expect(accountDisplayName(name, "rajan.kumar@gmail.com")).toBe("Rajan Kumar");
      expect(accountInitials(name, "rajan.kumar@gmail.com")).toBe("RK");
    }
    expect(accountDisplayName(undefined, "rajan@gmail.com")).toBe("Rajan");
    expect(accountInitials(undefined, "rajan@gmail.com")).toBe("RA");
  });
  it("keeps a readable label with neither", () => {
    expect(accountDisplayName("", "")).toBe("Account");
    expect(accountInitials("", "")).toBe("?");
  });
});
