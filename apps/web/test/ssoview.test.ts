import { describe, expect, it } from "vitest";
import {
  enabledLabel,
  secretNote,
  toggleReflectsServer,
} from "../src/lib/ssoview";

// ⛔ A CONTROL WHOSE DEFAULT READS AS A FACT.
//
// Google SSO rendered "Enabled" CHECKED and a dotted secret field on a provider the server answers
// `404 sso_not_configured` for. Microsoft rendered the identical box and identical dots — and IS
// configured. Visually indistinguishable, and one of them false.
//
// MEASURED: `useState(true)` checks the box before any load, and an unconfigured provider never
// calls `setEnabled`, so it stays checked; and `placeholder="••••••••"` rendered unconditionally.
// An admin concluded Google SSO was enabled with a stored secret. Neither was true.
//
// ⛔ EVERY TEST HERE ASSERTS **BOTH ARMS**. That is the whole point: a checkbox that is always
// checked cannot be told from one that is correctly checked, and a test that only exercises the
// configured arm would pass against the defect.
describe("enabledLabel — the toggle means different things per arm", () => {
  it("⛔ does NOT say 'Enabled' on an unconfigured provider", () => {
    // Nothing is stored, so the control can only express INTENT about the config being created.
    expect(enabledLabel(false)).toBe("Enable when saved");
    expect(enabledLabel(false)).not.toBe("Enabled");
  });

  it("says 'Enabled' on a configured provider, where it reflects stored state", () => {
    // The NEGATIVE arm alone would be satisfied by never saying "Enabled" at all.
    expect(enabledLabel(true)).toBe("Enabled");
  });

  it("the two arms are never the same string", () => {
    expect(enabledLabel(true)).not.toBe(enabledLabel(false));
  });
});

// SSO-UX-1 D6: the dots are gone. They were a placeholder shown only when a secret is stored, and they
// made an empty field look filled in. The same claim is now a sentence under the field, and the field
// itself never looks pre-filled in either arm (test/ssoux1.test.tsx asserts the empty placeholder).
describe("secretNote — a stored secret is stated in words, not as dots in the field", () => {
  it("⛔ says NOTHING about a stored secret when nothing is stored", () => {
    expect(secretNote(false)).toBe("");
  });

  it("says the stored secret is kept when the field is left empty", () => {
    expect(secretNote(true)).toBe("Leave empty to keep the stored secret.");
  });

  it("the two arms are never the same string", () => {
    expect(secretNote(true)).not.toBe(secretNote(false));
  });
});

describe("toggleReflectsServer", () => {
  it("⛔ is FALSE when unconfigured — the assertion that matters is the negative one", () => {
    // A boolean that is always true cannot be told from one that is correctly true, so this is
    // pinned in both directions rather than only where it is on.
    expect(toggleReflectsServer(false)).toBe(false);
    expect(toggleReflectsServer(true)).toBe(true);
  });
});
