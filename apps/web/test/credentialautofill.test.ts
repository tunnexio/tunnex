import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { stripJsComments } from "./support/source";

// ⛔ THE BROWSER TREATED AN OAuth CREDENTIAL FORM AS A LOGIN FORM.
//
// Found on the enterprise review stack: the Google client-ID box was prefilled with the
// signed-in admin's EMAIL and the secret box with a SAVED PASSWORD, both in autofill-blue —
// one un-noticed Save away from writing them into a live IdP config.
//
// ⛔ AND THE CAUSE WAS ORDER, NOT MARKUP. `SsoProvider` renders once per provider from ONE
// component, so Google's and Microsoft's fields were byte-identical. Chrome fills the FIRST
// text+password pair on a page as a login form, and `google` is first in PROVIDERS. Microsoft
// looked immune only because Chrome fills one pair per page.
//
//   FIXING ONLY THE PROVIDER THAT VISIBLY MISBEHAVED WOULD HAVE MOVED THE BUG, NOT REMOVED IT
//   — reordering PROVIDERS would have handed it straight to Microsoft.
//
// So the guard is a CENSUS, not a case: every password input in the app must declare what it
// is, and a new one cannot ship silently. The census found FIVE password inputs and ZERO
// autocomplete attributes — the OAuth secret was the one being exploited, but none of them
// were telling the browser anything.
const SRC = join(__dirname, "..", "src");

/** ⛔ Every read goes through the stripper — a COMMENTED-OUT `<input type="password">` is not a
 *  password input, and counting one would let a real unlabelled input hide behind the vacuity floor. */
function read(f: string): string {
  return stripJsComments(readFileSync(f, "utf8"));
}

function tsxFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((e) => {
    const p = join(dir, e);
    return statSync(p).isDirectory()
      ? tsxFiles(p)
      : p.endsWith(".tsx")
        ? [p]
        : [];
  });
}

/**
 * One `<Input .../>` or `<input .../>` element's attribute text.
 *
 * NOT `[^>]*?` — JSX attributes contain `>` inside arrow functions
 * (`onChange={(e) => …}`), so an exclusion class matches nothing at all. The vacuity floor
 * below caught exactly that on the first run: 0 password inputs found in a tree with 5.
 * Non-greedy to the first `/>` instead; `=>` cannot contain `/>`.
 */
function inputElements(src: string): string[] {
  return [...src.matchAll(/<[Ii]nput\b([\s\S]*?)\/>/g)].map((m) => m[1]);
}

const files = tsxFiles(SRC);

describe("every password input declares what it is to the browser", () => {
  it("finds the password inputs at all (vacuity floor)", () => {
    // If this drops to zero the census is measuring nothing and every assertion below
    // passes for free — the failure mode this repo has filed four times.
    const total = files
      .flatMap((f) => inputElements(read(f)))
      .filter((a) => /type=["']password["']/.test(a));
    expect(total.length).toBeGreaterThanOrEqual(5);
  });

  it("⛔ no password input is left without an autoComplete", () => {
    const offenders: string[] = [];
    for (const f of files) {
      for (const attrs of inputElements(read(f))) {
        if (!/type=["']password["']/.test(attrs)) continue;
        if (!/autoComplete=/.test(attrs)) {
          offenders.push(f.replace(SRC, "src"));
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  // ⛔ SSO-UX-1 D3: THE SECRETS OF COMPANY SIGN-IN AND DIRECTORY SYNC ARE ONE COMPONENT, `SecretInput`.
  //
  // `autoComplete="new-password"` was the first fix here, and it stopped the SAVED-password fill. It
  // did not stop every fill: on the demo deployment Chrome put 40 characters into a directory client
  // secret by itself, and a wrong secret could be saved without the administrator typing it.
  //
  // The field stays a password field, because nothing a password field protects may be given up (no
  // copy or drag of the value, nothing read out, secure input, masking that needs no stylesheet). What
  // changed is that it REFUSES A FILL WHERE IT ARRIVES: a change is accepted only directly after the
  // browser's own, TRUSTED event that says the person is putting something in (a `beforeinput` of a
  // typing, composition, paste, drop, undo or deletion kind; a paste; a drop; a composition). Key
  // events do not count, and neither does anything a script dispatched. A value that changes without
  // such an event was put there by a browser or an extension; the field is cleared and the caller is
  // never handed that value. Its name is different on every mount. The behaviour is tested in
  // test/ssoux1.test.tsx; this census makes sure no secret in these two files is anything else, and
  // that the component keeps its attributes and its rule.
  const SSO_FILES = [
    join(SRC, "pages", "Settings.tsx"),
    join(SRC, "components", "SsoConnections.tsx"),
  ];

  it("⛔ Settings and the connection wizard hold no password input", () => {
    for (const f of SSO_FILES) {
      const src = read(f);
      expect(src, f.replace(SRC, "src")).not.toMatch(/type=["']password["']/);
      expect(src, f.replace(SRC, "src")).not.toMatch(/autoComplete="(new|current)-password"/);
    }
  });

  it("⛔ every secret in Settings and the connection wizard is a SecretInput", () => {
    // One element per secret: Google and Microsoft sign-in share one, the Entra directory has one,
    // the wizard has one. A secret added as a plain <Input> fails here.
    const secretAttr = /client-secret|client_secret|clientSecret/;
    const found: string[] = [];
    for (const f of SSO_FILES) {
      for (const [, tag, attrs] of read(f).matchAll(
        /<(SecretInput|[Ii]nput)\b([\s\S]*?)\/>/g,
      )) {
        if (!secretAttr.test(attrs)) continue;
        found.push(`${f.replace(SRC, "src")}:${tag}`);
      }
    }
    expect(found.sort()).toEqual([
      "src/components/SsoConnections.tsx:SecretInput",
      "src/pages/Settings.tsx:SecretInput",
      "src/pages/Settings.tsx:SecretInput",
    ]);
  });

  it("⛔ SecretInput is a password field that tells the managers to stay away and refuses a fill", () => {
    const ui = read(join(SRC, "components", "ui.tsx"));
    const body = ui.slice(
      ui.indexOf("export function SecretInput"),
      ui.indexOf("export function StatusDot"),
    );
    expect(body.length).toBeGreaterThan(0);
    expect(body).toMatch(/type="password"/);
    expect(body).not.toMatch(/type="text"/);
    expect(body).toMatch(/autoComplete="new-password"/);
    expect(body).not.toMatch(/current-password/);
    expect(body).toMatch(/spellCheck=\{false\}/);
    for (const attr of [
      'data-1p-ignore=""',
      'data-lpignore="true"',
      'data-bwignore=""',
      'data-form-type="other"',
    ])
      expect(body).toContain(attr);
    // The fixed attributes come after the caller's props, so a caller cannot undo them.
    expect(body.indexOf("{...props}")).toBeGreaterThan(-1);
    expect(body.indexOf("{...props}")).toBeLessThan(body.indexOf('type="password"'));
    // The caller's onChange is reached only through the component's own handler, which is where a
    // fill is refused. Intent comes from native listeners that check trust, never from a React key
    // handler: Chrome's autofill and extensions dispatch key events before they fill.
    expect(body).toMatch(/onChange=\{change\}/);
    expect(body).not.toMatch(/onKeyDown|onKeyPress|onPaste=|onDrop=|onCompositionStart=/);
    expect(body).toMatch(/addEventListener\("beforeinput"/);
    expect(body).toMatch(/secretInputTrust\.isTrusted\(event\)/);
    // The seam that lets a test stand in for the browser is assigned nowhere in the product.
    for (const f of files)
      expect(read(f), f.replace(SRC, "src")).not.toMatch(/secretInputTrust\.isTrusted\s*=[^=]/);
    // Masking is the browser's, not a stylesheet's: the CSS that hid a text field's characters is gone.
    const css = readFileSync(join(SRC, "index.css"), "utf8");
    expect(css).not.toMatch(/text-security/);
    expect(css).not.toMatch(/tnx-secret-input/);
  });

  it("⛔ a NON-login secret elsewhere never claims to be a password the browser may fill", () => {
    // The other secret fields of the console (AI providers, email delivery, recording storage, IPsec,
    // the relay) are still password inputs; SSO-UX-1 D3 leaves them. For those the old rule holds:
    // `current-password` only where the allow-list below says so, and never no autocomplete at all
    // (the census above).
    const relay = inputElements(
      read(join(SRC, "components", "RelayFallbackSettings.tsx")),
    ).filter((a) => /type=["']password["']/.test(a));
    expect(relay.length).toBeGreaterThan(0);
    for (const attrs of relay) {
      expect(attrs).toMatch(/autoComplete="new-password"/);
      expect(attrs).not.toMatch(/autoComplete="current-password"/);
    }
  });

  it("⛔ the OAuth client ID is not offered as a username", () => {
    // This is the field that was being filled with the admin's email address.
    const settings = read(join(SRC, "pages", "Settings.tsx"));
    const clientId = inputElements(settings).filter((a) =>
      /oauth-client-id/.test(a),
    );
    expect(clientId.length).toBe(1);
    expect(clientId[0]).toMatch(/autoComplete="off"/);
    expect(clientId[0]).not.toMatch(/autoComplete="(username|email)"/);
  });

  it("only the real sign-in form claims current-password", () => {
    // Signup / ResetPassword / AcceptInvite all CREATE a password; `new-password` stops a
    // manager filling the OLD one into a "choose a password" box.
    const current: string[] = [];
    for (const f of files) {
      for (const attrs of inputElements(read(f))) {
        if (/autoComplete="current-password"/.test(attrs)) {
          current.push(f.replace(SRC, "src"));
        }
      }
    }
    // ⭐ TWO FORMS LEGITIMATELY ASK FOR A CURRENT PASSWORD, and the second one is the forced first-login
    // change. `current-password` is the CORRECT token there per the HTML spec — the field genuinely is the
    // existing credential, and a password manager offering to fill it is helping rather than leaking.
    //
    // ⚠ THE GUARD STAYS AN ALLOW-LIST, not a rule that says "only Login". What it exists to catch is a
    // form that claims to be a sign-in when it is not — an invite-accept or a reset screen mislabelled
    // that way trains the browser to offer a credential on a page that should be minting a new one.
    // SA-UI-1 adds a third: re-entering the existing password to change the installation's Server Access
    // capability is a re-authentication of the current credential, not the creation of a new one.
    // AA-EN-1 adds a fourth for the same reason: re-running a failed upgrade from the Upgrade Center.
    // VAULT-UX-1 adds a fifth: re-entering the existing password to open a shared Vault credential.
    // RBAC-0 adds a sixth: the shared step-up field for role changes, deactivation, 2FA reset and
    // machine credentials — a re-authentication of the current credential.
    expect(current.sort()).toEqual([
      "src/components/ServerAccessInstallationSettings.tsx",
      "src/components/StepUp.tsx",
      "src/components/UpgradeCenter.tsx",
      "src/pages/ChangePassword.tsx",
      "src/pages/Login.tsx",
      "src/pages/Vault.tsx",
    ]);
  });
});
