import { useEffect, useState } from "react";
import { api, type PasswordPolicyRules } from "./api";

// PWD-POL-1 D8. The rules a password form shows before submit. The server stays
// the judge: these only let a person see what is asked while typing.

export const DEFAULT_PASSWORD_RULES: PasswordPolicyRules = { min_length: 12, max_length: 128, require_letters_and_numbers: false };

let cached: Promise<PasswordPolicyRules> | null = null;

/** Reads the public rules once per page load. Falls back to the defaults. */
export function loadPasswordRules(): Promise<PasswordPolicyRules> {
  cached ??= api.GET("/api/v1/auth/password-policy")
    .then(({ data }) => data ?? DEFAULT_PASSWORD_RULES)
    .catch(() => DEFAULT_PASSWORD_RULES);
  return cached;
}

/** Test hook: forget the cached rules. */
export function resetPasswordRulesCache() { cached = null; }

export function usePasswordRules(): PasswordPolicyRules {
  const [rules, setRules] = useState(DEFAULT_PASSWORD_RULES);
  useEffect(() => {
    let live = true;
    void loadPasswordRules().then(r => { if (live) setRules(r); });
    return () => { live = false; };
  }, []);
  return rules;
}

/** Length in characters (code points), the way the server counts. */
export function passwordLength(pw: string): number { return [...pw].length; }

export type RuleCheck = { id: string; label: string; met: boolean };

export function checkPasswordRules(pw: string, rules: PasswordPolicyRules): RuleCheck[] {
  const n = passwordLength(pw);
  const out: RuleCheck[] = [{ id: "length", label: `At least ${rules.min_length} characters`, met: n >= rules.min_length && n <= rules.max_length }];
  if (rules.require_letters_and_numbers) out.push({ id: "letters-numbers", label: "Letters and numbers", met: /\p{L}/u.test(pw) && /\p{Nd}/u.test(pw) });
  return out;
}
