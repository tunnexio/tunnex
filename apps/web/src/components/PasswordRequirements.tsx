import { checkPasswordRules, passwordLength } from "../lib/passwordRules";
import type { PasswordPolicyRules } from "../lib/api";

/** PWD-POL-1 D8: the rules under a new-password field, marked as they are met. */
export function PasswordRequirements({ password, rules, id }: { password: string; rules: PasswordPolicyRules; id?: string }) {
  const checks = checkPasswordRules(password, rules);
  const tooLong = passwordLength(password) > rules.max_length;
  return <div id={id} className="mt-1.5 space-y-1 text-xs" aria-live="polite">
    <ul className="space-y-0.5">
      {checks.map(c => <li key={c.id} className={c.met ? "text-ok" : "text-ink-secondary"}>
        <span aria-hidden="true">{c.met ? "✓" : "○"}</span> {c.label}<span className="sr-only">{c.met ? " (met)" : " (not met yet)"}</span>
      </li>)}
    </ul>
    {tooLong && <p className="text-danger">Use at most {rules.max_length} characters.</p>}
    <p className="text-ink-tertiary">Avoid common passwords and your name or email.</p>
  </div>;
}
