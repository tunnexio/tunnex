import { Field, Input } from "./ui";
import { allowedDomainsNote, parseAllowedDomains } from "../lib/ssoview";

/**
 * SSO-SEC-1 D7: the allowed email domains of a Google configuration. The sentence under the field says
 * what the list as typed will do, so an empty field is never read as "anyone may sign in".
 */
export function SsoAllowedDomains({
  value,
  onChange,
  disabled,
}: {
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  return (
    <div className="space-y-1">
      <Field label="Google allowed email domains">
        <Input
          name="google-allowed-domains"
          autoComplete="off"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="example.com, example.org"
          disabled={disabled}
        />
      </Field>
      <p
        className="font-sans text-xs text-slate-400"
        data-testid="sso-domains-note"
      >
        {allowedDomainsNote(parseAllowedDomains(value))}
      </p>
    </div>
  );
}
