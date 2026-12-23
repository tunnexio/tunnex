import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, apiErrorCode, apiErrorMessage, type ServerPasswordPolicy, type ServerPasswordPolicyInput } from "../lib/api";
import { resetPasswordRulesCache } from "../lib/passwordRules";
import { Button, ErrorText, Field, Input, Loading, Switch } from "./ui";

// PWD-POL-1 D10. Deployment-wide password policy, for server administrators.
const endpoint = "/api/v1/admin/password-policy" as const;
const toDraft = (v: ServerPasswordPolicy): ServerPasswordPolicyInput => ({ min_length: v.min_length, require_letters_and_numbers: v.require_letters_and_numbers, revision: v.revision });

export function PasswordPolicySettings({ canEdit }: { canEdit: boolean }) {
  const [view, setView] = useState<ServerPasswordPolicy | null>(null);
  const [draft, setDraft] = useState<ServerPasswordPolicyInput | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const [busy, setBusy] = useState<"load" | "save" | null>("load");
  const [attempt, setAttempt] = useState(0);
  const alive = useRef(false);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => {
    let current = true;
    setBusy("load"); setError(null); setView(null); setDraft(null);
    void api.GET(endpoint).then(({ data, error }) => {
      if (!current) return;
      if (!data || error) setError(apiErrorMessage(error, "Could not load the password policy."));
      else { setView(data); setDraft(toDraft(data)); }
    }).catch(() => { if (current) setError("Could not reach the server. Try again."); })
      .finally(() => { if (current) setBusy(null); });
    return () => { current = false; };
  }, [attempt]);

  const change = (patch: Partial<ServerPasswordPolicyInput>) => {
    setDraft(previous => previous ? { ...previous, ...patch } : previous);
    setResult(null); setError(null);
  };
  async function save(event: FormEvent) {
    event.preventDefault();
    if (!draft || !canEdit || busy) return;
    setBusy("save"); setError(null); setResult(null);
    try {
      const response = await api.PUT(endpoint, { body: draft });
      if (!alive.current) return;
      if (response.error || !response.data) {
        if (apiErrorCode(response.error) === "password_policy_changed") {
          setError("Someone else changed the password policy. The current policy is shown; make your change again.");
          setAttempt(value => value + 1);
        } else setError(apiErrorMessage(response.error, "Could not save the password policy."));
      } else {
        setView(response.data); setDraft(toDraft(response.data)); resetPasswordRulesCache();
        setResult("Password policy saved. It applies the next time someone sets a password.");
      }
    } catch {
      if (alive.current) setError("The response was interrupted. Reload to check whether the policy was saved.");
    } finally { if (alive.current) setBusy(null); }
  }

  if (busy === "load") return <Loading label="Loading password policy…" />;
  if (!view || !draft) return <div><ErrorText>{error}</ErrorText><Button variant="ghost" onClick={() => setAttempt(value => value + 1)}>Retry password policy</Button></div>;
  const disabled = !canEdit || busy !== null;
  const minValid = Number.isInteger(draft.min_length) && draft.min_length >= 12 && draft.min_length <= 64;
  const changed = JSON.stringify(draft) !== JSON.stringify(toDraft(view));
  return <div className="space-y-6">
    <div className="space-y-1 border-b border-line pb-5">
      <h3 className="text-sm font-semibold text-ink-heading">Password rules for this server</h3>
      <p className="text-sm text-ink-secondary">Applies the next time someone sets a password: signing up, accepting an invitation, resetting or changing it. Existing passwords keep working. People who sign in through SSO are not affected.</p>
      <p className="text-xs text-ink-tertiary">{view.revision === 0 ? "Using the defaults. Saving here sets a policy for every organization on this server." : "Using the policy saved here."}</p>
    </div>
    {!canEdit && <p className="text-sm text-warn">Verify your email and change your initial password to edit server settings.</p>}
    <form onSubmit={event => void save(event)} className="space-y-5">
      <Field label="Minimum length">
        <Input aria-label="Minimum length" type="number" min={12} max={64} step={1} value={Number.isNaN(draft.min_length) ? "" : draft.min_length} onChange={event => change({ min_length: event.target.valueAsNumber })} disabled={disabled} required />
      </Field>
      <p className="text-xs text-ink-tertiary">Between 12 and 64 characters. Longer is stronger; a long passphrase of ordinary words is easy to remember.</p>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><p className="text-sm font-medium text-ink-heading">Require letters and numbers</p><p className="text-xs text-ink-secondary">Off by default. Turn on if an audit asks for it.</p></div>
        <Switch label="Require letters and numbers" checked={draft.require_letters_and_numbers} disabled={disabled} onChange={() => change({ require_letters_and_numbers: !draft.require_letters_and_numbers })} />
      </div>
      <p className="rounded-md border border-line bg-surface-inset p-3 text-xs text-ink-body">Always on: common and easy-to-guess passwords are refused, and so are passwords that contain the person's email name or name. At most {view.max_length} characters.</p>
      {!minValid && <ErrorText>The minimum length must be between 12 and 64.</ErrorText>}
      <ErrorText>{error}</ErrorText>
      {result && <p role="status" className="rounded-md border border-line bg-surface-inset p-3 text-sm text-ink-body">{result}</p>}
      <div className="flex flex-wrap items-center gap-3 border-t border-line pt-5">
        <Button type="submit" disabled={disabled || !changed || !minValid}>{busy === "save" ? "Saving…" : "Save changes"}</Button>
        <Button type="button" variant="ghost" disabled={disabled} onClick={() => setAttempt(value => value + 1)}>Reload saved policy</Button>
      </div>
    </form>
  </div>;
}
