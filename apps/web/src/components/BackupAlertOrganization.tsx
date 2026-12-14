import { useEffect, useId, useRef, useState } from "react";
import { api, apiErrorCode, type HostBackups } from "../lib/api";
import { Button, Field, Select } from "./ui";

type Option = { id: string; name: string };
type Result = { ok: boolean; text: string };

export function alertOrganizationRefusal(code: string | undefined): string {
  if (code === "alert_organization_not_allowed") return "Not saved: choose an organization in which you are an owner or administrator.";
  if (code === "host_backup_unavailable") return "Not saved: this server has no backup runner.";
  if (code === "invalid_request" || code === "validation_failed") return "Not saved: that organization does not exist.";
  return "Not saved.";
}

/**
 * BKP-UX-3 D9: backup alerts belong to the server and are recorded in ONE organization. Until one is
 * chosen it is the oldest organization a deployment administrator owns (the one created at first setup).
 */
export function BackupAlertOrganization({ backups, onSaved }: { backups: HostBackups; onSaved: (next: HostBackups) => void }) {
  const headingId = useId();
  const [options, setOptions] = useState<Option[] | null>(null);
  const [editing, setEditing] = useState(false);
  const [chosen, setChosen] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const current = backups.alert_organization;

  const startEditing = async () => {
    setEditing(true);
    setResult(null);
    setChosen(current?.id ?? "");
    try {
      const { data } = await api.GET("/api/v1/organizations");
      if (!alive.current) return;
      setOptions((data ?? []).map((org) => ({ id: org.id, name: org.name })));
    } catch {
      if (alive.current) { setOptions([]); setResult({ ok: false, text: "Your organizations could not be read." }); }
    }
  };
  const save = async () => {
    setBusy(true);
    setResult(null);
    try {
      const { data, error } = await api.PUT("/api/v1/admin/backups/alert-organization", { body: { organization_id: chosen } });
      if (!alive.current) return;
      if (error || !data) { setResult({ ok: false, text: alertOrganizationRefusal(apiErrorCode(error)) }); return; }
      onSaved(data);
      setEditing(false);
      setResult({ ok: true, text: `Saved. Backup alerts now go to ${data.alert_organization?.name ?? "that organization"}.` });
    } catch {
      if (alive.current) setResult({ ok: false, text: "Could not reach the API. Nothing was saved." });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <section aria-labelledby={headingId} className="space-y-2" data-testid="backup-alert-organization">
      <h3 id={headingId} className="text-sm font-semibold text-ink-heading">Where backup alerts go</h3>
      <p className="text-sm text-ink-secondary" data-testid="backup-alert-organization-line">
        {current
          ? <>Backup alerts are recorded in Alerts of <strong>{current.name}</strong>, and only there.</>
          : "No organization receives backup alerts: no deployment administrator owns one."}
      </p>
      {!editing && <Button type="button" variant="ghost" onClick={() => void startEditing()}>Change</Button>}
      {editing && (
        <form className="space-y-2" onSubmit={(event) => { event.preventDefault(); if (chosen && chosen !== current?.id) void save(); }}>
          <Field label="Organization that receives backup alerts">
            <Select width="auto" value={chosen} disabled={busy || options === null} onChange={(event) => { setChosen(event.target.value); setResult(null); }}>
              {!current && <option value="">Choose…</option>}
              {(options ?? []).map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
            </Select>
          </Field>
          <p className="text-xs text-ink-tertiary">Only an organization in which you are an owner or administrator. Alerts the previous one had are closed there.</p>
          <div className="flex gap-2">
            <Button type="submit" disabled={busy || !chosen || chosen === current?.id}>{busy ? "Saving…" : "Save"}</Button>
            <Button type="button" variant="ghost" disabled={busy} onClick={() => { setEditing(false); setResult(null); }}>Cancel</Button>
          </div>
        </form>
      )}
      {result && <p role={result.ok ? "status" : "alert"} data-testid="backup-alert-organization-result" className={`text-sm ${result.ok ? "text-ink-heading" : "text-danger"}`}>{result.text}</p>}
    </section>
  );
}
