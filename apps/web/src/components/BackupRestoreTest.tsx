import { useEffect, useId, useRef, useState } from "react";
import { api, apiErrorCode, type HostBackups } from "../lib/api";
import {
  RESTORE_TEST_COMMAND,
  RESTORE_TEST_EXPLAINED,
  RESTORE_TEST_OFF_WARNING,
  RESTORE_TEST_SETTINGS,
  restoreTestLine,
  restoreTestRefusal,
  restoreTestSaved,
  type RestoreTestSetting,
} from "../lib/restoretestview";
import { COPIED_NOTICE, CopyableValue } from "./CopyableValue";
import { Button, Field, Select } from "./ui";

const toneClass = { ok: "text-ink-heading", neutral: "text-ink-secondary", problem: "text-danger" } as const;

type Result = { ok: boolean; text: string };

/**
 * BKP-UX-3 D11: Settings, Backups, next to the schedule. The last restore test the server recorded, and
 * how often one runs. The console cannot start a test (D8): the command is shown for the server.
 */
export function BackupRestoreTest({ backups, onSaved }: { backups: HostBackups; onSaved: (next: HostBackups) => void }) {
  const headingId = useId();
  const [draft, setDraft] = useState<RestoreTestSetting | null>(null);
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const [copied, setCopied] = useState("");
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const saved: RestoreTestSetting = backups.restore_test ?? "weekly";
  const chosen = draft ?? saved;
  const line = restoreTestLine(saved, backups.last_restore_test, backups.last_restore_test_skip);

  const save = async () => {
    setSaving(true);
    setResult(null);
    try {
      const { data, error, response } = await api.PUT("/api/v1/admin/backups/restore-test", { body: { restore_test: chosen } });
      if (!alive.current) return;
      if (error || !data) { setResult({ ok: false, text: restoreTestRefusal(apiErrorCode(error), response?.status) }); return; }
      setDraft(null);
      onSaved(data);
      setResult({ ok: true, text: restoreTestSaved(data.restore_test) });
    } catch {
      if (alive.current) setResult({ ok: false, text: "Could not reach the API. The setting was not saved." });
    } finally {
      if (alive.current) setSaving(false);
    }
  };

  return (
    <section aria-labelledby={headingId} className="space-y-3" data-testid="backup-restore-test">
      <h3 id={headingId} className="text-sm font-semibold text-ink-heading">Restore test</h3>
      {line && (
        <div className="space-y-1">
          <p role={line.role} data-testid="restore-test-line" data-tone={line.tone} className={`text-sm font-semibold ${toneClass[line.tone]}`}>{line.text}</p>
          {line.skipped && line.text !== line.skipped && <p className="text-sm text-ink-secondary" data-testid="restore-test-skipped">{line.skipped}</p>}
          {line.todo && (
            <div className="space-y-1">
              <p className="text-sm text-ink-secondary" data-testid="restore-test-todo">{line.todo}</p>
              <CopyableValue value={RESTORE_TEST_COMMAND} label="Copy restore test command" data-testid="restore-test-command" onNotice={(r) => setCopied(r === COPIED_NOTICE ? r : "Select the command and copy it manually.")} />
              {copied && <p role="status" className="text-xs text-ink-tertiary">{copied}</p>}
            </div>
          )}
        </div>
      )}
      <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); if (chosen !== saved) void save(); }}>
        <Field label="Test the newest backup">
          <Select width="auto" value={chosen} disabled={saving} onChange={(event) => { setDraft(event.target.value as RestoreTestSetting); setResult(null); }}>
            {RESTORE_TEST_SETTINGS.map((entry) => <option key={entry.value} value={entry.value}>{entry.label}</option>)}
          </Select>
        </Field>
        <p className="text-xs text-ink-tertiary">{RESTORE_TEST_EXPLAINED}</p>
        {chosen === "off" && <p role="note" data-testid="restore-test-off-warning" className="text-sm text-amber-300">{RESTORE_TEST_OFF_WARNING}</p>}
        <Button type="submit" disabled={saving || chosen === saved}>{saving ? "Saving…" : "Save"}</Button>
        {result && <p role={result.ok ? "status" : "alert"} data-testid="restore-test-result" className={`text-sm ${result.ok ? "text-ink-heading" : "text-danger"}`}>{result.text}</p>}
      </form>
      {!line?.todo && <p className="text-xs text-ink-tertiary">To test a backup now, on the server: <code>{RESTORE_TEST_COMMAND}</code></p>}
    </section>
  );
}
