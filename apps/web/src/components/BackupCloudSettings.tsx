import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { apiErrorCode, apiErrorMessage } from "../lib/api";
import { readDestination, saveDestination, testDestination } from "../lib/backupcloud";
import {
  CLOUD_GUIDE_URL,
  CLOUD_KEY_NOTE,
  CLOUD_PROVIDERS,
  DEFAULT_PREFIX,
  DESTINATION_FILE,
  FETCH_COMMAND,
  KEEP_IN_CLOUD_MAX,
  LIST_CLOUD_COMMAND,
  LOCK_DAYS_MAX,
  NEW_SERVER_FETCH_COMMAND,
  NEW_SERVER_LIST_COMMAND,
  cloudStatusLine,
  defaultEndpoint,
  destinationFileTemplate,
  destinationRefusal,
  lockConfirmSentence,
  lockUntilDate,
  parseDays,
  sameDestination,
  testPassedSentence,
  type CloudProvider,
  type HostBackupDestination,
  type HostBackupDestinationInput,
} from "../lib/backupcloudview";
import type { HostBackups } from "../lib/backupview";
import { COPIED_NOTICE, CopyableValue } from "./CopyableValue";
import { LoadRetry } from "./LoadRetry";
import { Button, Field, Input, Loading, Select } from "./ui";

const toneClass = { ok: "text-ink-heading", neutral: "text-ink-secondary", warning: "text-amber-300", problem: "text-danger" } as const;

type Draft = {
  provider: CloudProvider;
  endpoint: string;
  bucket: string;
  region: string;
  prefix: string;
  access_key_id: string;
  account_name: string;
  lock: string;
  keep: string;
};
type Result = { ok: boolean; text: string };

function draftOf(d: HostBackupDestination | null): Draft {
  const provider: CloudProvider = d && d.provider !== "none" ? d.provider : "s3";
  return {
    provider,
    endpoint: d?.endpoint ?? defaultEndpoint(provider),
    bucket: d?.bucket ?? "",
    region: d?.region ?? (provider === "s3" ? "us-east-1" : ""),
    prefix: d?.prefix ?? DEFAULT_PREFIX,
    access_key_id: d?.access_key_id ?? "",
    account_name: d?.account_name ?? "",
    lock: String(d?.lock_days ?? 0),
    keep: String(d?.keep_in_cloud ?? 0),
  };
}

function Command({ value, label, testId }: { value: string; label: string; testId: string }) {
  const [notice, setNotice] = useState("");
  return (
    <div>
      <CopyableValue value={value} label={label} data-testid={testId} onNotice={(r) => setNotice(r === COPIED_NOTICE ? r : "Select the command and copy it manually.")} />
      {notice && <p role="status" className="mt-1 text-xs text-ink-tertiary">{notice}</p>}
    </div>
  );
}

/**
 * BKP-UX-2 D13: Settings, Backups, "Cloud copy". Deployment administrators only (the parent section is
 * shown to no one else). Every verified backup is copied, encrypted, to the destination set here. The
 * secret is write-only: the console never receives it, it only learns whether one is saved.
 */
export function BackupCloudSettings({ backups }: { backups: HostBackups | null }) {
  const [destination, setDestination] = useState<HostBackupDestination | null>(null);
  const [loadError, setLoadError] = useState("");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<Draft>(draftOf(null));
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState<"" | "save" | "test" | "off">("");
  const [result, setResult] = useState<Result | null>(null);
  const [confirmOff, setConfirmOff] = useState(false);
  // F1: a save that raises lock days waits here for a confirmation.
  const [confirmLock, setConfirmLock] = useState(false);
  const alive = useRef(true);
  const titleId = useId();
  const restoreId = useId();

  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const load = useCallback(async () => {
    setLoadError("");
    try {
      const { data, error } = await readDestination();
      if (!alive.current) return;
      if (error || !data) { setLoadError(apiErrorMessage(error, "The cloud copy settings could not be read.")); return; }
      setDestination(data);
    } catch {
      if (alive.current) setLoadError("The cloud copy settings could not be read.");
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const startEditing = () => { setDraft(draftOf(destination?.configured ? destination : null)); setSecret(""); setResult(null); setConfirmOff(false); setEditing(true); };
  const change = (key: keyof Draft, value: string) => {
    setDraft((d) => {
      const next = { ...d, [key]: value };
      // F12: a filled-in endpoint follows the region or account it was made from.
      if (key === "region" && d.provider === "s3" && d.endpoint === defaultEndpoint("s3", d.region)) next.endpoint = defaultEndpoint("s3", value);
      if (key === "account_name" && d.provider === "azure" && d.endpoint === defaultEndpoint("azure", "", d.account_name)) next.endpoint = defaultEndpoint("azure", "", value);
      return next;
    });
    setResult(null);
    setConfirmLock(false);
  };
  const chooseProvider = (provider: CloudProvider) => {
    setDraft((d) => ({ ...d, provider, endpoint: defaultEndpoint(provider, provider === "s3" ? d.region || "us-east-1" : "", d.account_name), region: provider === "s3" ? d.region || "us-east-1" : "", lock: provider === "gcs" ? "0" : d.lock }));
    setSecret("");
    setResult(null);
  };

  const lockDays = parseDays(draft.lock, LOCK_DAYS_MAX);
  const keepInCloud = parseDays(draft.keep, KEEP_IN_CLOUD_MAX);
  const identity = { provider: draft.provider, endpoint: draft.endpoint.trim(), bucket: draft.bucket.trim(), region: draft.provider === "azure" ? "" : draft.region.trim(), prefix: draft.prefix.trim(), access_key_id: draft.provider === "azure" ? "" : draft.access_key_id.trim(), account_name: draft.provider === "azure" ? draft.account_name.trim() : "" };
  const savedLock = destination?.configured ? destination.lock_days : 0;
  const raisesLock = lockDays !== null && lockDays > savedLock;
  const sameIdentity = Boolean(destination?.configured && destination.credentials_configured && sameDestination(identity, destination));
  // F1: raising lock days needs the secret typed again, as a new destination does.
  const savedSecretApplies = sameIdentity && !raisesLock;
  const secretNeeded = !savedSecretApplies;
  const prefixMissing = identity.prefix === "";
  const blocked = lockDays === null || keepInCloud === null || prefixMissing;

  const body = (): HostBackupDestinationInput => {
    const out: HostBackupDestinationInput = { provider: draft.provider, endpoint: identity.endpoint, bucket: identity.bucket, prefix: identity.prefix, lock_days: lockDays ?? 0, keep_in_cloud: keepInCloud ?? 0 };
    if (draft.provider === "azure") {
      out.account_name = identity.account_name;
      if (secret) out.account_key = secret;
    } else {
      if (identity.region) out.region = identity.region;
      out.access_key_id = identity.access_key_id;
      if (secret) out.secret_access_key = secret;
    }
    return out;
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const test = (event.nativeEvent as SubmitEvent).submitter?.getAttribute("data-action") === "test";
    if (busy || blocked || lockDays === null || keepInCloud === null) return;
    if (!test && raisesLock && !confirmLock) { setConfirmLock(true); return; }
    await send(test);
  };

  const send = async (test: boolean) => {
    if (lockDays === null || keepInCloud === null) return;
    setConfirmLock(false);
    setBusy(test ? "test" : "save");
    setResult(null);
    try {
      if (test) {
        const { data, error } = await testDestination(body());
        if (!alive.current) return;
        if (error || !data) { setResult({ ok: false, text: destinationRefusal(apiErrorCode(error), (error as { error?: { message?: string } } | undefined)?.error?.message, true) }); return; }
        setResult({ ok: true, text: testPassedSentence(data.can_delete, keepInCloud) });
        return;
      }
      const { data, error } = await saveDestination(body());
      if (!alive.current) return;
      if (error || !data) { setResult({ ok: false, text: destinationRefusal(apiErrorCode(error), (error as { error?: { message?: string } } | undefined)?.error?.message, false) }); return; }
      setDestination(data);
      setSecret("");
      setEditing(false);
      setResult({ ok: true, text: "Saved. The next verified backup is copied to this destination, encrypted." });
    } catch {
      if (alive.current) setResult({ ok: false, text: test ? "Could not reach the API. The test was not run." : "Could not reach the API. The destination was not saved." });
    } finally {
      if (alive.current) setBusy("");
    }
  };

  const turnOff = async () => {
    setBusy("off");
    setResult(null);
    try {
      const { data, error } = await saveDestination({ provider: "none" });
      if (!alive.current) return;
      if (error || !data) { setResult({ ok: false, text: destinationRefusal(apiErrorCode(error), undefined, false) }); return; }
      setDestination(data);
      setEditing(false);
      setConfirmOff(false);
      setResult({ ok: true, text: "Cloud copies are off. The copies already in the cloud stay there; Tunnex does not delete them." });
    } catch {
      if (alive.current) setResult({ ok: false, text: "Could not reach the API. Cloud copies are still on." });
    } finally {
      if (alive.current) setBusy("");
    }
  };

  const line = destination ? cloudStatusLine(destination, backups?.cloud) : null;
  const configured = Boolean(destination?.configured);
  const providerLabel = CLOUD_PROVIDERS.find((p) => p.value === destination?.provider)?.label;

  return (
    <section aria-labelledby={titleId} className="space-y-3" data-testid="backup-cloud">
      <h3 id={titleId} className="text-sm font-semibold text-ink-heading">Cloud copy</h3>
      {loadError && <LoadRetry error={loadError} onRetry={() => void load()} />}
      {!destination && !loadError && <Loading label="Reading the cloud copy settings…" />}
      {line && <p role={line.role} data-testid="backup-cloud-status" data-tone={line.tone} className={`text-sm font-semibold ${toneClass[line.tone]}`}>{line.text}</p>}
      {destination && !editing && (
        <div className="space-y-2">
          {configured ? (
            <dl className="tnx-resource-facts tnx-resource-facts-single" data-testid="backup-cloud-destination">
              <div><dt>Destination</dt><dd>{providerLabel}: <code>{destination.bucket}{destination.prefix ? `/${destination.prefix}` : ""}</code> at <code>{destination.endpoint}</code></dd></div>
              <div><dt>Locked</dt><dd>{destination.lock_days > 0 ? `Each copy is locked for ${destination.lock_days} days: nobody holding Tunnex's credentials can delete or change it before then.` : "Copies are not locked."}</dd></div>
              <div><dt>Kept in the cloud</dt><dd>{destination.keep_in_cloud > 0 ? `The newest ${destination.keep_in_cloud} scheduled copies; Tunnex deletes older scheduled copies it made. Manual and before-upgrade copies are never deleted.` : "Every copy. Tunnex never deletes from the cloud."}</dd></div>
            </dl>
          ) : (
            <p className="text-sm text-ink-secondary">Copy every verified backup to Amazon S3 (or an S3-compatible service), Google Cloud Storage or Azure Blob Storage, so a lost server does not take its backups with it.</p>
          )}
          <div className="flex flex-wrap gap-3">
            <Button type="button" variant={configured ? "ghost" : "primary"} onClick={startEditing}>{configured ? "Change destination" : "Set up cloud copies"}</Button>
            {configured && !confirmOff && <Button type="button" variant="danger" onClick={() => setConfirmOff(true)}>Turn off cloud copies</Button>}
          </div>
          {confirmOff && (
            <div role="alertdialog" aria-label="Turn off cloud copies" className="space-y-2" data-testid="backup-cloud-confirm-off">
              <p className="text-sm text-ink-secondary">New backups will stay on this server only. The copies already in the cloud stay there.</p>
              <div className="flex flex-wrap gap-3">
                <Button type="button" variant="danger" disabled={busy !== ""} onClick={() => void turnOff()}>{busy === "off" ? "Turning off…" : "Turn off"}</Button>
                <Button type="button" variant="ghost" disabled={busy !== ""} onClick={() => setConfirmOff(false)}>Keep them on</Button>
              </div>
            </div>
          )}
        </div>
      )}
      {destination && editing && (
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => void submit(e)} data-testid="backup-cloud-form">
          <Field label="Provider">
            <Select value={draft.provider} disabled={busy !== ""} onChange={(e) => chooseProvider(e.target.value as CloudProvider)}>
              {CLOUD_PROVIDERS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
            </Select>
          </Field>
          <Field label="Endpoint"><Input required type="url" disabled={busy !== ""} value={draft.endpoint} onChange={(e) => change("endpoint", e.target.value)} /></Field>
          <Field label={draft.provider === "azure" ? "Container" : "Bucket"}><Input required disabled={busy !== ""} value={draft.bucket} onChange={(e) => change("bucket", e.target.value)} /></Field>
          <Field label="Prefix"><Input required disabled={busy !== ""} value={draft.prefix} onChange={(e) => change("prefix", e.target.value)} /></Field>
          {draft.provider !== "azure" ? (
            <>
              <Field label={draft.provider === "gcs" ? "Region (optional)" : "Region"}><Input required={draft.provider === "s3"} disabled={busy !== ""} value={draft.region} onChange={(e) => change("region", e.target.value)} /></Field>
              <Field label={draft.provider === "gcs" ? "HMAC access key ID" : "Access key ID"}><Input required autoComplete="off" disabled={busy !== ""} value={draft.access_key_id} onChange={(e) => change("access_key_id", e.target.value)} /></Field>
            </>
          ) : (
            <Field label="Storage account name"><Input required autoComplete="off" disabled={busy !== ""} value={draft.account_name} onChange={(e) => change("account_name", e.target.value)} /></Field>
          )}
          <Field label={draft.provider === "azure" ? "Storage account key" : draft.provider === "gcs" ? "HMAC secret" : "Secret access key"}>
            <Input type="password" autoComplete="new-password" required={secretNeeded} disabled={busy !== ""} value={secret} placeholder={savedSecretApplies ? "Saved. Type a new one to replace it." : ""} onChange={(e) => { setSecret(e.target.value); setResult(null); }} />
          </Field>
          {destination.configured && destination.credentials_configured && !savedSecretApplies && <p className="text-xs text-ink-tertiary sm:col-span-2" data-testid="backup-cloud-secret-again">{sameIdentity && raisesLock ? "Raising lock days makes every new copy impossible to delete for longer: type the secret again to confirm it." : "The destination changed, so the saved secret is not used for it. Type the secret for this destination."}</p>}
          <Field label="Lock each copy for (days)">
            <Input type="number" inputMode="numeric" min={0} max={LOCK_DAYS_MAX} step={1} disabled={busy !== "" || draft.provider === "gcs"} aria-invalid={lockDays === null} value={draft.lock} onChange={(e) => change("lock", e.target.value)} />
          </Field>
          <Field label="Scheduled copies to keep in the cloud (0 keeps all)">
            <Input type="number" inputMode="numeric" min={0} max={KEEP_IN_CLOUD_MAX} step={1} disabled={busy !== ""} aria-invalid={keepInCloud === null} value={draft.keep} onChange={(e) => change("keep", e.target.value)} />
          </Field>
          <div className="space-y-1 text-xs text-ink-tertiary sm:col-span-2">
            {draft.provider === "gcs"
              ? <p data-testid="backup-cloud-gcs-lock">Google Cloud Storage cannot lock each copy through this connection. Give the bucket a retention policy instead, as the guide shows.</p>
              : draft.provider === "azure"
                ? <p data-testid="backup-cloud-azure-lock">Locked copies cannot be deleted or changed before the days pass, by anyone, you included: an account key could remove a weaker lock. The container must have version-level immutability turned on. 0 does not lock.</p>
                : <p>Locked copies cannot be deleted or changed before the days pass, by anyone holding these credentials. The bucket must have Object Lock turned on. 0 does not lock.</p>}
            <p>Tunnex needs permission to delete only when it keeps a number of copies; it never deletes manual or before-upgrade copies.</p>
            {lockDays === null && <p className="text-danger">Lock days is a whole number from 0 to {LOCK_DAYS_MAX}.</p>}
            {prefixMissing && <p className="text-danger" data-testid="backup-cloud-prefix-required">Give the copies a prefix of their own, such as {DEFAULT_PREFIX}, so nothing else in the bucket is listed or touched.</p>}
            {keepInCloud === null && <p className="text-danger">Keep in the cloud is a whole number from 0 to {KEEP_IN_CLOUD_MAX}.</p>}
          </div>
          <div className="flex flex-wrap gap-3 sm:col-span-2">
            <Button type="submit" data-action="test" variant="ghost" disabled={busy !== "" || blocked}>{busy === "test" ? "Testing…" : "Test connection"}</Button>
            <Button type="submit" data-action="save" disabled={busy !== "" || blocked}>{busy === "save" ? "Saving…" : "Save"}</Button>
            <Button type="button" variant="ghost" disabled={busy !== ""} onClick={() => { setEditing(false); setResult(null); setConfirmLock(false); }}>Cancel</Button>
          </div>
          {confirmLock && lockDays !== null && (
            <div role="alertdialog" aria-label="Confirm lock days" className="space-y-2 sm:col-span-2" data-testid="backup-cloud-confirm-lock">
              <p className="text-sm text-amber-300">{lockConfirmSentence(draft.provider, lockDays)}</p>
              <div className="flex flex-wrap gap-3">
                <Button type="button" disabled={busy !== ""} onClick={() => void send(false)}>{`Lock copies until ${lockUntilDate(lockDays)}`}</Button>
                <Button type="button" variant="ghost" disabled={busy !== ""} onClick={() => setConfirmLock(false)}>Cancel</Button>
              </div>
            </div>
          )}
        </form>
      )}
      {result && <p role={result.ok ? "status" : "alert"} data-testid="backup-cloud-result" className={`text-sm ${result.ok ? "text-ink-heading" : "text-danger"}`}>{result.text}</p>}
      <p className="text-sm text-ink-secondary" data-testid="backup-cloud-key-note">{CLOUD_KEY_NOTE}</p>
      {configured && destination && (
        <div className="space-y-2" aria-labelledby={restoreId}>
          <h4 id={restoreId} className="text-sm font-semibold text-ink-heading">Restore from the cloud</h4>
          <p className="text-sm text-ink-secondary">On this server, list the backups in the cloud and fetch one into the backups directory. The fetch checks it and prints the restore command to run next.</p>
          <Command value={LIST_CLOUD_COMMAND} label="Copy list command" testId="backup-cloud-list-command" />
          <Command value={FETCH_COMMAND} label="Copy fetch command" testId="backup-cloud-fetch-command" />
          <p className="text-sm text-ink-secondary">On a new server, install the same release, put the master key in place, and save this file as <code>{DESTINATION_FILE}</code> with the secret filled in (<code>chmod 600</code>). Then:</p>
          <pre className="overflow-x-auto rounded-md border border-line p-2 text-xs" data-testid="backup-cloud-destination-file">{destinationFileTemplate(destination)}</pre>
          <Command value={NEW_SERVER_LIST_COMMAND} label="Copy list command for a new server" testId="backup-cloud-new-list-command" />
          <Command value={NEW_SERVER_FETCH_COMMAND} label="Copy fetch command for a new server" testId="backup-cloud-new-fetch-command" />
          <p className="text-sm"><a className="text-brand underline" href={CLOUD_GUIDE_URL} target="_blank" rel="noreferrer">Read how to set up each provider, with the permissions to grant</a></p>
        </div>
      )}
    </section>
  );
}
