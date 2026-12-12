import { Link, useSearchParams } from "react-router-dom";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, loadOne, type AuditLogEntry, type Member } from "../lib/api";
import { useOrg } from "../lib/useOrg";
import { useAuth } from "../lib/auth";
import { relativeAge } from "../lib/format";
import { BEAM_ACTION_FAMILY, UNATTRIBUTED_NOTE, VAULT_ACTION_FAMILY, VAULT_AUDIT_ACTIONS, auditActionLabel, auditActionQuery, auditChangeConsequence, auditChangeLabel, auditDetailLabel, auditDetailText, auditTargetKind, auditTargetLabel, resolveActor, unattributedCount, vaultAuditDetails } from "../lib/auditview";
import { collectForExport, downloadCSV, exportNote, toCSV, type ExportPage } from "../lib/csvexport";
import { Button, DataTable, ErrorText, Input, Loading, Select, RefreshButton } from "../components/ui";
import { LoadRetry } from "../components/LoadRetry";
import { ResourceSummary } from "../components/ResourceSummary";
import AppAccessPagination from "../components/AppAccessPagination";
import AppAccessEmptyState from "../components/AppAccessEmptyState";
import { BEAM_AUDIT_ACTIONS, beamAuditDetails } from "../lib/beam";
import { TerminalReplay } from "../components/TerminalReplay";
import "../network-workspaces.css";
import "../app-access-workspace.css";
import "../audit-workspace.css";
import { seesOrgAudit } from "../lib/navaccess";

type Filters = { actor: string; action: string; from: string; to: string; targetType: string; targetId: string };
const NO_FILTERS: Filters = { actor: "", action: "", from: "", to: "", targetType: "", targetId: "" };
type Cursor = Pick<AuditLogEntry, "id" | "created_at">;
type AuditPage = { rows: AuditLogEntry[]; hasNext: boolean };
type PageRequest = { filters: Filters; size: number; page: number; cursor?: Cursor };
const targetUUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Calendar days use the viewer's local zone; the end includes the complete selected day.
const dayStart = (day: string) => new Date(`${day}T00:00:00`).toISOString();
const dayEnd = (day: string) => new Date(`${day}T23:59:59.999`).toISOString();
function validCalendarDay(day: string) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const date = new Date(`${day}T00:00:00`);
  return Number.isFinite(date.getTime()) && date.getFullYear() === Number(day.slice(0, 4)) && date.getMonth() + 1 === Number(day.slice(5, 7)) && date.getDate() === Number(day.slice(8, 10));
}
function filterError(filters: Filters) {
  if ((filters.from && !validCalendarDay(filters.from)) || (filters.to && !validCalendarDay(filters.to))) return "Choose valid calendar dates.";
  if (filters.from && filters.to && filters.from > filters.to) return "Choose an end date on or after the start date.";
  if (filters.targetId && !targetUUID.test(filters.targetId)) return "Choose a valid target UUID.";
  return null;
}
function validAuditRows(value: unknown): value is AuditLogEntry[] {
  return Array.isArray(value) && value.every((row) => row && typeof row === "object" && typeof row.id === "string" && row.id.length > 0 && typeof row.action === "string" && typeof row.created_at === "string" && Number.isFinite(Date.parse(row.created_at)) && (row.actor_id == null || typeof row.actor_id === "string") && (row.actor_system == null || typeof row.actor_system === "string") && (row.target_type == null || typeof row.target_type === "string") && (row.target_id == null || typeof row.target_id === "string") && (row.details == null || (typeof row.details === "object" && !Array.isArray(row.details)))) && new Set(value.map((row) => row.id)).size === value.length;
}
function validRoster(value: unknown): value is Member[] {
  return Array.isArray(value) && value.every((member) => member && typeof member.user_id === "string" && typeof member.name === "string" && typeof member.email === "string" && typeof member.role === "string" && (member.roles === undefined || (Array.isArray(member.roles) && member.roles.every((role: unknown) => typeof role === "string")))) && new Set(value.map((member) => member.user_id)).size === value.length;
}
const targetLabel = auditTargetLabel;
// What an event recorded, as the detail view shows it: Local Sharing and Vault through their allowlists.
function recordedDetails(entry: AuditLogEntry): [string, unknown][] {
  return entry.action.startsWith("beam.") ? beamAuditDetails(entry.details ?? {}) : entry.action.startsWith("vault.") ? vaultAuditDetails(entry.details ?? {}) : Object.entries(entry.details ?? {});
}
const EXPORT_PAGE = 100;
function detailValue(value: unknown): string {
  if (value == null) return "null";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value, null, 2);
}

export default function AuditLog() {
  const { org, loading, failed } = useOrg();
  const { state } = useAuth();
  const [search] = useSearchParams();
  const actor = state.status === "authed" ? `${state.user.id}:${state.user.email_verified}` : state.status;
  const targetType = search.get("target_type") ?? "", targetId = search.get("target_id") ?? "";
  // OBS-SEC-1 D2: a deployment administrator may also read the events that belong to no organization.
  // An administrator with no organization has only that feed.
  const [choice, setChoice] = useState<AuditScope>("org");
  const deploymentAdmin = state.status === "authed" && state.user.cp_admin === true;
  const scope: AuditScope = deploymentAdmin && (choice === "deployment" || (!loading && !org)) ? "deployment" : "org";
  // Tenant, actor, scope and linked-target changes withdraw all prior evidence synchronously.
  return <AuditWorkspace key={`${org?.id ?? ""}:${actor}:${scope}:${targetType}:${targetId}`} scope={scope} onScope={deploymentAdmin && org ? setChoice : undefined} targetType={targetType} targetId={targetId} orgLoading={loading} orgFailed={failed} />;
}

type AuditScope = "org" | "deployment";
const DEPLOYMENT_NOTICE = "Showing events that belong to the deployment, not to one organization: deployment administrators, control plane upgrades, server-wide settings and the gateway control address.";

function AuditWorkspace({ scope, onScope, targetType, targetId, orgLoading, orgFailed }: { scope: AuditScope; onScope?: (scope: AuditScope) => void; targetType: string; targetId: string; orgLoading: boolean; orgFailed: boolean }) {
  const { org } = useOrg();
  const deployment = scope === "deployment";
  const { state } = useAuth();
  const [, setSearch] = useSearchParams();
  const [filters, setFilters] = useState<Filters>({ ...NO_FILTERS, targetType, targetId });
  const [applied, setApplied] = useState<Filters>({ ...NO_FILTERS, targetType, targetId });
  const [pages, setPages] = useState<AuditPage[]>([]), [page, setPage] = useState(0), [pageSize, setPageSize] = useState(20);
  const [busy, setBusy] = useState(false), [readError, setReadError] = useState<string | null>(null), [validationError, setValidationError] = useState<string | null>(null);
  const [members, setMembers] = useState<Member[]>([]), [rosterKnown, setRosterKnown] = useState(false), [rosterError, setRosterError] = useState<string | null>(null), [orgMemberScoped, setMemberScoped] = useState<boolean | null>(null);
  // The deployment feed is never a self-activity view: only deployment administrators reach it.
  const memberScoped = deployment ? false : orgMemberScoped;
  const [selected, setSelected] = useState<AuditLogEntry | null>(null), [replay, setReplay] = useState<string>();
  const [moreFilters, setMoreFilters] = useState(Boolean(targetType || targetId));
  const [exporting, setExporting] = useState(false), [exportStatus, setExportStatus] = useState<{ text: string; failed: boolean } | null>(null);
  const request = useRef(0), rosterRequest = useRef(0), alive = useRef(true), retry = useRef<PageRequest | null>(null), detailHeading = useRef<HTMLHeadingElement>(null);
  const orgId = org?.id ?? "", actorId = state.status === "authed" ? state.user.id : "";
  useEffect(() => { alive.current = true; return () => { alive.current = false; request.current++; rosterRequest.current++; }; }, []);
  useEffect(() => { if (selected) detailHeading.current?.focus(); }, [selected?.id]);

  async function loadRoster() {
    if (!orgId || !actorId) return;
    const sequence = ++rosterRequest.current;
    setRosterKnown(false); setMemberScoped(null); setMembers([]); setRosterError(null);
    const result = await loadOne(() => api.GET("/api/v1/organizations/{orgId}/members", { params: { path: { orgId } } }));
    if (!alive.current || sequence !== rosterRequest.current) return;
    if (!result.ok || !validRoster(result.data)) { setRosterError(!result.ok ? result.error : "The actor roster was not returned correctly."); return; }
    setMembers(result.data); setRosterKnown(true);
    const mine = result.data.find((member) => member.user_id === actorId);
    setMemberScoped(!seesOrgAudit(mine?.roles ?? (mine ? [mine.role] : [])));
  }
  async function fetchPage(next: PageRequest, reset = false) {
    if ((!deployment && !orgId) || !actorId) return;
    const invalid = filterError(next.filters);
    if (invalid) { setValidationError(invalid); return; }
    const sequence = ++request.current;
    const snapshot = { ...next, filters: { ...next.filters } };
    retry.current = snapshot;
    setBusy(true); setReadError(null); setValidationError(null); setSelected(null); setReplay(undefined); setPage(next.page); setApplied(snapshot.filters);
    if (reset) setPages([]);
    const query = { actor: snapshot.filters.actor || undefined, ...auditActionQuery(snapshot.filters.action), target_type: snapshot.filters.targetType || undefined, target_id: snapshot.filters.targetId || undefined, from: snapshot.filters.from ? dayStart(snapshot.filters.from) : undefined, to: snapshot.filters.to ? dayEnd(snapshot.filters.to) : undefined, cursor_ts: snapshot.cursor?.created_at, cursor_id: snapshot.cursor?.id, limit: snapshot.size + 1 };
    const result = deployment
      ? await loadOne(() => api.GET("/api/v1/admin/audit-logs", { params: { query } }))
      : await loadOne(() => api.GET("/api/v1/organizations/{orgId}/audit-logs", { params: { path: { orgId }, query } }));
    if (!alive.current || sequence !== request.current) return;
    setBusy(false);
    if (!result.ok || !validAuditRows(result.data)) { setReadError(!result.ok ? `Could not load the audit log. ${result.error}` : "The audit page was not returned correctly. Retry or refresh to restart."); return; }
    const rows = result.data.slice(0, snapshot.size);
    const earlier = new Set(pages.slice(0, snapshot.page).flatMap((previous) => previous.rows.map((row) => row.id)));
    if (!reset && rows.some((row) => earlier.has(row.id))) { setReadError("The audit page overlapped earlier events. Refresh to restart from the newest event."); return; }
    setPages((previous) => [...(reset ? [] : previous.slice(0, snapshot.page)), { rows, hasNext: result.data.length > snapshot.size }]);
  }
  useEffect(() => {
    if ((!deployment && !orgId) || !actorId) return;
    void loadRoster();
    const linked = { ...NO_FILTERS, targetType, targetId };
    const invalid = filterError(linked);
    if (invalid) setValidationError(invalid);
    else void fetchPage({ filters: linked, size: 20, page: 0 }, true);
  }, [orgId, actorId]);

  // OBS-UX-1 D9: the events matching the filters in effect, read through the same API as the page. A
  // member's own-activity view exports only that, because the server decides what it returns.
  async function exportEvents() {
    if (exporting || (!deployment && !orgId) || !actorId) return;
    const filters = { ...applied };
    setExporting(true); setExportStatus(null);
    const base = { actor: filters.actor || undefined, ...auditActionQuery(filters.action), target_type: filters.targetType || undefined, target_id: filters.targetId || undefined, from: filters.from ? dayStart(filters.from) : undefined, to: filters.to ? dayEnd(filters.to) : undefined, limit: EXPORT_PAGE };
    const result = await collectForExport<AuditLogEntry, Cursor>(async (cursor): Promise<ExportPage<AuditLogEntry, Cursor>> => {
      const query = { ...base, cursor_ts: cursor?.created_at, cursor_id: cursor?.id };
      const page = deployment
        ? await loadOne(() => api.GET("/api/v1/admin/audit-logs", { params: { query } }))
        : await loadOne(() => api.GET("/api/v1/organizations/{orgId}/audit-logs", { params: { path: { orgId }, query } }));
      if (!page.ok) return { ok: false, error: page.error };
      if (!validAuditRows(page.data)) return { ok: false, error: "The audit page was not returned correctly." };
      const last = page.data.at(-1);
      return { ok: true, rows: page.data, next: last && page.data.length === EXPORT_PAGE ? { id: last.id, created_at: last.created_at } : null };
    });
    if (!alive.current) return;
    setExporting(false);
    if (!result.ok) { setExportStatus({ text: `Could not export the audit log. ${result.error}`, failed: true }); return; }
    if (result.rows.length > 0) downloadCSV(deployment ? "deployment-audit-log" : "audit-log", toCSV(
      ["Recorded (UTC)", "Change", "Action", "Actor", "Actor kind", "Target kind", "Target name", "Target ID", "Details", "Event ID"],
      result.rows.map((row) => { const who = resolveActor(row, members, rosterKnown); const recorded = recordedDetails(row); return [row.created_at, auditChangeLabel(row), row.action, who.label, who.kind.replace(/_/g, " "), row.target_type ? auditTargetKind(row.target_type) : "", row.target_name ?? "", row.target_id ?? "", recorded.length ? JSON.stringify(Object.fromEntries(recorded)) : "", row.id]; }),
    ));
    setExportStatus({ text: exportNote(result.rows.length, result.truncated), failed: false });
  }
  function start(next: Filters, size = pageSize) {
    const invalid = filterError(next);
    if (invalid) { setValidationError(invalid); return; }
    void fetchPage({ filters: { ...next }, size, page: 0 }, true);
  }
  function applyFilters(event: FormEvent) { event.preventDefault(); start(filters); }
  function clearFilters() {
    if (targetType || targetId) { setSearch({}); return; }
    setFilters({ ...NO_FILTERS }); setMoreFilters(false); start(NO_FILTERS);
  }
  const current = pages[page];
  const entries = current?.rows ?? [];
  const activeFilterCount = Object.values(applied).filter(Boolean).length;
  const gapCount = unattributedCount(entries);
  const firstItem = pages.slice(0, page).reduce((count, item) => count + item.rows.length, 0) + 1;
  function move(nextPage: number) {
    const index = nextPage - 1;
    if (busy || index < 0 || index === page) return;
    if (pages[index]) { request.current++; setPage(index); setReadError(null); setValidationError(null); setSelected(null); return; }
    const cursor = current?.rows.at(-1);
    if (index === page + 1 && current?.hasNext && cursor) void fetchPage({ filters: applied, size: pageSize, page: index, cursor });
  }
  const actor = selected ? resolveActor(selected, members, rosterKnown) : null;
  const details = selected ? recordedDetails(selected) : [];
  const scopeNotice = deployment ? DEPLOYMENT_NOTICE : memberScoped === true ? "Showing your activity only. Organization-wide activity is visible to owners, admins and auditors." : null;

  return <div className="network-management audit-workspace">
    {selected && actor ? <section aria-label="Audit evidence" className="audit-detail">
      <nav aria-label="Audit breadcrumb" className="audit-breadcrumb"><button onClick={() => setSelected(null)}>Audit log</button><span aria-hidden="true">/</span><span aria-current="page" title={selected.id}>{auditChangeLabel(selected)} · {selected.id.slice(-8)}</span></nav>
      <div className="audit-detail-heading"><div><h1 ref={detailHeading} tabIndex={-1}>{auditChangeLabel(selected)}</h1><p>{selected.action}</p></div><Button variant="ghost" onClick={() => setSelected(null)}>Back to audit log</Button></div>
      <ResourceSummary title="Recorded event"><dl className="audit-facts tnx-resource-facts tnx-resource-facts-three"><AuditFact label="Actor"><ActorLabel entry={selected} members={members} rosterKnown={rosterKnown} /><small>{actor.kind.replace(/_/g, " ")}</small></AuditFact><AuditFact label="Target"><span title={selected.target_id}>{targetLabel(selected)}</span></AuditFact><AuditFact label="Recorded">{new Date(selected.created_at).toLocaleString()}</AuditFact></dl></ResourceSummary>
      {rosterError && <LoadRetry error={`Actor names are unavailable: ${rosterError}`} onRetry={() => void loadRoster()} />}
      {actor.gap && <p className="audit-attribution-note">{UNATTRIBUTED_NOTE}</p>}
      {auditChangeConsequence(selected) && <p className="audit-copy">{auditChangeConsequence(selected)}</p>}
      <div className="audit-detail-actions">{selected.target_type === "server_access" && selected.target_id && ["server_access.session_started", "server_access.session_ended"].includes(selected.action) && <Button variant="ghost" onClick={() => setReplay(selected.target_id!)}>Review session recording</Button>}{selected.target_type === "beam_share" && selected.target_id && /^beam\.(share|grants|connector|access)\./.test(selected.action) && <Link className="audit-link" to={`/beam/shares/${encodeURIComponent(selected.target_id)}`}>Share history and health</Link>}</div>
      {selected.action.startsWith("vault.") && <p className="audit-copy">Vault evidence never includes secret values or usernames. Personal credentials are recorded without their title or service.</p>}
      {selected.action.startsWith("beam.") && <p className="audit-copy">Local Sharing evidence excludes app bodies, cookies, credential material and request URLs with query strings.</p>}
      <ResourceSummary title="Recorded details" headingLevel={2}>{details.length === 0 ? <p className="audit-copy">No additional details were recorded for this change.</p> : <dl className="audit-record-details tnx-resource-facts tnx-resource-facts-single">{details.map(([key, value]) => <AuditFact key={key} label={auditDetailLabel(key, selected.action)}><span className="audit-detail-value">{auditDetailText(key, value, selected.action) ?? detailValue(value)}</span></AuditFact>)}</dl>}</ResourceSummary>
      <details className="audit-evidence"><summary id="audit-details-title">Recorded IDs</summary><ResourceSummary title="Recorded identifiers" headingLevel={3}><dl className="audit-record-ids tnx-resource-facts tnx-resource-facts-three"><AuditFact label="Event ID">{selected.id}</AuditFact><AuditFact label="Actor ID">{selected.actor_id || "Not recorded"}</AuditFact><AuditFact label="System actor">{selected.actor_system || "Not recorded"}</AuditFact><AuditFact label="Target type">{selected.target_type || "Not recorded"}</AuditFact><AuditFact label="Target ID">{selected.target_id || "Not recorded"}</AuditFact><AuditFact label="Recorded timestamp">{selected.created_at}</AuditFact></dl></ResourceSummary></details>
    </section> : <>
      {onScope && <div role="group" aria-label="Audit log scope" className="audit-scope">
        <button type="button" aria-pressed={!deployment} onClick={() => onScope("org")}>This organization</button>
        <button type="button" aria-pressed={deployment} onClick={() => onScope("deployment")}>Deployment</button>
      </div>}
      <form onSubmit={applyFilters} className="audit-filters">
        <div className="audit-filter-main"><label><span>Actor</span><Select aria-label="Actor" value={filters.actor} disabled={memberScoped !== false} onChange={(event) => setFilters((current) => ({ ...current, actor: event.target.value }))}><option value="">{memberScoped === true ? "Your activity" : memberScoped === false ? "Anyone" : "Recorded actors"}</option>{memberScoped === false && !deployment && members.map((member) => <option key={member.user_id} value={member.user_id}>{member.name || member.email}</option>)}</Select></label><label><span>Action</span><Input aria-label="Action" list="audit-action-options" value={filters.action} placeholder="All actions or an action key" onChange={(event) => setFilters((current) => ({ ...current, action: event.target.value }))} /></label><div className="audit-filter-actions"><Button type="submit" disabled={busy || !org || !actorId}>Apply</Button>{(Object.values(filters).some(Boolean) || activeFilterCount > 0) && <Button type="button" variant="ghost" disabled={busy || !org} onClick={clearFilters}>Clear</Button>}<RefreshButton label="Refresh" type="button" disabled={busy || !org || !actorId} onClick={() => start(applied)} /><Button type="button" variant="ghost" disabled={busy || exporting || (!deployment && !org) || !actorId || !current} onClick={() => void exportEvents()}>{exporting ? "Exporting…" : "Export CSV"}</Button></div></div>
        <details className="audit-filter-extra" open={moreFilters} onToggle={(event) => setMoreFilters(event.currentTarget.open)}><summary>More filters{activeFilterCount > 0 && <span className="audit-filter-count">{activeFilterCount} applied</span>}</summary><div className="audit-filter-grid"><label><span>Target type</span><Input aria-label="Target type" list="audit-target-options" value={filters.targetType} onChange={(event) => setFilters((current) => ({ ...current, targetType: event.target.value }))} /></label><label><span>Target UUID</span><Input aria-label="Target UUID" value={filters.targetId} onChange={(event) => setFilters((current) => ({ ...current, targetId: event.target.value }))} placeholder="Exact target identity" /></label><label><span>From</span><Input aria-label="From" type="date" value={filters.from} onChange={(event) => setFilters((current) => ({ ...current, from: event.target.value }))} /></label><label><span>To</span><Input aria-label="To" type="date" value={filters.to} onChange={(event) => setFilters((current) => ({ ...current, to: event.target.value }))} /></label></div><div className="audit-filter-quick"><Button type="button" variant="ghost" disabled={busy || !org || !actorId} onClick={() => { const next = { ...NO_FILTERS, action: BEAM_ACTION_FAMILY }; setFilters(next); start(next); }}>Local Sharing activity</Button><Button type="button" variant="ghost" disabled={busy || !org || !actorId} onClick={() => { const next = { ...NO_FILTERS, action: VAULT_ACTION_FAMILY }; setFilters(next); start(next); }}>Vault activity</Button></div></details>
        <datalist id="audit-target-options"><option value="beam_share">Local shares</option><option value="vault_entry">Vault credentials</option><option value="vault_service">Vault services</option></datalist><datalist id="audit-action-options">{Array.from(new Set([...entries.map((entry) => entry.action), ...BEAM_AUDIT_ACTIONS, BEAM_ACTION_FAMILY, ...VAULT_AUDIT_ACTIONS, VAULT_ACTION_FAMILY])).sort().map((action) => <option key={action} value={action}>{auditActionLabel(action)}</option>)}</datalist>
      </form>
      {scopeNotice && <p className="audit-copy">{scopeNotice}</p>}
      {rosterError && <LoadRetry error={`Actor names are unavailable: ${rosterError}`} onRetry={() => void loadRoster()} />}
      <ErrorText>{validationError}</ErrorText>
      {exportStatus && <p role={exportStatus.failed ? "alert" : "status"} className="audit-copy" data-testid="audit-export-status">{exportStatus.text}</p>}
      {orgLoading ? <Loading label="Loading your organization…" /> : !org && !deployment ? <p role="alert" className="audit-copy">{orgFailed ? "Could not load your organizations." : "You are not a member of any organization yet."}</p> : !actorId ? <p role="alert" className="audit-copy">Sign in to view audit events.</p> : readError ? <LoadRetry error={readError} onRetry={() => retry.current && void fetchPage(retry.current, retry.current.page === 0)} /> : busy ? <Loading label="Loading audit events…" /> : current ? <>
        {gapCount > 0 && <p className="audit-attribution-note">{gapCount} of {entries.length} events on this page have no recorded actor. {UNATTRIBUTED_NOTE}</p>}
        <DataTable variant="flat" caption="Audit events" rows={entries} rowKey={(entry) => entry.id} failed={false} filterable={false} pageSize={0} empty={<AppAccessEmptyState icon={null} title={page > 0 ? "No events on this page" : activeFilterCount ? "No audit events match these filters." : "No audit events yet."} description={page > 0 ? "Older events may have expired. Use Previous to review earlier pages, or Refresh to restart from the newest event." : activeFilterCount ? "Clear or adjust the applied filters to review other events." : "Recorded activity will appear here."} action={activeFilterCount ? <Button variant="ghost" onClick={clearFilters}>Clear filters</Button> : undefined} />} columns={[
          { key: "action", header: "Change", cell: (entry) => <button className="audit-open" aria-label={`Inspect ${entry.action} audit event`} onClick={() => setSelected(entry)}><span>{auditChangeLabel(entry)}</span><small>{entry.action}</small></button> },
          { key: "actor", header: "Actor", cell: (entry) => <ActorLabel entry={entry} members={members} rosterKnown={rosterKnown} /> },
          { key: "target", header: "Target", cell: (entry) => <span className="audit-copy" title={entry.target_id}>{targetLabel(entry)}</span> },
          { key: "when", header: "When", cell: (entry) => <span className="audit-copy" title={entry.created_at}>{relativeAge(entry.created_at)}</span> },
        ]} />
      </> : !validationError ? <Loading label="Loading audit events…" /> : null}
      {(current || readError) && <AppAccessPagination maxOffset={null} page={page + 1} pageSize={pageSize} count={busy || readError ? 0 : entries.length} hasNext={!readError && !!current?.hasNext} busy={busy} firstItem={firstItem} previousLabel="Previous audit events" nextLabel="Next audit events" onPageChange={move} onPageSizeChange={(size) => { setPageSize(size); start(applied, size); }} />}
    </>}
    {org && replay && <TerminalReplay orgId={org.id} sessionId={replay} onClose={() => setReplay(undefined)} />}
  </div>;
}

function ActorLabel({ entry, members, rosterKnown }: { entry: AuditLogEntry; members: Member[]; rosterKnown: boolean }) {
  const actor = resolveActor(entry, members, rosterKnown);
  return <span data-testid="audit-actor" data-actor-kind={actor.kind} className={`audit-actor${actor.gap ? " audit-actor-gap" : actor.kind === "system" || actor.kind === "cp_admin" ? " audit-actor-named" : ""}`}>{actor.label}</span>;
}
function AuditFact({ label, children }: { label: string; children: React.ReactNode }) { return <div><dt>{label}</dt><dd>{children}</dd></div>; }
