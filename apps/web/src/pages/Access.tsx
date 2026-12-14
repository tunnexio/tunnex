import { createPortal } from "react-dom";
import "../rule-builder.css";
import "../access-policies-workspace.css";
import "../network-workspaces.css";
import "../app-access-workspace.css";
import "../access-policies-inventory.css";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { blockerAdvice, parseAccessTest } from "../lib/accesstest";
import {
  K8S_API_ACCESS_OFF_BADGE,
  K8S_API_ACCESS_OFF_EXPLAIN,
  K8S_API_ACCESS_PATH,
  K8S_API_KIND_LABEL,
  K8S_API_PORT_LABEL,
  K8S_API_SOURCE_REASON,
  isK8sApiAccess,
  k8sApiSourceAllowed,
  k8sApiUnavailable,
  type K8sApiTarget,
} from "../lib/k8sapiaccess";
import { useOrg } from "../lib/useOrg";
import {
  api,
  listItems,
  type GroupMember,
  apiErrorMessage,
  apiErrorCode,
  loadOne,
  type Loaded,
  type Org,
  type Member,
  type Role,
  type UserGroup,
  type Resource,
  type FQDNResource,
  type Site,
  type K8sService,
  type K8sCluster,
  type PolicyRule,
  type ZeroTrustMode,
  type CreatePolicyRuleRequest,
  type AgentAccessDiagnostic,
  type AgentAccessDestination,
  type AgentAccessRequest,
  type AgentGroup,
} from "../lib/api";
import type { components } from "@tunnex/shared";
import { useAuth } from "../lib/auth";
import { can } from "../lib/rbac";
import { Button, Card, ErrorText, Field, Input, Loading, Modal, Select, SettingRow, SettingValue, RefreshButton } from "../components/ui";
import { relativeAge } from "../lib/format";
import { EntityPicker } from "../components/EntityPicker";
import { ComposeGate } from "../components/ComposeGate";
import { FQDNRuleWarning } from "../components/FQDNAccessGuidance";
import { liveResources } from "../lib/fqdnResourceView";
import { LoadRetry } from "../components/LoadRetry";
import { ResourceSummary } from "../components/ResourceSummary";
import {
  accessView,
  modeEnableConfirm,
  policyGate,
  roleFromMembers,
  ruleRow as resolveRuleRow,
  disableConfirmText,
  sectionRender,
  staleNoticeText,
  pruneStaleRuleIds,
  swapRule,
  grantExpiry,
  rulesSummary,
  rulesEmptyState,
  rulesEmptyCopy,
  flowLayout,
  FLOW_GRAPH_MAX_RULES,
  srcGroupEmptyWarn,
  srcGroupEmptyBadge,
  srcGroupEmptyExplain,
  flowGlyph,
  flowTag,
  type FlowKind,
  ruleBody,
  defaultSrcKind,
  defaultDstKind,
  initialDestinationId,
  extendErrorCopy,
  activeMembers,
  canEditRuleInModal,
  grantControls,
  managedGrantWarning,
  type LoadState,
  sourceOptions,
  destinationOptions,
  ruleEffectSummary,
  ruleEffectCaution,
  ruleSourceReady,
  fqdnDestinationPresentation,
} from "../lib/policyview";
import { ManagedBadge } from "../components/ManagedBadge";
import { AccessTabRail } from "../components/AccessTabRail";
import AppAccessRowMenu from "../components/AppAccessRowMenu";
import AppAccessPagination from "../components/AppAccessPagination";
import { toast } from "../components/Toasts";
// swapRule + swapPartialMessage power the create-then-delete rule edit (D-a5) in RuleFormModal.
// Every GET here goes through loadOne — a raw api.GET whose emptiness is user-meaningful is
// review-refused (S7.4a review): a fetch failure must render a legible retry, never a
// reassuring empty state. (LoadRetry — the shared legible-retry affordance — lives in components/LoadRetry.)

function fqdnDestinationBadgeClass(tone: "positive" | "attention" | "danger" | "muted") {
  switch (tone) {
    case "positive": return "border-emerald-800/50 bg-emerald-950/40 text-emerald-400";
    case "attention": return "border-warn/40 bg-warn/10 text-warn";
    case "danger": return "border-rose-800/50 bg-rose-950/40 text-rose-400";
    case "muted": return "border-border bg-white/5 text-ink-tertiary";
  }
}

export default function Access() {
  const { org } = useOrg();
  const { state } = useAuth();
  const actor = state.status === "authed" ? `${state.user.id}:${state.user.email_verified}` : state.status;
  return <AccessWorkspace key={`${org?.id ?? "no-organization"}:${actor}`} />;
}

function AccessWorkspace() {
  const { org: currentOrg, loading: orgLoading, failed: orgFailed } = useOrg();
  const { state } = useAuth();
  const myId = state.status === "authed" ? state.user.id : "";
  const emailVerified = state.status === "authed" && state.user.email_verified;
  const [org, setOrg] = useState<Org | null>(null);
  const [myRole, setMyRole] = useState<Role | undefined>(undefined);
  // RBAC-1: rule authoring reads the whole role set (a network admin who is also AI Agents admin holds both).
  const [myRoles, setMyRoles] = useState<Role[]>([]);
  // Page-level gating inputs, kept DISTINCT so no signal blanks another (fold-2):
  // - loadError: organization context could not be loaded → retry, nothing renderable.
  // - fatal: terminal, non-retryable (no org).
  // - roleError / roleResolved: the members fetch — its failure affects ONLY the
  //   role-gated path; role in-flight must render "loading", never the gate notice ([101]).
  const [loadError, setLoadError] = useState<string | null>(null);
  const [fatal, setFatal] = useState<string | null>(null);
  const [roleError, setRoleError] = useState<string | null>(null);
  // Enforcement and JIT changes invalidate the sibling Rules inventory and posture.
  const [subjectsRev, setSubjectsRev] = useState(0);
  const refreshPolicy = useCallback(() => setSubjectsRev((revision) => revision + 1), []);
  const [roleResolved, setRoleResolved] = useState(false);
  const reloadEpoch = useRef(0);
  const selectedOrgId = useRef<string | null>(currentOrg?.id ?? null);
  selectedOrgId.current = currentOrg?.id ?? null;

  const reload = useCallback(async () => {
    const epoch = ++reloadEpoch.current;
    const target = currentOrg;
    const isCurrent = () =>
      reloadEpoch.current === epoch &&
      selectedOrgId.current === (target?.id ?? null);
    setLoadError(null);
    setFatal(null);
    setRoleError(null);
    setRoleResolved(false);
    setOrg(null);
    setMyRole(undefined);
    if (orgLoading) return;
    if (!target) {
      if (isCurrent()) {
        setFatal(
          orgFailed
            ? "Could not load your organizations."
            : "You are not a member of any organization yet.",
        );
      }
      return;
    }
    // ⛔ THE ORG COMES FROM THE SEAM, NOT FROM INDEX ZERO (S12.5).
    // ⛔ LOADING IS NOT ABSENCE (S12.5). See the note in Dashboard.tsx — three states, not two: still
    // loading (say nothing), the read failed (say THAT), genuinely no membership (say that).
    setOrg(target);
    const memRes = (await loadOne(() =>
      api.GET("/api/v1/organizations/{orgId}/members", {
        params: { path: { orgId: target.id } },
      }),
    )) as Loaded<Member[]>;
    if (!isCurrent()) return;
    const resolved = roleFromMembers(memRes, myId);
    if (resolved.failed)
      return setRoleError(
        memRes.ok ? "Couldn't determine your role." : memRes.error,
      );
    setMyRole(resolved.role);
    const me = memRes.ok ? memRes.data.find((member) => member.user_id === myId) : undefined;
    setMyRoles(me ? me.roles ?? [me.role] : resolved.role ? [resolved.role] : []);
    setRoleResolved(true);
    // ⚠ currentOrg IS A DEPENDENCY, AND THAT IS THE HALF THAT MAKES THE SWITCHER WORK. Without it the
    // page keeps rendering the org it mounted with — the control moves, the data does not, and the user is
    // looking at one tenant's screen labelled with another's name.
  }, [currentOrg, myId, orgFailed, orgLoading]);
  useEffect(() => {
    reload();
    return () => {
      reloadEpoch.current += 1;
    };
  }, [reload]);

  const gate = policyGate({
    role: myRole,
    emailVerified,
  });
  const view = accessView({
    fatal: fatal != null,
    loadError: loadError != null,
    accessReady: org != null,
    roleError: roleError != null,
    roleResolved,
    canView: gate.canView,
    role: myRole,
  });

  // The shell switches currentOrg synchronously, while this page deliberately reloads
  // membership before accepting the next org into page state. Do not render one
  // tenant's rules or agent names under another tenant's shell during that interval.
  if (currentOrg && org?.id !== currentOrg.id) {
    return (
      <Card className="mt-6">
        <Loading size="inline" label="Loading rules…" />
      </Card>
    );
  }

  return (
    <div className="network-management access-policies-workspace">
      <h1 className="sr-only">Access policies</h1>
      <AccessTabRail includeKubernetesScopes={can(myRole, "k8s_scope:view") && can(myRole, "policy:view")} actions={view === "admin_body" && org ? <TestAccessSection key={org.id} orgId={org.id} /> : undefined} />

      {view === "fatal" && <ErrorText>{fatal}</ErrorText>}
      {view === "load_retry" && (
        <LoadRetry error={loadError ?? "Couldn't load."} onRetry={reload} />
      )}
      {view === "role_retry" && (
        <LoadRetry
          error={roleError ?? "Couldn't determine your role."}
          onRetry={reload}
        />
      )}
      {(view === "loading" || view === "role_loading") && (
        <Loading label="Loading rules…" />
      )}

      {view === "member_gate" && (
        <Card className="mt-6">
          <p className="text-sm text-slate-400">
            Access policies are managed by owners and admins.
          </p>
        </Card>
      )}

      {view === "admin_body" && org && (
        <div className="access-policies-body">
            <ModeSection key={org.id} orgId={org.id} canManage={gate.canManagePolicy} onPolicyChange={refreshPolicy} />
            <RulesSection
              orgId={org.id}
              canManage={gate.canManagePolicy}
              canAuthorRules={gate.canView && emailVerified && can(myRoles, "policy_rule:manage")}
              canAuthorAgentRules={gate.canView && emailVerified && can(myRoles, "agent:grant_access")}
              canManageAgentTemplates={gate.canManageAgentTemplates}
              agentGroupsEnabled={Boolean(
                org.agent_policy_templates_enabled,
              )}
              canViewFQDNResources={can(myRole, "fqdn_resource:view")}
              subjectsRev={subjectsRev}
            />
          {(can(myRole, "agent:grant_access") || can(myRole, "agent_access:approve")) && (
            <AgentJITCapabilitySection
              key={`f10-${org.id}`}
              orgId={org.id}
              enabled={org.agent_jit_access_enabled}
              canApprove={can(myRole, "agent_access:approve")}
              currentUserId={myId}
              onPolicyChange={refreshPolicy}
            />
          )}
        </div>
      )}
    </div>
  );
}

type TestableAgent = { device_id: string; name: string };

type LicenceStatus = components["schemas"]["LicenseStatus"];

function AgentJITCapabilitySection({ orgId, enabled, canApprove, currentUserId, onPolicyChange }: {
  orgId: string; enabled: boolean; canApprove: boolean; currentUserId: string;
  onPolicyChange: () => void;
}) {
  const [licence, setLicence] = useState<Loaded<LicenceStatus> | null>(null);
  useEffect(() => { void loadOne(() => api.GET("/api/v1/license")).then((result) => setLicence(result as Loaded<LicenceStatus>)); }, []);
  if (licence === null) return <Card><Loading label="Loading just-in-time access capability…" /></Card>;
  if (!licence.ok) return <Card><p className="text-cell text-ink-tertiary">Could not load just-in-time access capability.</p><ErrorText>{licence.error}</ErrorText></Card>;
  if (!Array.isArray(licence.data.features)) return <Card><h2 className="text-sm font-semibold text-ink-heading">Just-in-time access</h2><p className="mt-1 text-cell text-ink-tertiary">The control plane returned an invalid licence capability response.</p><ErrorText>Refresh the page or contact an administrator if the problem continues.</ErrorText></Card>;
  if (!licence.data.features.includes("agent_jit_access")) return null;
  if (!enabled) return <div className="flex flex-wrap items-center gap-2 px-1 text-xs text-ink-tertiary"><span className="h-1.5 w-1.5 rounded-full bg-slate-600" aria-hidden="true" /><span>Just-in-time access is off.</span><Link className="font-medium text-ink-body hover:underline" to="/settings?section=features&feature=agent-jit">Manage in Features</Link></div>;
  return <AgentJITAccessSection orgId={orgId} enabled={enabled} canApprove={canApprove} currentUserId={currentUserId} onPolicyChange={onPolicyChange} />;
}

function AgentJITAccessSection({
  orgId,
  enabled,
  canApprove,
  currentUserId,
  onPolicyChange,
}: {
  orgId: string;
  enabled: boolean;
  canApprove: boolean;
  currentUserId: string;
  onPolicyChange: () => void;
}) {
  const [authorized, setAuthorized] = useState<boolean | null>(null);
  const [agents, setAgents] = useState<Array<{ device_id: string; name: string }>>([]);
  const [destinations, setDestinations] = useState<AgentAccessDestination[]>([]);
  const [requests, setRequests] = useState<AgentAccessRequest[]>([]);
  const [requestPages, setRequestPages] = useState<AgentAccessRequest[][]>([]);
  const [requestsReady, setRequestsReady] = useState(false);
  const [agentId, setAgentId] = useState("");
  const [destinationKey, setDestinationKey] = useState("");
  const [reason, setReason] = useState("");
  const [durationSeconds, setDurationSeconds] = useState("3600");
  const [history, setHistory] = useState<Record<string, string[]>>({});
  const [stateFilter, setStateFilter] = useState<AgentAccessRequest["state"] | "">("");
  const [deviceFilter, setDeviceFilter] = useState(() => new URLSearchParams(window.location.search).get("agent") ?? "");
  const [cursor, setCursor] = useState<{ before_requested_at: string; before_id: string }>();
  const [loadingRequests, setLoadingRequests] = useState(false);
  const [requestPage, setRequestPage] = useState(1);
  const [requestPageSize, setRequestPageSize] = useState(20);
  const [rejectRequest, setRejectRequest] = useState<AgentAccessRequest | null>(null);
  const [rejectionReason, setRejectionReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const loadEpoch = useRef(0);
  const jitAlive = useRef(true);
  const jitMutation = useRef(false);
  const jitScope = useRef({ canApprove, enabled, authorized, requestsReady, requests, currentUserId });
  jitScope.current = { canApprove, enabled, authorized, requestsReady, requests, currentUserId };
  useEffect(() => { jitAlive.current = true; return () => { jitAlive.current = false; }; }, []);

  const load = useCallback(async () => {
    const epoch = ++loadEpoch.current;
    setError(null);
    setHistory({});
    setCursor(undefined);
    setRequests([]);
    setRequestPages([]);
    setRequestsReady(false);
    setAgents([]);
    setDestinations([]);
    setRequestPage(1);
    const agentResult = await loadOne(() =>
      api.GET("/api/v1/organizations/{orgId}/agents", {
        params: { path: { orgId } },
      }),
    );
    if (epoch !== loadEpoch.current) return;
    if (!agentResult.ok) {
      if (canApprove) setError(agentResult.error);
      else setAuthorized(false);
      return;
    }
    const inventory = listItems(agentResult.data);
    let agentCursor = agentResult.data.next_cursor;
    const seenCursors = new Set<string>();
    while (agentCursor) {
      if (seenCursors.has(agentCursor)) { setError("Could not load all agents. Refresh to retry."); return; }
      seenCursors.add(agentCursor);
      const page = await loadOne(() => api.GET("/api/v1/organizations/{orgId}/agents", {
        params: { path: { orgId }, query: { cursor: agentCursor!, limit: 100 } },
      }));
      if (epoch !== loadEpoch.current) return;
      if (!page.ok) { setError(page.error); return; }
      inventory.push(...page.data.items.filter(row => !inventory.some(existing => existing.device_id === row.device_id)));
      agentCursor = page.data.next_cursor;
    }
    const visible = await Promise.all(
      inventory.map(async (agent) => {
        const profile = await loadOne(() =>
          api.GET("/api/v1/organizations/{orgId}/agents/{deviceId}", {
            params: { path: { orgId, deviceId: agent.device_id } },
          }),
        );
        return profile.ok ? { device_id: agent.device_id, name: agent.name } : null;
      }),
    );
    if (epoch !== loadEpoch.current) return;
    const scoped = visible.filter(
      (agent): agent is { device_id: string; name: string } => agent != null,
    );
    const requestResult = await loadOne(() =>
      api.GET("/api/v1/organizations/{orgId}/agent-access-requests", {
        params: { path: { orgId }, query: { page_size: requestPageSize, state: stateFilter || undefined, device_id: deviceFilter || undefined } },
      }),
    );
    if (epoch !== loadEpoch.current) return;
    if (!requestResult.ok) {
      if (!canApprove && scoped.length === 0) setAuthorized(false);
      else {
        setAuthorized(true);
        setError(requestResult.error);
      }
      return;
    }
    // A rolling upgrade can briefly return the pre-F10 list shape here. Fail
    // the optional panel visibly; never fabricate an empty history and never
    // crash the whole Access page.
    const requestItems = listItems(requestResult.data);
    const page = requestResult.data;

    if (scoped.length === 0) {
      setAuthorized(true);
      setAgents([]);
      setDestinations([]);
      setRequests(requestItems);
      setRequestPages([requestItems]);
      setRequestsReady(true);
      setCursor(page.next_before_id && page.next_before_requested_at ? { before_id: page.next_before_id, before_requested_at: page.next_before_requested_at } : undefined);
      return;
    }
    const destinationResult = await loadOne(() =>
      api.GET("/api/v1/organizations/{orgId}/agent-access-destinations", {
        params: { path: { orgId } },
      }),
    );
    if (epoch !== loadEpoch.current) return;
    if (!destinationResult.ok) {
      setAuthorized(true);
      setError(destinationResult.error);
      return;
    }
    if (!Array.isArray(destinationResult.data)) {
      setAuthorized(true);
      setError("Could not load access destinations.");
      return;
    }
    const destinationItems = destinationResult.data;
    setAuthorized(true);
    setAgents(scoped);
    setDestinations(destinationItems);
    setRequests(requestItems);
    setRequestPages([requestItems]);
    setRequestsReady(true);
    setCursor(page.next_before_id && page.next_before_requested_at ? { before_id: page.next_before_id, before_requested_at: page.next_before_requested_at } : undefined);
    setAgentId((current) =>
      scoped.some((agent) => agent.device_id === current)
        ? current
        : (scoped.find(agent => agent.device_id === deviceFilter)?.device_id ?? scoped[0]?.device_id ?? ""),
    );
    setDestinationKey((current) =>
      destinationItems.some(
        (destination) => `${destination.kind}:${destination.id}` === current,
      )
        ? current
        : destinationItems[0]
          ? `${destinationItems[0].kind}:${destinationItems[0].id}`
          : "",
    );
  }, [canApprove, orgId, stateFilter, deviceFilter, requestPageSize]);

  useEffect(() => {
    void load();
    return () => {
      loadEpoch.current += 1;
    };
  }, [load]);

  async function loadMore() {
    if (!cursor || loadingRequests || busy) return false;
    const epoch = loadEpoch.current;
    setLoadingRequests(true);
    setError(null);
    try {
      const result = await loadOne(() => api.GET("/api/v1/organizations/{orgId}/agent-access-requests", {
        params: { path: { orgId }, query: { page_size: requestPageSize, state: stateFilter || undefined, device_id: deviceFilter || undefined, ...cursor } },
      }));
      if (epoch !== loadEpoch.current) return false;
      if (!result.ok) { setError(result.error); return false; }
      const page = result.data;
      const nextRows = listItems(page).filter(row => !requests.some(existing => existing.id === row.id));
      setRequests(current => [...current, ...nextRows]);
      setRequestPages(current => [...current, nextRows]);
      setCursor(page.next_before_id && page.next_before_requested_at ? { before_id: page.next_before_id, before_requested_at: page.next_before_requested_at } : undefined);
      return true;
    } finally { setLoadingRequests(false); }
  }

  async function submitRequest() {
    if (!jitAlive.current || jitMutation.current || !jitScope.current.enabled || jitScope.current.authorized !== true || !jitScope.current.requestsReady) return;
    const destination = destinations.find(
      (item) => `${item.kind}:${item.id}` === destinationKey,
    );
    if (!destination || !agentId || !reason.trim()) return;
    jitMutation.current = true;
    setBusy(true);
    setError(null);
    try {
    const response = await api.POST(
      "/api/v1/organizations/{orgId}/agent-access-requests",
      {
        params: { path: { orgId } },
        body: {
          device_id: agentId,
          destination_kind: destination.kind,
          destination_id: destination.id,
          reason: reason.trim(),
          duration_seconds: Number(durationSeconds),
          idempotency_key: `web-create-${crypto.randomUUID()}`,
        },
      },
    );
    if (!jitAlive.current) return;
    setBusy(false);
    if (response.error) {
      return setError(
        apiErrorMessage(response.error, "Could not request temporary access."),
      );
    }
    setReason("");
    await load();
    } catch {
      if (jitAlive.current) setError("Could not confirm the access request. Refresh before trying again.");
    } finally { jitMutation.current = false; if (jitAlive.current) setBusy(false); }
  }

  async function transition(
    request: AgentAccessRequest,
    action: "approve" | "reject" | "cancel" | "revoke",
  ) {
    const scope = jitScope.current;
    const current = scope.requests.find(item => item.id === request.id);
    if (!jitAlive.current || jitMutation.current || scope.authorized !== true || !scope.requestsReady || !current || current.state !== request.state) return;
    if ((action === "approve" || action === "reject" || action === "revoke") && !scope.canApprove) return;
    if (action === "cancel" && current.requested_by_user_id !== scope.currentUserId) return;
    if ((action === "approve" || action === "reject" || action === "cancel") && current.state !== "pending") return;
    if (action === "revoke" && current.state !== "approved") return;
    jitMutation.current = true;
    setBusy(true);
    setError(null);
    try {
    const key = `web-${action}-${crypto.randomUUID()}`;
    let response;
    if (action === "approve") {
      response = await api.POST(
        "/api/v1/organizations/{orgId}/agent-access-requests/{requestId}/approve",
        { params: { path: { orgId, requestId: request.id } }, body: { idempotency_key: key } },
      );
    } else if (action === "reject") {
      const rejection = rejectionReason.trim();
      if (!rejection) {
        setBusy(false);
        return;
      }
      response = await api.POST(
        "/api/v1/organizations/{orgId}/agent-access-requests/{requestId}/reject",
        { params: { path: { orgId, requestId: request.id } }, body: { idempotency_key: key, reason: rejection } },
      );
    } else if (action === "cancel") {
      response = await api.POST(
        "/api/v1/organizations/{orgId}/agent-access-requests/{requestId}/cancel",
        { params: { path: { orgId, requestId: request.id } }, body: { idempotency_key: key } },
      );
    } else {
      response = await api.POST(
        "/api/v1/organizations/{orgId}/agent-access-requests/{requestId}/revoke",
        { params: { path: { orgId, requestId: request.id } }, body: { idempotency_key: key } },
      );
    }
    if (!jitAlive.current) return;
    setBusy(false);
    if (response.error) {
      return setError(
        apiErrorMessage(response.error, `Could not ${action} the request.`),
      );
    }
    setRejectRequest(null);
    setRejectionReason("");
    if (action === "approve" || action === "revoke") onPolicyChange();
    await load();
    } catch {
      if (jitAlive.current) setError(`Could not confirm the ${action} action. Refresh before trying again.`);
    } finally { jitMutation.current = false; if (jitAlive.current) setBusy(false); }
  }

  async function showHistory(requestId: string) {
    const response = await api.GET(
      "/api/v1/organizations/{orgId}/agent-access-requests/{requestId}",
      { params: { path: { orgId, requestId } } },
    );
    if (response.error || !response.data) {
      return setError(apiErrorMessage(response.error, "Could not load request history."));
    }
    setHistory((current) => ({
      ...current,
      [requestId]: response.data.events.map((event) => event.state),
    }));
  }

  if (authorized === false) return null;
  if (authorized == null) return error ? <Card><ErrorText>{error}</ErrorText><Button onClick={() => void load()}>Retry temporary access</Button></Card> : null;

  return (
    <section className="access-temporary" data-testid="agent-jit-access-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="agent-jit-access" className="text-sm font-semibold text-slate-200">
            Just-in-time agent access
          </h2>
        </div>
        <RefreshButton label="Refresh" disabled={busy || loadingRequests} onClick={() => void load()} />
      </div>
      {!enabled && (
        <p className="mt-3 text-xs text-amber-300">
          Just-in-time access is off. Enable it in Settings → Features.
        </p>
      )}
      {enabled && requestsReady && agents.length > 0 && destinations.length > 0 && (
        <details className="access-disclosure access-request-builder"><summary>Request temporary access <span>Choose an agent and destination</span></summary><div className="access-request-fields">
          <Field label="Agent">
            <Select value={agentId} onChange={(event) => setAgentId(event.target.value)}>
              {agents.map((agent) => <option key={agent.device_id} value={agent.device_id}>{agent.name}</option>)}
            </Select>
          </Field>
          <Field label="Destination">
            <Select value={destinationKey} onChange={(event) => setDestinationKey(event.target.value)}>
              {destinations.map((destination) => (
                <option key={`${destination.kind}:${destination.id}`} value={`${destination.kind}:${destination.id}`}>
                  {destination.name} · {destination.kind.replace("_", " ")}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Reason">
            <Input value={reason} maxLength={500} onChange={(event) => setReason(event.target.value)} placeholder="Why is access needed?" />
          </Field>
          <Field label="Duration">
            <Select value={durationSeconds} onChange={(event) => setDurationSeconds(event.target.value)}>
              <option value="900">15 minutes</option>
              <option value="3600">1 hour</option>
              <option value="14400">4 hours</option>
              <option value="86400">24 hours</option>
            </Select>
            <p className="mt-1 text-[12px] text-slate-500">
              Requested window; exact expiry is calculated when approved.
            </p>
          </Field>
          <div className="flex items-end">
            <Button disabled={busy || !reason.trim()} onClick={() => void submitRequest()}>
              {busy ? "Saving…" : "Request access"}
            </Button>
          </div>
        </div></details>
      )}
      {enabled && requestsReady && (agents.length === 0 || destinations.length === 0) && (
        <p className="mt-3 text-xs text-slate-500">
          {agents.length === 0 ? "No manageable agents are available." : "No access destinations are configured."}
        </p>
      )}
      <div className="mt-5 flex flex-wrap gap-3">
        <Field label="Request state"><Select value={stateFilter} disabled={busy} onChange={event => { loadEpoch.current++; setRequests([]); setRequestPages([]); setRequestsReady(false); setRequestPage(1); setCursor(undefined); setStateFilter(event.target.value as AgentAccessRequest["state"] | ""); }}>
          <option value="">All states</option>{(["pending", "approved", "rejected", "cancelled", "expired", "revoked"] as const).map(state => <option key={state} value={state}>{state[0].toUpperCase() + state.slice(1)}</option>)}
        </Select></Field>
        <Field label="Requests for agent"><Select value={deviceFilter} disabled={busy} onChange={event => { loadEpoch.current++; setRequests([]); setRequestPages([]); setRequestsReady(false); setRequestPage(1); setCursor(undefined); setDeviceFilter(event.target.value); }}>
          <option value="">All accessible agents</option>{agents.map(agent => <option key={agent.device_id} value={agent.device_id}>{agent.name}</option>)}
        </Select></Field>
      </div>
      <ErrorText>{error}</ErrorText>
      {requests.length > 0 && (
        <div className="mt-5 space-y-2">
          {(requestPages[requestPage-1] ?? []).map((request) => (
            <div key={request.id} id={`jit-request-${request.id}`} className="access-request-row" data-testid={`jit-request-${request.id}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="text-sm text-slate-300">{request.agent_name} → {request.destination_name}</p>
                  <p className="mt-1 text-xs text-slate-500">{request.reason} · {request.state} · requested {relativeAge(request.requested_at)}</p>
                  {request.approved_expires_at && <p className="mt-1 text-xs text-amber-300">Expires {new Date(request.approved_expires_at).toLocaleString()}</p>}
                  {history[request.id] && <p className="mt-1 font-mono text-[12px] text-slate-500">{history[request.id].join(" → ")}</p>}
                </div>
                <AppAccessRowMenu label={`Request actions for ${request.agent_name} to ${request.destination_name}`} actions={[
                  { key:"history", label:"History", disabledReason:busy ? "Wait for the current request." : undefined, onSelect:() => void showHistory(request.id) },
                  ...(canApprove && request.state === "pending" ? [
                    { key:"approve", label:"Approve", disabledReason:busy ? "Wait for the current request." : undefined, onSelect:() => void transition(request,"approve") },
                    { key:"reject", label:"Reject", disabledReason:busy ? "Wait for the current request." : undefined, onSelect:() => { setError(null); setRejectionReason(""); setRejectRequest(request); } },
                  ] : []),
                  ...(request.state === "pending" && request.requested_by_user_id === currentUserId ? [{ key:"cancel", label:"Cancel", disabledReason:busy ? "Wait for the current request." : undefined, onSelect:() => void transition(request,"cancel") }] : []),
                  ...(canApprove && request.state === "approved" ? [{ key:"revoke", label:"Revoke", danger:true, disabledReason:busy ? "Wait for the current request." : undefined, onSelect:() => void transition(request,"revoke") }] : []),
                ]} />
              </div>
            </div>
          ))}
        </div>
      )}
      {!requestsReady && !error && <Loading label="Loading temporary access…" />}
      {requestsReady && !error && requests.length === 0 && <p className="access-request-empty">No temporary access requests.</p>}
      <AppAccessPagination page={requestPage} pageSize={requestPageSize} count={requestPages[requestPage-1]?.length ?? 0} firstItem={requestPages.slice(0,requestPage-1).reduce((total,rows) => total+rows.length,1)} hasNext={requestPages.length>requestPage || Boolean(cursor)} busy={busy || loadingRequests || !requestsReady} maxOffset={null} onPageChange={page => {
        if (page <= requestPages.length) setRequestPage(page);
        else void loadMore().then(loaded => { if (loaded) setRequestPage(page); });
      }} onPageSizeChange={size => { if (size === requestPageSize) return; loadEpoch.current++; setRequests([]); setRequestPages([]); setRequestsReady(false); setCursor(undefined); setRequestPage(1); setRequestPageSize(size); }} />
      {rejectRequest && <Modal title="Reject access request" placement="right" onDismiss={() => !busy && setRejectRequest(null)} actions={<><Button disabled={busy} variant="ghost" onClick={() => setRejectRequest(null)}>Keep request</Button><Button disabled={busy || !rejectionReason.trim()} onClick={() => void transition(rejectRequest, "reject")}>{busy ? "Rejecting…" : "Reject request"}</Button></>}>
        <p className="mb-3 text-sm">{rejectRequest.agent_name} → {rejectRequest.destination_name}</p>
        <Field label="Rejection reason"><Input autoFocus maxLength={500} value={rejectionReason} onChange={event => setRejectionReason(event.target.value)} /></Field>
        <ErrorText>{error}</ErrorText>
      </Modal>}
    </section>
  );
}

/**
 * Places the page's primary action at the end of the tab row, where every other page has it. Until the
 * tab row is mounted (and wherever it is absent) the action renders in place, so it is never missing.
 */
function PrimaryActionSlot({ children }: { children: ReactNode }) {
  const [slot, setSlot] = useState<Element | null>(null);
  useEffect(() => { setSlot(document.querySelector("[data-access-primary-slot]")); }, []);
  return slot ? createPortal(children, slot) : <>{children}</>;
}

function TestAccessSection({ orgId }: { orgId: string }) {
  const [agents, setAgents] = useState<TestableAgent[] | null>(null);
  const [agentId, setAgentId] = useState("");
  // People's devices are tested through their own endpoint (UIX-1). `null` = not read yet.
  const [devices, setDevices] = useState<Array<TestableAgent & { owner?: string }> | null>(null);
  const [deviceId, setDeviceId] = useState("");
  const [subject, setSubject] = useState<"device" | "agent">("agent");
  // Names of exposed cluster Services, as the control plane lists them. A person types the name they
  // use; the test needs the private address behind it.
  const [serviceAddresses, setServiceAddresses] = useState<Record<string, string>>({});
  // A link from a device row or a denied event names who and what to test; it is read once.
  const [requested] = useState(() => parseAccessTest(window.location.search));
  const [destination, setDestination] = useState(requested?.destination ?? "");
  const [protocol, setProtocol] = useState<"tcp" | "udp">(requested?.protocol ?? "tcp");
  const [port, setPort] = useState(requested?.port ? String(requested.port) : "443");
  // A person's device answers with one more optional field, `note` (K8N-3); the agent test never sets it.
  const [result, setResult] = useState<(AgentAccessDiagnostic & { note?: string | null }) | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(requested !== null);
  const loadEpoch = useRef(0);
  const runEpoch = useRef(0);
  const subjectId = subject === "device" ? deviceId : agentId;
  const tupleKey = `${orgId}\u0000${subject}\u0000${subjectId}\u0000${destination.trim()}\u0000${protocol}\u0000${port}`;
  const tupleKeyRef = useRef(tupleKey);
  tupleKeyRef.current = tupleKey;

  useEffect(() => {
    const epoch = ++loadEpoch.current;
    setAgents(null);
    setAgentId("");
    setDevices(null);
    setDeviceId("");
    setSubject("agent");
    setResult(null);
    setError(null);
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/k8s/services", { params: { path: { orgId } } })).then(listed => {
      if (epoch !== loadEpoch.current || !listed.ok || !Array.isArray(listed.data)) return;
      setServiceAddresses(Object.fromEntries(listed.data.filter(service => !!service && typeof service.fqdn === "string" && typeof service.vip === "string")
        .map(service => [service.fqdn.toLowerCase().replace(/\.$/, ""), service.vip])));
    });
    void (async () => {
      const listedDevices = await loadOne(() => api.GET("/api/v1/organizations/{orgId}/devices", { params: { path: { orgId } } }));
      if (epoch !== loadEpoch.current) return;
      const people = listedDevices.ok && Array.isArray(listedDevices.data)
        ? listedDevices.data.filter(device => !!device && typeof device.id === "string" && device.kind !== "agent" && device.status !== "revoked")
            .map(device => ({ device_id: device.id, name: device.name || device.id.slice(0, 8), owner: device.owner_email ?? undefined }))
        : [];
      setDevices(people);
      const wanted = requested?.kind === "device" ? people.find(device => device.device_id === requested.id) : undefined;
      if (people.length && requested?.kind !== "agent") { setDeviceId((wanted ?? people[0]!).device_id); setSubject("device"); }
      else if (people.length) setDeviceId(people[0]!.device_id);
    })();
    void (async () => {
      const listed = await loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/agents", {
          params: { path: { orgId } },
        }),
      );
      if (epoch !== loadEpoch.current || !listed.ok) return;
      const visible = await Promise.all(
        listItems(listed.data).map(async (agent) => {
          const profile = await loadOne(() =>
            api.GET("/api/v1/organizations/{orgId}/agents/{deviceId}", {
              params: { path: { orgId, deviceId: agent.device_id } },
            }),
          );
          if (!profile.ok) return null;
          return { device_id: agent.device_id, name: agent.name };
        }),
      );
      if (epoch !== loadEpoch.current) return;
      const scoped = visible.filter((v): v is TestableAgent => v != null);
      setAgents(scoped);
      const wantedAgent = requested?.kind === "agent" ? scoped.find(agent => agent.device_id === requested.id) : undefined;
      setAgentId((wantedAgent ?? scoped[0])?.device_id ?? "");
      if (wantedAgent) setSubject("agent");
    })();
    return () => {
      loadEpoch.current += 1;
      runEpoch.current += 1;
    };
  }, [orgId]);

  useEffect(() => {
    runEpoch.current += 1;
    setBusy(false);
    setResult(null);
    setError(null);
  }, [orgId, subject, agentId, deviceId, destination, protocol, port]);

  const hasAgents = !!agents && agents.length > 0;
  const hasDevices = !!devices && devices.length > 0;
  if (!hasAgents && !hasDevices) return null;

  const numericPort = Number(port);
  const runnable =
    subjectId !== "" && destination.trim() !== "" && Number.isInteger(numericPort) && numericPort >= 1 && numericPort <= 65535;

  async function run() {
    if (!runnable) return;
    const epoch = ++runEpoch.current;
    const requestedTupleKey = tupleKey;
    const typed = destination.trim();
    // Only a person's device is tested by Service name; the agent test keeps its own hostname rules.
    const serviceAddress = subject === "device" ? serviceAddresses[typed.toLowerCase().replace(/\.$/, "")] : undefined;
    const tuple = { subject, subjectId, destination: serviceAddress ?? typed, protocol, port: numericPort };
    setBusy(true);
    setResult(null);
    setError(null);
    try {
      const params = {
        path: { orgId, deviceId: tuple.subjectId },
        query: { destination: tuple.destination, protocol: tuple.protocol, port: tuple.port },
      };
      const response = tuple.subject === "device"
        ? await api.GET("/api/v1/organizations/{orgId}/devices/{deviceId}/test-access", { params })
        : await api.GET("/api/v1/organizations/{orgId}/agents/{deviceId}/test-access", { params });
      if (epoch !== runEpoch.current || requestedTupleKey !== tupleKeyRef.current) return;
      if (response.error || !response.data) setError(apiErrorMessage(response.error, "Could not test access."));
      else setResult(response.data);
    } catch {
      if (epoch === runEpoch.current) setError("Could not reach the API.");
    } finally {
      if (epoch === runEpoch.current) setBusy(false);
    }
  }

  return (
    <div data-testid="test-access-panel">
      <Button size="sm" variant="ghost" onClick={() => setOpen(true)}>Test access</Button>
      {open && <Modal title="Test access" placement="right" onDismiss={() => setOpen(false)} actions={<><Button variant="ghost" onClick={() => setOpen(false)}>Close</Button><Button disabled={busy || !runnable} onClick={run}>{busy ? "Testing…" : "Run test"}</Button></>}>
        <div className="access-test-editor">
        <p>Check current policy intent. No traffic is sent.</p>
        <div className="access-test-fields">
          {hasAgents && hasDevices && <div role="group" aria-label="Test for" className="access-test-subject">
            <button type="button" aria-pressed={subject === "device"} onClick={() => setSubject("device")}>A person's device</button>
            <button type="button" aria-pressed={subject === "agent"} onClick={() => setSubject("agent")}>An AI agent</button>
          </div>}
          {subject === "device" && hasDevices ? <Field label="Device">
            <Select value={deviceId} onChange={(e) => setDeviceId(e.target.value)}>
              {devices!.map((device) => (
                <option key={device.device_id} value={device.device_id}>{device.owner ? `${device.name} · ${device.owner}` : device.name}</option>
              ))}
            </Select>
          </Field> : <Field label="Agent">
            <Select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
              {(agents ?? []).map((agent) => (
                <option key={agent.device_id} value={agent.device_id}>{agent.name}</option>
              ))}
            </Select>
          </Field>}
          <Field label="Destination IP or hostname">
            <Input value={destination} placeholder="10.20.0.15" onChange={(e) => setDestination(e.target.value)} />
          </Field>
          <Field label="Protocol">
            <Select value={protocol} onChange={(e) => setProtocol(e.target.value as "tcp" | "udp")}>
              <option value="tcp">TCP</option><option value="udp">UDP</option>
            </Select>
          </Field>
          <Field label="Port">
            <Input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
          </Field>
        </div>
        <ErrorText>{error}</ErrorText>
        {result && (
        <div className="mt-4 border-t border-white/[0.08] pt-4" data-testid="test-access-result">
          <p className="text-sm font-medium text-slate-200">
            {result.overall === "allowed" ? "Allowed by current Tunnex intent" : result.overall === "denied" ? "Blocked by current Tunnex intent" : "Inconclusive from current evidence"}
          </p>
          {result.destination !== destination.trim() && <p className="mt-1 text-xs text-slate-400">{destination.trim()} is the exposed Service at {result.destination}; that address was tested.</p>}
          {/* K8N-3: the server's fixed sentence for an allowed connection to a cluster's Kubernetes API,
              shown as it was sent. Tunnex decides the network path; the cluster decides the rest. */}
          {result.note && <p className="mt-2 text-sm text-slate-200" data-testid="test-access-note">{result.note}</p>}
          {result.first_blocker && (() => {
            // The blocking check's own evidence: a few blockers are explained by one of its facts.
            const blocker = result.checks.find(check => check.code === result.first_blocker && check.status !== "pass");
            const advice = blockerAdvice(result.first_blocker, blocker?.facts);
            return <>
              {advice && <p className="mt-2 text-sm text-slate-200" data-testid="test-access-advice">{advice.text}{advice.action && <> <Link className="text-accent-400 underline underline-offset-4" to={advice.action.to} onClick={() => setOpen(false)}>{advice.action.label}</Link></>}</p>}
              <p className="mt-1 text-xs text-amber-300">First blocker: {result.first_blocker}</p>
            </>;
          })()}
          <ol className="access-test-checks">
            {result.checks.map((check, index) => (
              <li key={`${index}-${check.code}`}>
                <div className="flex gap-2 text-xs">
                  <span aria-hidden="true">{check.status === "pass" ? "✓" : check.status === "fail" ? "×" : "?"}</span>
                  <span className="font-medium text-slate-300">{check.code}</span>
                  <span className="text-slate-500">{check.message}</span>
                </div>
                {check.facts && Object.keys(check.facts).length > 0 && (
                  <details className="access-disclosure"><summary>Evidence</summary><dl className="tnx-resource-facts tnx-resource-facts-single">
                    {Object.entries(check.facts).sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => (
                      <div key={key} className="flex gap-1"><dt>{key}:</dt><dd className="break-all text-slate-400">{value}</dd></div>
                    ))}
                  </dl></details>
                )}
              </li>
            ))}
          </ol>
        </div>
        )}
        </div>
      </Modal>}
    </div>
  );
}

// ── Zero Trust mode ─────────────────────────────────────────────────────────────────
export function ModeSection({ orgId, canManage, onPolicyChange, central = false }: { orgId: string; canManage: boolean; onPolicyChange: () => void; central?: boolean }) {
  const [mode, setMode] = useState<"off" | "enforcing" | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<"enable" | "disable" | null>(null);
  const [confirmCount, setConfirmCount] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const alive = useRef(true);
  const epoch = useRef(0);
  const pending = useRef(false);
  const allowed = useRef(central && canManage);
  allowed.current = central && canManage;
  useEffect(() => { alive.current = true; return () => { alive.current = false; epoch.current++; }; }, []);
  useEffect(() => { if (!central || !canManage) setConfirming(null); }, [central, canManage]);

  const load = useCallback(async () => {
    const attempt = ++epoch.current;
    const r = await loadOne(() => api.GET("/api/v1/organizations/{orgId}/zero-trust-mode", { params: { path: { orgId } } }));
    if (!alive.current || attempt !== epoch.current) return;
    if (!r.ok) { setLoadError(r.error); return; }
    const next = (r.data as ZeroTrustMode).mode;
    if (next !== "off" && next !== "enforcing") { setLoadError("The server returned an invalid enforcement state."); return; }
    setLoadError(null);
    setMode(next);
  }, [orgId]);
  useEffect(() => { void load(); }, [load]);

  async function openEnableConfirm() {
    if (!alive.current || !allowed.current || pending.current) return;
    pending.current = true;
    setBusy(true);
    setErr(null);
    const r = await loadOne(() => api.GET("/api/v1/organizations/{orgId}/policies", { params: { path: { orgId } } }));
    pending.current = false;
    if (!alive.current || !allowed.current) return;
    setBusy(false);
    if (!r.ok || !Array.isArray(r.data)) { setErr("Couldn't verify the current rule count. retry."); return; }
    setConfirmCount(r.data.length);
    setConfirming("enable");
  }

  async function setModeTo(next: "off" | "enforcing") {
    if (!alive.current || !allowed.current || pending.current) return;
    pending.current = true;
    setBusy(true);
    setErr(null);
    try {
      const { data, error } = await api.PUT("/api/v1/organizations/{orgId}/zero-trust-mode", { params: { path: { orgId } }, body: { mode: next } });
      if (!alive.current || !allowed.current) return;
      if (error) { setErr(apiErrorMessage(error, "Could not change the mode.")); return; }
      const zt = data as ZeroTrustMode | undefined;
      if (!zt || (zt.mode !== "off" && zt.mode !== "enforcing")) { setErr("The server did not confirm enforcement. Refresh its state before trying again."); void load(); onPolicyChange(); return; }
      setConfirming(null);
      setMode(zt.mode);
      onPolicyChange();
      const affected = zt.affected_full_tunnel_devices ?? [];
      if (zt.mode === "enforcing" && affected.length > 0) {
        toast.warning("Enforcement enabled", { description: `${affected.length} full-tunnel device${affected.length === 1 ? "" : "s"} lost internet egress until an allow rule applies: ${affected.map(device => device.name).join(", ")}`, duration: 10_000 });
      } else toast.success(zt.mode === "enforcing" ? "Enforcement enabled" : "Enforcement disabled");
    } catch {
      if (alive.current && allowed.current) { setErr("Could not confirm enforcement. Refresh its state before trying again."); void load(); onPolicyChange(); }
    } finally {
      pending.current = false;
      if (alive.current) setBusy(false);
    }
  }

  const confirm = modeEnableConfirm(confirmCount);
  const status = loadError ? "Unavailable" : mode === "enforcing" ? "On · Default-deny" : mode === "off" ? "Off · Open mesh" : "Loading…";
  return <>
    {central ? <div><SettingRow label="Zero Trust enforcement" description="Enforce default-deny network access using saved allow rules.">
      <div className="features-control"><SettingValue>{status}</SettingValue>{canManage && mode != null && !loadError && <Button size="sm" variant="ghost" disabled={busy} onClick={() => mode === "enforcing" ? setConfirming("disable") : void openEnableConfirm()}>{mode === "enforcing" ? "Disable" : "Enable enforcing"}</Button>}</div>
    </SettingRow>
      {mode === "off" && !loadError && <p className="features-note">Rules are saved but not enforced. Devices can reach each other without an allow rule.</p>}
      {loadError && <LoadRetry error={loadError} onRetry={load} />}
      <ErrorText>{confirming ? null : err}</ErrorText>
    </div> : <section className="access-enforcement" aria-label="Policy enforcement">
    <div className="access-enforcement-status">
      <span className="access-enforcement-dot" data-state={loadError ? "unknown" : mode ?? "unknown"} aria-hidden="true" />
      <h2>Enforcement</h2>
      <span>{status}</span>
      {!loadError && mode === "off" && <span className="access-enforcement-explain">Rules are not enforced.</span>}
      <span className="sr-only">{mode === "enforcing" ? "Default-deny active; only matching allow rules pass." : mode === "off" ? "Policy not enforced. Open mesh: every device reaches every device." : ""}</span>
    </div>
    <Link className="features-link" to="/settings?section=features&feature=zero-trust">Manage in Features</Link>
    {loadError && <LoadRetry error={loadError} onRetry={load} />}
    <ErrorText>{confirming ? null : err}</ErrorText>
    </section>}
    {central && confirming && canManage && <Modal placement="right" showClose title={confirming === "enable" ? confirm.title : "Disable enforcement?"} danger={confirming === "enable" ? confirm.danger : true} onDismiss={() => { if (!busy) setConfirming(null); }} actions={<><Button variant="ghost" disabled={busy} onClick={() => setConfirming(null)}>Cancel</Button><Button variant={confirming === "disable" || confirm.danger ? "danger" : "enforce"} disabled={busy} onClick={() => void setModeTo(confirming === "enable" ? "enforcing" : "off")}>{confirming === "enable" ? confirm.confirmLabel : "Disable enforcement"}</Button></>}>
      <div className="access-mode-confirm">{confirming === "enable" ? confirm.body : "Devices will be able to reach every other device without an allow rule. Existing rules remain saved."}<ErrorText>{err}</ErrorText></div>
    </Modal>}
  </>;
}

// ── Rules ─────────────────────────────────────────────────────────────────────────────
function RulesSection({
  orgId,
  canManage,
  canAuthorRules = canManage,
  canAuthorAgentRules = canManage,
  canManageAgentTemplates,
  agentGroupsEnabled,
  canViewFQDNResources,
  subjectsRev,
}: {
  orgId: string;
  /** policy:manage — owner and admin. Rule actions themselves follow canAuthorRules / canAuthorAgentRules. */
  canManage: boolean;
  /** policy_rule:manage — create, edit, enable, disable, extend and delete rules (owner, admin, network admin). RBAC-1. */
  canAuthorRules?: boolean;
  /** agent:grant_access — enable, disable, extend and delete rules whose source is an agent or agent group. RBAC-1. */
  canAuthorAgentRules?: boolean;
  canManageAgentTemplates: boolean;
  agentGroupsEnabled: boolean;
  canViewFQDNResources: boolean;
  subjectsRev: number;
}) {
  // Anything at all this person may change on a rule; individual actions say who can when they cannot.
  const canTouchRules = canManage || canAuthorRules || canAuthorAgentRules;
  const [rules, setRules] = useState<PolicyRule[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [resources, setResources] = useState<Resource[]>([]);
  const [fqdnResources, setFQDNResources] = useState<FQDNResource[]>([]);
  const [members, setMembers] = useState<Member[]>([]);
  const [sites, setSites] = useState<Site[]>([]); // S8.2c D5: site rule subjects
  const [services, setServices] = useState<K8sService[]>([]); // S10.3: k8s_service dst subjects
  // K8N-3: every registered cluster with what was read of its API access (k8s_api dst subjects).
  const [k8sApis, setK8sApis] = useState<K8sApiTarget[]>([]);
  const k8sClusters = useMemo(() => k8sApis.map((target) => ({ id: target.clusterId, name: target.clusterName })), [k8sApis]);
  const [agents, setAgents] = useState<
    Array<{ device_id: string; name: string; gateway_name: string }>
  >([]);
  const [agentsOrgId, setAgentsOrgId] = useState("");
  const [loaded, setLoaded] = useState<LoadState>({
    groupsLoaded: false,
    resourcesLoaded: false,
    membersLoaded: false,
  });
  const [loadError, setLoadError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<PolicyRule | null>(null);
  const [extendingGrant, setExtendingGrant] = useState<PolicyRule | null>(null);
  // F3: the rules pending a disable-confirm. PLURAL since the verbs moved to the selection bar — and
  // disabling five live allows at once is strictly MORE consequential than disabling one, so the ceremony
  // grew with the set rather than being dropped for convenience.
  const [disablingRules, setDisablingRules] = useState<PolicyRule[]>([]);
  // ⛔ DELETE NOW CONFIRMS, AND THAT IS A DELIBERATE ADDITION. Per-row it was one click on one rule; from a
  // selection bar the same click can destroy fifteen. An unconfirmed bulk delete of authorization rules is
  // the kind of control that is only ever wrong once.
  const [deletingRules, setDeletingRules] = useState<PolicyRule[]>([]);
  // SINGLE source of truth for the partial-swap warning: the SET of rule ids a create-then-
  // delete left un-deleted. The notice is DERIVED (staleNoticeText) — no separate state to
  // desync ([291]/[309]/[371]). Pruned ONLY on a successful load (amendment A), per-id (B).
  const [staleRuleIds, setStaleRuleIds] = useState<string[]>([]);
  const [err, setErr] = useState<string | null>(null);
  // S8.3 CP summary line: BOTH derived from real load results (never an empty default) so a failed load
  // can't render the loud "0 rules — all denied". null until the first load resolves.
  const [modeResult, setModeResult] = useState<Loaded<
    "off" | "enforcing"
  > | null>(null);
  const [rulesResult, setRulesResult] = useState<Loaded<number> | null>(null);
  const [visualizing, setVisualizing] = useState(false);
  // The graph is only ever a shortcut over this same filtered inventory. Keeping
  // filtering in the route (rather than hidden inside DataTable) means it cannot
  // silently draw rules the operator has narrowed out of the authoritative table.
  const [ruleQuery, setRuleQuery] = useState("");
  const [rulePage, setRulePage] = useState(1);
  const [rulePageSize, setRulePageSize] = useState(20);
  const [ruleSort, setRuleSort] = useState<{ key: string; descending: boolean } | null>(null);
  const [selectedRuleIds, setSelectedRuleIds] = useState<Set<string>>(new Set());
  const [inspectedRuleId, setInspectedRuleId] = useState<string | null>(null);
  const [detailSection, setDetailSection] = useState<"overview" | "impact">("overview");
  const [ruleBusy, setRuleBusy] = useState(false);
  const mutationBusy = useRef(false);
  const readGeneration = useRef(0);
  const alive = useRef(true);
  const readScope = `${orgId}:${canManage}:${canManageAgentTemplates}:${agentGroupsEnabled}:${canViewFQDNResources}`;
  const currentScope = useRef(readScope);
  currentScope.current = readScope;
  const detailHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; readGeneration.current += 1; };
  }, []);
  // ⛔ MEMBER COUNTS FOR SOURCE GROUPS ONLY — the bounded half of the coupling.
  // Lazy counts in the Groups panel LOSE the visibly-empty property; src_group_empty restores it HERE, on the
  // rule row, where the operator's attention already is. The fan-out is the DISTINCT SOURCE GROUPS of the
  // rules, not every group — the rules are what need judging.
  // `undefined` = not fetched yet, `null` = fetched and FAILED. Neither warns: "could not check" is not "empty".
  const [srcGroupCounts, setSrcGroupCounts] = useState<
    Map<string, number | null>
  >(new Map());
  // Keep every existing rule-list consumer on the same FQDN-aware resolver. A failed
  // FQDN inventory read stays visibly unavailable rather than becoming a deleted target.
  const ruleRow = useCallback((
    rule: PolicyRule,
    ruleGroups: UserGroup[],
    ruleResources: Resource[],
    ruleMembers: Member[],
    ruleSites: Site[],
    ruleLoaded: LoadState,
    ruleServices: K8sService[] = [],
  ) => resolveRuleRow(rule, ruleGroups, ruleResources, ruleMembers, ruleSites, ruleLoaded, ruleServices, fqdnResources, k8sClusters), [fqdnResources, k8sClusters]);

  const load = useCallback(async () => {
    const scope = readScope;
    if (!alive.current || currentScope.current !== scope) return;
    const generation = ++readGeneration.current;
    const isCurrent = () => alive.current && readGeneration.current === generation && currentScope.current === scope;
    setErr(null); // [310]: never carry a stale partial-load/mutation error into a fresh load
    setAgentsOrgId("");
    setLoaded((previous) => ({
      ...previous,
      agentsLoaded: false,
      agents: [],
    }));
    const [rr, gr, resr, fr, mr, mo, sr, ksr, ar, agr, kcr] = await Promise.all([
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/policies", {
          params: { path: { orgId } },
        }),
      ),
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/groups", {
          params: { path: { orgId } },
        }),
      ),
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/resources", {
          params: { path: { orgId } },
        }),
      ),
      canViewFQDNResources
        ? loadOne(() =>
            api.GET("/api/v1/organizations/{orgId}/fqdn-resources", {
              params: { path: { orgId } },
            }),
          )
        : Promise.resolve({ ok: false as const, error: "FQDN resources are unavailable because your role lacks fqdn_resource:view." }),
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/members", {
          params: { path: { orgId } },
        }),
      ),
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/zero-trust-mode", {
          params: { path: { orgId } },
        }),
      ),
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/sites", {
          params: { path: { orgId } },
        }),
      ), // S8.2c D5: site rule subjects
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/k8s/services", {
          params: { path: { orgId } },
        }),
      ), // S10.3: k8s_service dst subjects
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/agents", {
          params: { path: { orgId } },
        }),
      ),
      canManageAgentTemplates && agentGroupsEnabled
        ? loadOne(() =>
            api.GET("/api/v1/organizations/{orgId}/agent-groups", {
              params: { path: { orgId } },
            }),
          )
        : Promise.resolve({
            ok: false as const,
            error: "Agent groups are disabled or unavailable for this role.",
          }),
      loadOne(() =>
        api.GET("/api/v1/organizations/{orgId}/k8s/clusters", {
          params: { path: { orgId } },
        }),
      ), // K8N-3: k8s_api dst subjects
    ]);
    if (!isCurrent()) return;
    // K8N-3: one read per registered cluster says whether its Kubernetes API can be granted. A read that
    // fails is carried as "could not be read", never as "off".
    const clustersLoaded = kcr.ok && Array.isArray(kcr.data);
    const clusterList = clustersLoaded
      ? (kcr.data as K8sCluster[]).filter((cluster) => !!cluster && typeof cluster.id === "string" && typeof cluster.name === "string")
      : [];
    const apiTargets: K8sApiTarget[] = await Promise.all(clusterList.map(async (cluster) => {
      const read = await loadOne(() => api.GET(K8S_API_ACCESS_PATH, { params: { path: { orgId, clusterId: cluster.id } } }));
      return { clusterId: cluster.id, clusterName: cluster.name, access: read.ok && isK8sApiAccess(read.data) ? read.data : null };
    }));
    if (!isCurrent()) return;
    // Summary inputs — set from the SAME results (a rules-load failure → summary shows "failed", never 0).
    setRulesResult(
      rr.ok ? { ok: true, data: (rr.data as PolicyRule[]).length } : rr,
    );
    setModeResult(
      mo.ok
        ? { ok: true, data: (mo.data as ZeroTrustMode).mode }
        : (mo as Loaded<"off" | "enforcing">),
    );
    // The RULES fetch failing means the section cannot render truthfully — show retry, NOT
    // the reassuring "No rules — enforcing denies everything" ([2]). Amendment A: on this
    // FAILED path the stale-rule set is left untouched (the warning persists).
    if (!rr.ok) return setLoadError(rr.error);
    setLoadError(null);
    const freshRules = rr.data as PolicyRule[];
    setRules(freshRules);
    setSrcGroupCounts(new Map());
    // Bounded: one call per DISTINCT source group actually referenced by a rule.
    const srcIds = [
      ...new Set(
        freshRules
          .filter((r) => (r.src_kind ?? "group") === "group" && r.src_group_id)
          .map((r) => r.src_group_id as string),
      ),
    ];
    void Promise.all(
      srcIds.map(async (gid) => {
        const mr = (await loadOne(() =>
          api.GET("/api/v1/organizations/{orgId}/groups/{groupId}/members", {
            params: { path: { orgId, groupId: gid } },
          }),
        )) as Loaded<GroupMember[]>;
        return [gid, mr.ok ? mr.data.length : null] as const;
      }),
    ).then((pairs) => { if (isCurrent()) setSrcGroupCounts(new Map(pairs)); });
    setGroups((gr.ok ? (gr.data as UserGroup[]) : []) as UserGroup[]);
    setResources((resr.ok ? (resr.data as Resource[]) : []) as Resource[]);
    setFQDNResources(fr.ok ? (fr.data as FQDNResource[]) : []);
    setMembers((mr.ok ? (mr.data as Member[]) : []) as Member[]);
    setSites((sr.ok ? (sr.data as Site[]) : []) as Site[]); // D5
    setServices((ksr.ok ? (ksr.data as K8sService[]) : []) as K8sService[]); // S10.3: k8s_service dst subjects
    setK8sApis(apiTargets);
    const loadedAgents = ar.ok
      ? (listItems(ar.data) as Array<{
          device_id: string;
          name: string;
          gateway_name: string;
        }>)
      : [];
    setAgents(loadedAgents);
    setAgentsOrgId(orgId);
    // D-a6 loaded flags come from the SAME source: a set that FAILED to load → its refs are
    // "unresolved", not "deleted".
    setLoaded({
      groupsLoaded: gr.ok,
      resourcesLoaded: resr.ok,
      fqdnResourcesLoaded: fr.ok,
      membersLoaded: mr.ok,
      sitesLoaded: sr.ok,
      k8sServicesLoaded: ksr.ok,
      k8sClustersLoaded: clustersLoaded,
      agentsLoaded: ar.ok,
      agents: loadedAgents,
      agentGroupsLoaded: agr.ok,
      agentGroups: agr.ok ? (agr.data as AgentGroup[]) : [],
    }); // sitesLoaded → WF-8; k8sServicesLoaded → S10.3
    setErr(
      gr.ok &&
        resr.ok &&
        fr.ok &&
        mr.ok &&
        sr.ok &&
        ksr.ok &&
        ar.ok &&
        // K8N-3: an unread cluster list only costs a name where a rule reaches a cluster's API.
        (clustersLoaded || !freshRules.some((rule) => rule.dst_kind === "k8s_api")) &&
        (!(canManageAgentTemplates && agentGroupsEnabled) || agr.ok)
        ? null
        : "Some groups/resources/FQDN resources/members/sites/services/agents failed to load. names may show as unavailable. Refresh.",
    ); // ksr.ok: a services-load failure must raise the banner too
    // The ONLY clear path (amendment A: gated on this successful load): drop stale ids no
    // longer present, keep the rest (B).
    setStaleRuleIds((prev) => pruneStaleRuleIds(prev, true, freshRules));
  }, [
    agentGroupsEnabled,
    canManage,
    canAuthorRules,
    canAuthorAgentRules,
    canManageAgentTemplates,
    canViewFQDNResources,
    orgId,
  ]);
  useEffect(() => {
    void load();
    return () => { readGeneration.current += 1; };
  }, [load, subjectsRev]); // S8.5: re-load when a sibling section mutates groups/resources (stale-button fix)

  const notice = staleNoticeText(staleRuleIds); // DERIVED — no notice state
  const visibleAgents = agentsOrgId === orgId ? agents : [];
  const filteredRules = useMemo(() => {
    const query = ruleQuery.trim().toLowerCase();
    if (!query) return rules;
    return rules.filter((rule) => {
      const row = ruleRow(
        rule,
        groups,
        resources,
        members,
        sites,
        loaded,
        services,
      );
      const expiry = grantExpiry(rule, Date.now());
      const fqdn = fqdnDestinationPresentation(row.fqdnDestinationStatus);
      const empty = (rule.src_kind ?? "group") === "group" && rule.src_group_id
        ? srcGroupEmptyBadge(srcGroupEmptyWarn(srcGroupCounts.get(rule.src_group_id))) : null;
      return [row.src.label, row.dst.label, rule.src_kind, rule.dst_kind,
        rule.enabled ? "enabled active" : "disabled", expiry.state, expiry.label,
        row.managedByAgentAccess ? "JIT access" : row.managedByAgentTemplate ? "Managed by agent template" : row.managedByOperator ? "Managed by GitOps" : "Manual",
        row.cidrOutsideRanges ? "outside ranges" : "", row.k8sServiceVanished ? "vanished" : "", fqdn?.searchText, empty,
        rule.dst_kind === "k8s_api" ? `Kubernetes API ${K8S_API_PORT_LABEL}` : "",
        row.k8sApiAccessOff ? K8S_API_ACCESS_OFF_BADGE : ""]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(query));
    });
  }, [groups, loaded, members, resources, ruleQuery, ruleRow, rules, services, sites, srcGroupCounts]);
  // The optional graph is derived from the same filtered inventory as the table before it can open.
  // It is complete-or-withheld: a graph that omits even one loaded flow is not an operational summary.
  const flowRows = useMemo(() => filteredRules.map((rule) => {
    const row = ruleRow(rule, groups, resources, members, sites, loaded, services);
    return {
      id: rule.id,
      src: row.src.label,
      dst: row.dst.label,
      temp: rule.expires_at != null,
      srcKind: rule.src_kind as FlowKind,
      dstKind: rule.dst_kind as FlowKind,
    };
  }), [filteredRules, groups, loaded, members, resources, ruleRow, services, sites]);
  const flowProbe = useMemo(() => flowLayout(flowRows), [flowRows]);
  const visualization = useMemo(() => {
    if (!rulesResult || !modeResult) return { kind: "loading" as const };
    if (flowRows.length === 0) return { kind: "empty" as const };
    if (flowRows.length > FLOW_GRAPH_MAX_RULES) return { kind: "too-many" as const };
    if (flowProbe.shown.length !== flowRows.length) return { kind: "omitted" as const };
    return { kind: "draw" as const };
  }, [flowProbe.shown.length, flowRows.length, modeResult, rulesResult]);
  useEffect(() => {
    if (visualizing && visualization.kind !== "draw") setVisualizing(false);
  }, [visualization.kind, visualizing]);

  const mutationUnavailable = (rule: PolicyRule, operation: "edit" | "extend" | "enable" | "disable" | "delete") => {
    if (!canTouchRules) return "Your role cannot manage access rules.";
    // RBAC-1 (founder, 2026-11-28): whoever may create a rule may enable, disable, extend and delete it —
    // agent:grant_access for an agent or agent-group source, policy_rule:manage for any other.
    const agentSource = rule.src_kind === "agent" || rule.src_kind === "agent_group";
    const authors = agentSource ? canAuthorAgentRules : canAuthorRules;
    if (!authors || (operation === "edit" && !canAuthorRules)) {
      return agentSource ? "Only owners, admins and AI Agents admins can change rules for agents." : "Only owners, admins and network admins can change this rule.";
    }
    if (rulesResult?.ok !== true) return "Load the current rule inventory first.";
    if (ruleBusy) return "A rule change is in progress.";
    const row = ruleRow(rule, groups, resources, members, sites, loaded, services);
    if (grantControls(row).withheld) return managedGrantWarning();
    if (operation === "edit" && !canEditRuleInModal(rule)) return "This rule's source or destination is not editable here.";
    if (operation === "extend" && !grantExpiry(rule, Date.now()).extendable) return "Only a temporary grant can be extended.";
    if (operation === "enable" && rule.enabled) return "Already enabled.";
    if (operation === "disable" && !rule.enabled) return "Already disabled.";
    return null;
  };

  async function mutateRules(selected: PolicyRule[], operation: "enable" | "disable" | "delete") {
    if (!alive.current || currentScope.current !== readScope || mutationBusy.current || !canTouchRules || rulesResult?.ok !== true || selected.length === 0) return;
    // Confirmed rows must still be present and editable. Never turn a stale dialog
    // into an operation on a changed or workflow-owned rule.
    const current = selected.map(rule => rules.find(value => value.id === rule.id));
    if (current.some(rule => !rule || mutationUnavailable(rule, operation))) {
      setErr("Rules changed. Review the selected rules and try again.");
      return;
    }
    mutationBusy.current = true;
    setRuleBusy(true);
    setErr(null);
    const scope = currentScope.current;
    const isCurrent = () => alive.current && currentScope.current === scope;
    const change = async (rule: PolicyRule) => {
      try {
        const result = operation === "delete"
          ? await api.DELETE("/api/v1/organizations/{orgId}/policies/{ruleId}", { params: { path: { orgId, ruleId: rule.id } } })
          : await api.PATCH("/api/v1/organizations/{orgId}/policies/{ruleId}", { params: { path: { orgId, ruleId: rule.id } }, body: { enabled: operation === "enable" } });
        return result.error ? apiErrorMessage(result.error, operation === "delete" ? "Could not delete the rule." : operation === "enable" ? "Could not enable the rule." : "Could not disable the rule.") : null;
      } catch {
        return "Could not confirm the rule change. Refresh the rule list before trying again.";
      }
    };
    try {
      const errors: Array<string | null> = [];
      // Keep deletion ordered; additive enables and confirmed disables retain the
      // existing parallel request semantics and exact mutation payloads.
      if (operation === "delete") {
        for (const rule of current) {
          if (!isCurrent()) break;
          errors.push(await change(rule as PolicyRule));
        }
      } else errors.push(...await Promise.all(current.map(rule => change(rule as PolicyRule))));
      if (!isCurrent()) return;
      await load();
      if (isCurrent()) setErr([...new Set(errors.filter((error): error is string => error !== null))].join(" ") || null);
    } finally {
      mutationBusy.current = false;
      if (isCurrent()) setRuleBusy(false);
    }
  }

  const view = sectionRender(loadError, notice);
  const ruleEmptyState = rulesEmptyState({ rulesResult, modeResult, renderedCount: rules.length });
  const rulesAuthoritative = rulesResult?.ok === true;

  const ruleColumns: Array<{ key: string; header: string; sortValue: (rule: PolicyRule) => string; cell: (rule: PolicyRule) => ReactNode }> = [
  {
    key: "path",
    header: "Access path",
    sortValue: (r) => {
      const row = ruleRow(r, groups, resources, members, sites, loaded, services);
      return `${row.src.label} ${row.dst.label}`;
    },
    cell: (r) => {
      const row = ruleRow(r, groups, resources, members, sites, loaded, services);
      return (
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 font-medium text-ink-body">
          <RefText label={row.src.label} broken={row.src.state !== "ok"} />
          <span aria-hidden="true" className="text-ink-faint">→</span>
          <RefText label={row.dst.label} broken={row.dst.state !== "ok"} />
          {/* K8N-3: a cluster's Kubernetes API is one port, and says so next to its name. */}
          {r.dst_kind === "k8s_api" && <span className="text-xs font-normal text-ink-tertiary">{K8S_API_PORT_LABEL}</span>}
        </div>
      );
    },
  },
  {
    key: "status",
    header: "State",
    // ⛔ THE WORD, NOT THE STYLING. A disabled rule used to be signalled by opacity on the
    // whole row; opacity is invisible to a search and to anyone who cannot see it.
    sortValue: (r) => (r.enabled ? "enabled" : "disabled"),
    cell: (r) =>
      r.enabled ? (
        <span className="text-xs text-ink-secondary">Enabled</span>
      ) : (
        /* F3: a disabled rule is shown DISTINCTLY, never hidden — the list must not lie
           about what is enforcing. */
        <span className="tnx-status rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[12px] font-semibold text-slate-400">
            Disabled
          </span>
      ),
  },
  {
    key: "type",
    header: "Managed by",
    sortValue: (r) => {
      const row = ruleRow(
        r,
        groups,
        resources,
        members,
        sites,
        loaded,
        services,
      );
      if (row.managedByAgentAccess)
        return "managed by jit access";
      if (row.managedByAgentTemplate)
        return "managed by agent template";
      if (row.managedByOperator) return "managed by gitops";
      return grantExpiry(r, Date.now()).state === "permanent"
        ? "manual"
        : "temporary";
    },
    cell: (r) => {
      const row = ruleRow(
        r,
        groups,
        resources,
        members,
        sites,
        loaded,
        services,
      );
      /* S10.2 D2 cond 1: a GitOps-managed grant is badged; its mutation controls are
         withheld in the actions column. */
      if (row.managedByAgentAccess)
        return (
          <a href={row.agentAccessRequestId ? `#jit-request-${row.agentAccessRequestId}` : undefined} className="tnx-status rounded-full border border-violet-800/50 bg-violet-950/40 px-2 py-0.5 font-mono text-[12px] font-semibold text-violet-300">
            JIT access
          </a>
        );
      if (row.managedByAgentTemplate)
        return (
          <span className="tnx-status rounded-full border border-sky-800/50 bg-sky-950/40 px-2 py-0.5 font-mono text-[12px] font-semibold text-sky-300">
            Managed by agent template
          </span>
        );
      if (row.managedByOperator) return <ManagedBadge />;
      const exp = grantExpiry(r, Date.now());
      return exp.state === "permanent" ? (
        <span className="text-xs text-ink-tertiary">Manual</span>
      ) : (
        /* S7.5.4 linger model: a temporary grant shows its window; an EXPIRED grant stays
           visible (audit history), rendered distinctly — never hidden. */
        <span
          className={`tnx-status rounded-full border px-2 py-0.5 font-mono text-[12px] font-semibold ${exp.state === "expired" ? "border-rose-800/50 bg-rose-950/40 text-rose-400" : "border-amber-800/50 bg-amber-950/40 text-amber-300"}`}
        >
          Temporary · {exp.label}
        </span>
      );
    },
  },
  {
    key: "notes",
    header: "Attention",
    // ⚠ EVERY WARN KIND IS SEARCHABLE BY ITS OWN WORDS. These are the states an operator most
    // needs to find — each one means a rule that reads ACTIVE and compiles to NOTHING — and a
    // badge contributes no text, so without this they would be the least findable rows here.
    sortValue: (r) => {
      const row = ruleRow(
        r,
        groups,
        resources,
        members,
        sites,
        loaded,
        services,
      );
      const empty =
        (r.src_kind ?? "group") === "group" && r.src_group_id
          ? srcGroupEmptyBadge(
              srcGroupEmptyWarn(
                srcGroupCounts.get(r.src_group_id),
              ),
            )
          : null;
      const fqdn = fqdnDestinationPresentation(
        row.fqdnDestinationStatus,
      );
      return [
        row.cidrOutsideRanges ? "outside ranges" : "",
        row.k8sServiceVanished ? "vanished" : "",
        row.k8sApiAccessOff ? K8S_API_ACCESS_OFF_BADGE : "",
        fqdn?.searchText ?? "",
        empty ?? "",
      ]
        .filter(Boolean)
        .join(" ");
    },
    cell: (r) => {
      const row = ruleRow(
        r,
        groups,
        resources,
        members,
        sites,
        loaded,
        services,
      );
      const emptyBadge =
        (r.src_kind ?? "group") === "group" && r.src_group_id
          ? srcGroupEmptyBadge(
              srcGroupEmptyWarn(
                srcGroupCounts.get(r.src_group_id),
              ),
            )
          : null;
      const fqdn = fqdnDestinationPresentation(
        row.fqdnDestinationStatus,
      );
      return (
        <span className="flex flex-wrap items-center gap-1">
          {/* S8.7 warn-not-refuse (D1): the SERVER's read-time judgment, rendered verbatim —
              a CIDR rule matching no current org range. Self-clears when a range lands. */}
          {row.cidrOutsideRanges && (
            <span
              className="tnx-status rounded-full border border-amber-800/50 bg-amber-950/40 px-2 py-0.5 font-mono text-[12px] font-semibold text-amber-400"
              title="This CIDR is inside no current site subnet. the rule matches nothing until the range is declared."
            >
              Outside ranges
            </span>
          )}
          {/* S10.3 warn-not-refuse: the dst Service was unexposed or its cluster
              deregistered, so the grant compiles to nothing. Self-clears if it returns. */}
          {row.k8sServiceVanished && (
            <span
              className="tnx-status rounded-full border border-rose-800/50 bg-rose-950/40 px-2 py-0.5 font-mono text-[12px] font-semibold text-rose-400"
              title="The Kubernetes Service this rule reaches is no longer exposed. the grant matches nothing until it is re-exposed."
            >
              Vanished
            </span>
          )}
          {/* K8N-3 warn-not-refuse: API access is off for the cluster this rule names. The rule is
              kept and allows nothing until it is turned on again. The server's own field. */}
          {row.k8sApiAccessOff && (
            <span
              className="tnx-status rounded-full border border-rose-800/50 bg-rose-950/40 px-2 py-0.5 font-mono text-[12px] font-semibold text-rose-400"
              title={K8S_API_ACCESS_OFF_EXPLAIN}
            >
              {K8S_API_ACCESS_OFF_BADGE}
            </span>
          )}
          {fqdn && (row.fqdnDestinationStatus === "opt_in_disabled" ? (
            <Link
              to="/settings?section=features&feature=fqdn"
              className={`tnx-status rounded-full border px-2 py-0.5 font-mono text-[12px] font-semibold hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400 ${fqdnDestinationBadgeClass(fqdn.tone)}`}
              title={`${fqdn.title} Open the organization setting.`}
            >
              {fqdn.label}
            </Link>
          ) : (
            <span
              className={`tnx-status rounded-full border px-2 py-0.5 font-mono text-[12px] font-semibold ${fqdnDestinationBadgeClass(fqdn.tone)}`}
              title={fqdn.title}
            >
              {fqdn.label}
            </span>
          ))}
          {/* ⛔ src_group_empty (S14.12) — measured at compiler.go:399: a group with zero
              members matches NO device, so this rule COMPILES TO NOTHING while rendering
              ACTIVE. Derived from the member COUNT, never from group existence, and it does
              NOT fire while the count is unfetched or failed — "could not check" is not
              "empty". */}
          {emptyBadge && (
            <span
              className="tnx-status rounded-full border border-warn/40 bg-warn/10 px-2 py-0.5 font-mono text-[12px] font-semibold text-warn"
              title={
                srcGroupEmptyExplain(
                  srcGroupEmptyWarn(
                    srcGroupCounts.get(r.src_group_id as string),
                  ),
                ) ?? undefined
              }
            >
              {emptyBadge}
            </span>
          )}
        </span>
      );
    },
  },
];
  const orderedRules = useMemo(() => {
    if (!ruleSort) return filteredRules;
    const column = ruleColumns.find(value => value.key === ruleSort.key);
    if (!column) return filteredRules;
    return [...filteredRules].sort((a, b) => column.sortValue(a).localeCompare(column.sortValue(b), undefined, { numeric: true, sensitivity: "base" }) * (ruleSort.descending ? -1 : 1));
  }, [filteredRules, ruleSort, groups, resources, members, sites, loaded, services, srcGroupCounts, ruleRow]);
  const lastPage = Math.max(1, Math.ceil(orderedRules.length / rulePageSize));
  const currentPage = Math.min(rulePage, lastPage);
  const pageRules = orderedRules.slice((currentPage - 1) * rulePageSize, currentPage * rulePageSize);
  const selectedRules = rules.filter(rule => selectedRuleIds.has(rule.id));
  const pageSelected = pageRules.length > 0 && pageRules.every(rule => selectedRuleIds.has(rule.id));
  const hiddenSelectionCount = selectedRules.filter(rule => !pageRules.some(visible => visible.id === rule.id)).length;
  const inspectedRule = rules.find(rule => rule.id === inspectedRuleId) ?? null;
  const inspectedRow = inspectedRule ? ruleRow(inspectedRule, groups, resources, members, sites, loaded, services) : null;
  const destinationKind = inspectedRule?.dst_kind ?? "resource";
  const destinationResource = destinationKind === "resource" && loaded.resourcesLoaded
    ? resources.find(resource => resource.id === inspectedRule?.dst_resource_id) : undefined;
  const destinationService = destinationKind === "k8s_service" && loaded.k8sServicesLoaded
    ? services.find(service => service.id === inspectedRule?.dst_k8s_service_id) : undefined;
  const destinationFQDN = destinationKind === "fqdn_resource" && loaded.fqdnResourcesLoaded
    ? fqdnResources.find(resource => resource.id === inspectedRule?.dst_fqdn_resource_id) : undefined;
  // K8N-3: the cluster whose Kubernetes API the inspected rule reaches, with what was read of its API access.
  const destinationK8sApi = destinationKind === "k8s_api"
    ? k8sApis.find(target => target.clusterId === inspectedRule?.dst_k8s_api_cluster_id) : undefined;
  // The kind as a word. A cluster's Kubernetes API is never spelled as the wire value.
  const destinationKindWord = destinationKind === "k8s_api" ? K8S_API_KIND_LABEL : destinationKind;
  const destinationPortScope = (destination: { protocol?: string; port_low?: number | null; port_high?: number | null } | undefined) => {
    if (!destination || !["any", "tcp", "udp"].includes(destination.protocol ?? "")) return "Not reported";
    if (destination.protocol === "any") return "Any protocol · all ports";
    const protocol = (destination.protocol as string).toUpperCase();
    // The saved API contract uses absent/null bounds for an unscoped protocol.
    // A missing destination or a partial/invalid bound is never widened to all ports.
    if (destination.port_low == null && destination.port_high == null) return `${protocol} · all ports`;
    const low = destination.port_low;
    const high = destination.port_high ?? low;
    if (typeof low !== "number" || typeof high !== "number" || !Number.isInteger(low) || !Number.isInteger(high) || low < 1 || high > 65535 || high < low) return `${protocol} · port scope not reported`;
    return low === high ? `${protocol} · port ${low}` : `${protocol} · ports ${low}–${high}`;
  };
  useEffect(() => {
    setRulePage(previous => Math.min(previous, lastPage));
  }, [lastPage]);
  useEffect(() => {
    setSelectedRuleIds(previous => {
      const next = new Set([...previous].filter(id => rules.some(rule => rule.id === id)));
      return next.size === previous.size ? previous : next;
    });
  }, [rules]);
  useEffect(() => {
    if (inspectedRuleId) detailHeading.current?.focus({ preventScroll: true });
  }, [inspectedRuleId, detailSection]);

  const inspectRule = (rule: PolicyRule) => {
    setInspectedRuleId(rule.id);
    setDetailSection("overview");
  };
  const rowActions = (rule: PolicyRule) => [
    { key: "inspect", label: "View details", onSelect: () => inspectRule(rule) },
    ...(canTouchRules ? [
      { key: "edit", label: "Edit", disabledReason: mutationUnavailable(rule, "edit"), onSelect: () => setEditing(rule) },
      { key: "extend", label: "Extend", disabledReason: mutationUnavailable(rule, "extend"), onSelect: () => setExtendingGrant(rule) },
      { key: "toggle", label: rule.enabled ? "Disable" : "Enable", disabledReason: mutationUnavailable(rule, rule.enabled ? "disable" : "enable"), onSelect: () => { if (rule.enabled) setDisablingRules([rule]); else void mutateRules([rule], "enable"); } },
      { key: "delete", label: "Delete", danger: true, disabledReason: mutationUnavailable(rule, "delete"), onSelect: () => setDeletingRules([rule]) },
    ] : []),
  ];
  const bulkActions = [
    { key: "edit" as const, label: "Edit", single: true, run: (rows: PolicyRule[]) => setEditing(rows[0]) },
    { key: "extend" as const, label: "Extend", single: true, run: (rows: PolicyRule[]) => setExtendingGrant(rows[0]) },
    { key: "enable" as const, label: "Enable", single: false, run: (rows: PolicyRule[]) => { void mutateRules(rows, "enable"); } },
    { key: "disable" as const, label: "Disable", single: false, run: (rows: PolicyRule[]) => setDisablingRules(rows) },
    { key: "delete" as const, label: "Delete", single: false, run: (rows: PolicyRule[]) => setDeletingRules(rows) },
  ];
  const selectRule = (id: string, checked: boolean) => setSelectedRuleIds(previous => {
    const next = new Set(previous);
    if (checked) next.add(id); else next.delete(id);
    return next;
  });

  return (
    <section aria-labelledby="access-rules-heading" className="ap-rules-inventory">
      {inspectedRule && inspectedRow ? (
        <>
          <nav className="ap-rule-breadcrumb" aria-label="Breadcrumb">
            <button type="button" onClick={() => setInspectedRuleId(null)}>Rules</button>
            <span aria-hidden="true">/</span>
            <span aria-current="page">{inspectedRow.src.label} → {inspectedRow.dst.label}</span>
          </nav>
          <div className="ap-rule-detail-header">
            <div><h2 id="access-rules-heading">{inspectedRow.src.label} → {inspectedRow.dst.label}</h2><p>{inspectedRule.enabled ? "Enabled rule" : "Disabled rule"} · {inspectedRule.src_kind ?? "group"} to {destinationKindWord}</p></div>
            <AppAccessRowMenu label={`Rule actions for ${inspectedRule.id}`} actions={rowActions(inspectedRule)} />
          </div>
        </>
      ) : (
        <div className="ap-rules-heading">
          <div><h2 id="access-rules-heading">Rules</h2><span className="ap-rules-count">{rulesResult?.ok ? `${rulesResult.data} total · ${rules.filter(rule => rule.enabled).length} enabled` : "Loading rule inventory…"}</span></div>
          {canAuthorRules && !view.showRetry && <PrimaryActionSlot><ComposeGate surface="Access rules"><Button size="sm" disabled={ruleBusy || !rulesAuthoritative || (groups.length === 0 && sites.length === 0 && visibleAgents.length === 0)} onClick={() => setCreating(true)}>Add rule</Button></ComposeGate></PrimaryActionSlot>}
        </div>
      )}
      {/* S8.3 CP: the posture summary line. enforcing+0 is LOUD (a live default-deny with no rules); a
          failed load reads "unavailable", never the reassuring 0-rules message. */}
      {(() => {
        const s = rulesSummary({ modeResult, rulesResult });
        if (s.state === "loading") return null;
        return s.loud || s.state === "failed" ? (
          <p
            className={
              s.loud
                ? "mt-2 rounded-md border border-danger/40 bg-danger/10 px-3 py-1.5 text-sm font-semibold text-danger"
                : `mt-2 text-xs ${s.state === "failed" ? "text-amber-300" : "text-slate-400"}`
            }
          >
            {s.text}
          </p>
        ) : <span className="sr-only">{s.text}</span>;
      })()}

      {/* [291] legibility signals COMPOSE: the partial-swap notice + a mutation error render at
          TOP LEVEL — a load failure replaces the LIST (content), never a warning. */}
      {view.showNotice && (
        <p className="mt-2 text-xs text-amber-300">{notice}</p>
      )}
      <ErrorText>{err}</ErrorText>
      {view.showRetry && (
        <>
          {ruleEmptyState.kind === "failed" && <p className="mt-3 text-xs text-amber-300">{rulesEmptyCopy(ruleEmptyState).text}</p>}
          <LoadRetry error={loadError ?? "Couldn't load rules."} onRetry={load} />
        </>
      )}

      {view.showContent && ruleEmptyState.kind === "loading" && (
        <Loading size="inline" label="Loading access rules…" />
      )}

      {view.showContent && ruleEmptyState.kind !== "loading" && (inspectedRule && inspectedRow ? (
        <div className="ap-rule-detail-layout">
          <nav className="ap-rule-detail-nav" aria-label="Rule sections">
            <button type="button" aria-current={detailSection === "overview" ? "page" : undefined} onClick={() => setDetailSection("overview")}>Overview</button>
            <button type="button" aria-current={detailSection === "impact" ? "page" : undefined} onClick={() => setDetailSection("impact")}>Impact</button>
          </nav>
          <section className="ap-rule-detail-stage" aria-labelledby="ap-rule-stage-heading">
            <h3 className="sr-only" id="ap-rule-stage-heading" ref={detailHeading} tabIndex={-1}>{detailSection === "overview" ? "Overview" : "Impact"}</h3>
            <ResourceSummary title={detailSection === "overview" ? "Rule settings" : "Effect on access"} footer={<div className="ap-rule-detail-footer"><Button variant="ghost" onClick={() => detailSection === "impact" ? setDetailSection("overview") : setInspectedRuleId(null)}>{detailSection === "impact" ? "Back to overview" : "Back to rules"}</Button>{detailSection === "overview" && <Button variant="ghost" onClick={() => setDetailSection("impact")}>View impact</Button>}</div>}>
            {detailSection === "overview" ? (
              <>
                <dl className="ap-rule-facts tnx-resource-facts tnx-resource-facts-three">
                  <div><dt>Source</dt><dd><RefText label={inspectedRow.src.label} broken={inspectedRow.src.state !== "ok"} /><small>{inspectedRule.src_kind ?? "group"}</small></dd></div>
                  <div><dt>Destination</dt><dd><RefText label={inspectedRow.dst.label} broken={inspectedRow.dst.state !== "ok"} /><small>{destinationKind === "k8s_api" ? `${K8S_API_KIND_LABEL} · ${K8S_API_PORT_LABEL}` : destinationKindWord}</small></dd></div>
                  <div><dt>State</dt><dd>{ruleColumns[1].cell(inspectedRule)}</dd></div>
                  <div><dt>Managed by</dt><dd>{ruleColumns[2].cell(inspectedRule)}</dd></div>
                  <div><dt>Expiry</dt><dd>{inspectedRule.expires_at ? <>{grantExpiry(inspectedRule, Date.now()).label}<small>{new Date(inspectedRule.expires_at).toLocaleString()}</small></> : "No expiry"}</dd></div>
                </dl>
                {grantControls(inspectedRow).withheld && <p className="ap-rule-context">{managedGrantWarning()}</p>}
                <details className="ap-rule-disclosure"><summary>Rule identity</summary><dl className="ap-rule-metadata tnx-resource-facts"><div><dt>Rule ID</dt><dd>{inspectedRule.id}</dd></div><div><dt>Created</dt><dd>{new Date(inspectedRule.created_at).toLocaleString()}</dd></div></dl></details>
              </>
            ) : (
              <>
                <dl className="ap-rule-facts tnx-resource-facts tnx-resource-facts-three">
                  <div><dt>Enforcement</dt><dd>{modeResult?.ok ? modeResult.data === "off" ? "Off · open mesh" : "On · default deny" : "Unavailable"}</dd></div>
                  <div><dt>Allow path</dt><dd>{inspectedRow.src.label} → {inspectedRow.dst.label}</dd></div>
                  {destinationKind === "resource" && <>
                    <div><dt>Destination CIDR</dt><dd>{destinationResource?.cidr || "Not reported"}{!destinationResource && <small>{loaded.resourcesLoaded ? "Resource details unavailable." : "Resource inventory unavailable."}</small>}</dd></div>
                    <div><dt>Protocol &amp; ports</dt><dd>{destinationPortScope(destinationResource)}</dd></div>
                  </>}
                  {destinationKind === "k8s_service" && <>
                    <div><dt>Service endpoint</dt><dd>{destinationService?.fqdn || "Not reported"}{!destinationService && <small>{loaded.k8sServicesLoaded ? "Service details unavailable." : "Service inventory unavailable."}</small>}</dd></div>
                    <div><dt>Service VIP</dt><dd>{destinationService?.vip || "Not reported"}</dd></div>
                    <div><dt>Protocol &amp; ports</dt><dd>{destinationPortScope(destinationService)}</dd></div>
                  </>}
                  {destinationKind === "fqdn_resource" && <>
                    <div><dt>Hostname</dt><dd>{destinationFQDN?.fqdn || "Not reported"}{!destinationFQDN && <small>{loaded.fqdnResourcesLoaded ? "FQDN resource details unavailable." : "FQDN resource inventory unavailable."}</small>}</dd></div>
                    <div><dt>Protocol &amp; ports</dt><dd>{destinationPortScope(destinationFQDN)}</dd></div>
                  </>}
                  {destinationKind === "k8s_api" && <>
                    <div><dt>Name in the tunnel</dt><dd>{destinationK8sApi?.access?.fqdn || "Not reported"}{!destinationK8sApi?.access && <small>{!loaded.k8sClustersLoaded ? "Cluster inventory unavailable." : !destinationK8sApi ? "Cluster details unavailable." : "API access for this cluster could not be read."}</small>}</dd></div>
                    <div><dt>Address</dt><dd>{destinationK8sApi?.access?.vip || (inspectedRow.k8sApiAccessOff ? "None while API access is off" : "Not reported")}</dd></div>
                    <div><dt>Protocol &amp; ports</dt><dd>TCP · port 443</dd></div>
                  </>}
                  <div><dt>Rule state</dt><dd>{inspectedRule.enabled ? "Enabled" : "Disabled"}{grantExpiry(inspectedRule, Date.now()).state === "expired" && " · Expired"}</dd></div>
                </dl>
                {destinationKind === "k8s_api" && <p className="ap-rule-context">This rule opens a network path to the cluster's Kubernetes API. Each person's own cluster credential still decides what they may do.</p>}
                <p className="ap-rule-context">{!inspectedRule.enabled ? "This rule is disabled and does not grant access." : grantExpiry(inspectedRule, Date.now()).state === "expired" ? "This temporary grant has expired. It remains visible for audit history." : inspectedRow.k8sApiAccessOff ? K8S_API_ACCESS_OFF_EXPLAIN : modeResult?.ok && modeResult.data === "off" ? "Enforcement is off. Stored rules do not restrict traffic." : !modeResult?.ok ? "Enforcement status is unavailable. Refresh before assessing this rule's effect." : "An enabled allow rule applies while enforcement is on and its expiry has not passed."}</p>
                <div className="ap-rule-attention"><h4>Attention</h4>{ruleColumns[3].sortValue(inspectedRule) ? ruleColumns[3].cell(inspectedRule) : <p>No additional warnings reported.</p>}</div>
              </>
            )}
            </ResourceSummary>
          </section>
        </div>
      ) : (
        <>
          {groups.length === 0 && sites.length === 0 && visibleAgents.length === 0 && loaded.groupsLoaded && <p className="ap-rule-context">Create a group of users, register a site, or enrol an agent to add a rule.</p>}
          <div className="ap-rules-toolbar">
            <Input aria-label="Search rules" value={ruleQuery} onChange={event => { setRuleQuery(event.target.value); setRulePage(1); }} placeholder="Search rules…" />
            {ruleQuery && <span className="ap-rules-filter-count">{filteredRules.length} matching</span>}
            <Button size="sm" variant="ghost" aria-describedby="rules-visualization-status" disabled={visualization.kind !== "draw"} onClick={() => { if (visualizing) setVisualizing(false); else if (visualization.kind === "draw") setVisualizing(true); }}>{visualizing && visualization.kind === "draw" ? "Hide access map" : "View access map"}</Button>
          </div>
          <p className="sr-only" data-testid="visualization-count">{filteredRules.length} matching rules · visualization limit {FLOW_GRAPH_MAX_RULES}</p>
          {visualization.kind === "empty" && <p id="rules-visualization-status" className="sr-only">No matching rules to map.</p>}
          {visualization.kind === "too-many" && <p id="rules-visualization-status" className="sr-only">Narrow the search to {FLOW_GRAPH_MAX_RULES} rules or fewer to view the map.</p>}
          {visualization.kind === "omitted" && <p id="rules-visualization-status" className="sr-only">This selection is too connected for a truthful compact map. Narrow the search.</p>}
          {visualization.kind === "draw" && <p id="rules-visualization-status" className="sr-only">All matching rules can be mapped.</p>}
          {/* ── ACCESS FLOW ({{ polFlow }}) — built from the handoff's buildPolicyFlow(), not from a screenshot.
              GEOMETRY VERBATIM: canvas 600x312 rx14 over a 16px dot field; node boxes 152x36 rx10 at cx±76,
              columns at LX=95 / RX=505 so the paths own the middle 260px; vertical pitch 68 from cy=54;
              glyph circle r8 at cx-60. EDGES are cubic beziers with HORIZONTAL control points ±130 —
              `M170,sy C300,sy 300,dy 430,dy` — so they leave and arrive flat and read as flows, not chords.
              Temporary grants are DASHED (5 6), allow is solid: the design distinguishes them by dash, not
              by colour. Legend bottom-left, readout bottom-right, both INSIDE the panel.

              ⛔ ORDERING IS THE FIX, NOT THE CURVE. The handoff's own data crosses ZERO times because a human
              ordered the destination column so each source's edge is level or one slot away. Ours was
              insertion order and crossed six times out of nine. Destinations are now placed by the MEAN slot
              of their sources (one barycentric pass), which reproduces the handoff's hand-chosen order on its
              own data. A prettier line over the same tangle would have been worse — it would look deliberate.

              ⛔ THE COLUMN IS CAPPED AT THE DESIGN'S OWN FOUR SLOTS. Unlike the historical handoff, this
              operational graph is complete-or-withheld: it never draws a subset of the filtered inventory. */}
          {visualizing && visualization.kind === "draw" && (() => {
            const { srcs, dsts, shown } = flowProbe;
            const si = (l: string) => srcs.findIndex((n) => n.label === l);
            const di = (l: string) => dsts.findIndex((n) => n.label === l);
            const cy = (i: number) => 54 + i * 68;
            const node = (
              n: { label: string; kind: FlowKind },
              i: number,
              isSrc: boolean,
            ) => {
              const cx = isSrc ? 95 : 505;
              return (
                <g key={(isSrc ? "s" : "d") + n.label}>
                  <rect
                    x={cx - 76}
                    y={cy(i) - 18}
                    width="152"
                    height="36"
                    rx="10"
                    fill="var(--tnx-surface-inset)"
                    stroke="var(--tnx-divider)"
                    strokeWidth="1.4"
                  />
                  <circle
                    cx={cx - 60}
                    cy={cy(i)}
                    r="8"
                    fill="var(--tnx-surface)"
                    stroke="var(--tnx-divider)"
                  />
                  <text
                    x={cx - 60}
                    y={cy(i) + 3}
                    textAnchor="middle"
                    style={{ fontSize: "8px" }}
                    className="fill-slate-400"
                  >
                    {flowGlyph(n.kind)}
                  </text>
                  <text
                    x={cx - 46}
                    y={cy(i) - 2}
                    style={{ fontSize: "10px" }}
                    className="fill-slate-200"
                  >
                    {n.label.length > 18
                      ? n.label.slice(0, 17) + "\u2026"
                      : n.label}
                  </text>
                  <text
                    x={cx - 46}
                    y={cy(i) + 9}
                    style={{ fontSize: "7px", letterSpacing: ".08em" }}
                    className="fill-slate-500"
                  >
                    {flowTag(n.kind)}
                  </text>
                </g>
              );
            };
            return (
              <div className="mt-3">
                {/* ⛔ FIXED 600x312 — ONE USER UNIT IS ONE PIXEL. `w-full` on a viewBox scaled the whole
                    drawing to the container (~1900px), magnifying 152x36 boxes to ~490x130 and truncating
                    every name. THE SCALE IS A CONTRACT: same law, same panel shape, second occurrence after
                    the Sites map. width/height are set explicitly and the SVG is centred, never stretched. */}
                <svg
                  width="600"
                  height="312"
                  viewBox="0 0 600 312"
                  className="mx-auto block max-w-full"
                  role="img"
                  aria-label={`Access flow: ${shown.length} of ${flowRows.length} rules drawn, ${srcs.length} sources to ${dsts.length} destinations`}
                >
                  <defs>
                    <pattern
                      id="tnxPolDots"
                      width="16"
                      height="16"
                      patternUnits="userSpaceOnUse"
                    >
                      <circle
                        cx="1.5"
                        cy="1.5"
                        r="1"
                        fill="var(--tnx-divider)"
                      />
                    </pattern>
                  </defs>
                  <rect
                    x="0"
                    y="0"
                    width="600"
                    height="312"
                    rx="14"
                    fill="url(#tnxPolDots)"
                  />
                  <g className="tnx-flow-edges">
                    {shown.map((r) => {
                      const sy = cy(si(r.src)),
                        dy = cy(di(r.dst));
                      return (
                        <path
                          key={r.id}
                          fill="none"
                          strokeWidth="2"
                          stroke={
                            r.temp ? "var(--tnx-neutral)" : "var(--tnx-accent)"
                          }
                          strokeDasharray={r.temp ? "5 6" : undefined}
                          d={`M170,${sy} C300,${sy} 300,${dy} 430,${dy}`}
                        />
                      );
                    })}
                  </g>
                  {srcs.map((n, i) => node(n, i, true))}
                  {dsts.map((n, i) => node(n, i, false))}
                </svg>
                <div className="mx-auto mt-1 flex max-w-[600px] items-center justify-between text-[12px] text-slate-500">
                  <span>
                    <span className="text-slate-300">Not available</span>{" "}
                    allow&nbsp;&nbsp;
                    <span className="text-slate-300">- - -</span> temporary
                  </span>
                  <span>All filtered access flows</span>
                </div>
              </div>
            );
          })()}
          {canTouchRules && selectedRules.length > 0 && <div className="ap-rules-selection" role="group" aria-label="Selected rule actions">
            <div className="ap-rules-selection-summary"><strong>{selectedRules.length} selected</strong>{hiddenSelectionCount > 0 && <span>{hiddenSelectionCount} outside this page</span>}<Button size="sm" variant="ghost" onClick={() => setSelectedRuleIds(new Set())}>Clear</Button>{pageSelected && filteredRules.length > pageRules.length && <Button size="sm" variant="ghost" onClick={() => setSelectedRuleIds(new Set(filteredRules.map(rule => rule.id)))}>Select all {filteredRules.length} matching</Button>}</div>
            <div className="ap-rules-selection-actions">{bulkActions.map(action => {
              const eligible = selectedRules.filter(rule => !mutationUnavailable(rule, action.key));
              const wrongArity = action.single && selectedRules.length !== 1;
              const reason = wrongArity ? "Select exactly one rule." : selectedRules.map(rule => mutationUnavailable(rule, action.key)).find(Boolean);
              return <div key={action.key}>{!wrongArity && eligible.length > 0 && eligible.length < selectedRules.length && <span>{eligible.length} of {selectedRules.length}</span>}<Button size="sm" variant={action.key === "delete" ? "danger" : "ghost"} disabled={ruleBusy || wrongArity || eligible.length === 0} title={reason ?? undefined} onClick={() => action.run(eligible)}>{action.label}</Button></div>;
            })}</div>
          </div>}
          {pageRules.length > 0 ? <div className="ap-rules-table-scroll"><table className={`ap-rules-table${canTouchRules ? " ap-rules-table-selectable" : ""}`}><caption className="sr-only">Rules</caption><thead><tr>
            {canTouchRules && <th className="ap-rule-select"><input type="checkbox" aria-label={`Select all ${pageRules.length} on this page`} checked={pageSelected} ref={element => { if (element) element.indeterminate = !pageSelected && pageRules.some(rule => selectedRuleIds.has(rule.id)); }} onChange={event => { const checked = event.target.checked; setSelectedRuleIds(previous => { const next = new Set(previous); pageRules.forEach(rule => { if (checked) next.add(rule.id); else next.delete(rule.id); }); return next; }); }} /></th>}
            {ruleColumns.map(column => <th key={column.key} scope="col" data-column={column.key} aria-sort={ruleSort?.key === column.key ? ruleSort.descending ? "descending" : "ascending" : "none"}><button type="button" onClick={() => { setRuleSort(previous => ({ key: column.key, descending: previous?.key === column.key ? !previous.descending : false })); setRulePage(1); }}>{column.header}<span aria-hidden="true">{ruleSort?.key === column.key ? ruleSort.descending ? " ↓" : " ↑" : ""}</span></button></th>)}
            <th className="ap-rule-actions"><span className="sr-only">Actions</span></th>
          </tr></thead><tbody>{pageRules.map(rule => {
            const row = ruleRow(rule, groups, resources, members, sites, loaded, services);
            return <tr key={rule.id} data-selected={selectedRuleIds.has(rule.id) || undefined}>
              {canTouchRules && <td className="ap-rule-select"><input type="checkbox" aria-label={`Select ${row.src.label}`} checked={selectedRuleIds.has(rule.id)} onChange={event => selectRule(rule.id, event.target.checked)} /></td>}
              {ruleColumns.map(column => <td key={column.key} data-column={column.key}>{column.key === "path" ? <button type="button" className="ap-rule-path" aria-label={`View rule ${row.src.label} to ${row.dst.label}`} onClick={() => inspectRule(rule)}>{column.cell(rule)}</button> : column.cell(rule)}</td>)}
              <td className="ap-rule-actions"><AppAccessRowMenu label={`Rule actions for ${rule.id}`} actions={rowActions(rule)} /></td>
            </tr>;
          })}</tbody></table></div> : <div className={`ap-rules-empty${ruleEmptyState.kind === "enforcing_empty" ? " ap-rules-empty-warning" : ""}`}>
            <p>{filteredRules.length === 0 && rules.length > 0 ? "No loaded rules match this filter." : rulesEmptyCopy(ruleEmptyState).text}</p>
            {ruleQuery && <Button size="sm" variant="ghost" onClick={() => { setRuleQuery(""); setRulePage(1); }}>Clear search</Button>}
          </div>}
          <AppAccessPagination page={currentPage} pageSize={rulePageSize} count={pageRules.length} hasNext={currentPage < lastPage} maxOffset={null} busy={ruleBusy} onPageChange={setRulePage} onPageSizeChange={size => { setRulePageSize(size); setRulePage(1); }} previousLabel="Previous rules page" nextLabel="Next rules page" />
        </>
      ))}

      {(creating || editing) && (
        <RuleFormModal
          orgId={orgId}
          groups={groups}
          resources={resources}
          fqdnResources={liveResources(fqdnResources)}
          members={activeMembers(members)}
          sites={sites}
          services={services}
          k8sApis={k8sApis}
          agents={visibleAgents}
          editing={editing}
          onClose={() => {
            setCreating(false);
            setEditing(null);
          }}
          onDone={(staleId) => {
            // A partial swap adds the un-deleted rule id to the set; a clean create adds
            // nothing (so it can never drop a live warning — [371]).
            if (staleId)
              setStaleRuleIds((prev) =>
                prev.includes(staleId) ? prev : [...prev, staleId],
              );
            setCreating(false);
            setEditing(null);
            load();
          }}
        />
      )}
      {extendingGrant && (
        <ExtendGrantModal
          orgId={orgId}
          rule={extendingGrant}
          onClose={() => setExtendingGrant(null)}
          onDone={() => {
            setExtendingGrant(null);
            load();
          }}
        />
      )}
      {/* F3: the disable-confirm — NAMES the rule's own subject→destination + the immediate effect. Only
          disable gets this (enable is one-click). Danger-styled; Cancel or backdrop dismisses. */}
      {disablingRules.length > 0 &&
        (() => {
          const rs = disablingRules;
          const one = rs.length === 1 ? rs[0] : null;
          const row = one
            ? ruleRow(one, groups, resources, members, sites, loaded, services)
            : null;
          return (
            <Modal
              title={
                rs.length === 1
                  ? "Disable rule?"
                  : `Disable ${rs.length} rules?`
              }
              danger
              onDismiss={() => setDisablingRules([])}
              actions={
                <>
                  <Button variant="ghost" onClick={() => setDisablingRules([])}>
                    Cancel
                  </Button>
                  <Button
                    variant="danger"
                    onClick={async () => {
                      setDisablingRules([]);
                      await mutateRules(rs, "disable");
                    }}
                  >
                    Disable
                  </Button>
                </>
              }
            >
              {/* ⚠ ONE RULE STILL NAMES ITSELF. The single-rule sentence was specific — which source loses
                  which destination — and a plural rewrite that dropped it would make the common case vaguer
                  in order to serve the rare one. */}
              {row ? (
                <p className="text-sm text-slate-300">
                  {disableConfirmText(row.src.label, row.dst.label)}
                </p>
              ) : (
                <div className="text-sm text-slate-300">
                  <p>
                    These allow rules stop applying within seconds. Access they
                    grant is withdrawn.
                  </p>
                  {/* ⛔ THE SET IS SHOWN, NOT COUNTED. "Disable 5 rules?" asks the operator to trust their
                      own memory of a selection they made across pages and filters. */}
                  <ul className="mt-2 max-h-48 space-y-0.5 overflow-y-auto text-xs text-slate-400">
                    {rs.map((r) => {
                      const rr = ruleRow(
                        r,
                        groups,
                        resources,
                        members,
                        sites,
                        loaded,
                        services,
                      );
                      return (
                        <li key={r.id}>
                          {rr.src.label} → {rr.dst.label}
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}
            </Modal>
          );
        })()}

      {deletingRules.length > 0 && (
        <Modal
          title={
            deletingRules.length === 1
              ? "Delete rule?"
              : `Delete ${deletingRules.length} rules?`
          }
          danger
          onDismiss={() => setDeletingRules([])}
          actions={
            <>
              <Button variant="ghost" onClick={() => setDeletingRules([])}>
                Cancel
              </Button>
              <Button
                variant="danger"
                onClick={async () => {
                  const rs = deletingRules;
                  setDeletingRules([]);
                  await mutateRules(rs, "delete");
                }}
              >
                Delete
              </Button>
            </>
          }
        >
          <div className="text-sm text-slate-300">
            <p>
              Deleting is permanent. Disabling keeps the rule and its history,
              prefer it if you may want this access back.
            </p>
            <ul className="mt-2 max-h-48 space-y-0.5 overflow-y-auto text-xs text-slate-400">
              {deletingRules.map((r) => {
                const rr = ruleRow(
                  r,
                  groups,
                  resources,
                  members,
                  sites,
                  loaded,
                  services,
                );
                return (
                  <li key={r.id}>
                    {rr.src.label} → {rr.dst.label}
                  </li>
                );
              })}
            </ul>
          </div>
        </Modal>
      )}
    </section>
  );
}

// ExtendGrantModal moves a temporary grant's window forward (S7.5.4). A LAPSED grant is
// refused by the server (409 grant_lapsed) — surfaced legibly here, not as a raw error;
// this is a WINDOW BUMP (PUT expires_at), never a delete+recreate.
function ExtendGrantModal({
  orgId,
  rule,
  onClose,
  onDone,
}: {
  orgId: string;
  rule: PolicyRule;
  onClose: () => void;
  onDone: () => void;
}) {
  const now = grantExpiry(rule, Date.now());
  const [when, setWhen] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setErr(null);
    const iso = new Date(when).toISOString();
    const { error } = await api.PUT(
      "/api/v1/organizations/{orgId}/policies/{ruleId}",
      {
        params: { path: { orgId, ruleId: rule.id } },
        body: { expires_at: iso },
      },
    );
    setBusy(false);
    if (error) return setErr(extendErrorCopy(apiErrorCode(error))); // 409 grant_lapsed / not_temporary → legible copy
    onDone();
  }

  return (
    <Modal
      title="Extend grant"
      onDismiss={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={busy || !when} onClick={submit}>
            Extend
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-cell text-ink-tertiary">Choose who can initiate access and the destination they can reach.</p>
        <p className="text-xs text-slate-400">
          {now.state === "expired"
            ? `This grant ${now.label}. Extending a lapsed grant is refused. create a new grant instead.`
            : `This grant ${now.label}. Move its expiry to a later time (the grant is not re-created. only its window moves).`}
        </p>
        <Field label="New expiry">
          <Input
            type="datetime-local"
            value={when}
            onChange={(e) => setWhen(e.target.value)}
          />
        </Field>
        <ErrorText>{err}</ErrorText>
      </div>
    </Modal>
  );
}

function RefText({ label, broken }: { label: string; broken: boolean }) {
  return broken ? (
    <span className="text-amber-400">⚠ {label}</span>
  ) : (
    <span>{label}</span>
  );
}

// RuleFormModal creates OR edits a rule. Editing = CREATE-THEN-DELETE (D-a5) via swapRule —
// gap-free (allow-only union), never delete-first, with a LEGIBLE partial on delete-fail.
function RuleFormModal({
  orgId,
  groups,
  resources,
  fqdnResources,
  members,
  sites,
  services,
  k8sApis,
  agents,
  editing,
  onClose,
  onDone,
}: {
  orgId: string;
  groups: UserGroup[];
  resources: Resource[];
  fqdnResources: FQDNResource[];
  members: Member[];
  sites: Site[];
  services: K8sService[];
  k8sApis: K8sApiTarget[]; // K8N-3: clusters whose Kubernetes API can be a destination
  agents: Array<{ device_id: string; name: string; gateway_name: string }>;
  editing: PolicyRule | null;
  onClose: () => void;
  onDone: (staleRuleId?: string) => void;
}) {
  // S8.2c D5: the modal now CREATES site-source + site-dest rules too (was API-only). src_kind ∈
  // {group,user,site}; dst_kind ∈ {group,resource,site} — all through the same policies API (validation +
  // audit intact; the demo's raw DB insert was the anti-pattern this closes).
  // Review #4: when the org has sites but no groups, defaulting to "group" opens a modal that can't submit
  // (empty group select) until BOTH dropdowns are flipped — a dead end. Default to the kind that's actually
  // available so a fresh site-to-site org can Create immediately.
  const hasGroups = groups.length > 0;
  // ⛔ S15.3 — agents enrolled in this org, offered as a policy SOURCE. Without this the AI-agents screen
  // says an agent "reaches only what it is granted" and nothing could grant it anything: a capability the
  // product had and the operator could not reach.
  const [srcAgent, setSrcAgent] = useState(
    editing?.src_device_id ?? agents[0]?.device_id ?? "",
  );
  const visibleAgents = agents;
  const [srcKind, setSrcKind] = useState<
    "group" | "user" | "site" | "cidr" | "agent"
  >(
    defaultSrcKind({
      editingKind:
        editing?.src_kind === "user"
          ? "user"
          : editing?.src_kind === "site"
            ? "site"
            : editing?.src_kind === "cidr"
              ? "cidr"
              : editing?.src_kind === "agent"
                ? "agent"
                : undefined,
      hasGroups,
      hasSites: sites.length > 0,
      hasAgents: agents.length > 0,
    }),
  );
  const [src, setSrc] = useState(editing?.src_group_id ?? groups[0]?.id ?? "");
  const [srcUser, setSrcUser] = useState(
    editing?.src_user_id ?? members[0]?.user_id ?? "",
  );
  const [srcSite, setSrcSite] = useState(
    editing?.src_site_id ?? sites[0]?.id ?? "",
  );
  const [srcCidr, setSrcCidr] = useState(editing?.src_cidr ?? ""); // S8.7: literal source CIDR (free-text)
  // Default to the first dst kind that HAS options (re-review #4: the src-side fix left the dst side able to
  // dead-end — a no-groups org with resources/sites opened on "group" with an empty select, un-submittable).
  const [dstKind, setDstKind] = useState<
    "group" | "resource" | "site" | "k8s_service" | "fqdn_resource" | "k8s_api"
  >(
    editing?.dst_kind === "k8s_service"
      ? "k8s_service"
      : editing?.dst_kind === "k8s_api" // K8N-3: never coerced into another kind by the editor
        ? "k8s_api"
      : editing?.dst_kind === "fqdn_resource"
        ? "fqdn_resource"
      : defaultDstKind({
          editingKind:
            editing?.dst_kind === "resource"
              ? "resource"
              : editing?.dst_kind === "site"
                ? "site"
                : undefined,
          hasGroups,
          hasResources: resources.length > 0,
          hasSites: sites.length > 0,
          hasFQDNResources: fqdnResources.length > 0,
        }),
  );
  const [dstGroup, setDstGroup] = useState(
    initialDestinationId(editing?.dst_group_id),
  );
  const [dstResource, setDstResource] = useState(
    initialDestinationId(editing?.dst_resource_id),
  );
  const [dstSite, setDstSite] = useState(
    initialDestinationId(editing?.dst_site_id),
  );
  const [dstK8sService, setDstK8sService] = useState(
    initialDestinationId(editing?.dst_k8s_service_id),
  ); // S10.3
  const [dstFQDNResource, setDstFQDNResource] = useState(
    initialDestinationId(editing?.dst_fqdn_resource_id),
  );
  const [dstK8sApi, setDstK8sApi] = useState(
    initialDestinationId(editing?.dst_k8s_api_cluster_id),
  ); // K8N-3: the cluster whose Kubernetes API the rule reaches
  // Temporary grant: an optional expiry (datetime-local). Empty = permanent.
  // Expiry is a CREATE-only field ([2]/[3] fix): editing a rule is create-then-delete, and a
  // same-(src,dst) edit carrying an expiry collides on the unique index (or resubmits a past
  // expiry). Changing a temporary grant's window goes through Extend (a window bump), not Edit.
  const [expiresAt, setExpiresAt] = useState("");
  const [reviewing, setReviewing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const editorAlive = useRef(true);
  const submitting = useRef(false);
  useEffect(() => { editorAlive.current = true; return () => { editorAlive.current = false; }; }, []);
  const sourceValue = srcKind === "group" ? src : srcKind === "user" ? srcUser : srcKind === "site" ? srcSite : srcKind === "agent" ? srcAgent : srcCidr;
  const destinationValue = dstKind === "group" ? dstGroup : dstKind === "resource" ? dstResource : dstKind === "site" ? dstSite : dstKind === "k8s_service" ? dstK8sService : dstKind === "k8s_api" ? dstK8sApi : dstFQDNResource;
  const sourceLabel = sourceOptions({ groups, members, sites, agents: visibleAgents, dstKind, dstSite }).find(option => option.kind === srcKind && option.value === sourceValue)?.label ?? (srcKind === "cidr" ? srcCidr : "");
  const destinationLabel = destinationOptions({ groups, resources, sites, services, fqdnResources, k8sApis, srcKind, srcSite }).find(option => option.kind === dstKind && option.value === destinationValue)?.label ?? "";
  // K8N-3: a cluster's Kubernetes API is granted to a person or a group, and only while API access is on.
  // The server refuses anything else; the form says why and never sends it.
  const chosenK8sApi = dstKind === "k8s_api" ? k8sApis.find(target => target.clusterId === dstK8sApi) : undefined;
  const k8sApiRefusal = dstKind !== "k8s_api" ? null
    : !k8sApiSourceAllowed(srcKind) ? `${K8S_API_SOURCE_REASON} Choose a person or a group as the source.`
      : chosenK8sApi ? k8sApiUnavailable(chosenK8sApi, srcKind) ?? null : null;
  const reviewable = Boolean(sourceLabel && destinationLabel) && k8sApiRefusal === null;

  function bodyFor(): CreatePolicyRuleRequest {
    return ruleBody({
      srcKind,
      dstKind,
      src,
      srcUser,
      srcAgent,
      srcSite,
      srcCidr,
      dstGroup,
      dstResource,
      dstSite,
      dstK8sService,
      dstFQDNResource,
      dstK8sApiCluster: dstK8sApi,
      expiresAt,
      editing: !!editing,
    });
  }

  async function submit() {
    if (!editorAlive.current || submitting.current || !reviewing || !reviewable) return;
    submitting.current = true;
    setBusy(true);
    setErr(null);
    // [8]: guard a 2xx-with-no-body — never let (data).id throw and strand busy=true.
    const create = async (): Promise<{ id: string } | { error: unknown }> => {
      try {
      const { data, error } = await api.POST(
        "/api/v1/organizations/{orgId}/policies",
        {
          params: { path: { orgId } },
          body: bodyFor(),
        },
      );
      if (error) return { error };
      const id = (data as PolicyRule | undefined)?.id;
      if (!id)
        return { error: { error: { message: editing ? "Could not confirm rule creation. The original rule was not removed. Refresh the rule list before trying again." : "Could not confirm rule creation. Refresh the rule list before trying again." } } };
      return { id };
      } catch {
        return { error: { error: { message: editing ? "Could not confirm rule creation. The original rule was not removed. Refresh the rule list before trying again." : "Could not confirm rule creation. Refresh the rule list before trying again." } } };
      }
    };

    if (!editing) {
      const created = await create();
      if (!editorAlive.current) return;
      submitting.current = false;
      setBusy(false);
      if ("error" in created)
        return setErr(
          apiErrorMessage(created.error, "Could not create the rule."),
        );
      return onDone();
    }

    const out = await swapRule(editing.id, create, async (id) => {
      if (!editorAlive.current) return { error: { error: { message: "The editor context changed before removal." } } };
      try { return await api.DELETE("/api/v1/organizations/{orgId}/policies/{ruleId}", { params: { path: { orgId, ruleId: id } } }); }
      catch (error) { return { error }; }
    },
    );
    if (!editorAlive.current) return;
    submitting.current = false;
    setBusy(false);
    if (out.outcome === "create_failed")
      return setErr(
        apiErrorMessage(out.error, "Could not create the new rule."),
      );
    if (out.outcome === "partial") return onDone(out.oldId); // notice derived from the id (staleNoticeText)
    onDone();
  }

  return (
    <Modal
      title={editing ? "Edit rule" : "Add rule"}
      placement="right"
      onDismiss={busy ? () => {} : onClose}
      actions={
        <>
          <Button variant="ghost" disabled={busy} onClick={reviewing ? () => setReviewing(false) : onClose}>
            {reviewing ? "Back to builder" : "Cancel"}
          </Button>
          <Button
            disabled={
              busy || !reviewable ||
              !ruleSourceReady({
                kind: srcKind,
                group: src,
                user: srcUser,
                site: srcSite,
                cidr: srcCidr,
                agent: srcAgent,
              }) ||
              (dstKind === "group"
                ? !dstGroup
                : dstKind === "resource"
                  ? !dstResource
                  : dstKind === "k8s_service"
                    ? !dstK8sService
                    : dstKind === "k8s_api"
                      ? !dstK8sApi
                    : dstKind === "fqdn_resource"
                      ? !dstFQDNResource
                      : !dstSite)
            }
            onClick={() => reviewing ? void submit() : setReviewing(true)}
          >
            {busy ? "Saving…" : reviewing ? (editing ? "Save" : "Create") : "Review rule"}
          </Button>
        </>
      }
    >
      <div className="rule-builder access-rule-editor" data-reviewing={reviewing}>
        <ol className="rule-builder-steps" aria-label="Rule progress">
          <li aria-current={!reviewing ? "step" : undefined}><span>1</span>Access scope</li>
          <li aria-current={reviewing ? "step" : undefined}><span>2</span>Review</li>
        </ol>
        {/* S8.3 CP layout: source + destination each read as a labeled panel (was a flat field list),
            so the "who → what" of a rule is legible at a glance. Layout only — no behavior change. */}
        {/* ⛔ ONE PICKER PER SIDE. Four controls became two, and the KIND stopped being a thing you choose
            first — you look for "Engineering", you do not first decide that Engineering is a Group. The
            cascade let a source type be chosen against any destination type, which is how a site reaching
            itself became creatable; here the other side's choice is reflected in what this side offers.

            ⚠ THE GUARD IS THE SERVER'S (invalid_rule_self_site). This mirrors it — the CLI and the GitOps CR
            path reach the same API and never see this form, so a picker that merely hid the option would be
            guarding one caller of three. What the picker adds is the EXPLANATION. */}

        <div className="rule-builder-path" hidden={reviewing}>
        <div className="rule-builder-endpoint"><EntityPicker
          label="Source"
          placeholder="Search groups, people, sites, agents… or type a CIDR"
          acceptCidr
          value={
            srcKind === "group"
              ? src
              : srcKind === "user"
                ? srcUser
                : srcKind === "site"
                  ? srcSite
                  : srcKind === "agent"
                    ? srcAgent
                    : srcCidr
          }
          options={sourceOptions({
            groups,
            members,
            sites,
            agents: visibleAgents,
            dstKind,
            dstSite,
          })}
          onSelect={(o) => {
            setSrcKind(o.kind as typeof srcKind);
            if (o.kind === "group") setSrc(o.value);
            else if (o.kind === "user") setSrcUser(o.value);
            else if (o.kind === "site") setSrcSite(o.value);
            else if (o.kind === "agent") setSrcAgent(o.value);
            else setSrcCidr(o.value);
          }}
        /></div>
        <div className="rule-builder-endpoint"><EntityPicker
          label="Destination"
          placeholder="Search groups, resources, FQDN resources, sites, services…"
          value={
            dstKind === "group"
              ? dstGroup
              : dstKind === "resource"
                ? dstResource
                : dstKind === "site"
                  ? dstSite
                  : dstKind === "k8s_service"
                    ? dstK8sService
                    : dstKind === "k8s_api"
                      ? dstK8sApi
                    : dstFQDNResource
          }
          options={destinationOptions({
            groups,
            resources,
            sites,
            services,
            fqdnResources,
            k8sApis,
            srcKind,
            srcSite,
          })}
          onSelect={(o) => {
            setDstKind(o.kind as typeof dstKind);
            if (o.kind === "group") setDstGroup(o.value);
            else if (o.kind === "resource") setDstResource(o.value);
            else if (o.kind === "site") setDstSite(o.value);
            else if (o.kind === "k8s_service") setDstK8sService(o.value);
            else if (o.kind === "k8s_api") setDstK8sApi(o.value);
            else setDstFQDNResource(o.value);
          }}
        /></div>
        </div>
        {/* FQDN-UX-1 D15: say when FQDN access or Zero Trust enforcement is off, and what the hostname needs. */}
        {dstKind === "fqdn_resource" && (
          <FQDNRuleWarning orgId={orgId} resource={fqdnResources.find(item => item.id === dstFQDNResource)} />
        )}
        {/* ⛔ WHAT THE RULE WILL DO, IN WORDS, BEFORE Create. Two pickers and a button let an operator
            choose two nouns and press go; nothing in that gesture says what the compiler will emit. The gap
            is enormous — "agent rajan → group Contractors" grants ONE MACHINE UNRESTRICTED ACCESS TO EVERY
            DEVICE OWNED BY EVERY CONTRACTOR, because a group destination is port-unscoped by construction
            (compiler.go:442, Protocol: ProtoAny).

            ⚠ A DESCRIPTION, NEVER A REFUSAL. Every pair compiles and every one has a legitimate use. The
            form's job is that the operator cannot be SURPRISED by their own rule. */}
        {(() => {
          const srcLabel = sourceLabel || "Source unavailable";
          // SSI-3: an unchosen destination is not a vanished one. "Unavailable" is kept for a rule whose
          // saved destination no longer exists; a new rule that has none yet asks for one.
          const dstLabel = destinationLabel || (destinationValue ? "Destination unavailable" : "Choose a destination");
          if (!reviewable) return <div data-testid="rule-effect" className="rule-builder-preview"><span className="rule-preview-label">Access path</span><div className="rule-preview-path"><strong>{srcLabel}</strong><span aria-hidden="true">→</span><strong>{dstLabel}</strong></div><p role="status" data-testid={k8sApiRefusal ? "k8s-api-refusal" : undefined}>{k8sApiRefusal ?? (destinationValue || !sourceLabel ? "Scope not reported. Choose a current source and destination before reviewing this rule." : "Choose a destination to see what this rule allows.")}</p></div>;
          const eff = ruleEffectSummary({
            srcKind,
            srcLabel,
            dstKind,
            dstLabel,
          });
          const caution = ruleEffectCaution(srcKind, dstKind);
          const bounded = dstKind === "resource" ? resources.find(item => item.id === dstResource) : dstKind === "k8s_service" ? services.find(item => item.id === dstK8sService) : undefined;
          const ports = bounded?.protocol === "any" ? "Any protocol · all ports" : bounded?.protocol
            ? `${bounded.protocol.toUpperCase()} · ${bounded.port_low == null ? "all ports" : bounded.port_high == null || bounded.port_high === bounded.port_low ? `port ${bounded.port_low}` : `ports ${bounded.port_low}–${bounded.port_high}`}`
            : "Scope not reported";
          return (
            <div
              data-testid="rule-effect"
              className="rule-builder-preview"
            >
              {reviewing && <><span className="rule-preview-label">Access path</span>
              <div className="rule-preview-path"><strong>{srcLabel}</strong><span aria-hidden="true">→</span><strong>{dstLabel}</strong></div></>}
              <span className="rule-preview-label">Access scope</span>
              {eff.text}
              {bounded && <dl className="access-rule-scope-facts tnx-resource-facts"><div><dt>Destination</dt><dd>{"cidr" in bounded ? bounded.cidr || "Not reported" : bounded.fqdn || "Not reported"}</dd></div><div><dt>Protocol & ports</dt><dd>{ports}</dd></div></dl>}
              {/* K8N-3: a cluster's Kubernetes API is always its tunnel name on TCP 443. */}
              {chosenK8sApi?.access && <dl className="access-rule-scope-facts tnx-resource-facts"><div><dt>Destination</dt><dd>{chosenK8sApi.access.fqdn}</dd></div><div><dt>Protocol & ports</dt><dd>TCP · port 443</dd></div></dl>}
              {/* ⚠ THE EXTRA SENTENCE FOR THE ONE SHAPE THAT IS USUALLY A MISTAKE — attached to it alone,
                  because a caution on every rule is a caution nobody reads. */}
              {caution && (
                <span className="mt-1 block text-ink-secondary">{caution}</span>
              )}
            </div>
          );
        })()}
        {/* Temporary grant (CREATE only): set an expiry to auto-revoke; empty = permanent.
            Editing an existing rule changes its src/dst; change a temporary grant's window
            with Extend (a window bump), not Edit. */}
        {!editing && !reviewing && (
          <div className="rule-builder-duration"><Field label="Expiry (optional)">
            <Input
              type="datetime-local"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
            />
          </Field><p>{expiresAt ? "Access ends at this time." : "Permanent access until revoked."}</p></div>
        )}
        {reviewing && <div className="rule-builder-duration"><h4>Duration</h4><p>{editing ? "This creates a replacement rule without an expiry. Use Extend instead to change a temporary grant’s window." : expiresAt ? `Expires ${new Date(expiresAt).toLocaleString()}` : "Permanent · no automatic expiry"}</p></div>}
        <ErrorText>{err}</ErrorText>
      </div>
    </Modal>
  );
}
