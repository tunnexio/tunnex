import { SetupChoices } from "./Setup";
import "../overview-scan.css";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useOrg } from "../lib/useOrg";
import { useAuth } from "../lib/auth";
import { hubSetView } from "../lib/hubsetview";
import { assembleTopology, meshFrom } from "../lib/sitesview";
import { NodeLink } from "../components/viz";
import { assembleClusters } from "../lib/k8sview";
import { UpgradeCenter } from "../components/UpgradeCenter";
import { administersNetwork, navAllows, useMyOrgRoles, type MyRoles } from "../lib/navaccess";
import { askText, useOrgAdmins } from "../lib/useOrgAdmins";
import { useSandboxModuleState } from "../lib/deploymentMeta";
import { SANDBOX_PRODUCT_SHELVED } from "../lib/sandboxProduct";
import {
  api, listItems, apiErrorMessage, loadOne,
  type Device, type Loaded, type Node, type OrgOverview, type Site,
  type HubSet, type PolicyRule, type ZeroTrustMode, type K8sCluster, type K8sService,
} from "../lib/api";
import { EmptyState, ErrorText, Loading, Section, RefreshButton } from "../components/ui";
import { attributionBadge, gatewayHealthRow, policyHealthBadge } from "../lib/healthview";
import { agentSummary, type AgentRow } from "../lib/agentview";
import { attentionItems, isFreshOrg, peerSlices, postureSplit, statFrom, statText, type StatState } from "../lib/overviewview";

type Slice = { label: string; value: number; tone: "ok" | "warn" | "danger" | "neutral" };

export default function Dashboard() {
  const { org, loading, failed } = useOrg();
  const { state } = useAuth();
  const actor = state.status === "authed"
    ? `${state.user.id}:${state.user.email_verified}:${state.user.must_change_password}`
    : state.status;
  // Remount at the scope boundary: a new organization or actor never inherits saved counts.
  return <div className="overview-scan">
    <h1 className="sr-only">Overview</h1>
    {loading || state.status === "loading" ? <Loading label="Loading your overview…" />
      : !org ? <ErrorText>{failed ? "Could not load your organizations." : "You are not a member of any organization yet."}</ErrorText>
      : state.status !== "authed" ? <ErrorText>Sign in to view your overview.</ErrorText>
      : <RoleOverview key={`${org.id}:${actor}`} orgId={org.id} orgName={org.name} />}
  </div>;
}

// LS-UX-2: the fleet view is for people who administer the network. Everyone else gets their own
// workspace: their devices and the areas they can use, with a named person to ask for anything else.
// UX only — the reads behind each card are the member's own and the API still decides.
function RoleOverview({ orgId, orgName }: { orgId: string; orgName: string }) {
  const mine = useMyOrgRoles();
  if (mine.state === "loading") return <Loading label="Loading your overview…" />;
  if (mine.state === "ready" && !administersNetwork(mine.roles)) return <WorkspaceOverview orgId={orgId} orgName={orgName} mine={mine} />;
  return <OverviewContent orgId={orgId} orgName={orgName} />;
}

const WORKSPACE_CARDS: { to: string; title: string; text: string }[] = [
  { to: "/app-access", title: "App Access", text: "Open the company applications you've been given." },
  { to: "/browser-access/terminal", title: "Server Access", text: "Connect to the servers you can use, from the browser." },
  { to: "/beam", title: "Local Sharing", text: "Review apps teammates share with you, or share your own." },
  { to: "/vault", title: "Vault", text: "Your saved secrets and the ones shared with you." },
  { to: "/ai-gateway", title: "AI Gateway", text: "Try the AI models your organization lets you use." },
  { to: "/sandboxes", title: "Sandboxes", text: "Your workspaces." },
];

function WorkspaceOverview({ orgId, orgName, mine }: { orgId: string; orgName: string; mine: MyRoles }) {
  const [devices, setDevices] = useState<Loaded<Device[]> | null>(null);
  const [attempt, setAttempt] = useState(0);
  const admins = useOrgAdmins(orgId);
  const sandboxState = useSandboxModuleState();
  useEffect(() => {
    let cancelled = false; setDevices(null);
    // The server returns only this person's own devices to a member (device_handlers.go ListForUser).
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/devices", { params: { path: { orgId } } })).then(r => { if (!cancelled) setDevices(inventoryResult<Device>(r)); });
    return () => { cancelled = true; };
  }, [orgId, attempt]);
  const cards = WORKSPACE_CARDS.filter(card => navAllows(card.to, mine) && (card.to !== "/sandboxes" || (!SANDBOX_PRODUCT_SHELVED && (sandboxState === "enabled" || sandboxState === "draining"))));
  return <>
    <div className="scan-toolbar">
      <div className="scan-org">{orgName}<span>Your workspace</span></div>
      <div className="scan-toolbar-actions"><RefreshButton label="Refresh overview" disabled={devices === null} onClick={() => setAttempt(value => value + 1)} /></div>
    </div>
    {/* Server administration is not an organization role: a server admin keeps one-click upgrades here. */}
    <UpgradeCenter />
    <Section title="Your devices" className="scan-devices" actions={<Link to="/devices" className="scan-text-link">View my devices</Link>}>
      {devices === null ? <Loading label="Loading your devices…" /> : !devices.ok ? <ErrorText>Your devices could not be read. Refresh to try again.</ErrorText>
        : devices.data.length === 0 ? <EmptyState><span className="block">No devices yet. <Link className="scan-text-link" to="/connect">Connect this computer</Link> or <Link className="scan-text-link" to="/devices">add a device</Link> to reach your organization's network.</span></EmptyState>
        : <p className="text-sm">{devices.data.length} {devices.data.length === 1 ? "device" : "devices"} registered to you. <Link className="scan-text-link" to="/connect">Connect another device</Link></p>}
    </Section>
    {cards.length > 0 && <Section title="What you can use" className="scan-workspace"><ul className="scan-workspace-cards">{cards.map(card => <li key={card.to}><Link to={card.to}><strong>{card.title}</strong><span>{card.text}</span></Link></li>)}</ul></Section>}
    <p className="text-sm text-ink-secondary">Gateways, policies, users and alerts are managed by organization admins. For anything else, ask {askText(admins)}.</p>
  </>;
}

function OverviewContent({ orgId, orgName }: { orgId: string; orgName: string }) {
  const [data, setData] = useState<OrgOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reading, setReading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  const [readAt, setReadAt] = useState<Date | null>(null);
  const backgroundRead = useRef(false);
  // UPG-UX-3 D5: while the control plane is being upgraded an unreachable API is expected, not an error.
  const [upgradeRunning, setUpgradeRunning] = useState(false);
  const wasUpgradeRunning = useRef(false);
  const onUpgradeRunning = useCallback((running: boolean) => {
    // The upgrade ended: read the overview again now instead of waiting for the minute.
    if (wasUpgradeRunning.current && !running) { backgroundRead.current = false; setAttempt(value => value + 1); }
    wasUpgradeRunning.current = running;
    setUpgradeRunning(running);
  }, []);
  // Re-read once a minute while the tab is in front, so a wall display or a tab left open stays true.
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "visible") return;
      backgroundRead.current = true;
      setAttempt(value => value + 1);
    }, 60_000);
    return () => window.clearInterval(timer);
  }, []);
  const [sitesRes, setSitesRes] = useState<Loaded<Site[]> | null>(null);
  const [pendingRes, setPendingRes] = useState<Loaded<Device[]> | null>(null);
  const [nodesRes, setNodesRes] = useState<Loaded<Node[]> | null>(null);
  const [agentsRes, setAgentsRes] = useState<Loaded<AgentRow[]> | null>(null);
  const [agentsPartial, setAgentsPartial] = useState(false);
  const [rulesRes, setRulesRes] = useState<Loaded<PolicyRule[]> | null>(null);
  const [devicesRes, setDevicesRes] = useState<Loaded<Device[]> | null>(null);
  const [hubSetRes, setHubSetRes] = useState<Loaded<HubSet> | null>(null);
  const [k8sClustersRes, setK8sClustersRes] = useState<Loaded<K8sCluster[]> | null>(null);
  const [k8sServicesRes, setK8sServicesRes] = useState<Loaded<K8sService[]> | null>(null);
  const [ztRes, setZtRes] = useState<Loaded<ZeroTrustMode> | null>(null);

  useEffect(() => {
    let cancelled = false;
    // A person who ASKS for a refresh gets the old figures withdrawn until the new ones arrive, so an
    // old count is never read as the answer to their request. The once-a-minute background reading is
    // different: nobody asked, the figures stay in place under their "Updated" time, and each is
    // replaced as its new reading arrives.
    const background = backgroundRead.current;
    backgroundRead.current = false;
    setReading(true); setError(null);
    if (!background) {
      setData(null);
      setSitesRes(null); setPendingRes(null); setNodesRes(null); setAgentsRes(null);
      setAgentsPartial(false); setRulesRes(null); setDevicesRes(null); setHubSetRes(null);
      setK8sClustersRes(null); setK8sServicesRes(null); setZtRes(null);
    }
    const path = { orgId };
    // Each read owns its state. Failure is unavailable, never an invented zero or healthy verdict.
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/devices/pending", { params: { path } }))
      .then(r => !cancelled && setPendingRes(inventoryResult<Device>(r)));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/policies", { params: { path } }))
      .then(r => !cancelled && setRulesRes(inventoryResult<PolicyRule>(r)));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/zero-trust-mode", { params: { path } }))
      .then(r => !cancelled && setZtRes(r as Loaded<ZeroTrustMode>));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/sites", { params: { path } }))
      .then(r => !cancelled && setSitesRes(inventoryResult<Site>(r)));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/nodes", { params: { path } }))
      .then(r => !cancelled && setNodesRes(inventoryResult<Node>(r)));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/agents", { params: { path, query: { limit: 100 } } }))
      .then(r => {
        if (cancelled) return;
        // An unreadable agent list ends the wait: the tile is removed rather than left pending forever.
        if (!r.ok || (!Array.isArray(r.data) && !Array.isArray(r.data?.items)) || !listItems(r.ok ? r.data : undefined).every(row => !!row && typeof row.device_id === "string")) { setAgentsRes({ ok: false, error: "Could not read the agents." }); return; }
        const partial = !Array.isArray(r.data) && !!r.data.next_cursor;
        setAgentsPartial(partial);
        setAgentsRes({ ok: true, data: listItems(r.data) as AgentRow[] });
      });
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/devices", { params: { path } }))
      .then(r => !cancelled && setDevicesRes(inventoryResult<Device>(r)));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/hub-set", { params: { path } }))
      .then(r => !cancelled && setHubSetRes(r.ok && (!r.data || !Array.isArray(r.data.members) || !r.data.members.every(member => member && typeof member.node_id === "string" && ["primary", "standby"].includes(member.role)) || !Number.isSafeInteger(r.data.generation)) ? { ok: false, error: "Could not load the hub set." } : r as Loaded<HubSet>));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/k8s/clusters", { params: { path } }))
      .then(r => !cancelled && setK8sClustersRes(inventoryResult<K8sCluster>(r)));
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/k8s/services", { params: { path } }))
      .then(r => !cancelled && setK8sServicesRes(inventoryResult<K8sService>(r)));
    void api.GET("/api/v1/organizations/{orgId}/overview", { params: { path } })
      .then(({ data: overview, error: loadError }) => {
        if (cancelled) return;
        const valid = overview && [overview.members, overview.devices, overview.nodes].every(value => Number.isSafeInteger(value) && value >= 0);
        // A failed reading removes the old figures: stale counts beside an error would read as current.
        if (loadError || !valid) { setData(null); setError(apiErrorMessage(loadError, "Could not load the overview.")); }
        else { setData(overview); setReadAt(new Date()); }
        setReading(false);
      }).catch(() => {
        if (!cancelled) { setData(null); setError("Could not reach the API."); setReading(false); }
      });
    return () => { cancelled = true; };
  }, [orgId, attempt]);

  const members = statFrom(data ? { ok: true, data } : null, d => d.members);
  const devices = statFrom(data ? { ok: true, data } : null, d => d.devices);
  const gateways = statFrom(data ? { ok: true, data } : null, d => d.nodes);
  const sites = statFrom(sitesRes, r => r.length);
  const pending = statFrom(pendingRes, r => r.length);
  const fresh = !!data && (isFreshOrg(gateways, devices, members) || (
    devices.state === "ok" && devices.value === 0 && sitesRes?.ok === true && sitesRes.data.length === 0
  ));
  const zeroTrust = ztRes?.ok && ztRes.data?.mode === "enforcing" ? "enforcing"
    : ztRes?.ok && ztRes.data?.mode === "off" ? "not enforced" : null;
  const degraded = nodesRes?.ok ? nodesRes.data.filter(n => policyHealthBadge(n) !== null).length : null;

  return <>
    <div className="scan-toolbar">
      <div className="scan-org">{orgName}<span>Network at a glance</span></div>
      <div className="scan-toolbar-actions">
        {readAt && <span className="scan-read-at" title="Refreshes every minute while this tab is open">Updated {readAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>}
        <Link to="/setup" className="scan-text-link">Setup guide</Link>
        <RefreshButton label="Refresh overview" disabled={reading} onClick={() => { backgroundRead.current = false; setAttempt(value => value + 1); }} />
      </div>
    </div>
    <UpgradeCenter onRunningChange={onUpgradeRunning} />
    {upgradeRunning && error
      ? <p className="scan-read-at" role="status" data-testid="overview-during-upgrade">The overview returns when the control plane has restarted.</p>
      : <ErrorText>{error}</ErrorText>}
    {reading && !data && <div className="scan-loading"><Loading label="Loading your overview…" /></div>}
    {data && <>
      <section aria-label="Fleet summary" className="scan-fleet">
        <div aria-label="Fleet summary metrics" className="scan-metrics">
          <Stat label="Devices" to="/devices" value={devices} />
          <Stat label="Gateways" to="/gateways" value={gateways} sub={degraded ? `${degraded} degraded` : null} subTone="danger" />
          <Stat label="Sites" to="/sites" value={sites} />
          <Stat label="Members" to="/users" value={members} />
          {agentsRes === null ? <StatPlaceholder label="AI Agents" /> : agentsRes.ok && <Stat label="AI Agents" to="/agents" value={statFrom(agentsRes, r => r.length)} partial={agentsPartial} sub={agentsPartial ? "Loaded agents" : agentSummary(agentsRes.data).note} subTone="warn" />}
          {rulesRes === null ? <StatPlaceholder label="Access Rules" /> : rulesRes.ok && <Stat label="Access Rules" to="/access" value={statFrom(rulesRes, r => r.length)} sub={zeroTrust} subTone={zeroTrust === "not enforced" ? "warn" : "neutral"} />}
          {pendingRes === null ? <StatPlaceholder label="Approvals" /> : pendingRes.ok && <Stat label="Approvals" to="/devices/approvals" value={pending} sub={pending.state === "ok" && pending.value > 0 ? "needs review" : null} subTone="warn" />}
        </div>
      </section>
      {!fresh && <Attention loading={[pendingRes, nodesRes, devicesRes, rulesRes, ztRes].some(result => result === null)} {...attentionItems({
        pendingApprovals: pendingRes?.ok ? pendingRes.data.length : null,
        unhealthyGateways: nodesRes?.ok ? nodesRes.data.map(gatewayHealthRow).filter(verdict => verdict.tone !== "ok" && verdict.label !== "revoked").length : null,
        unownedGateways: nodesRes?.ok ? nodesRes.data.filter(node => attributionBadge(node) !== null).length : null,
        blockedDevices: devicesRes?.ok ? postureSplit(devicesRes.data).blocked : null,
        zeroTrust,
        rules: rulesRes?.ok ? rulesRes.data.length : null,
      })} />}
      {fresh && <Section title="Get started" className="scan-onboarding"><SetupChoices /></Section>}
      <div className="scan-health">
        <Section title="Gateway Health" className="scan-gateways" actions={<Link to="/gateways" className="scan-text-link">View gateways</Link>}>
          <GatewayHealth result={nodesRes} />
        </Section>
        <Section title="Device Health" className="scan-devices" actions={<Link to="/devices" className="scan-text-link">View devices</Link>}>
          <DeviceHealth result={devicesRes} />
        </Section>
      </div>
      <Section title="Your network" className="scan-network" actions={<Link to="/sites" className="scan-text-link">Open infrastructure</Link>}>
        <div className="scan-network-layout">
          <div className="scan-topology">
            {sitesRes === null || nodesRes === null ? <Loading />
              : !sitesRes.ok || !nodesRes.ok ? <ErrorText>The topology is unavailable.</ErrorText>
              : <NodeLink label="Site topology" source={{ endpoint: "/api/v1/organizations/{orgId}/sites" }} failed={false}
                {...(() => {
                  const mesh = meshFrom(assembleTopology(sitesRes.data, {}, nodesRes.data), nodesRes.data, hubSetRes?.ok ? hubSetRes.data : undefined, false);
                  return { nodes: mesh.nodes, links: mesh.links };
                })()}
                maxHeight={245} empty="No sites configured yet. Bind a gateway to a site to build the mesh." />}
          </div>
          <div className="scan-infrastructure">
            <HubSummary result={hubSetRes} nodes={nodesRes} />
            <KubernetesSummary clusters={k8sClustersRes} services={k8sServicesRes} />
          </div>
        </div>
      </Section>
    </>}
  </>;
}

function Attention({ items, unread, loading }: ReturnType<typeof attentionItems> & { loading: boolean }) {
  // While reads are in flight the line keeps its place but says nothing: no verdict before the facts.
  if (!items.length && loading) return <p className="scan-attention-clear" aria-hidden="true">&nbsp;</p>;
  if (!items.length) return <p className="scan-attention-clear" data-state={unread ? "partial" : "clear"}>
    <span className="scan-dot" data-tone={unread ? "neutral" : "ok"} aria-hidden="true" />
    {unread ? "Some checks could not be read, so this is not a clean bill of health." : "All checks read. Nothing is waiting for you."}
  </p>;
  return <section aria-label="Waiting for you" className="scan-attention">
    <h2>Waiting for you<span>{items.length}</span></h2>
    <ul>
      {items.map(item => <li key={item.key}>
        <Link to={item.to} data-tone={item.tone}>
          <span className="scan-dot" data-tone={item.tone} aria-hidden="true" />
          <span className="scan-attention-text">{item.text}</span>
          <span className="scan-attention-action">{item.action}<span aria-hidden="true"> →</span></span>
        </Link>
      </li>)}
    </ul>
    {unread > 0 && !loading && <p className="scan-attention-note">Some checks could not be read.</p>}
  </section>;
}

function GatewayHealth({ result }: { result: Loaded<Node[]> | null }) {
  if (result === null) return <Loading />;
  if (!result.ok) return <ErrorText>Gateway health is unavailable.</ErrorText>;
  if (!result.data.length) return <EmptyState>No gateway enrolled yet.</EmptyState>;
  const health = result.data.map(gatewayHealthRow);
  const issues = health.filter(verdict => verdict.tone !== "ok");
  const revoked = issues.filter(verdict => verdict.label === "revoked");
  const unhealthy = issues.filter(verdict => verdict.label !== "revoked");
  const unattributed = result.data.filter(node => attributionBadge(node) !== null).length;
  const groups = Array.from(issues.reduce((map, verdict) => map.set(verdict.label, (map.get(verdict.label) ?? 0) + 1), new Map<string, number>()))
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  return <div className="scan-gateway-body">
    <StateDistribution label="Gateway health summary" unit="total" note="Includes revoked" prominent slices={[
      { label: "Healthy", value: health.length - issues.length, tone: "ok" },
      { label: "Unhealthy", value: unhealthy.length, tone: "danger" },
      { label: "Revoked", value: revoked.length, tone: "neutral" },
    ]} />
    {issues.length || unattributed ? <div className="scan-conditions">
      <div className="scan-section-caption">Needs attention</div>
      <div role="group" aria-label="Gateway health conditions" className="scan-condition-list">
        {unattributed > 0 && <div className="scan-condition" data-tone="warn"><span>no recorded owner</span><span>{unattributed}</span></div>}
        {groups.map(([label, count]) => <div className="scan-condition" data-tone={label === "revoked" ? "neutral" : "danger"} key={label}><span>{label}</span><span>{count}</span></div>)}
      </div>
      <Link to="/gateways" className="scan-review-link">{issues.length ? `Review ${issues.length} affected gateway${issues.length === 1 ? "" : "s"}` : "Review gateway ownership"}<span aria-hidden="true">→</span></Link>
    </div> : <p className="scan-clear">No gateway health issues reported.</p>}
  </div>;
}

function DeviceHealth({ result }: { result: Loaded<Device[]> | null }) {
  if (result === null) return <Loading />;
  if (!result.ok) return <ErrorText>Device health is unavailable.</ErrorText>;
  if (!result.data.length) return <EmptyState>No devices enrolled yet.</EmptyState>;
  const posture = postureSplit(result.data);
  return <div className="scan-device-body">
    <StateDistribution label="Peer connection status" title="Connection" unit="devices" slices={peerSlices(result.data).filter(slice => slice.value > 0 || ["Recent handshake", "No recent handshake", "Posture-blocked"].includes(slice.label))} />
    <StateDistribution label="Device posture" title="Posture" unit="devices" slices={[
      { label: "Compliant", value: posture.compliant, tone: "ok" },
      { label: "Noncompliant", value: posture.noncompliant, tone: "warn" },
      { label: "Blocked", value: posture.blocked, tone: "danger" },
      { label: "Unknown", value: posture.unknown, tone: "neutral" },
    ]} />
  </div>;
}

function StateDistribution({ label, title, unit, note, slices, prominent = false }: { label: string; title?: string; unit: string; note?: string; slices: Slice[]; prominent?: boolean }) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0);
  return <figure aria-label={label} className={`scan-distribution ${prominent ? "scan-distribution-prominent" : ""}`}>
    <div className="scan-distribution-heading">
      {title && <h3>{title}</h3>}
      <div className="scan-distribution-total"><strong>{total}</strong><span>{unit}</span></div>
      {note && <span className="scan-total-note">{note}</span>}
    </div>
    <div className="scan-status-track" aria-hidden="true">
      {slices.filter(slice => slice.value > 0).map(slice => <span key={slice.label} data-tone={slice.tone} style={{ width: `${slice.value / total * 100}%` }} />)}
    </div>
    <ul className="scan-distribution-list">
      {slices.map(slice => <li key={slice.label}><span className="scan-dot" data-tone={slice.tone} aria-hidden="true" /><span>{slice.label}</span><span className="scan-distribution-value">{slice.value}</span>{prominent && <small>{total ? Math.round(slice.value / total * 100) : 0}%</small>}</li>)}
    </ul>
  </figure>;
}

function HubSummary({ result, nodes }: { result: Loaded<HubSet> | null; nodes: Loaded<Node[]> | null }) {
  const hub = result?.ok && result.data?.members ? hubSetView(result.data, Date.now()) : null;
  return <div className="scan-hub">
    <div className="scan-infra-heading"><h3>HA Hub Set</h3>{hub && <span>Gen {hub.generation}</span>}</div>
    {result === null ? <Loading /> : !result.ok ? <ErrorText>The hub set is unavailable.</ErrorText>
      : !hub ? <EmptyState>No HA hub set. Pin two or more gateways to create one.</EmptyState>
      : <ul aria-label="Hub set" className="scan-hub-members">{hub.members.map(member => {
        const name = nodes?.ok ? nodes.data.find(node => node.id === member.nodeId)?.name ?? member.nodeId.slice(0, 8) : member.nodeId.slice(0, 8);
        const role = member.demoted ? "demoted" : member.role;
        const status = member.reporting ? `hs ${member.handshakeAge}` : "not reporting";
        return <li key={member.nodeId} aria-label={`${name} (${role}): ${status}`}>
          <div><span>{name}</span><small>{role}</small></div>
          <span className="scan-hub-status" data-tone={member.warm ? "ok" : member.reporting ? "warn" : "danger"}>{status}</span>
        </li>;
      })}</ul>}
  </div>;
}

function KubernetesSummary({ clusters, services }: { clusters: Loaded<K8sCluster[]> | null; services: Loaded<K8sService[]> | null }) {
  return <div className="scan-kubernetes">
    <div className="scan-infra-heading"><h3>Kubernetes</h3><Link to="/kubernetes" className="scan-text-link">Open Kubernetes</Link></div>
    {clusters === null || services === null ? <Loading />
      : !clusters.ok ? <ErrorText>Kubernetes infrastructure is unavailable.</ErrorText>
      : !clusters.data.length ? <EmptyState>No clusters registered. Register one to expose Services privately.</EmptyState>
      : !services.ok ? <ErrorText>Service inventory is unavailable.</ErrorText>
      : (() => {
        const rows = assembleClusters(clusters.data, services.data);
        const total = rows.reduce((sum, row) => sum + row.services.length, 0);
        return <div role="group" aria-label="Kubernetes summary">
          <div className="scan-service-total"><span>Exposed services</span><strong>{total}</strong></div>
          <ul className="scan-clusters">{rows.slice(0, 3).map(cluster => <li key={cluster.id}><span>{cluster.name}</span><span aria-label={`${cluster.services.length} exposed services`}>{cluster.services.length}</span></li>)}</ul>
          {rows.length > 3 && <p className="scan-more">{rows.length - 3} more cluster{rows.length - 3 === 1 ? "" : "s"}</p>}
        </div>;
      })()}
  </div>;
}

function Stat({ label, to, value, sub, subTone = "neutral", partial = false }: {
  label: string; to: string; value: StatState; sub?: ReactNode;
  subTone?: "neutral" | "warn" | "danger"; partial?: boolean;
}) {
  const text = statText(value);
  return <div role="group" aria-label={label} className="scan-metric">
    <Link to={to}>
      <span className="scan-metric-label">{label}</span>
      <span className="scan-metric-value font-bold" title={value.state === "failed" ? "Could not load this count." : undefined}>{text === null ? value.state === "failed" ? "n/a" : "…" : `${text}${partial ? "+" : ""}`}</span>
      <span className="scan-metric-note" data-tone={value.state === "failed" ? "danger" : subTone}>{value.state === "failed" ? "could not load" : sub}</span>
    </Link>
  </div>;
}

/** Holds a tile's place while its count is being read, so later tiles never jump sideways. */
function StatPlaceholder({ label }: { label: string }) {
  return <div className="scan-metric" aria-hidden="true">
    <span className="scan-metric-pending"><span className="scan-metric-label">{label}</span><span className="scan-metric-value">…</span><span className="scan-metric-note" /></span>
  </div>;
}

function inventoryResult<T>(result: Loaded<unknown>): Loaded<T[]> {
  return result.ok ? Array.isArray(result.data) && result.data.every(inventoryRow) ? { ok: true, data: result.data as T[] } : { ok: false, error: "Could not read the inventory." } : result;
}

function inventoryRow(row: unknown): boolean {
  return !!row && typeof row === "object" && !Array.isArray(row) && typeof (row as { id?:unknown }).id === "string";
}
