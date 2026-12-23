import { CrossGatewaySettings } from "../components/CrossGatewaySettings";
import { AITransportSettings } from "../components/AITransportSettings";
import { BeamPolicySettings } from "../components/BeamPolicySettings";
import { BeamDomainReadinessSettings } from "../components/BeamDomainReadinessSettings";
import { AppAccessDomainsSettings } from "../components/AppAccessDomainsSettings";
import { ServerAccessInstallationSettings } from "../components/ServerAccessInstallationSettings";
import { BackupsSettings } from "../components/BackupsSettings";
import { DatabaseSettings } from "../components/DatabaseSettings";
import { AppAccessFeatureSettings } from "../components/AppAccessFeatureSettings";
import { EmailDeliverySettings } from "../components/EmailDeliverySettings";
import { PasswordPolicySettings } from "../components/PasswordPolicySettings";
import { SsoSelfLink } from "../components/SsoSelfLink";
import { SsoConnections, type SsoConnectionTransport } from "../components/SsoConnections";
import { SsoAllowedDomains } from "../components/SsoAllowedDomains";
import { RelayFallbackSettings } from "../components/RelayFallbackSettings";
import { FeaturesWorkspace, type FeatureEntry } from "../components/FeaturesWorkspace";
import { NetworkFeatureControl } from "../components/NetworkFeatureControl";
import { WorkspaceFeatureControl } from "../components/WorkspaceFeatureControl";
import "../network-workspaces.css";
import "../settings-workspace.css";
import { Fragment, useCallback, useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { useLocation } from "react-router-dom";
import {
  api,
  apiErrorCode,
  apiErrorMessage,
  loadOne,
  type Meta,
  type Org,
  type Member,
  type Role,
  type SsoConfigView,
  type UserGroup,
  type ResizeConflict,
  type AgentJITAccessSetting,
  type DeviceApproval,
  type ZeroTrustMode,
} from "../lib/api";
import { useOrg } from "../lib/useOrg";
import { useLicenceResource } from "../lib/licenceResource";
import { OrgSwitcher } from "../components/OrgSwitcher";
import { relativeAge } from "../lib/format";
import { can, HUMAN_ROLES } from "../lib/rbac";
import {
  CHECKING_CREDENTIAL,
  CHECK_NOT_RUN,
  DIRECTORY_MEMBERSHIP_NOTE,
  FAIL_STATIC_NOTE,
  GROUP_MAPPED_NOT_SYNCED,
  GROUP_NAME_REQUIRED,
  GROUP_SEARCH_FAILED,
  GROUP_SEARCH_RATE_LIMITED,
  PAUSED_TEXT,
  UNMAP_BEFORE_REMOVING,
  directoryRemoveConsequences,
  SYNCING_GROUP,
  credentialCheckFailed,
  UNMAP_CONSEQUENCES,
  UNSUPPORTED_NOTE,
  idpConfigState,
  idpErrorCopy,
  idpGate,
  mappedGroups,
  syncRowView,
  syncStatus,
  syncStatusCopy,
  type IdpConfigState,
  type IdpHealth,
} from "../lib/idpsyncview";
import {
  SSO_LICENCE_NEEDED,
  SSO_LICENCE_NOTICE,
  ssoDisableConsequences,
  SAVE_BEFORE_TESTING,
  SECRET_NOTE,
  SSO_DISABLE_BEFORE_REMOVING,
  TEST_BEFORE_ENABLING,
  ssoConfigDirty,
  ssoRemoveConsequences,
  ssoRemoveErrorCopy,
  ssoTestStartErrorCopy,
  SSO_CLIENT_ID_REQUIRED,
  SSO_SECRET_REQUIRED,
  SSO_TENANT_REQUIRED,
  enabledLabel,
  microsoftTenantMissing,
  parseAllowedDomains,
  secretNote,
  ssoRedirectUri,
  ssoSaveErrorCopy,
  toggleReflectsServer,
} from "../lib/ssoview";
import { CopyableValue } from "../components/CopyableValue";
import { ProviderNeeds } from "../components/SsoSetupHelp";
import { IdpGroupPicker, type DirectoryGroupSearch } from "../components/IdpGroupPicker";
import { ConfirmRemoval, REMOVE_LINK_CLASS } from "../components/ConfirmRemoval";
import {
  isProviderTestResult,
  readSsoTestResult,
  ssoProviderTestText,
  withoutSsoTestParams,
} from "../lib/ssoerrors";
import {
  RESIZE_ATOMIC_NOTE,
  orphanReasonCopy,
  orphanTail,
} from "../lib/poolview";
import { useAuth } from "../lib/auth";
import {
  Button,
  Card,
  ErrorText,
  Field,
  Input,
  Loading,
  PageHeader,
  SecretInput,
  SettingDialogRow,
  SettingGroup,
  SettingRow,
  SettingValue,
  Switch,
} from "../components/ui";
import { LicenceCard, type LicenceCardCache } from "../components/LicenceCard";
import { MfaSettings } from "../components/MfaSettings";
import {
  AgentQuotaCard,
} from "../components/AgentOrganizationSettings";
import { FeatureEnableInline } from "../components/FeatureEnableInline";
import { useAgentFeatures, type AgentFeatureKey } from "../lib/agentFeatures";
import { AccessEventRetentionSettings } from "../components/AccessEventRetentionSettings";
import { AuditLogRetentionSettings } from "../components/AuditLogRetentionSettings";

const PROVIDERS = ["google", "microsoft"] as const;
type Provider = (typeof PROVIDERS)[number];
const DIRECTORY_PROVIDERS = [...PROVIDERS, "okta"] as const;
const directoryLabel = (p: string) => p === "okta" ? "Okta" : providerLabel(p as Provider);
type SsoView = SsoConfigView;

const FEATURE_PERMISSIONS = ["org:update", "gateway:manage", "app_access:manage", "server_access:manage", "beam:policy_manage", "ai_gateway:manage", "agent_runtime:manage", "agent_template:manage", "mcp:manage", "agent_access:approve", "ipsec:manage", "fqdn_resource:manage", "policy:manage", "k8s_scope:manage", "k8s_ha:manage", "sandbox:admin", "alerting:manage"];

export default function Settings() {
  const { org } = useOrg();
  const { state } = useAuth();
  const actor = state.status === "authed" ? `${state.user.id}:${state.user.email_verified}:${state.user.must_change_password}` : state.status;
  return <SettingsWorkspace key={`${org?.id ?? "none"}:${actor}`} />;
}

function SettingsWorkspace() {
  const routeLocation = useLocation();
  // ⛔ THE ORG COMES FROM THE SEAM (S12.5) — the page no longer picks index zero out of a list it
  // fetched itself, which is what made a second organization unreachable.
  const { org: currentOrg, loading: orgLoading, failed: orgFailed, updateOrg } = useOrg();
  const { state } = useAuth();
  const serverAdmin = state.status === "authed" && Boolean(state.user.cp_admin);
  const myId = state.status === "authed" ? state.user.id : "";
  const emailVerified = state.status === "authed" && state.user.email_verified && !state.user.must_change_password;
  const alive = useRef(true);
  const organizationRefresh = useRef(0);
  useEffect(() => { alive.current = true; return () => { alive.current = false; organizationRefresh.current++; }; }, []);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [org, setOrg] = useState<Org | null>(null);
  const [members, setMembers] = useState<Member[] | null>(null);
  const [myRole, setMyRole] = useState<Role | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  // These reads belong to the Settings workspace, not to a transient tab panel. Keeping the successful
  // values here prevents section navigation from re-fetching unchanged configuration while mutations still
  // refresh their own cache entries.
  const licenceCache = useRef<LicenceCardCache>({ status: null }).current;

  useEffect(() => {
    let cancelled = false;
    setOrg(null);
    setMembers(null);
    setMyRole(undefined);
    setError(null);
    (async () => {
      try {
        // ⭐ THE ORG-LIST FETCH IS GONE FROM THIS PAGE (S12.5). It existed only to be indexed at zero.
        // OrgProvider reads the list once for the whole shell; a page that re-fetched it would not merely
        // waste a request, it would pick an org the switcher has no way to change.
        const orgErr = null;
        const { data: m } = await api.GET("/api/v1/meta");
        if (cancelled) return;
        if (m) setMeta(m);
        if (orgErr)
          return setError(
            apiErrorMessage(orgErr, "Could not load your organizations."),
          );
        // ⛔ LOADING IS NOT ABSENCE (S12.5). The provider resolves the org list asynchronously, so this
        // effect runs once with currentOrg === null before the answer exists. Treating that as "you have no
        // organization" renders a confident, false statement — and because the second pass only sets the
        // data, the stale error stayed on screen BESIDE the correct org name.
        //
        // ⚠ THREE STATES, NOT TWO: still loading (say nothing), the read failed (say THAT), genuinely no
        // membership (say that). Collapsing the first into the third is how a slow network becomes an
        // accusation that the user does not belong here.
        if (orgLoading) return;
        const first = currentOrg;
        if (!first)
          return setError(
            orgFailed
              ? "Could not load your organizations."
              : "You are not a member of any organization yet.",
          );
        setOrg(first);
        // My role comes from my own row in the roster (no dedicated endpoint yet).
        const { data: members } = await api.GET(
          "/api/v1/organizations/{orgId}/members",
          {
            params: { path: { orgId: first.id } },
          },
        );
        if (!cancelled) {
          const roster = Array.isArray(members) ? members : [];
          setMembers(roster);
          const actor = roster.find(mm => mm.user_id === myId && mm.status === "active");
          setMyRole(actor && HUMAN_ROLES.includes(actor.role) ? actor.role : undefined);
        }
      } catch {
        if (!cancelled) setError("Could not reach the API.");
      }
    })();
    return () => {
      cancelled = true;
    };
    // ⛔ currentOrg IS A DEPENDENCY, AND ITS ABSENCE WAS A REAL BUG (S12.5). The provider resolves the org
    // list asynchronously, so on this effect's first run currentOrg is still null. Without the dependency
    // the effect never ran again and the page rendered "You are not a member of any organization yet" — a
    // confident, wrong statement — permanently, for every user. The same line is what makes the switcher work.
  }, [myId, currentOrg?.id, orgFailed, orgLoading]);

  useEffect(() => { if (currentOrg && org?.id === currentOrg.id) setOrg(currentOrg); }, [currentOrg]);

  // ⭐ LIC-UX-1: SSO SIGN-IN IS IN EVERY PLAN, COMMUNITY INCLUDED, so its surfaces follow the licence's
  // `features` list ("sso") — not `meta.edition`, which reports "open" for Community and would keep SSO
  // hidden from exactly the deployments that now have it. Directory sync keeps its own gate.
  //
  // ⚠ null while unknown (render nothing yet). A failed licence read shows the SSO surfaces: the server
  // still decides, and a refusal there renders its own "not in your plan" card rather than hiding a feature
  // the deployment almost certainly has.
  const ssoLicence = useLicenceResource();
  const [ssoIncluded, setSsoIncluded] = useState<boolean | null>(null);
  useEffect(() => {
    let cancelled = false;
    void (ssoLicence ? ssoLicence.read() : loadOne(() => api.GET("/api/v1/license"))).then((result) => {
      if (cancelled) return;
      setSsoIncluded(result.ok && Array.isArray(result.data.features) ? result.data.features.includes("sso") : true);
    });
    return () => { cancelled = true; };
  }, [ssoLicence]);

  const appAccessRoles = useMemo(() => {
    const member = members?.find(row => row.user_id === myId && row.status === "active");
    if (!member || !HUMAN_ROLES.includes(member.role) || (member.roles !== undefined && (!Array.isArray(member.roles) || member.roles.some(role => !HUMAN_ROLES.includes(role))))) return [];
    return Array.from(new Set([member.role, ...(member.roles ?? [])]));
  }, [members, myId]);
  // RBAC-1: every permission check on this page reads the whole role set, not one compatibility role.
  const myRoles: Role[] = appAccessRoles.length ? appAccessRoles : myRole ? [myRole] : [];
  const canViewAppAccess = can(appAccessRoles, "app_access:view");
  const canManageAppAccess = can(appAccessRoles, "app_access:manage");
  const canManageFeatures = FEATURE_PERMISSIONS.some(permission => can(appAccessRoles, permission));
  const isAdmin = can(myRoles, "org:update");
  const canManageDataRetention =
    can(myRoles, "access_event_retention:manage") ||
    can(myRoles, "audit_log_retention:manage");
  // ⛔ A TAB WHOSE PANEL WOULD BE EMPTY IS NOT RENDERED. "CUT MEANS ABSENT, NOT HIDDEN" (S14.4): a member who
  // clicks Network and gets a blank card learns only that the product is broken. Each rail entry names the
  // exact generated server permission its panel requires, so navigation and controls cannot drift by role.
  const shown = useMemo(
    () =>
      RAIL.filter(
        (r) =>
          (!r.serverAdminOnly || serverAdmin) &&
          (r.id !== "features" || canManageFeatures) &&
          (!r.requiredPermission || can(myRoles, r.requiredPermission)) &&
          (!r.requiredAnyPermission ||
            r.requiredAnyPermission.some((permission) => can(myRoles, permission))) &&
          (!r.needsOrg || org !== null),
      ),
    [myRoles.join(","), org, serverAdmin, canManageFeatures],
  );
  const [section, setSection] = useState<string>(() => sectionFromLocation());
  useEffect(() => { setSection(sectionFromLocation()); }, [routeLocation.search]);
  // ⚠ FALL BACK WHEN THE SELECTION STOPS EXISTING. Switching to an org where you are a plain member must not
  // leave a tab selected that is no longer in the rail — the panel would vanish and nothing would be active.
  const active = shown.some((r) => r.id === section)
    ? section
    : (shown[0]?.id ?? "");
  const selectSection = useCallback((id: string, replace = false) => {
    const url = new URL(window.location.href);
    url.searchParams.set("section", id);
    if (id !== "features") url.searchParams.delete("feature");
    window.history[replace ? "replaceState" : "pushState"]({}, "", `${url.pathname}${url.search}${url.hash}`);
    setSection(id);
  }, []);
  useEffect(() => {
    const restore = () => setSection(sectionFromLocation());
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, []);
  // Do not normalize while the org/role gate is still resolving: an accessible direct link must not be
  // replaced by the temporary unauthenticated rail. Once the permitted rail is known, invalid and
  // inaccessible sections fall back to its first reachable panel and the URL tells the same truth.
  useEffect(() => {
    if (orgLoading || !org || myRole === undefined || !active || active === section) return;
    selectSection(active, true);
  }, [active, myRole, org, orgLoading, section, selectSection]);

  async function reconcileOrganization(saved: Org) {
    if (!alive.current || saved.id !== currentOrg?.id) return;
    const attempt = ++organizationRefresh.current;
    const result = await loadOne(() => api.GET("/api/v1/organizations/{orgId}", { params: { path: { orgId: saved.id } } }));
    if (!alive.current || attempt !== organizationRefresh.current) return;
    if (!result.ok || result.data.id !== saved.id) { const message = "The feature was saved, but organization status could not be refreshed. Reload Settings to confirm its current state."; setError(message); throw new Error(message); }
    setOrg(result.data); updateOrg?.(result.data);
  }

  const featureEntries: FeatureEntry[] = org ? [
    { id:"app-access", name:"App Access", category:"Access", keywords:"applications browser private web enabled", permission:"app_access:manage", control:<AppAccessFeatureSettings key={org.id} orgId={org.id} permitted={canViewAppAccess} canEdit={canManageAppAccess && emailVerified} /> },
    { id:"server-access", name:"Server Access", category:"Access", keywords:"SSH RDP terminal enabled", permission:"server_access:manage", control:<WorkspaceFeatureControl feature="server-access" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} serverAdmin={serverAdmin} /> },
    { id:"local-sharing", name:"Local Sharing", category:"Access", keywords:"local app publishing sharing enabled", permission:"beam:policy_manage", control:<WorkspaceFeatureControl feature="local-sharing" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} serverAdmin={serverAdmin} /> },
    { id:"zero-trust", name:"Zero Trust enforcement", category:"Access", keywords:"default deny open mesh enforcing mode", permission:"policy:manage", control:<NetworkFeatureControl feature="zero-trust" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} /> },
    { id:"fqdn", name:"FQDN access", category:"Access", keywords:"hostname domain DNS enforcement enabled", permission:"fqdn_resource:manage", control:<NetworkFeatureControl feature="fqdn" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} /> },
    { id:"cross-gateway", name:"Cross-gateway clients", category:"Network", keywords:"cross_gateway_clients_enabled connectivity WireGuard", permission:"gateway:manage", control:<CrossGatewaySettings key={org.id} org={org} canEdit={emailVerified} onSaved={saved => reconcileOrganization(saved)} /> },
    { id:"openvpn", name:"OpenVPN", category:"Network", keywords:"ovpn_enabled profiles tunnel", permission:"gateway:manage", control:<OrgOVPNToggle key={org.id} org={org} canEdit={emailVerified} onSaved={saved => reconcileOrganization(saved)} /> },
    { id:"ipsec", name:"IPsec", category:"Network", keywords:"IKE tunnels connections enabled", permission:"ipsec:manage", control:<NetworkFeatureControl feature="ipsec" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} /> },
    { id:"ai-gateway", name:"AI Gateway", category:"AI", keywords:"models inference enabled", permission:"ai_gateway:manage", control:<WorkspaceFeatureControl feature="ai-gateway" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} serverAdmin={serverAdmin} /> },
    { id:"agent-runtime", name:"Agent runtime synchronization", category:"AI", keywords:"managed_agent_runtime_enabled configuration sync", permission:"agent_runtime:manage", control:<AgentFeatureSetting key={org.id} orgId={org.id} feature="runtime_sync" canEdit={emailVerified && can(appAccessRoles,"agent_runtime:manage")} onSaved={enabled => reconcileOrganization({ ...org, managed_agent_runtime_enabled:enabled })} /> },
    { id:"agent-templates", name:"Agent groups & policy templates", category:"AI", keywords:"agent_policy_templates_enabled MCP management reusable", permission:"agent_template:manage", control:<AgentFeatureSetting key={org.id} orgId={org.id} feature="agent_groups" canEdit={emailVerified && can(appAccessRoles,"agent_template:manage")} onSaved={enabled => reconcileOrganization({ ...org, agent_policy_templates_enabled:enabled })} /> },
    { id:"agent-mcp", name:"MCP", category:"AI", keywords:"MCP servers tools gateway mcp_enabled", permission:"mcp:manage", control:<AgentFeatureSetting key={org.id} orgId={org.id} feature="mcp" canEdit={emailVerified && can(appAccessRoles,"mcp:manage")} /> },
    { id:"agent-jit", name:"Just-in-time agent access", category:"AI", keywords:"agent_jit_access_enabled JIT temporary approval", permission:"agent_access:approve", control:<AgentJITAccessToggle key={org.id} orgId={org.id} canEdit={emailVerified && can(appAccessRoles,"agent_access:approve")} onSaved={enabled => reconcileOrganization({ ...org, agent_jit_access_enabled:enabled })} /> },
    { id:"sandboxes", name:"Sandbox creation", category:"AI", keywords:"private workspaces enabled", permission:"sandbox:admin", control:<WorkspaceFeatureControl feature="sandboxes" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} serverAdmin={serverAdmin} /> },
    { id:"kubernetes-scopes", name:"Kubernetes cluster scopes", category:"Kubernetes", keywords:"cluster access governance opt in enabled", permission:"k8s_scope:manage", control:<NetworkFeatureControl feature="kubernetes-scopes" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} /> },
    { id:"kubernetes-ha", name:"Kubernetes connector HA", category:"Kubernetes", keywords:"high availability fenced safe drain enabled", permission:"k8s_ha:manage", control:<NetworkFeatureControl feature="kubernetes-ha" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} /> },
    { id:"alert-delivery", name:"Alert delivery", category:"Observe", keywords:"automatic notifications enabled paused", permission:"alerting:manage", control:<WorkspaceFeatureControl feature="alert-delivery" orgId={org.id} roles={appAccessRoles} canEdit={emailVerified} serverAdmin={serverAdmin} /> },
  ].filter(entry => can(appAccessRoles, entry.permission)).map(({ permission: _permission, ...entry }) => entry as FeatureEntry) : [];

  if (currentOrg && org?.id !== currentOrg.id) {
    return <Loading size="page" label="Loading settings…" />;
  }

  return (
    // ⛔ NO CAP, AND THAT IS THE FIX RATHER THAN A SMALLER ONE. `max-w-[110rem]` was here to stop fields
    // stretching on a 32" display, but 1760px is wider than the content box ever gets, so it capped nothing
    // and instead OVERFLOWED — 1760 + 48px padding + the 228px sidebar is 2036px of demand against a
    // ~1999px viewport, and `mx-auto` cannot centre what does not fit, so the right edge was shaved off.
    //
    // ⚠ THE WORRY IT ENCODED WAS A ONE-COLUMN WORRY. The rail track is fixed and the content track takes
    // what is left, so a wide screen buys a wider VALUE column, not a 2000px input — and AppShell's stated
    // law is that page bodies fill available width (its own comment records what capping one cost before).
    <div className={`network-management settings-workspace${active === "features" ? " is-feature-view" : ""}`}>
      <PageHeader
        navigationTitle
        title="Settings"
        subtitle={
          isAdmin
            ? "Manage organization, security, and integrations."
            : "Manage your account security and view your plan."
        }
      />
      <ErrorText>{active === "email-delivery" || active === "ai-transport" || active === "app-access-domains" ? null : error}</ErrorText>

      {/* Desktop-only: server connection + sign-out for THIS client (renders nothing
          in the browser build). Above the org sections — it's a device concern, not
          an org-admin one, so it shows regardless of role. */}

      {/* Self-service 2FA is per-USER (OPEN, every edition), so it shows for every signed-in user
          regardless of org role — unlike the org-level enforce toggle below (enterprise, admin). */}
      {/* ⛔ ONE GRID, AUTO-FILLED — and `auto-fill` with a MINIMUM is what stops the stretch. A fixed
          `lg:grid-cols-3` would widen every card to a third of whatever the screen is; this fills the row
          with as many ~24rem columns as fit and leaves the rest as margin. Adding a section later drops it
          into the flow and reflows the row — it does not change the width of anything already there.

          ⚠ THE CARDS ARE `items-start`, NOT STRETCHED TO THE TALLEST IN THE ROW. A three-line card padded
          to the height of a twenty-line neighbour reads as a card with something missing from it. */}
      {/* ⛔ ONE COLUMN OF SECTIONS, AND THE PACKING PROBLEM IS GONE RATHER THAN SOLVED.
          Three layouts were tried here in turn — fixed `grid-cols-3` (every card stretched to a third of
          the screen), an auto-fill grid (a grid ALIGNS ROWS, so every short card was followed by a hole the
          height of its tallest neighbour), then multi-column masonry (no holes, but column-major reading
          order, and NO full-width child possible — the credentials table had to be lifted out of the flow
          entirely).

          All three accept the same premise: that these are cards of varying height which must be packed.
          They are ROWS AND GROUPS of settings. Stacked in one column there is nothing to pack, no holes to
          avoid, no `break-inside-avoid` to remember, and a table can simply sit in the flow. The masonry was
          not a bad answer — it was a good answer to a question the page should never have been asking.

          ⚠ The reading order is now the one the sections are written in, so that order is a decision:
          Organization → Network → Authentication → Features → Licence, roughly what an operator sets up
          first to what they revisit least. */}
      {/* ⛔ THE RAIL IS A SECOND TRACK, NOT A SIDEBAR. `minmax(0,…)` on BOTH columns because a grid item
          defaults to `min-width:auto` — a long CIDR or credential name in the right track would otherwise
          push it wider than its share, which is the class of bug that shaved this page's right edge off
          before. Below `lg` the rail is dropped rather than stacked: six labels above the content is six
          rows of chrome before the thing you came for. */}
      <div className="settings-layout">
        <SettingsRail
          sections={shown}
          active={active}
          onSelect={selectSection}
        />
        <div className="settings-content">
          <p className="settings-section-hint">{shown.find(section => section.id === active)?.hint}</p>
        {serverAdmin && active === "email-delivery" && state.status === "authed" && (
          <SettingGroup id="email-delivery" title="Email delivery" tabpanel>
            <EmailDeliverySettings key={state.user.id} email={state.user.email} canEdit={emailVerified && !state.user.must_change_password} />
          </SettingGroup>
        )}
        {serverAdmin && active === "password-policy" && state.status === "authed" && (
          <SettingGroup id="password-policy" title="Password policy" tabpanel>
            <PasswordPolicySettings key={state.user.id} canEdit={emailVerified && !state.user.must_change_password} />
          </SettingGroup>
        )}
        {serverAdmin && active === "ai-transport" && state.status === "authed" && (
          <SettingGroup id="ai-transport" title="AI Gateway transport" tabpanel>
            <AITransportSettings key={state.user.id} canEdit={emailVerified && !state.user.must_change_password} />
          </SettingGroup>
        )}
        {serverAdmin && active === "app-access-domains" && state.status === "authed" && (
          <SettingGroup id="app-access-domains" title="Application domains" tabpanel>
            <AppAccessDomainsSettings key={state.user.id} canEdit={emailVerified && !state.user.must_change_password} />
          </SettingGroup>
        )}
        {serverAdmin && active === "server-access-installation" && state.status === "authed" && (
          <SettingGroup id="server-access-installation" title="Server Access" tabpanel>
            <ServerAccessInstallationSettings key={state.user.id} canEdit={emailVerified && !state.user.must_change_password} organization={currentOrg && can(appAccessRoles, "server_access:manage") ? { id: currentOrg.id, name: currentOrg.name } : undefined} />
          </SettingGroup>
        )}
        {serverAdmin && active === "beam-serving" && state.status === "authed" && (
          <SettingGroup id="beam-serving" title="Local Sharing domain" tabpanel>
            <BeamDomainReadinessSettings key={state.user.id} canEdit={emailVerified && !state.user.must_change_password} />
          </SettingGroup>
        )}
        {serverAdmin && active === "backups" && state.status === "authed" && (
          <SettingGroup id="backups" title="Backups" tabpanel>
            <BackupsSettings key={state.user.id} />
          </SettingGroup>
        )}
        {serverAdmin && active === "database" && state.status === "authed" && (
          <SettingGroup id="database" title="Database" tabpanel>
            <DatabaseSettings key={state.user.id} />
          </SettingGroup>
        )}
        {org && active === "beam" && (
          <SettingGroup id="beam" title="Local Sharing" tabpanel>
            <BeamPolicySettings key={org.id} orgId={org.id} canEdit={emailVerified} canOperate={serverAdmin} />
          </SettingGroup>
        )}
        {org && isAdmin && active === "organization" && (
          <SettingGroup id="organization" title="Organization"
            tabpanel>
            <OrgSection
              org={org}
              canEdit={emailVerified}
              onSaved={(o) => setOrg(o)}
            />
            <SettingRow
              label="Switch organization & add tenant"
              description="Switch between active organizations or add a new organization."
            >
              <OrgSwitcher />
            </SettingRow>
          </SettingGroup>
        )}

        {org && (can(myRoles, "gateway:manage") || can(myRoles, "connectivity:manage")) && active === "network" && (
          <SettingGroup id="network" title="Network"
            tabpanel>
            <PoolSection
              org={org}
              canEdit={emailVerified && can(myRoles, "gateway:manage")}
              onResized={(o) => setOrg(o)}
            />
            <RelayFallbackSettings key={org.id} orgId={org.id} canEdit={emailVerified && can(myRoles, "connectivity:manage")} />
          </SettingGroup>
        )}

        {/* ⚠ MIXED GATES, DELIBERATELY IN ONE SECTION. Personal 2FA is per-USER and shows for everyone;
            SSO and enforcement are org-admin; directory sync answers to `idpGate`, its own permission,
            NOT to `org:update` — see the note below. Grouping by SUBJECT is what a reader is looking for;
            each child keeps whatever gate it already had. */}
        {active === "authentication" && (
        <SettingGroup id="authentication" title="Authentication"
            tabpanel>
          {/* ⚠ DIRECT CHILDREN, NOT A WRAPPER. Section draws hairlines BETWEEN its children with
              `divide-y`; a wrapping div collapses all of them into one child and every divider vanishes,
              which is what made these rows float with no separation. */}
          <MfaSettings />
          {/* Whether this person also has the connections panel decides who shows a failed connection
              flow; it is not known until the roster and the edition are. */}
          {org && (
            <SsoSelfLink
              key={`link-${org.id}`}
              orgId={org.id}
              connectionsPanel={
                members === null || ssoIncluded === null
                  ? undefined
                  : (isAdmin || can(myRoles, "mfa:view")) && ssoIncluded
              }
            />
          )}

            {org && isAdmin && ssoIncluded === true && (
              <><SsoSettings orgId={org.id} canEdit={emailVerified} publicBaseUrl={meta?.public_base_url} />
              <SsoConnections key={org.id} orgId={org.id} canEdit={emailVerified} publicBaseUrl={meta?.public_base_url} /></>
            )}
            {/* RBAC-1: the auditor reads company sign-in and MFA enforcement (mfa:view); only owners and admins
                change them. The legacy SSO config card is not shown: it is an editing form. */}
            {org && !isAdmin && can(myRoles, "mfa:view") && (
              <SettingRow label="Sign-in and two-factor settings" description="Only owners and admins can change company sign-in and two-factor enforcement.">
                <SettingValue>Read only</SettingValue>
              </SettingRow>
            )}
            {org && !isAdmin && can(myRoles, "mfa:view") && ssoIncluded === true && (
              <SsoConnections key={`view-${org.id}`} orgId={org.id} canEdit={false} publicBaseUrl={meta?.public_base_url} />
            )}
            {/* SSO-UX-1 D21: without the SSO entitlement, what was configured is still shown and can be
                turned off or removed. It renders nothing where nothing was ever configured. LIC-UX-1: every
                plan includes SSO today, so this shows only if SSO is ever moved back to a paid plan. */}
            {org && isAdmin && meta && ssoIncluded === false && (
              <UnlicensedSso
                key={`unlicensed-${org.id}`}
                orgId={org.id}
                canEdit={emailVerified}
                publicBaseUrl={meta.public_base_url}
              />
            )}
            {org && isAdmin && ssoIncluded === false && (
              <SettingRow
                label="Single sign-on"
                description="Google, Microsoft, Okta and OpenID Connect sign-in are not in this deployment's plan."
              >
                <SettingValue>Not in current plan</SettingValue>
              </SettingRow>
            )}

            {/* LIC-UX-1: org-wide MFA enforcement is in every plan — the server unlocks it in every build
                (NewMfaEnforceEdition) — so the console no longer hides it behind /meta's edition. */}
            {org && (isAdmin || can(myRoles, "mfa:view")) && (
              <OrgMfaEnforce orgId={org.id} canEdit={emailVerified && isAdmin} />
            )}

            {/* Directory sync renders OUTSIDE the `isAdmin` gate, on purpose but NOT because of a
              live defect — the honest version, after a mutation survivor sent me to measure.
              Settings gates its org panels on `org:update`; every idp-sync handler gates on
              `policy:manage`. Today those are held by the same user-assignable roles (owner, admin),
              so nesting would change nothing observable. (`operator`, the machine-only GitOps role,
              no longer holds policy:manage at all since RBAC-0 — only rule authoring.)
              It is out here so the panel is governed by ONE gate — its own, matching the server —
              rather than silently ANDed with a different permission that merely happens to coincide.
              `idpGate` is the authority; a test pins the coincidence so a divergence is loud. */}
        </SettingGroup>
        )}

        {org && active === "directory" && (
          <SettingGroup id="directory" title="Directory sync"
            tabpanel>
            {DIRECTORY_PROVIDERS.map((pv) => (
              <IdpSyncSection
                key={`${org.id}:${pv}`}
                orgId={org.id}
                provider={pv}
                role={myRole}
                isEnterprise={meta?.edition === "enterprise"}
                canEdit={emailVerified}
              />
            ))}
          </SettingGroup>
        )}

        {org && can(myRoles, "device_approval:manage") && active === "access-security" && (
          <SettingGroup id="access-security" title="Access & security" tabpanel>
            <AccessSecuritySettings key={org.id} orgId={org.id} canEdit={emailVerified} />
          </SettingGroup>
        )}

        {org && canManageDataRetention && active === "data-retention" && (
          <SettingGroup id="data-retention" title="Data retention" tabpanel>
            {can(myRoles, "access_event_retention:manage") && (
              <AccessEventRetentionSettings
                key={`access-${org.id}`}
                orgId={org.id}
                canEdit={emailVerified}
              />
            )}
            {can(myRoles, "audit_log_retention:manage") && (
              <AuditLogRetentionSettings
                key={`audit-${org.id}`}
                orgId={org.id}
                canEdit={emailVerified}
              />
            )}
          </SettingGroup>
        )}

        {org && canManageFeatures && active === "features" && (
          <SettingGroup id="features" title="Features" className="feature-setting-group"
            tabpanel>
            <FeaturesWorkspace entries={featureEntries} />
          </SettingGroup>
        )}

        {org && isAdmin && active === "ai-agents" && (
          <SettingGroup id="ai-agents" title="AI Agents" tabpanel>
            <div className="flex flex-col gap-3.5">
              <AgentQuotaCard orgId={org.id} value={org.max_agent_identities ?? null} canEdit={can(myRoles, "org:update") && emailVerified} />
              <SettingRow label="Agent features" description="Runtime synchronization, agent groups, MCP, and temporary access."><a className="feature-control-link" href="/settings?section=features&feature=agent-runtime">Manage in Features</a></SettingRow>
            </div>
          </SettingGroup>
        )}

        {/* ⚠ Owner-only to INSTALL; every member sees the entitlement, because a user who hits a ceiling
            needs to know why without asking an owner. */}
        {org && active === "licence" && (
          <SettingGroup id="licence" title="Licence &amp; plan"
            tabpanel>
            <LicenceCard canManage={can(myRoles, "license:manage")} cache={licenceCache} />
          </SettingGroup>
        )}

        {/* ⛔ THE CAPABILITY EXISTED AND NOTHING COULD REACH IT. `DELETE /organizations/{id}` has shipped
            since S1 with `org:delete` on it and NO CALL SITE anywhere in the web — one of the 12 genuinely
            unreachable mutating operations the S14.12 census counted. An owner could not delete an
            organization they created by mistake without curl.
            ⚠ ITS OWN GROUP, AND LAST: a destructive verb does not belong beside the name field, where a
            mis-click lands among routine edits. */}
        {org && active === "danger" && (
          <SettingGroup id="danger" title="Danger zone"
            tabpanel>
            <DangerZone
              org={org}
              canDelete={can(myRoles, "org:delete")}
              role={myRole}
            />
          </SettingGroup>
        )}
        </div>
      </div>
    </div>
  );
}

/** The Settings row for an agent feature: the same switch the agent and MCP pages show in place. */
function AgentFeatureSetting({ orgId, feature, canEdit, onSaved }: { orgId: string; feature: AgentFeatureKey; canEdit: boolean; onSaved?: (enabled: boolean) => void | Promise<void> }) {
  const features = useAgentFeatures(orgId);
  return <FeatureEnableInline orgId={orgId} feature={feature} features={features} variant="row" canEdit={canEdit} onChanged={onSaved} />;
}

function AccessSecuritySettings({ orgId, canEdit }: { orgId: string; canEdit: boolean }) {
  const [approval, setApproval] = useState<DeviceApproval | null>(null);
  const [zeroTrust, setZeroTrust] = useState<
    | { kind: "loading" }
    | { kind: "ready"; mode: ZeroTrustMode["mode"] }
    | { kind: "error"; message: string }
  >({ kind: "loading" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    setError(null);
    setZeroTrust({ kind: "loading" });
    const [approvalResult, zeroTrustResult] = await Promise.all([
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/device-approval", { params: { path: { orgId } } })),
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/zero-trust-mode", { params: { path: { orgId } } })),
    ]);
    if (!approvalResult.ok) setError(approvalResult.error);
    else setApproval(approvalResult.data as DeviceApproval);
    if (!zeroTrustResult.ok) setZeroTrust({ kind: "error", message: zeroTrustResult.error });
    else if (zeroTrustResult.data.mode === "enforcing" || zeroTrustResult.data.mode === "off") {
      setZeroTrust({ kind: "ready", mode: zeroTrustResult.data.mode });
    } else setZeroTrust({ kind: "error", message: "The API returned an invalid Zero Trust mode." });
  };

  useEffect(() => { void load(); }, [orgId]);
  const toggleApproval = async () => {
    if (!approval) return;
    setBusy(true);
    const result = await api.PUT("/api/v1/organizations/{orgId}/device-approval", {
      params: { path: { orgId } }, body: { mode: approval.mode === "on" ? "off" : "on" },
    });
    setBusy(false);
    if (result.error) return setError(apiErrorMessage(result.error, "Could not update device approval."));
    await load();
  };

  return <>
    <SettingRow label="Require device approval" description="When on, future device enrolments wait for an administrator. Existing active devices are grandfathered.">
      {approval ? <Switch label="Require device approval" checked={approval.mode === "on"} disabled={!canEdit || busy} onChange={() => void toggleApproval()} /> : <Loading size="inline" label="Loading approval policy…" />}
    </SettingRow>
    <SettingRow label="Just-in-time agent access" description="Temporary agent access is managed with the other organization features.">
      <a className="feature-control-link" href="/settings?section=features&feature=agent-jit">Manage in Features</a>
    </SettingRow>
    <SettingRow label="Zero Trust enforcement" description="Review rule impact before changing enforcement in Features.">
      {zeroTrust.kind === "loading" ? <Loading size="inline" label="Loading current mode…" /> : zeroTrust.kind === "error" ? <span role="alert" className="text-xs text-danger">Could not load current Zero Trust mode. <a className="feature-control-link" href="/settings?section=features&feature=zero-trust">Manage in Features</a></span> : <span className="inline-flex items-center gap-3 text-sm"><strong className="text-ink-heading">{zeroTrust.mode === "enforcing" ? "Enforcing" : "Off"}</strong><a className="feature-control-link" href="/settings?section=features&feature=zero-trust">Manage in Features</a></span>}
    </SettingRow>
    <SettingRow label="Device posture" description="Posture is client-reported, not hardware-attested.">
      <a className="text-sm font-medium text-accent-400 hover:underline" href="/devices/posture">Manage device posture</a>
    </SettingRow>
    <ErrorText>{error}</ErrorText>
  </>;
}

function AgentJITAccessToggle({
  orgId,
  canEdit,
  compact = false,
  onSaved,
}: {
  orgId: string;
  canEdit: boolean;
  compact?: boolean;
  onSaved?: (enabled: boolean) => void | Promise<void>;
}) {
  const licenceResource = useLicenceResource();
  const [entitled, setEntitled] = useState<boolean | null>(null);
  const [setting, setSetting] = useState<AgentJITAccessSetting | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const alive = useRef(true), locked = useRef(false), request = useRef(0), allowed = useRef(canEdit);
  allowed.current = canEdit;
  useEffect(() => { alive.current = true; return () => { alive.current = false; request.current++; }; }, []);

  async function load() {
    const attempt = ++request.current;
    setLoadError(null); setErr(null); setSetting(null); setEntitled(null);
    const licence = licenceResource ? await licenceResource.read() : await loadOne(() => api.GET("/api/v1/license"));
    if (!alive.current || attempt !== request.current) return;
    if (!licence.ok || !Array.isArray(licence.data.features)) { setLoadError(licence.ok ? "Licence capabilities are unavailable." : licence.error); return; }
    const included = licence.data.features.includes("agent_jit_access");
    setEntitled(included);
    if (!included) return;
    const result = await loadOne(() =>
      api.GET("/api/v1/organizations/{orgId}/agent-jit-access-settings", {
        params: { path: { orgId } },
      }),
    );
    if (!alive.current || attempt !== request.current) return;
    if (!result.ok) return setLoadError(result.error);
    if (typeof result.data.enabled !== "boolean" || !Number.isInteger(result.data.pending_requests) || result.data.pending_requests < 0 || !Number.isInteger(result.data.approved_requests) || result.data.approved_requests < 0) { setLoadError("The server returned an incomplete temporary-access setting."); return; }
    setSetting(result.data);
  }

  useEffect(() => {
    void load();
    // orgId keys this component; a new tenant never inherits the prior setting.
  }, [orgId, licenceResource]);

  async function toggle() {
    if (!alive.current || !allowed.current || locked.current || !setting || entitled !== true || loadError || err) return;
    locked.current = true; setBusy(true); setErr(null);
    const enabled = !setting.enabled;
    try {
    const response = await api.PUT(
      "/api/v1/organizations/{orgId}/agent-jit-access-settings",
      {
        params: { path: { orgId } },
        body: { enabled },
      },
    );
    if (!alive.current || !allowed.current) return;
    if (response.error) {
      return setErr(
        apiErrorMessage(response.error, "Could not update JIT agent access."),
      );
    }
    await load();
    if (alive.current && allowed.current) await onSaved?.(enabled);
    } catch { if (alive.current) setErr("Could not confirm the saved setting. Reload before another change."); }
    finally { locked.current = false; if (alive.current) setBusy(false); }
  }

  const control = <>
      {/* ⚠ THREE STATES, NOT TWO. A failed load must NOT render a switch: an off-looking switch would be a
          confident claim about a setting we could not read. Retry, loading and the control stay distinct. */}
      {entitled === false ? <a className="feature-control-link" href="/settings?section=licence">Not in current plan</a> : loadError ? (
        <div className="flex flex-col items-end gap-1">
          <ErrorText>{loadError}</ErrorText>
          <Button onClick={() => void load()}>Retry</Button>
        </div>
      ) : setting ? (
        <div className="flex flex-col items-end gap-1">
          <Switch
            label="Just-in-time agent access"
            checked={setting.enabled}
            disabled={!canEdit || busy || !!err}
            onChange={toggle}
          />
          <p className="text-xs text-slate-500">
            {setting.pending_requests} pending · {setting.approved_requests}{" "}
            approved
          </p>
          <ErrorText>{err}</ErrorText>
          {err && <Button variant="ghost" disabled={busy} onClick={() => void load()}>Reload temporary-access setting</Button>}
        </div>
      ) : (
      <Loading size="inline" label="Loading temporary-access setting…" />
      )}
  </>;
  if (compact) return control;
  return <SettingRow label="Just-in-time agent access" description="Requests need human approval and create one expiring access rule." data-testid="agent-jit-access-settings">{control}</SettingRow>;
}

/**
 * Deleting an organization.
 *
 * ⛔ OWNER-ONLY, AND AN ADMIN IS SHOWN WHY RATHER THAN SHOWN NOTHING. `org:delete` is one of the three
 * permissions an owner holds and an admin does not; hiding the section entirely would leave an admin
 * hunting for a control the product does have.
 *
 * ⛔ AND IT REFUSES WHILE THE ORGANIZATION OWNS ANYTHING. Delete here is a SOFT delete — gateways keep
 * carrying traffic on the customer's own servers, devices keep their addresses, machine credentials keep
 * authenticating, all owned by an organization no screen will show again. The server enforces this; this
 * screen reads the same counts from the same function so the two can never describe the state differently.
 */
function DangerZone({
  org,
  canDelete,
  role,
}: {
  org: Org;
  canDelete: boolean;
  role: string | undefined;
}) {
  const [pre, setPre] = useState<{
    deletable: boolean;
    blockers: string[];
  } | null>(null);
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!canDelete) return;
    let off = false;
    void api
      .GET("/api/v1/organizations/{orgId}/deletion-preflight", {
        params: { path: { orgId: org.id } },
      })
      .then(({ data }) => {
        // ⚠ THE ARRAY IS DEFAULTED AT THE SEAM. A body without `blockers` crashed the whole Settings page
        // on `.join` — caught by the wiring test, and it is not a test artifact: any proxy, older server
        // or partial response produces the same white screen on the page holding the delete control.
        if (!off && data)
          setPre({ deletable: data.deletable, blockers: data.blockers ?? [] });
      })
      .catch(() => {});
    return () => {
      off = true;
    };
  }, [org.id, canDelete]);

  if (!canDelete) {
    return (
      <Card>
        <h2 className="text-sm font-semibold text-slate-300">
          Delete this organization
        </h2>
        <p className="mt-2 text-sm text-slate-400">
          {/* ⚠ NOT THE SETTINGS-WIDE SENTENCE. Reusing "managed by owners and admins" put a second copy of
              it on the page for a plain member, and the e2e spec that asserts it went strict-mode red —
              correctly: two identical sentences in different sections is a page that cannot be pointed at. */}
          {can(role as Role | undefined, "org:update")
            ? "Deleting an organization is reserved for owners."
            : "Only an owner can delete an organization."}
        </p>
      </Card>
    );
  }

  async function submit(e?: React.FormEvent) {
    e?.preventDefault();
    setBusy(true);
    setErr(null);
    const { error } = await api.DELETE("/api/v1/organizations/{orgId}", {
      params: { path: { orgId: org.id } },
    });
    setBusy(false);
    if (error) {
      // ⚠ THE SERVER'S OWN WORDS. It names every blocker; a generic "could not delete" here would throw
      // away the only sentence that tells the operator what to do next.
      return setErr(apiErrorMessage(error, "Could not delete the organization."));
    }
    // ⛔ A FULL RELOAD, NOT A ROUTER NAVIGATION. The org seam holds the list in memory and has no refresh
    // verb; a client-side route change would leave the just-deleted organization in the switcher and
    // selected — a tenant that no longer exists, on screen, ready to be acted on. Adding a refresh method
    // to the seam for one caller is the wider change; this is the honest small one.
    window.location.assign("/dashboard");
  }

  const blocked = pre !== null && !pre.deletable;
  return (
    // ⛔ THE CONFIRMATION MOVES INTO A DIALOG, AND THE FRICTION IS UNCHANGED. The slug still has to be
    // typed; it is simply not sitting permanently open on a settings page, where a stray Enter in a
    // focused field is one keystroke from deleting a tenant.
    <SettingDialogRow
      label="Delete this organization"
      description="This cannot be undone. Members lose access immediately; the organization stops appearing in the switcher."
      actionLabel="Delete organization…"
      dialogTitle={`Delete ${org.slug}`}
      error={err}
      actions={(close) => (
        <>
          <Button
            variant="ghost"
            onClick={() => {
              setConfirm("");
              setErr(null);
              close();
            }}
          >
            Cancel
          </Button>
          {/* No `close` on success: the handler navigates away from the org entirely. */}
          <Button
            variant="danger"
            disabled={busy || blocked || confirm !== org.slug}
            onClick={() => void submit()}
          >
            {busy ? "Deleting…" : "Delete organization"}
          </Button>
        </>
      )}
    >
      {() => (
        <div className="flex flex-col gap-3">
      {/* ⛔ THE BLOCKERS ARE SHOWN BEFORE THE CONFIRMATION FIELD, NOT AFTER THE ATTEMPT. A refusal that
          arrives only once someone has typed the organization's name to confirm is a refusal met at the
          most dangerous moment — with their attention on getting past it. */}
      {blocked && (
        <div className="mt-3 rounded-card border border-warn/30 bg-warn/5 p-3">
          <p className="text-cell text-ink-body">
            {/* ⚠ THE SERVER'S LIST WHEN IT HAS ONE, A TRUTHFUL SENTENCE WHEN IT DOES NOT. "still has ."
                would be the shape a naive join produces, and it reads as a rendering bug on the one
                screen where the operator most needs to trust what they are told. */}
            {pre.blockers.length > 0
              ? `This organization still has ${pre.blockers.join(", ")}.`
              : "This organization still owns resources."}{" "}
            Remove them first, deleting now would leave them running with no
            organization to manage them from.
          </p>
        </div>
      )}

        <div className="min-w-[14rem] flex-1">
          {/* ⚠ TYPE THE SLUG, NOT "DELETE". The slug is the one string that differs between the org you
              mean and the one you are looking at — and with a switcher in the header, looking at the wrong
              organization is the realistic mistake, not clicking the wrong button. */}
          <Field label={`Type ${org.slug} to confirm`}>
            <Input
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              disabled={blocked}
              placeholder={org.slug}
            />
          </Field>
        </div>
        </div>
      )}
    </SettingDialogRow>
  );
}

// OrgMfaEnforce — org-level MFA mandate (every plan since LIC-UX-1; S7.5.5). Unlock-then-opt-in: default OFF; on
// toggle, unenrolled password users are prompted to enroll at their next sign-in (never locked out).
function OrgMfaEnforce({
  orgId,
  canEdit,
}: {
  orgId: string;
  canEdit: boolean;
}) {
  const [enforce, setEnforce] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .GET("/api/v1/organizations/{orgId}/mfa-enforce", {
        params: { path: { orgId } },
      })
      .then(({ data }) => {
        if (!cancelled && data) setEnforce(data.enforce);
      })
      .catch(() => {
        if (!cancelled) setEnforce(false);
      });
    return () => {
      cancelled = true;
    };
  }, [orgId]);

  async function toggle(next: boolean) {
    setBusy(true);
    setError(null);
    const { data, error } = await api.PUT(
      "/api/v1/organizations/{orgId}/mfa-enforce",
      {
        params: { path: { orgId } },
        body: { enforce: next },
      },
    );
    setBusy(false);
    if (error || !data) {
      setError(apiErrorMessage(error, "Could not update MFA enforcement."));
      return;
    }
    setEnforce(data.enforce);
  }

  return (
    <SettingRow
      label="Require two-factor authentication"
      description="Password sign-ins must have 2FA. Applies at sign-in, open sessions stay valid until they expire. People who sign in through your identity provider are not asked for a Tunnex code. Require the second factor there."
      error={error}
    >
      {/* ⚠ `null` is NOT "off" — it is "not read yet". Rendering an off switch for an unknown value would
          state, in the one place an admin checks, that enforcement is disabled when it may well be on. */}
      {enforce === null ? (
        <Loading size="inline" label="Loading enforcement state…" />
      ) : (
        <Switch
          label="Require two-factor authentication"
          checked={enforce}
          disabled={busy || !canEdit}
          onChange={(next) => toggle(next)}
        />
      )}
    </SettingRow>
  );
}

// OrgOVPNToggle is the OpenVPN opt-in (S9.1 D-S9.5-OPTIN) — OPEN edition, org:update-gated, OFF by
// default. This is the operator's on-switch for the whole feature (unlock-then-opt-in): enabling makes
// the OpenVPN capability available on the org's gateways + surfaces the OpenVPN device type in the
// export ceremony. The initial state comes from the org (no separate GET); PUT flips it.
function OrgOVPNToggle({
  org,
  canEdit,
  onSaved,
}: {
  org: Org;
  canEdit: boolean;
  onSaved: (o: Org) => void | Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [unknown, setUnknown] = useState(false);
  const enabled = org.ovpn_enabled === true;
  const alive = useRef(true), locked = useRef(false), allowed = useRef(canEdit);
  allowed.current = canEdit;
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  async function reload() {
    if (!alive.current || locked.current) return;
    locked.current = true; setBusy(true);
    try {
    const result = await loadOne(() => api.GET("/api/v1/organizations/{orgId}", { params: { path: { orgId: org.id } } }));
    if (alive.current) {
      if (!result.ok || result.data.id !== org.id || typeof result.data.ovpn_enabled !== "boolean") setError(result.ok ? "Organization settings are unavailable." : result.error);
      else { setUnknown(false); setError(null); await onSaved(result.data); }
    }
    } catch { if (alive.current) { setUnknown(true); setError("Organization status could not be confirmed. Reload before another change."); } }
    finally { locked.current = false; if (alive.current) setBusy(false); }
  }

  async function toggle(next: boolean) {
    if (!alive.current || !allowed.current || locked.current || unknown || error || typeof org.ovpn_enabled !== "boolean") return;
    locked.current = true; setBusy(true);
    setError(null);
    try {
    const { data, error: failure } = await api.PUT(
      "/api/v1/organizations/{orgId}/ovpn-settings",
      {
        params: { path: { orgId: org.id } },
        body: { enabled: next },
      },
    );
    if (!alive.current || !allowed.current) return;
    if (failure || typeof data?.enabled !== "boolean") {
      setUnknown(true);
      setError(apiErrorMessage(failure, "The OpenVPN setting could not be confirmed. Reload before another change."));
      return;
    }
    await onSaved({ ...org, ovpn_enabled: data.enabled });
    } catch {
      if (alive.current) { setUnknown(true); setError("The change could not be confirmed. Reload before another change."); }
    } finally { locked.current = false; if (alive.current) setBusy(false); }
  }

  return (
    // ⛔ A ROW WITH A SWITCH, NOT A CARD WITH A BUTTON. The state is what the operator cares about, and a
    // button labelled "Enable OpenVPN" makes them read the LABEL to infer the STATE — the button says what
    // will happen next, never what is true now. The switch shows the state and changes it in one control.
    <SettingRow
      label="OpenVPN"
      description="Export devices as .ovpn profiles for official OpenVPN clients. WireGuard is unaffected; turning it off does not revoke issued profiles."
      error={error}
    >
      {unknown || typeof org.ovpn_enabled !== "boolean" ? <SettingValue>Unavailable</SettingValue> : <Switch
        label="OpenVPN"
        checked={enabled}
        disabled={busy || !canEdit || !!error}
        onChange={(next) => toggle(next)}
      />}
      {(error || typeof org.ovpn_enabled !== "boolean") && <Button variant="ghost" disabled={busy} onClick={() => void reload()}>Reload OpenVPN setting</Button>}
    </SettingRow>
  );
}

// isResizeConflict narrows a resize error to the structured 409 (orphan list),
// distinguishing it from the generic error envelope.
function isResizeConflict(e: unknown): e is ResizeConflict {
  return (
    typeof e === "object" && e !== null && "orphans" in e && "orphan_count" in e
  );
}

function PoolSection({
  org,
  canEdit,
  onResized,
}: {
  org: Org;
  canEdit: boolean;
  onResized: (o: Org) => void;
}) {
  const [cidr, setCidr] = useState(org.pool_cidr);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [conflict, setConflict] = useState<ResizeConflict | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // ⛔ THE POOL DIALOG DOES NOT CLOSE ON SAVE, AND THAT IS THE EXCEPTION THAT PROVES THE RULE.
  // A successful resize returns a consequence the operator MUST read — existing devices keep their old
  // addresses and their configs are one-time, so reaching the new range means re-issuing them. Closing on
  // success would dismiss the only place that is ever said. A shrink refusal likewise returns the device
  // list that blocks it. The dialog stays open and Cancel becomes Close.
  async function submit(e?: FormEvent) {
    e?.preventDefault();
    setBusy(true);
    setErr(null);
    setConflict(null);
    setDone(false);
    const { data, error } = await api.PUT(
      "/api/v1/organizations/{orgId}/pool-cidr",
      {
        params: { path: { orgId: org.id } },
        body: { cidr },
      },
    );
    setBusy(false);
    if (error) {
      // A shrink that would strand devices comes back as the structured 409:
      // render the (capped) list with names + reasons so the refusal is actionable.
      if (isResizeConflict(error)) return setConflict(error);
      return setErr(apiErrorMessage(error, "Could not resize the pool."));
    }
    if (data) {
      onResized(data);
      setCidr(data.pool_cidr);
      setDone(true);
    }
  }

  return (
    <SettingDialogRow
      label="Address pool"
      description="The WireGuard address range assigned to devices."
      value={
        <SettingValue>
          <span className="font-sans">{org.pool_cidr}</span>
        </SettingValue>
      }
      actionLabel="Resize"
      dialogTitle="Resize address pool"
      disabled={!canEdit}
      error={err}
      actions={(close) => (
        <>
          <Button
            variant="ghost"
            onClick={() => {
              setCidr(org.pool_cidr ?? "");
              setConflict(null);
              setDone(false);
              setErr(null);
              close();
            }}
          >
            {done ? "Close" : "Cancel"}
          </Button>
          <Button
            disabled={busy || !canEdit || cidr === org.pool_cidr}
            onClick={() => void submit()}
          >
            {busy ? "Resizing…" : "Resize pool"}
          </Button>
        </>
      )}
    >
      {() => (
        <div className="flex flex-col gap-3">
          <Field label="Pool CIDR">
            <Input
              value={cidr}
              onChange={(e) => {
                setCidr(e.target.value);
                setDone(false);
                setConflict(null);
              }}
              required
              disabled={!canEdit}
              placeholder="10.0.0.0/24"
            />
          </Field>

        {/* Accept-and-surface (S4.5b decision e): the resize succeeds, but existing
            configs embed the old range and are one-time — they can't be re-served. */}
        {done && (
          <p className="mt-3 text-xs text-accent-400">
            Pool resized to <span className="font-sans">{cidr}</span>. Existing
            devices keep their current addresses, to reach addresses in the new
            range, re-issue their configs (revoke + recreate; configs are shown
            once and can’t be re-sent).
          </p>
        )}

        {/* Actionable shrink refusal: which devices block it, and why. */}
        {conflict && (
          <div className="mt-3 rounded-lg border border-danger/40 bg-danger/5 p-3">
            <p className="text-sm text-slate-300">
              Can’t shrink: {conflict.orphan_count} device
              {conflict.orphan_count === 1 ? "" : "s"} must be removed or
              renumbered first.{" "}
              {/* The refusal rolls back inside the transaction (service.go:539 returns
                  BEFORE UpdateOrgPoolCidr at :541), so this is a fact, not reassurance —
                  and without it the operator cannot tell a refusal from a partial resize. */}
              <span className="text-slate-400">{RESIZE_ATOMIC_NOTE}</span>
            </p>
            <ul className="mt-2 space-y-1">
              {conflict.orphans.map((o) => (
                <li
                  key={o.device_id}
                  className="flex items-center justify-between text-xs"
                >
                  <span className="text-slate-300">{o.name}</span>
                  <span className="font-sans text-slate-500">
                    {o.assigned_ip}
                    <span className="ml-2 text-slate-600">
                      {orphanReasonCopy(o.reason)}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
            {orphanTail(conflict.orphan_count, conflict.orphans.length) && (
              <p className="mt-1 text-xs text-slate-600">
                {orphanTail(conflict.orphan_count, conflict.orphans.length)}
              </p>
            )}
          </div>
        )}
        </div>
      )}
    </SettingDialogRow>
  );
}

// IdpSyncSection — directory sync (S14.14). The consuming layer for FIVE endpoints that had
// ZERO call sites: putIdpSyncConfig, getIdpSyncHealth, triggerIdpSync, mapIdpGroup, unmapIdpGroup.
//
// ⛔ GATED ON POLICY PERMISSIONS, NOT ORG ONES — measured from the handlers, not from the screen
// it lives on. An operator with org:update and without policy:manage sees Settings and does not
// see this panel, rather than seeing a control that can only ever 403.
export function IdpSyncSection({
  orgId,
  provider,
  role,
  isEnterprise,
  canEdit,
  directoryAPI = api,
}: {
  orgId: string;
  provider: (typeof DIRECTORY_PROVIDERS)[number];
  role: Role | undefined;
  isEnterprise: boolean;
  canEdit: boolean;
  directoryAPI?: typeof api;
}) {
  const gate = idpGate({ role: role ?? null, isEnterprise });
  const [state, setState] = useState<IdpConfigState>({ kind: "unknown" });
  const [groups, setGroups] = useState<UserGroup[]>([]);
  // Whether the groups have been read at all: "no group mapped" is only said about a list that was read.
  const [groupsRead, setGroupsRead] = useState(false);
  const mutationPending = useRef(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [tenantId, setTenantId] = useState("");
  const [serviceAccountJSON, setServiceAccountJSON] = useState("");
  const [delegatedAdminEmail, setDelegatedAdminEmail] = useState("");
  const [unmapping, setUnmapping] = useState<UserGroup | null>(null);
  const [removing, setRemoving] = useState(false);

  const [oktaOrgUrl, setOktaOrgUrl] = useState("");
  const [privateJwk, setPrivateJwk] = useState("");
  const [connectionId, setConnectionId] = useState("");
  const [enableImport, setEnableImport] = useState(false);
  const [oktaConnections, setOktaConnections] = useState<Array<{ id: string; name: string; issuer_url: string; enabled: boolean }>>([]);
  const [connectionLoad, setConnectionLoad] = useState<"loading" | "ready" | "error">("loading");
  const [connectionRetry, setConnectionRetry] = useState(0);
  const ready = gate.kind === "ready";
  const pausedTextId = useId();
  const removeReasonId = useId();
  // The group picker is read again from the start whenever what it shows may have changed: a
  // credential was saved, a group was mapped, a group was un-mapped.
  // A refused credential is said above the form's buttons and takes focus there: after a save the
  // dialog is scrolled to the form, and the reason at the top of the dialog is out of view.
  const formError = useRef<HTMLParagraphElement>(null);
  const [formErrorShown, setFormErrorShown] = useState(0);
  const formErrorFocused = useRef(0);
  useEffect(() => {
    // The alert is rendered once the check is over, so focus waits for it.
    if (formErrorShown === formErrorFocused.current || !formError.current) return;
    formErrorFocused.current = formErrorShown;
    formError.current.focus();
  });
  const [pickerReload, setPickerReload] = useState(0);
  const reloadPicker = () => setPickerReload((n) => n + 1);
  useEffect(() => {
    if (!ready || provider !== "okta") return;
    let cancelled = false;
    setConnectionLoad("loading");
    void directoryAPI.GET("/api/v1/organizations/{orgId}/sso-connections", { params: { path: { orgId } } }).then(({ data, error }) => {
      if (cancelled) return;
      if (error || !data) { setConnectionLoad("error"); return; }
      setOktaConnections(data.items.filter((c) => c.provider === "okta"));
      setConnectionLoad("ready");
    }).catch(() => { if (!cancelled) setConnectionLoad("error"); });
    return () => { cancelled = true; };
  }, [orgId, provider, ready, connectionRetry]);

  const load = async (isCancelled: () => boolean) => {
    const { data, error } = await directoryAPI.GET(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}/health",
      { params: { path: { orgId, provider } } },
    );
    if (isCancelled()) return;
    if (provider === "okta" && data) {
      setEnableImport(data.enabled);
      setClientId(data.client_id);
      setOktaOrgUrl(data.okta_org_url ?? "");
      setConnectionId(data.sso_connection_id ?? "");
    }
    // The Entra client ID is not a secret and the health read carries it, so the credential form
    // starts with it. The secret and the tenant are never read back.
    if (provider === "microsoft" && data?.client_id) setClientId(data.client_id);
    // ⛔ NOT CONFIGURED IS A STATE; A FAILED READ IS NOT. The server answers 404 with a stable
    // `idp_sync_not_configured` (service.go:141), so existence is knowable and only a NON-404
    // failure is `unknown`. Third instance of this shape, first one built right up front.
    setState(
      idpConfigState({
        errorCode: apiErrorCode(error),
        failed: Boolean(error),
        health: (data as IdpHealth | undefined) ?? null,
      }),
    );
    await loadGroups(isCancelled);
  };

  const loadGroups = async (isCancelled: () => boolean) => {
    const { data: gs } = await directoryAPI.GET("/api/v1/organizations/{orgId}/groups", {
      params: { path: { orgId } },
    });
    if (!isCancelled() && gs) {
      setGroups(gs as UserGroup[]);
      setGroupsRead(true);
    }
  };

  /**
   * "Sync now", run by the console itself after a credential is saved or a group is mapped. The
   * trigger answers with the health the sync left behind, which becomes the dialog's state; null when
   * the request did not get through.
   */
  const runSync = async (): Promise<IdpHealth | null> => {
    const synced = await directoryAPI.POST(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}/trigger",
      { params: { path: { orgId, provider } } },
    );
    if (synced.error || !synced.data) return null;
    const health = synced.data as IdpHealth;
    setState({ kind: "configured", health });
    return health;
  };

  useEffect(() => {
    if (!ready) return;
    let cancelled = false;
    void load(() => cancelled);
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [orgId, provider, ready]);

  if (gate.kind === "hidden") return null;
  if (gate.kind === "upsell")
    return (
      <Card>
        <h2 className="text-sm font-semibold text-slate-300">
          Directory sync, {directoryLabel(provider)}
        </h2>
        <p className="mt-1 text-xs text-slate-500">
          Syncing groups from {directoryLabel(provider)} is not included in your
          current plan.
        </p>
      </Card>
    );

  const mapped = mappedGroups(groups, provider);
  // Only an Okta directory can be paused; the others are always enabled.
  const paused = state.kind === "configured" && state.health.enabled === false;

  async function mutate(kind: string, action: () => Promise<void>) {
    if (mutationPending.current) return;
    mutationPending.current = true;
    setBusy(kind); setErr(null);
    try { await action(); }
    catch { setErr("Could not complete the directory request. Check your connection and retry."); }
    finally { mutationPending.current = false; setBusy(null); }
  }

  async function saveConfig(e: FormEvent) {
    e.preventDefault();
    // `required` on the field is the browser's check, and a form can be submitted round it. The
    // console says it itself, in the dialog, before any request.
    if (provider === "microsoft" && !clientSecret) return setErr(SSO_SECRET_REQUIRED);
    return mutate("config", async () => {
    const { error } = await directoryAPI.PUT(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}",
      {
        params: { path: { orgId, provider } },
        body: {
          client_id: clientId,
          client_secret: clientSecret,
          tenant_id: tenantId || undefined,
          service_account_json: serviceAccountJSON || undefined,
          delegated_admin_email: delegatedAdminEmail || undefined,
          enabled: provider === "okta" ? enableImport : true,
          okta_org_url: provider === "okta" ? oktaOrgUrl : undefined,
          private_jwk: provider === "okta" ? privateJwk : undefined,
          sso_connection_id: provider === "okta" ? connectionId : undefined,
        },
      },
    );
    if (error) return setErr(idpErrorCopy(apiErrorCode(error)));
    setClientSecret(""); // never keep a secret in page state after the write
    setServiceAccountJSON("");
    setPrivateJwk("");
    // The list of groups was read with the credential that has just been replaced. Told now, before
    // the check: a picker that is on screen reads again, and one that only appears once the
    // credential is accepted is mounted after this and reads once.
    reloadPicker();
    // SSO-UX-1 D9: saving contacts no directory, so the console runs "Sync now" itself. The sync
    // starts with the credential check, and a wrong secret or a missing permission is then seen in
    // the dialog in which it was typed. A paused Okta directory is not polled, so nothing can be
    // checked there.
    if (provider === "okta" && !enableImport) {
      setShowForm(false);
      await load(() => false);
      return;
    }
    setBusy("check");
    const health = await runSync();
    if (!health) {
      setShowForm(false);
      setErr(CHECK_NOT_RUN);
      await load(() => false);
      return;
    }
    // Only a failed CREDENTIAL CHECK keeps the administrator on the credential form, with what is
    // not secret still filled in, under the reason the dialog now states. Any other failed sync (a
    // mapped group that no longer exists, a members read that failed) is not about what was just
    // typed: the form closes, the new credential stays, and the error is shown the ordinary way.
    setShowForm(credentialCheckFailed(health));
    await loadGroups(() => false);
    if (credentialCheckFailed(health)) setFormErrorShown((n) => n + 1);
    });
  }

  /** SSO-UX-1 D10: the directory's groups, by the start of the name. */
  const searchDirectoryGroups: DirectoryGroupSearch = async (q) => {
    const { data, error, response } = await directoryAPI.GET(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}/directory-groups",
      { params: { path: { orgId, provider }, query: q ? { q } : {} } },
    );
    if (error || !data) {
      // `directory_unavailable` carries one of the server's fixed sentences about the directory, to
      // be shown as it is. Nothing else the server says is shown.
      const code = apiErrorCode(error);
      // Listings are limited per organization.
      if (response?.status === 429 || code === "rate_limited")
        return { ok: false, message: GROUP_SEARCH_RATE_LIMITED };
      return {
        ok: false,
        message:
          // Both carry a fixed sentence of the server's, shown as it is.
          code === "directory_unavailable" || code === "directory_search_unavailable"
            ? apiErrorMessage(error, GROUP_SEARCH_FAILED)
            : code === "idp_sync_not_configured" || code === "edition_required"
              ? idpErrorCopy(code)
              : GROUP_SEARCH_FAILED,
      };
    }
    return { ok: true, groups: data.groups ?? [] };
  };

  async function toggleOkta() {
    if (state.kind !== "configured") return;
    return mutate("activation", async () => {
      const { error } = await directoryAPI.PUT("/api/v1/organizations/{orgId}/idp-sync/{provider}", {
        params: { path: { orgId, provider } },
        body: { client_id: state.health.client_id ?? "", client_secret: "", okta_org_url: state.health.okta_org_url ?? "", sso_connection_id: state.health.sso_connection_id, enabled: !state.health.enabled },
      });
      if (error) { setErr(idpErrorCopy(apiErrorCode(error))); return; }
      await load(() => false);
    });
  }

  async function trigger() {
    return mutate("trigger", async () => {
    const { data, error } = await directoryAPI.POST(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}/trigger",
      { params: { path: { orgId, provider } } },
    );
    if (error) return setErr(idpErrorCopy(apiErrorCode(error)));
    // ⛔ RENDER WHAT THE SERVER RETURNED, NOT "SYNC COMPLETE". Trigger answers with the resulting
    // HEALTH SNAPSHOT, so a sync that ran and FAILED comes back here as degraded/escalated. A
    // success toast would state an outcome the response contradicts.
    if (data) setState({ kind: "configured", health: data as IdpHealth });
    });
  }

  /** Answers whether the group was mapped, so the form keeps what was typed after a refusal. */
  async function mapGroup(idpGroupId: string, name: string): Promise<boolean> {
    // SSO-UX-1 D10: with an ID typed in, the name is required. The server would name the group after
    // the ID; its default is unchanged, the console just no longer relies on it.
    if (!name) {
      setErr(GROUP_NAME_REQUIRED);
      return false;
    }
    let mappedOk = false;
    await mutate("map", async () => {
      const { error } = await directoryAPI.POST(
        "/api/v1/organizations/{orgId}/idp-sync/{provider}/groups",
        {
          params: { path: { orgId, provider } },
          body: { idp_group_id: idpGroupId, name },
        },
      );
      if (error) return setErr(idpErrorCopy(apiErrorCode(error)));
      mappedOk = true;
      // A paused directory is not polled, and a sync would do nothing there.
      if (paused) {
        await load(() => false);
        return;
      }
      // The new group is synced straight away, so the row does not read "Synced" over a group no
      // sync has touched. If that request does not get through, the mapping stays.
      setBusy("sync");
      if (!(await runSync())) {
        setErr(GROUP_MAPPED_NOT_SYNCED);
        await load(() => false);
        return;
      }
      await loadGroups(() => false);
    });
    if (mappedOk) reloadPicker();
    return mappedOk;
  }

  /** SSO-UX-1 D16: the stored credential and the configuration are deleted. Mapped groups refuse it. */
  async function removeDirectorySync() {
    return mutate("remove", async () => {
      const { error } = await directoryAPI.DELETE(
        "/api/v1/organizations/{orgId}/idp-sync/{provider}",
        { params: { path: { orgId, provider } } },
      );
      if (error) return setErr(idpErrorCopy(apiErrorCode(error)));
      setRemoving(false);
      setShowForm(false);
      // Nothing of the removed credential stays in the form a new one would be typed into.
      setClientId("");
      setTenantId("");
      setDelegatedAdminEmail("");
      await load(() => false);
    });
  }

  async function unmap(g: UserGroup) {
    return mutate("unmap", async () => {
    const { error } = await directoryAPI.DELETE(
      "/api/v1/organizations/{orgId}/idp-sync/{provider}/groups/{groupId}",
      { params: { path: { orgId, provider, groupId: g.id } } },
    );
    setUnmapping(null);
    if (error) return setErr(idpErrorCopy(apiErrorCode(error)));
    await load(() => false);
    reloadPicker();
    });
  }

  // SSO-UX-1 D1/D2: "not synced yet" is a state of its own, ahead of the server's three tiers.
  // D9: an accepted credential with no group mapped is "ready", which needs the groups to have been read.
  const mappedCount = groupsRead ? mapped.length : undefined;
  const status =
    state.kind === "configured" ? syncStatus(state.health, mappedCount) : null;
  const copy = status ? syncStatusCopy(status) : null;
  const row =
    state.kind === "configured" ? syncRowView(state.health, mappedCount) : null;
  const failing =
    status === "degraded" ||
    status === "escalated" ||
    status === "never_synced_failing";
  const syncError =
    state.kind === "configured" && failing ? state.health.last_sync_error : null;
  // The reason is the dialog's STATE when it is about the credential, or when nothing has ever
  // synced. Any other failure is shown the ordinary way, as "Last error".
  const errorIsState =
    Boolean(syncError) &&
    state.kind === "configured" &&
    (status === "never_synced_failing" || credentialCheckFailed(state.health));
  // With a refused credential there is nothing to pick from, and the reason is already the dialog's
  // state: the picker would only repeat it. It is mounted afresh once the credential is accepted.
  const nothingToPick =
    state.kind === "configured" && credentialCheckFailed(state.health);
  const confirming = (state.kind === "configured" && removing) || unmapping !== null;
  const needs =
    provider === "microsoft"
      ? ("microsoft-directory" as const)
      : provider === "google"
        ? ("google-directory" as const)
        : ("okta-directory" as const);

  return (
    // ⛔ A ROW THAT OPENS A CONSOLE, NOT ONE THAT OPENS A FORM. Directory sync is health + sync-now +
    // credential replacement + group mapping — several independent transactions, not one value with a
    // Save. So the dialog's only action is Close; every control inside keeps its own confirmation, and
    // nothing pretends the panel is a single form that can be "saved".
    <SettingDialogRow
      label={directoryLabel(provider)}
      description={`Sync groups for access using ${directoryLabel(provider)}.`}
      detail={
        // SSO-UX-1 D8: which application is configured. Google signs with a service account and may
        // have no client ID to show.
        state.kind === "configured" && state.health.client_id
          ? `Client ID: ${state.health.client_id}`
          : undefined
      }
      value={
        row ? (
          // ⚠ THE TESTID STAYS PUT. `idp-tier-<provider>` is the seam S14.14's tests read to prove the
          // health states are distinguishable; a pill became plain text, and the seam is unchanged.
          <span data-testid={`idp-tier-${provider}`}>
            <SettingValue tone={row.tone}>{row.label}</SettingValue>
          </span>
        ) : (
          <SettingValue>Not configured</SettingValue>
        )
      }
      actionLabel={state.kind === "configured" ? "Manage" : "Configure"}
      dialogTitle={`Directory sync, ${directoryLabel(provider)}`}
      // Wide: the credential forms and their explanations wrap to half the lines, which is what
      // lets the Okta form and the group picker fit a 900px window without scrolling.
      dialogSize="wide"
      error={err}
      footerNote={
        !confirming && state.kind === "configured" && mapped.length > 0 ? (
          <span id={removeReasonId}>{UNMAP_BEFORE_REMOVING}</span>
        ) : undefined
      }
      // A removal or an un-mapping being confirmed is the dialog's only step, with its own buttons.
      actions={(close) => confirming ? null : (
        <>
          {/* SSO-UX-1 D16: in the button row, not at the bottom of a body that scrolls. */}
          {state.kind === "configured" && (
            <button
              type="button"
              className={`${REMOVE_LINK_CLASS} mr-auto`}
              disabled={!canEdit || busy !== null || mapped.length > 0}
              aria-describedby={mapped.length > 0 ? removeReasonId : undefined}
              onClick={() => {
                setErr(null);
                setRemoving(true);
              }}
            >
              Remove directory sync
            </button>
          )}
          <Button variant="ghost" onClick={close}>
            Close
          </Button>
        </>
      )}
    >
      {() => state.kind === "configured" && removing ? (
        <ConfirmRemoval
          data-testid={`idp-remove-${provider}`}
          question={`Remove directory sync for ${directoryLabel(provider)}?`}
          consequences={directoryRemoveConsequences(provider)}
          confirmName={directoryLabel(provider)}
          actionLabel="Remove directory sync"
          busyLabel="Removing…"
          busy={busy !== null}
          onConfirm={() => void removeDirectorySync()}
          onCancel={() => setRemoving(false)}
        />
      ) : unmapping ? (
        // ⛔ THE UNMAP BLAST RADIUS. Check 7b, one screen over from S14.12's cascade: the verb
        // deletes every member, KEEPS the group, and pushes org-wide — so rules using it survive
        // and match nobody. No NUMBER is shown: the 204 has no body and the server serves no
        // preview, so a client-computed count would be a second source of truth.
        <ConfirmRemoval
          data-testid={`idp-unmap-${provider}`}
          question={`Un-map ${unmapping.name}?`}
          consequences={UNMAP_CONSEQUENCES}
          confirmName={unmapping.name}
          actionLabel="Un-map group"
          busyLabel="Un-mapping…"
          busy={busy !== null}
          onConfirm={() => void unmap(unmapping)}
          onCancel={() => setUnmapping(null)}
        />
      ) : (
        <div className="space-y-3">

      {/* ⛔ THE FOURTH ARM, and only the SERVED payload revealed it: the spec enum lists google
          for every idp-sync path, but the server answers 400 provider_not_supported. Rendering a
          Configure form here would offer a credential the server refuses to store. */}
      {state.kind === "unsupported" && (
        <p className="mt-1 text-xs text-slate-500">{UNSUPPORTED_NOTE}</p>
      )}

      {/* ⛔ THE THIRD ARM. A failed read never renders the Configure form — offering it over a
          live credential is the S14.13 destructive path, and this is the same class. */}
      {state.kind === "unknown" && (
        <>
          <p className="mt-2 text-sm text-slate-400">
            Directory sync status unknown. The health read failed, so we cannot
            tell whether this provider is configured.
          </p>
          <Button
            type="button"
            className="mt-3"
            onClick={() => void load(() => false)}
          >
            Retry
          </Button>
        </>
      )}

      {/* SSO-UX-1 D12: what has to exist at the provider, before and above the fields. */}
      {needs && (state.kind === "unconfigured" || showForm) && (
        <ProviderNeeds kind={needs} collapsed={state.kind === "configured"} />
      )}

      {state.kind === "unconfigured" && !showForm && (
        <>
          <p className="mt-1 text-xs text-slate-500">
            Not configured. Connect {directoryLabel(provider)} to sync directory
            groups into Tunnex groups.
          </p>
          <Button
            type="button"
            className="mt-3"
            disabled={!canEdit || busy !== null}
            onClick={() => setShowForm(true)}
          >
            Configure
          </Button>
        </>
      )}

      {state.kind === "configured" && state.health.provisioning_allowed === false && (
        <div role="status" className="rounded border border-amber-700/40 bg-amber-950/20 p-3 text-sm text-amber-200">
          <p className="font-semibold">User provisioning paused, licence required</p>
          <p className="mt-1">New user imports and group access grants require a valid licence or active trial. Directory removals and disabled-user revocations continue.</p>
        </div>
      )}

      {state.kind === "configured" && provider === "okta" && (
        <div className="space-y-2 text-sm">
          <p>Directory sync: {state.health.enabled ? "Enabled" : "Paused by administrator"}</p>
          <p className="text-xs text-slate-400">Pausing stops directory polling, including revocations. Licence expiry only pauses additions and does not pause polling.</p>
          <Button disabled={!canEdit || busy !== null} onClick={() => void toggleOkta()}>{state.health.enabled ? "Pause directory sync" : "Resume directory sync"}</Button>
        </div>
      )}
      {state.kind === "configured" && copy && (
        <>
          {/* SSO-UX-1 D9: a failed credential check, or a failure before any sync succeeded, is the
              first thing the dialog says, as its state. */}
          {errorIsState && (
            <p
              role="status"
              className="break-words text-sm text-danger"
              data-testid={`idp-sync-error-${provider}`}
            >
              {syncError}
            </p>
          )}
          {/* A paused directory that is not failing has one thing to say: it is paused. "Map a group,
              then choose Sync now" would point at a button that does nothing there. */}
          {(!paused || failing) && (
            <p
              className={
                "mt-1 text-xs " + (copy.loud ? "text-danger" : "text-slate-500")
              }
            >
              {copy.text}
            </p>
          )}
          {paused && (
            <p id={pausedTextId} className="mt-1 text-xs text-slate-500">
              {PAUSED_TEXT}
            </p>
          )}
          {/* The tiers speak of the last successful sync. Before any sync succeeded (not synced,
              ready, failing from the start) there is none, so the note about membership kept while
              sync is broken and the "Last successful sync" line are not shown. */}
          {(status === "ok" || status === "degraded" || status === "escalated") && (
            <>
              {/* Fail-static is the part a health badge cannot carry: a broken sync KEEPS access. It
                  is said while sync is failing, which is when it is true of this directory; on a
                  healthy one it was three lines between the administrator and the controls. */}
              {failing && <p className="mt-1 text-xs text-slate-500">{FAIL_STATIC_NOTE}</p>}
              {syncError && !errorIsState && (
                <p className="mt-1 break-words font-sans text-xs text-slate-500">
                  Last error: {syncError}
                </p>
              )}
              <p className="mt-1 text-xs text-slate-600">
                Last successful sync:{" "}
                {state.health.last_sync_at
                  ? relativeAge(state.health.last_sync_at)
                  : "never"}
              </p>
            </>
          )}
          {/* While the credential form is open its own "Save credential" and "Cancel" are the actions. */}
          {!showForm && <div className="mt-3 flex flex-wrap gap-2">
            <Button
              type="button"
              disabled={!canEdit || busy !== null || paused}
              aria-describedby={paused ? pausedTextId : undefined}
              onClick={() => void trigger()}
            >
              {busy === "trigger" ? "Syncing…" : "Sync now"}
            </Button>
            <Button
              type="button"
              disabled={!canEdit || busy !== null}
              onClick={() => setShowForm(true)}
            >
              Replace credential
            </Button>
          </div>}
        </>
      )}

      {showForm && (
        <form onSubmit={saveConfig} className="mt-3 space-y-3">
          {/* The secret, the tenant and the service-account JSON are never read back, so those fields
              start empty. The client ID is carried by the health read and is filled in. */}
          {provider !== "okta" && <p className="text-xs text-slate-600">{SECRET_NOTE}</p>}
          {/* Only when a key is stored: on a first configuration there is nothing to replace. */}
          {provider === "okta" && state.kind === "configured" && (
            <p className="text-xs text-slate-600">
              The private signing key is never returned. Replacing it preserves the current sync state and directory binding.
            </p>
          )}
          {/* Okta, in the order an administrator fills it: the connection (which gives the
              organization), the client ID, the key, whether to start, and what it means. What the
              Okta application needs is in "What the provider needs" above. */}
          {provider === "okta" && <>
            <p className="text-xs text-slate-400">Active users of mapped Okta groups are imported as members and sign in with Okta. An existing account has to be linked first.</p>
            {connectionLoad === "loading" && <p role="status">Loading Okta connections…</p>}
            {connectionLoad === "error" && <div role="alert">Could not load Okta connections. <Button type="button" onClick={() => setConnectionRetry((v) => v + 1)}>Retry connections</Button></div>}
            <Field label="Okta SSO connection">
              <select className="w-full rounded border border-white/10 bg-ink-950 p-2" required value={connectionId} disabled={!canEdit || busy !== null || state.kind === "configured" || connectionLoad !== "ready"} onChange={(e) => { setConnectionId(e.target.value); const c = oktaConnections.find((c) => c.id === e.target.value); setOktaOrgUrl(c ? new URL(c.issuer_url).origin : ""); }}>
                <option value="">Select a tested, enabled connection</option>
                {oktaConnections.map((c) => <option key={c.id} value={c.id} disabled={!c.enabled && c.id !== connectionId}>{c.name}{c.enabled ? "" : " (disabled)"}</option>)}
              </select>
            </Field>
            {oktaOrgUrl && <p className="break-all text-xs text-slate-500" data-testid="okta-org-url">Okta organization: {oktaOrgUrl}</p>}
          </>}
          {(provider === "microsoft" || provider === "okta") && <Field label={`${directoryLabel(provider)} directory client ID`}>
            <Input
              name={`${provider}-idp-client-id`}
              autoComplete="off"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              required
              disabled={!canEdit || busy !== null}
            />
          </Field>}
          {/* A SecretInput (SSO-UX-1 D3), and no dots that would claim a secret is in the field. */}
          {provider === "microsoft" && <Field label={`${directoryLabel(provider)} directory client secret`}>
            <SecretInput
              name={`${provider}-idp-client-secret`}
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
              required
              disabled={!canEdit || busy !== null}
            />
          </Field>}
          {provider === "microsoft" && (
            <Field label="Tenant ID (Entra)">
              <Input
                name="microsoft-idp-tenant-id"
                autoComplete="off"
                value={tenantId}
                onChange={(e) => setTenantId(e.target.value)}
                disabled={!canEdit || busy !== null}
              />
            </Field>
          )}
          {provider === "okta" && <>
            <Field label="Private JWK"><textarea className="min-h-16 w-full rounded border border-white/10 bg-ink-950 p-2" required autoComplete="off" spellCheck={false} value={privateJwk} onChange={(e) => setPrivateJwk(e.target.value)} disabled={!canEdit || busy !== null} /></Field>
            {state.kind !== "configured" && <label className="flex gap-2 text-sm"><input type="checkbox" checked={enableImport} onChange={(e) => setEnableImport(e.target.checked)} disabled={!canEdit || busy !== null} />Enable directory sync and automatic imports for mapped groups</label>}
            <p className="text-xs text-slate-400">Disabled or deleted directory users lose access. Licence expiry pauses new accounts and grants; revocations continue. The selected directory and SSO connection cannot be replaced after configuration.</p>
          </>}
          {provider === "google" && (
            <>
              <Field label="Google service-account JSON (DWD)">
                <textarea
                  className="min-h-24 w-full rounded-md border border-ink-600 bg-ink-950 p-2 font-sans text-xs text-slate-300"
                  value={serviceAccountJSON}
                  onChange={(e) => setServiceAccountJSON(e.target.value)}
                  required
                  autoComplete="off"
                  spellCheck={false}
                  disabled={!canEdit || busy !== null}
                />
              </Field>
              <Field label="Delegated Workspace admin email">
                <Input
                  type="email"
                  value={delegatedAdminEmail}
                  onChange={(e) => setDelegatedAdminEmail(e.target.value)}
                  required
                  disabled={!canEdit || busy !== null}
                />
              </Field>
            </>
          )}
          {busy === "check" && (
            <p role="status" className="text-xs text-slate-400">
              {CHECKING_CREDENTIAL}
            </p>
          )}
          {/* The reason a credential was refused, where the administrator is after a save. */}
          {errorIsState && busy === null && (
            <p
              ref={formError}
              role="alert"
              tabIndex={-1}
              className="break-words text-sm text-danger focus:outline-none"
              data-testid={`idp-form-error-${provider}`}
            >
              {syncError}
            </p>
          )}
          <div className="flex gap-2">
            <Button type="submit" disabled={busy !== null || !canEdit}>
              {busy === "config" ? "Saving…" : "Save credential"}
            </Button>
            <Button type="button" onClick={() => setShowForm(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}

      {state.kind === "configured" && (
        <div className="mt-4 border-t border-white/5 pt-3">
          <h3 className="text-xs font-semibold text-slate-400">
            Synced groups
          </h3>
          {/* SSO-UX-1 D13. Okta imports people and keeps its own text in the credential form. */}
          {provider !== "okta" && (
            <p className="mt-1 text-xs text-slate-500">
              {DIRECTORY_MEMBERSHIP_NOTE}
            </p>
          )}
          {mapped.length === 0 ? (
            <p className="mt-1 text-xs text-slate-600">
              No directory groups are mapped yet.
            </p>
          ) : (
            <ul className="mt-2 space-y-1">
              {mapped.map((g) => (
                <li
                  key={g.id}
                  className="flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <span className="text-slate-300">{g.name}</span>
                  <span className="flex items-center gap-2">
                    <span className="font-sans text-slate-600">
                      {g.idp_group_id}
                    </span>
                    <button
                      type="button"
                      disabled={!canEdit || busy !== null}
                      onClick={() => {
                        setErr(null);
                        setUnmapping(g);
                      }}
                      className="rounded border border-danger/40 px-2 py-0.5 text-danger disabled:opacity-50"
                    >
                      Un-map
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          )}

          {busy === "sync" && (
            <p role="status" className="mt-2 text-xs text-slate-400">
              {SYNCING_GROUP}
            </p>
          )}
          {/* SSO-UX-1 D10: a group is chosen from the directory; "Enter an ID instead" keeps the typed
              ID for a directory that cannot be listed. */}
          {!nothingToPick && (
            <IdpGroupPicker
              provider={provider}
              directoryLabel={directoryLabel(provider)}
              disabled={!canEdit || busy !== null}
              mapping={busy === "map"}
              reloadToken={pickerReload}
              search={searchDirectoryGroups}
              onMap={mapGroup}
            />
          )}
        </div>
      )}
        </div>
      )}
    </SettingDialogRow>
  );
}

function providerLabel(p: string): string {
  return p === "microsoft" ? "Microsoft Entra" : "Google Workspace";
}

/**
 * The section rail — one section at a time.
 *
 * ⛔ SELECTING A SECTION SHOWS ONLY THAT SECTION (founder-directed). The whole page rendered at once was
 * seven cards deep and every visit scrolled past six groups to reach one; this makes the rail the navigation
 * it already looked like.
 *
 * ⚠ THE ACTIVE STATE IS REAL STATE, WHICH IS WHY IT EXISTS AT ALL. The previous version deliberately had NO
 * highlight, because indicating "which section am I looking at" from scroll position needs a layout jsdom
 * cannot render (docs/laws.md: a responsive assertion there asserts nothing). Selection is a value, so the
 * indicator is now checkable — the design's highlight arrives on the mechanism that earns it.
 *
 * A vertical `tablist`, matching the tab pattern already in Access.tsx.
 */
const RAIL: ReadonlyArray<{
  serverAdminOnly?: boolean;
  id: string;
  label: string;
  hint: string;
  /** The server-backed permission required for this section's controls. */
  requiredPermission?: string;
  /** Render when the role holds at least one permission in this set. */
  requiredAnyPermission?: readonly string[];
  /**
   * Panel renders only with a loaded org.
   *
   * ⛔ THIS FIELD IS A BUG FIX. The rail filtered on `adminOnly` alone while six of the seven panels are
   * ALSO `org &&` gated, so before an org resolved, Directory sync / Licence / Danger zone rendered a tab
   * that opened NOTHING — three dead tabs, found by the test written to assert every tab leads somewhere.
   * Both gates now live on the entry, which is the only way the rail and the panel cannot drift.
   */
  needsOrg?: boolean;
  danger?: boolean;
}> = [
  {
    id: "organization",
    needsOrg: true,
    label: "Organization",
    hint: "Organization identity and tenant management.",
    requiredPermission: "org:update",
  },
  {
    id: "network",
    needsOrg: true,
    label: "Network",
    hint: "Configure network settings and address pools.",
    requiredAnyPermission: ["gateway:manage", "connectivity:manage"],
  },
  {
    id: "authentication",
    label: "Authentication",
    hint: "Your two-factor authentication and organization sign-in methods.",
  },
  {
    id: "directory",
    needsOrg: true,
    label: "Directory sync",
    hint: "Sync users and groups from your identity provider.",
    requiredPermission: "policy:manage",
  },
  {
    id: "access-security",
    needsOrg: true,
    label: "Access & security",
    hint: "Control device approval and access safeguards.",
    requiredPermission: "device_approval:manage",
  },
  {
    id: "data-retention",
    needsOrg: true,
    label: "Data retention",
    hint: "How long logs are kept and when they are pruned.",
    requiredAnyPermission: [
      "access_event_retention:manage",
      "audit_log_retention:manage",
    ],
  },
  {
    id: "features",
    needsOrg: true,
    label: "Features",
    hint: "Manage feature activation for this organization.",
  },
  {
    id: "ai-agents",
    needsOrg: true,
    label: "AI Agents",
    hint: "Configure agent capacity. Activation is managed in Features.",
    requiredPermission: "org:update",
  },
  {
    id: "licence",
    needsOrg: true,
    label: "Licence & plan",
    hint: "Manage your licence and subscription.",
  },
  { id: "beam", needsOrg: true, label: "Local Sharing", hint: "Delegate local app sharing and bound reviewer access.", requiredPermission: "beam:policy_manage" },
  { id: "email-delivery", label: "Email delivery", hint: "Server-wide email configuration. Only server administrators can manage it.", serverAdminOnly: true },
  { id: "password-policy", label: "Password policy", hint: "Server-wide password rules. Only server administrators can change them.", serverAdminOnly: true },
  { id: "ai-transport", label: "AI Gateway transport", hint: "Server-wide HTTP access policy for AI Gateway. Only server administrators can manage it.", serverAdminOnly: true },
  { id: "app-access-domains", label: "Application domains", hint: "Server-wide portal and application addresses. Only server administrators can manage them.", serverAdminOnly: true },
  { id: "server-access-installation", label: "Server Access", hint: "Turn browser SSH and RDP on or off for every organization on this server. Only server administrators can change it.", serverAdminOnly: true },
  { id: "beam-serving", label: "Local Sharing domain", hint: "Measure installation DNS and TLS readiness. Only server administrators can run checks.", serverAdminOnly: true },
  { id: "backups", label: "Backups", hint: "Verified backups of this server's database: when the last one was taken, where they are kept and how to restore. Only server administrators can see them.", serverAdminOnly: true },
  { id: "database", label: "Database", hint: "The PostgreSQL database this server uses: where it is, whether the connection is verified, and whether scheduled work can run. Only server administrators can see it.", serverAdminOnly: true },
  {
    id: "danger",
    needsOrg: true,
    label: "Danger zone",
    hint: "Irreversible and destructive actions for your organization.",
    requiredPermission: "org:delete",
    danger: true,
  },
];

function sectionFromLocation() {
  return new URLSearchParams(window.location.search).get("section") ?? RAIL[0].id;
}

// The last group is not this organisation's: those sections configure the whole installation and
// only a server administrator can change them, so they are kept apart and named for what they are.
const SETTINGS_GROUPS = ["Organization", "Sign-in & security", "Network", "Sharing", "AI", "Installation · all organizations"] as const;
const SETTINGS_GROUP_OF: Record<string, number> = {
  organization: 0, licence: 0, features: 0,
  authentication: 1, directory: 1, "access-security": 1, "data-retention": 1,
  network: 2,
  beam: 3,
  "ai-agents": 4,
  "email-delivery": 5, "app-access-domains": 5, "server-access-installation": 5, "beam-serving": 5, "ai-transport": 5, backups: 5, database: 5,
};

function SettingsRail({
  sections,
  active,
  onSelect,
}: {
  /** Only the sections this role can actually reach — an empty panel is worse than an absent tab. */
  sections: ReadonlyArray<(typeof RAIL)[number]>;
  active: string;
  onSelect: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  // The rail is read in groups: who the organisation is, how people sign in, how traffic and mail
  // leave, what is shared, AI, then the irreversible. Related sections sit together instead of in
  // the order they were built.
  const matching = sections
    .filter(section => `${section.label} ${section.hint}`.toLowerCase().includes(query.trim().toLowerCase()))
    .map((section, index) => ({ section, index, group: SETTINGS_GROUP_OF[section.id] ?? SETTINGS_GROUPS.length }))
    .sort((a, b) => a.group - b.group || a.index - b.index)
    .map(entry => entry.section);
  return (
    <aside className="settings-navigation">
      <Input type="search" aria-label="Find settings section" placeholder="Find a section…" value={query} onChange={event => setQuery(event.target.value)} />
      {matching.length === 0 && <p className="settings-search-empty">No matching sections.</p>}
    <div
      role="tablist"
      aria-orientation="vertical"
      aria-label="Settings sections"
      className="flex gap-1.5 overflow-x-auto pb-1 lg:sticky lg:top-6 lg:flex-col lg:overflow-visible lg:rounded-xl lg:border lg:border-white/[0.07] lg:bg-white/[0.018] lg:p-1.5"
    >
      {matching.map((s, position) => {
        const on = s.id === active;
        const group = SETTINGS_GROUPS[SETTINGS_GROUP_OF[s.id] ?? -1];
        const previous = position > 0 ? SETTINGS_GROUPS[SETTINGS_GROUP_OF[matching[position - 1]!.id] ?? -1] : undefined;
        return (
          <Fragment key={s.id}>
          {group && group !== previous && <span role="presentation" className="hidden px-3 pb-0.5 pt-3 text-[12px] font-semibold uppercase tracking-wider text-ink-tertiary first:pt-1 lg:block">{group}</span>}
          <button
            type="button"
            role="tab"
            id={`${s.id}-tab`}
            /* ⛔ THE HINT IS VISUAL ONLY. Without this the accessible name concatenated both, so the tab
               announced as "NetworkAddress space devices draw from." — a label a screen-reader user has to
               listen through, and one no test could address by the name a person would call it. */
            aria-label={s.label}
            aria-selected={on}
            aria-controls={s.id}
            onClick={() => { onSelect(s.id); setQuery(""); }}
            title={s.hint}
            className={`group flex min-h-10 shrink-0 items-center rounded-lg border px-3 py-2 text-left transition-colors duration-fast focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-white/30 ${
              on
                ? "border-white/[0.09] bg-white/[0.08] text-white"
                : "border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-200"
            }`}
          >
            <span
              className={`whitespace-nowrap text-xs font-medium transition-colors ${
                s.danger
                  ? on
                    ? "text-rose-200"
                    : "text-rose-400/80 group-hover:text-rose-300"
                  : on
                    ? "text-white"
                    : "text-slate-400 group-hover:text-slate-200"
              }`}
            >
              {s.label}
            </span>
          </button>
          </Fragment>
        );
      })}
    </div>
    </aside>
  );
}

function OrgSection({
  org,
  canEdit,
  onSaved,
}: {
  org: Org;
  canEdit: boolean;
  onSaved: (o: Org) => void | Promise<void>;
}) {
  const [name, setName] = useState(org.name);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // ⛔ THE DIALOG CLOSES ONLY ON SUCCESS. Closing on click would hide the error the operator needs to read,
  // and leave them believing a rename landed that did not. `onDone` is called after the save is confirmed.
  async function submit(e: FormEvent | undefined, onDone?: () => void) {
    e?.preventDefault();
    setBusy(true);
    setErr(null);
    const { data, error } = await api.PATCH("/api/v1/organizations/{orgId}", {
      params: { path: { orgId: org.id } },
      body: { name },
    });
    setBusy(false);
    if (error || !data)
      return setErr(apiErrorMessage(error, "Could not save."));
    onSaved(data);
    onDone?.();
  }

  return (
    <SettingDialogRow
      label="Organization name"
      description="Displayed in the app and in invitations."
      value={<SettingValue>{org.name}</SettingValue>}
      actionLabel="Edit"
      dialogTitle="Rename organization"
      disabled={!canEdit}
      error={err}
      actions={(close) => (
        <>
          <Button
            variant="ghost"
            onClick={() => {
              setName(org.name);
              setErr(null);
              close();
            }}
          >
            Cancel
          </Button>
          <Button
            disabled={busy || !canEdit || name === org.name}
            onClick={() => void submit(undefined, close)}
          >
            {busy ? "Saving…" : "Save"}
          </Button>
        </>
      )}
    >
      {() => (
        <div className="flex flex-col gap-3">
          <Field label="Name">
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              disabled={!canEdit}
            />
          </Field>
          {/* Slug is immutable (identity); shown read-only. */}
          <p className="font-sans text-xs text-slate-500">slug: {org.slug}</p>
        </div>
      )}
    </SettingDialogRow>
  );
}

function SsoSettings({ orgId, canEdit, publicBaseUrl }: { orgId: string; canEdit: boolean; publicBaseUrl?: string }) {
  // ⚠ THE "SINGLE SIGN-ON" SUB-LABEL IS GONE, AND ITS REASON WENT WITH IT. It existed because this block
  // rendered two CARDS floating on the page background with nothing naming the pair. They are rows inside a
  // named Authentication section now, so the label was a third heading level naming nothing — and each row
  // already says which provider it is.
  return (
    <>
      {PROVIDERS.map((p) => (
        <SsoProvider key={p} orgId={orgId} provider={p} canEdit={canEdit} publicBaseUrl={publicBaseUrl} />
      ))}
    </>
  );
}

/**
 * SSO-UX-1 D21: company sign-in on a deployment whose licence does not cover it (the licence's `features`
 * do not list "sso"). LIC-UX-1: every plan includes SSO today, so this is reached only if SSO moves back.
 *
 * A licence may stop granting; it must never stop an administrator from reducing who can sign in. So
 * what was configured is shown, with one notice, and can be turned off and removed. Nothing that adds
 * or changes is offered. Where nothing was ever configured this renders nothing, and the page is the
 * open edition's as before.
 */
export function UnlicensedSso({
  orgId,
  canEdit,
  publicBaseUrl,
  ssoAPI,
  transport,
}: {
  orgId: string;
  canEdit: boolean;
  publicBaseUrl?: string;
  ssoAPI?: typeof api;
  transport?: SsoConnectionTransport;
}) {
  const [stored, setStored] = useState<Record<string, boolean>>({});
  const [connections, setConnections] = useState(0);
  const anything = Object.values(stored).some(Boolean) || connections > 0;
  return (
    <>
      {anything && (
        <div
          role="note"
          data-testid="sso-licence-notice"
          className="py-3 text-cell text-ink-secondary"
        >
          {SSO_LICENCE_NOTICE}{" "}
          <a href="/settings?section=licence" className="feature-control-link">
            Install a licence key
          </a>
        </div>
      )}
      {PROVIDERS.map((p) => (
        <SsoProvider
          key={p}
          orgId={orgId}
          provider={p}
          canEdit={canEdit}
          licensed={false}
          onStored={(is) => setStored((s) => (s[p] === is ? s : { ...s, [p]: is }))}
          publicBaseUrl={publicBaseUrl}
          {...(ssoAPI ? { ssoAPI } : {})}
        />
      ))}
      <SsoConnections
        orgId={orgId}
        canEdit={canEdit}
        licensed={false}
        onCount={setConnections}
        publicBaseUrl={publicBaseUrl}
        {...(transport ? { transport } : {})}
      />
    </>
  );
}

export function SsoProvider({
  orgId,
  provider,
  canEdit,
  publicBaseUrl,
  ssoAPI = api,
  licensed = true,
  onStored,
}: {
  orgId: string;
  provider: Provider;
  canEdit: boolean;
  /**
   * False on a deployment whose licence does not cover company sign-in (SSO-UX-1 D21). What is stored
   * is then shown as facts, with Disable and Remove; nothing that adds or changes is offered, and a
   * provider with nothing stored is not shown at all.
   */
  licensed?: boolean;
  /** Told, after each read, whether a configuration is stored. */
  onStored?: (stored: boolean) => void;
  /** `public_base_url` of `GET /api/v1/meta`: the address the server builds its redirect URI from. */
  publicBaseUrl?: string;
  ssoAPI?: typeof api;
}) {
  const [view, setView] = useState<SsoView | null>(null);
  const [configured, setConfigured] = useState(false);
  // Third arm: the read failed, so neither "configured" nor "not configured" is known.
  const [loadFailed, setLoadFailed] = useState(false);
  // Fourth arm: the plan does not include SSO. Knowable, not unknown — and not retryable.
  const [gated, setGated] = useState(false);
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [tenantId, setTenantId] = useState("");
  // SSO-SEC-1 D7: the Google domain list, as typed.
  const [domains, setDomains] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [removing, setRemoving] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const testReasonId = useId();
  const removeReasonId = useId();
  // SSO-UX-1 D15: the result a test of THIS provider returned to Settings with. It is shown on this
  // row and nowhere else; it is read once, when the row is mounted, and its parameters are then taken
  // out of the address so a reload does not show it again. The server marks the return of a test
  // with `sso_flow=test`; a link of the same provider returns without it and is not this row's.
  const mine = (): string | null => {
    const returned = readSsoTestResult(window.location.search);
    return isProviderTestResult(returned) &&
      returned.provider === provider &&
      returned.orgId === orgId
      ? returned.result
      : null;
  };
  const [testResult, setTestResult] = useState<string | null>(mine);
  useEffect(() => {
    if (testResult === null || mine() === null) return;
    window.history.replaceState(
      window.history.state,
      "",
      withoutSsoTestParams(`${window.location.pathname}${window.location.search}${window.location.hash}`),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // load fetches the current (non-secret) config. sso_not_configured (404) is the
  // normal "no config yet" state, not an error. Guarded against setState after
  // unmount via the cancelled flag the caller passes.
  async function load(isCancelled: () => boolean) {
    const { data, error } = await ssoAPI.GET(
      "/api/v1/organizations/{orgId}/sso/{provider}",
      {
        params: { path: { orgId, provider } },
      },
    );
    if (isCancelled()) return;
    // ⛔ NOT CONFIGURED IS A STATE. A FAILED READ IS NOT.
    //
    // This branch was `if (error || !data) { setConfigured(false) }` — it collapsed BOTH into "no config
    // yet", so a transient failure rendered the CONFIGURE form on an org that HAS SSO, and an admin could
    // reconfigure from scratch against a live IdP. Ranked destructive in S14.11 and registered unfixed; this
    // screen is its home.
    //
    // The server already distinguishes them and the comment above already SAID SO twelve lines up:
    //   404 + code "sso_not_configured"  -> genuinely not set up
    //   anything else                    -> we could not read it, and we do not know
    //
    // The code was DOCUMENTED at line 541 and DISCARDED at line 553 — prose-versus-behaviour, twelve lines
    // apart, in the file that held the destructive finding.
    if (error) {
      if (apiErrorCode(error) === "sso_not_configured") {
        setConfigured(false); // a real, knowable state
        setView(null);
        setLoadFailed(false);
        setGated(false);
        onStored?.(false);
        return;
      }
      // ⛔ A REFUSAL THAT NAMES ITSELF IS NOT AN UNKNOWN, AND CALLING IT ONE MISINFORMS TWICE.
      //
      // `edition_required` means the plan does not include SSO — as knowable as `sso_not_configured`, and
      // the server said so in one word. Routed into the unknown arm it rendered "the settings could not be
      // read" beside a RETRY BUTTON THAT CAN NEVER SUCCEED: the operator is told we have a problem reading
      // their config, and invited to keep asking.
      //
      // ⚠ The unknown arm is still right for everything else, and still must not offer Configure. This
      // adds a fourth state rather than widening the third — "we could not read it" and "you are not
      // entitled to it" have different remedies, and only one of them is retryable.
      if (apiErrorCode(error) === "edition_required") {
        setGated(true);
        setLoadFailed(false);
        setConfigured(false);
        onStored?.(false);
        return;
      }
      // ⛔ WE DO NOT KNOW. Never offer Configure here — offering it invites the destructive path.
      setLoadFailed(true);
      setGated(false);
      return;
    }
    if (!data) {
      setLoadFailed(true);
      return;
    }
    setLoadFailed(false);
    setView(data);
    setConfigured(true);
    onStored?.(true);
    setClientId(data.client_id);
    setEnabled(data.enabled);
    setTenantId(data.tenant_id ?? "");
    setDomains((data.allowed_domains ?? []).join(", "));
  }
  useEffect(() => {
    let cancelled = false;
    void load(() => cancelled);
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [orgId, provider]);

  async function submit(e?: FormEvent, onDone?: () => void) {
    e?.preventDefault();
    setErr(null);
    // SSO-UX-1 D5: client ID and tenant are sent trimmed, and Microsoft needs its tenant when it is
    // saved. The server refuses the same with `sso_tenant_required`; this says it before the request.
    // The tenant rule belongs to a configuration saved as enabled: one stored before the rule, with no
    // tenant, can still be turned off.
    const tenant = tenantId.trim();
    if (!clientId.trim()) return setErr(SSO_CLIENT_ID_REQUIRED);
    if (provider === "microsoft" && microsoftTenantMissing(tenant, enabled))
      return setErr(SSO_TENANT_REQUIRED);
    // SSO-UX-1 D6: the secret is typed only to set or replace it. For a configured provider an empty
    // field leaves `client_secret` out of the request and the server keeps the stored one.
    if (!configured && !clientSecret) return setErr(SSO_SECRET_REQUIRED);
    setBusy(true);
    const { error } = await ssoAPI.PUT(
      "/api/v1/organizations/{orgId}/sso/{provider}",
      {
        params: { path: { orgId, provider } },
        body: {
          client_id: clientId.trim(),
          ...(clientSecret ? { client_secret: clientSecret } : {}),
          tenant_id: tenant || undefined,
          enabled,
          // Google only; the server refuses a list for Microsoft, whose boundary is the tenant.
          ...(provider === "google"
            ? { allowed_domains: parseAllowedDomains(domains) }
            : {}),
        },
      },
    );
    setBusy(false);
    // SSO-UX-1 D7: a sentence by code. The server's own message is kept for a refused domain list only.
    if (error)
      return setErr(
        ssoSaveErrorCopy(apiErrorCode(error), apiErrorMessage(error, "")),
      );
    setClientSecret(""); // never keep the secret in page state after save
    setTestResult(null); // the result was of the configuration as it was before this save
    await load(() => false); // refresh to pick up the new fingerprint
    onDone?.();
  }

  /** SSO-UX-1 D15: a test of what is SAVED. It signs nobody in; the result returns to this page. */
  async function startTest() {
    setErr(null);
    setTestResult(null);
    setBusy(true);
    const { data, error } = await ssoAPI.POST(
      "/api/v1/organizations/{orgId}/sso/{provider}/test",
      { params: { path: { orgId, provider } } },
    );
    if (error || !data) {
      setBusy(false);
      return setErr(ssoTestStartErrorCopy(apiErrorCode(error)));
    }
    window.location.assign(data.redirect_url);
  }

  /**
   * SSO-UX-1 D21: turning sign-in off without a licence. The request carries exactly what is STORED
   * (never anything typed) with the switch off and no secret; the server accepts nothing else
   * without a licence, and writes only the switch.
   */
  async function disableStored() {
    if (!view) return;
    setErr(null);
    setBusy(true);
    const { error } = await ssoAPI.PUT(
      "/api/v1/organizations/{orgId}/sso/{provider}",
      {
        params: { path: { orgId, provider } },
        body: {
          client_id: view.client_id,
          ...(view.tenant_id ? { tenant_id: view.tenant_id } : {}),
          ...(provider === "google" ? { allowed_domains: view.allowed_domains ?? [] } : {}),
          enabled: false,
        },
      },
    );
    setBusy(false);
    if (error) {
      const code = apiErrorCode(error);
      return setErr(
        code === "edition_required"
          ? SSO_LICENCE_NEEDED
          : ssoSaveErrorCopy(code, apiErrorMessage(error, "")),
      );
    }
    setDisabling(false);
    await load(() => false);
  }

  /** SSO-UX-1 D16: the configuration and its stored secret are deleted. An enabled one refuses it. */
  async function remove(onDone: () => void) {
    setErr(null);
    setBusy(true);
    const { error } = await ssoAPI.DELETE(
      "/api/v1/organizations/{orgId}/sso/{provider}",
      { params: { path: { orgId, provider } } },
    );
    setBusy(false);
    if (error)
      return setErr(
        apiErrorCode(error) === "edition_required"
          ? SSO_LICENCE_NEEDED
          : ssoRemoveErrorCopy(apiErrorCode(error)),
      );
    // Nothing of the removed configuration stays in the form a new one would be typed into.
    setRemoving(false);
    setTestResult(null);
    setConfigured(false);
    setView(null);
    setClientId("");
    setClientSecret("");
    setTenantId("");
    setDomains("");
    setEnabled(true);
    onDone();
    await load(() => false);
  }

  // Display name for the provider — also the label prefix that keeps each provider's fields uniquely named.
  const providerName = provider === "microsoft" ? "Microsoft" : "Google";
  const dirty =
    configured && view
      ? ssoConfigDirty(view, { clientId, clientSecret, tenantId, enabled, domains })
      : false;
  const testText = testResult === null ? null : ssoProviderTestText(testResult);
  // On the row, and again at the top of the dialog when it is open.
  const testNote = testText && (
    <span
      role="status"
      className={`block ${testResult === "verified" ? "text-ink-body" : "text-danger"}`}
    >
      {testText}
    </span>
  );

  // SSO-UX-1 D21: without a licence. Nothing stored, or no capability at all: nothing is offered.
  if (!licensed && (gated || (!loadFailed && !(configured && view)))) return null;
  if (!licensed && configured && view && !loadFailed)
    return (
      <SettingDialogRow
        label={providerName}
        description={
          provider === "microsoft"
            ? "Microsoft sign-in for this organization."
            : "Google Workspace sign-in for this organization."
        }
        detail={
          <>
            <span className="block">Client ID: {view.client_id}</span>
            {provider === "microsoft" && view.tenant_id && (
              <span className="block">Tenant ID: {view.tenant_id}</span>
            )}
          </>
        }
        value={
          <SettingValue tone={view.enabled ? "live" : "muted"}>
            {view.enabled ? "Enabled" : "Disabled"}
          </SettingValue>
        }
        actionLabel="Manage"
        dialogTitle={`${providerName} single sign-on`}
        data-testid={`sso-row-${provider}`}
        disabled={!canEdit}
        error={err}
        footerNote={
          !removing && !disabling && view.enabled ? (
            <span id={removeReasonId}>{SSO_DISABLE_BEFORE_REMOVING}</span>
          ) : undefined
        }
        // Disable and Remove are what a lapsed licence leaves; each is confirmed as its own step.
        actions={(close) => removing || disabling ? null : (
          <>
            <button
              type="button"
              className={`${REMOVE_LINK_CLASS} mr-auto`}
              disabled={!canEdit || busy || view.enabled}
              aria-describedby={view.enabled ? removeReasonId : undefined}
              onClick={() => {
                setErr(null);
                setRemoving(true);
              }}
            >
              Remove
            </button>
            <Button variant="ghost" onClick={close}>
              Close
            </Button>
            {view.enabled && (
              <Button
                disabled={!canEdit || busy}
                onClick={() => {
                  setErr(null);
                  setDisabling(true);
                }}
              >
                Disable sign-in
              </Button>
            )}
          </>
        )}
      >
        {(close) => disabling ? (
          <ConfirmRemoval
            data-testid={`sso-disable-${provider}`}
            question={`Disable ${providerName} sign-in?`}
            consequences={ssoDisableConsequences(providerName)}
            actionLabel="Disable sign-in"
            busyLabel="Disabling…"
            busy={busy}
            onConfirm={() => void disableStored()}
            onCancel={() => setDisabling(false)}
          />
        ) : removing ? (
          <ConfirmRemoval
            data-testid={`sso-remove-${provider}`}
            question={`Remove ${providerName} sign-in?`}
            consequences={ssoRemoveConsequences(providerName)}
            confirmName={providerName}
            actionLabel="Remove sign-in"
            busyLabel="Removing…"
            busy={busy}
            onConfirm={() => void remove(close)}
            onCancel={() => setRemoving(false)}
          />
        ) : (
          // What is stored, as facts: without a licence none of it can be changed.
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-slate-400">Client ID</dt>
            <dd className="break-all">{view.client_id}</dd>
            {provider === "microsoft" && (
              <>
                <dt className="text-slate-400">Tenant ID</dt>
                <dd className="break-all">{view.tenant_id || "Not set"}</dd>
              </>
            )}
            {provider === "google" && (
              <>
                <dt className="text-slate-400">Allowed domains</dt>
                <dd className="break-all">
                  {(view.allowed_domains ?? []).join(", ") || "None: members only"}
                </dd>
              </>
            )}
            <dt className="text-slate-400">Sign-in</dt>
            <dd>{view.enabled ? "Enabled" : "Disabled"}</dd>
            <dt className="text-slate-400">Last changed</dt>
            <dd>{relativeAge(view.updated_at)}</dd>
          </dl>
        )}
      </SettingDialogRow>
    );

  // ⛔ THE PLAN ANSWER COMES FIRST, because it is the only one of the four that is certain and static.
  // ⚠ NO RETRY BUTTON: nothing about this changes by asking again, and a retry offered here trains an
  // operator to treat a definite answer as a flaky one.
  if (gated)
    return (
      <Card>
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium text-white capitalize">
            {provider}
          </h3>
          <span className="text-xs text-slate-500">not in your plan</span>
        </div>
        <p className="mt-2 text-xs text-slate-400">
          {providerName} SSO is not in this deployment's plan. Existing
          sign-ins are unaffected.
        </p>
        {/* SSO-UX-1 D14: the page selects a section by `?section=`, as the rail does; `#licence` did nothing. */}
        <a
          href="/settings?section=licence"
          className="mt-3 inline-block text-xs font-medium text-accent hover:underline"
        >
          Install a licence key
        </a>
      </Card>
    );

  // ⛔ THE THIRD ARM RENDERS INSTEAD OF THE FORM. Offering "Configure" over an unknown state is the
  // destructive path itself: an admin fills it in and overwrites a live IdP config that was there all along.
  // A retry is the only honest control here.
  if (loadFailed)
    return (
      <Card>
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium text-white capitalize">
            {provider}
          </h3>
          <span className="text-xs text-warn">status unknown</span>
        </div>
        <p className="mt-2 text-xs text-slate-400">
          The current {providerName} SSO settings could not be read, so this
          shows neither “configured” nor “not configured”. Try again.
          Reconfiguring from here could overwrite a live setup.
        </p>
        <div className="mt-3">
          <Button variant="ghost" onClick={() => void load(() => false)}>
            Retry
          </Button>
        </div>
      </Card>
    );

  return (
    <SettingDialogRow
      label={providerName}
      description={
        provider === "microsoft"
          ? "Client ID, secret and Entra tenant for Microsoft sign-in."
          : "Google Workspace sign-in for this organization."
      }
      detail={
        // SSO-UX-1 D8: which application, and for Microsoft which tenant, is configured.
        configured && view ? (
          <>
            <span className="block">Client ID: {view.client_id}</span>
            {provider === "microsoft" && view.tenant_id && (
              <span className="block">Tenant ID: {view.tenant_id}</span>
            )}
            {testNote}
          </>
        ) : (
          testNote ?? undefined
        )
      }
      value={
        configured && view ? (
          <SettingValue tone={view.enabled ? "live" : "muted"}>
            {view.enabled ? "Enabled" : "Disabled"}
            {/* SSO-SEC-1 D7: an empty Google list admits nobody new, and the row says so. */}
            {provider === "google" &&
            view.enabled &&
            (view.allowed_domains ?? []).length === 0
              ? " · members only"
              : ""}
          </SettingValue>
        ) : (
          <SettingValue>Not configured</SettingValue>
        )
      }
      actionLabel={configured ? "Manage" : "Configure"}
      dialogTitle={`${providerName} single sign-on`}
      /* ⚠ A STABLE SEAM, BECAUSE THIS ROW EXISTS TWICE BY CONSTRUCTION. The e2e spec used to reach Google's
         config by "the first Client ID field", relying on PROVIDERS order — which silently becomes the wrong
         row the moment both providers are configured and both offer the same action label. */
      data-testid={`sso-row-${provider}`}
      disabled={!canEdit}
      error={err}
      // What is said about the buttons is said above them, outside the scrolling body.
      footerNote={
        removing || !(configured && view) ? undefined : (
          <>
            {!view.enabled && <span className="block">{TEST_BEFORE_ENABLING}</span>}
            {dirty && (
              <span id={testReasonId} className="block">
                {SAVE_BEFORE_TESTING}
              </span>
            )}
            {view.enabled && (
              <span id={removeReasonId} className="block">
                {SSO_DISABLE_BEFORE_REMOVING}
              </span>
            )}
          </>
        )
      }
      // A removal being confirmed is the dialog's only step: its own buttons are in the body.
      actions={(close) => removing ? null : (
        <>
          {/* SSO-UX-1 D15, D16: the actions an administrator opens a saved configuration for are in
              the button row, on the left, and not at the bottom of a body that scrolls. */}
          {configured && view && (
            <span className="mr-auto flex items-center gap-2">
              <button
                type="button"
                className={REMOVE_LINK_CLASS}
                disabled={!canEdit || busy || view.enabled}
                aria-describedby={view.enabled ? removeReasonId : undefined}
                onClick={() => {
                  setErr(null);
                  setRemoving(true);
                }}
              >
                Remove
              </button>
              <Button
                type="button"
                variant="ghost"
                disabled={!canEdit || busy || dirty}
                aria-describedby={dirty ? testReasonId : undefined}
                onClick={() => void startTest()}
              >
                Test sign-in
              </Button>
            </span>
          )}
          <Button variant="ghost" onClick={close}>
            Cancel
          </Button>
          {/* ⛔ CLOSES ONLY AFTER THE SAVE IS CONFIRMED. The secret is write-only — it is cleared from page
              state on success and can never be re-read — so a dialog that closed optimistically and then
              failed would leave the operator with nothing to retype and no error to explain why. */}
          <Button
            disabled={busy || !canEdit}
            onClick={() => void submit(undefined, close)}
          >
            {busy ? "Saving…" : "Save"}
          </Button>
        </>
      )}
    >
      {(close) => removing && configured && view ? (
        <ConfirmRemoval
          data-testid={`sso-remove-${provider}`}
          question={`Remove ${providerName} sign-in?`}
          consequences={ssoRemoveConsequences(providerName)}
          confirmName={providerName}
          actionLabel="Remove sign-in"
          busyLabel="Removing…"
          busy={busy}
          onConfirm={() => void remove(close)}
          onCancel={() => setRemoving(false)}
        />
      ) : (
        <div className="space-y-3">
          {testText && (
            <p
              className={`text-sm ${testResult === "verified" ? "text-ink-body" : "text-danger"}`}
              data-testid={`sso-test-result-${provider}`}
            >
              {testText}
            </p>
          )}
          {/* SSO-UX-1 D4: the address to register at the provider, built from the server's public
              address and not from the browser's. */}
          <div>
            <p className="mb-1 text-sm text-slate-300">Redirect URI</p>
            <CopyableValue
              value={ssoRedirectUri(provider, publicBaseUrl, window.location.origin)}
              data-testid={`sso-redirect-uri-${provider}`}
            />
          </div>
          <ProviderNeeds
            kind={provider === "microsoft" ? "microsoft-sso" : "google-sso"}
            collapsed={configured}
          />
          {/* Labels are PROVIDER-SCOPED (S11-1 class): SsoProvider renders once per provider, so a bare
              "Client ID" would put two controls with the SAME accessible name on the Settings page — a
              screen reader announces them identically and a label-navigating user cannot tell them apart. */}
          {/* ⛔ AN OAuth CLIENT ID IS NOT A USERNAME, AND A CLIENT SECRET IS NOT A PASSWORD.
              Chrome fills the FIRST text+password pair on a page as a login form. This component
              renders once per provider and `google` comes first (PROVIDERS), so Google's pair was
              being filled with the signed-in admin's EMAIL and a SAVED PASSWORD — in
              autofill-blue, on a credential surface, one un-noticed Save away from writing them
              into a live IdP config. The Microsoft pair looked immune only because Chrome fills
              one pair per page; the markup was byte-identical, so this is ORDER, not markup, and
              fixing only the visibly-affected provider would have moved the bug rather than
              removed it. Both are annotated for that reason.
              SSO-UX-1 D3: `new-password` stopped the saved-password fill but Chrome still offered and
              filled a generated one. The secret is a SecretInput: still a password field, which
              refuses any value the person did not type, paste or drop. */}
          <Field label={`${providerName} client ID`}>
            <Input
              name={`${provider}-oauth-client-id`}
              autoComplete="off"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              required
              disabled={!canEdit}
            />
          </Field>
          {/* WRITE-ONLY secret: the current secret is NEVER fetched or shown; only its keyed fingerprint
              is, as proof of storage. SSO-UX-1 D6: the field is typed only to set or replace the secret.
              It has no placeholder, so it never looks filled in; the note under it says a stored secret
              is kept when it is left empty. */}
          <Field
            label={
              configured
                ? `${providerName} client secret (enter to replace)`
                : `${providerName} client secret`
            }
          >
            <SecretInput
              name={`${provider}-oauth-client-secret`}
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
              required={!configured}
              disabled={!canEdit}
            />
          </Field>
          {configured && (
            <p className="text-xs text-slate-500">
              <span data-testid={`sso-secret-note-${provider}`}>
                {secretNote(configured)} {SECRET_NOTE}
              </span>
              {view?.secret_fingerprint && (
                <span> Stored secret fingerprint: {view.secret_fingerprint}</span>
              )}
            </p>
          )}
          {provider === "google" && (
            <SsoAllowedDomains
              value={domains}
              onChange={setDomains}
              disabled={!canEdit}
            />
          )}
          {/* SSO-UX-1 D5: required while the configuration is enabled. Without its tenant every Microsoft
              sign-in fails; a configuration that is being turned off may have none. */}
          {provider === "microsoft" && (
            <Field label="Tenant ID (Entra)">
              <Input
                name="microsoft-oauth-tenant-id"
                autoComplete="off"
                value={tenantId}
                onChange={(e) => setTenantId(e.target.value)}
                required={enabled}
                disabled={!canEdit}
              />
            </Field>
          )}
          {/* ⛔ THE LABEL CHANGES WITH THE ARM, because the control MEANS something different in each.
              Configured: it reflects STORED STATE. Unconfigured: nothing is stored, so it can only be
              an INTENT about the config being created — and calling that "Enabled" asserted a fact
              that did not exist. Google rendered CHECKED + "Enabled" on a provider the server answers
              404 for. */}
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                data-testid={`sso-enabled-${provider}`}
                data-reflects-server={toggleReflectsServer(configured)}
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                disabled={!canEdit}
              />
              {enabledLabel(configured)}
            </label>
            {/* SSO-UX-1 D8: when the configuration was last changed; the row says what is configured. */}
            {configured && view && (
              <span className="text-xs text-slate-500">
                Last changed {relativeAge(view.updated_at)}
              </span>
            )}
          </div>
        </div>
      )}
    </SettingDialogRow>
  );
}
