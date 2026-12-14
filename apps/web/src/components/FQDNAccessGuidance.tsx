import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, loadOne, type LicenseStatus, type Member, type PolicyRule, type Role, type Site, type UserGroup } from "../lib/api";
import { fqdnEntitled, asFQDNResources, nextStep, stateLabel, ZERO_TRUST_OWNER_SENTENCE, type FQDNResourceView } from "../lib/fqdnResourceView";
import { useLicenceResource } from "../lib/licenceResource";
import { ruleRow } from "../lib/policyview";
import { can } from "../lib/rbac";

/** Whether the licence carries FQDN access: true / false, or null while unknown (the server still decides). */
export function useFQDNEntitlement(active = true): boolean | null {
  const shared = useLicenceResource();
  const [entitled, setEntitled] = useState<boolean | null>(null);
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const read = shared ? shared.read() : loadOne<LicenseStatus>(() => api.GET("/api/v1/license"));
    void Promise.resolve(read).then(result => { if (!cancelled) setEntitled(result?.ok ? fqdnEntitled(result.data) : null); }).catch(() => { if (!cancelled) setEntitled(null); });
    return () => { cancelled = true; };
  }, [active, shared]);
  return entitled;
}

/** Zero Trust state for hostname setup surfaces; null while loading or unreadable. */
export function useZeroTrustMode(orgId: string, active = true, refresh = 0): "off" | "enforcing" | null {
  const [mode, setMode] = useState<"off" | "enforcing" | null>(null);
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/zero-trust-mode", { params: { path: { orgId } } })).then(result => {
      if (cancelled) return;
      const next = result.ok ? (result.data as { mode?: unknown }).mode : null;
      setMode(next === "off" || next === "enforcing" ? next : null);
    });
    return () => { cancelled = true; };
  }, [active, orgId, refresh]);
  return mode;
}

/** Hostname access always needs Zero Trust enforcement; say so with its state and who can change it. */
export function ZeroTrustRequirement({ orgId, role, mode: given, showLink = true }: { orgId: string; role: Role | readonly Role[] | undefined; mode?: "off" | "enforcing" | null; showLink?: boolean }) {
  const loaded = useZeroTrustMode(orgId, given === undefined);
  const mode = given === undefined ? loaded : given;
  const canTurnOn = can(role, "policy:manage");
  return <p role="note" className="rounded-inset border border-line px-3 py-2 text-xs text-ink-tertiary">
    <strong className="text-ink-heading">Zero Trust enforcement is required for hostname access.</strong>{" "}
    {mode === "enforcing" ? "It is on." : mode === "off" ? "It is off, so hostname rules allow no traffic." : "Its state could not be read."}
    {mode !== "enforcing" && showLink && (canTurnOn ? <> <Link className="text-accent-400 hover:underline" to="/settings?section=features&feature=zero-trust">Turn it on in Features</Link></> : <> {ZERO_TRUST_OWNER_SENTENCE}</>)}
  </p>;
}

type Names = { state: "loading" } | { state: "failed" } | { state: "ready"; names: Map<string, string> };

/** Rules as people know them ("Engineering → Orders"), never as ids. */
export function FQDNRuleNames({ orgId, ids, truncated = false }: { orgId: string; ids: readonly string[]; truncated?: boolean }) {
  const [names, setNames] = useState<Names>({ state: "loading" });
  const key = ids.join(",");
  useEffect(() => {
    if (!ids.length) return;
    let cancelled = false;
    setNames({ state: "loading" });
    const path = { params: { path: { orgId } } };
    void Promise.all([
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/policies", path)),
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/members", path)),
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/groups", path)),
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/sites", path)),
      loadOne(() => api.GET("/api/v1/organizations/{orgId}/fqdn-resources", path)),
    ]).then(([rules, members, groups, sites, fqdn]) => {
      if (cancelled) return;
      if (!rules.ok || !Array.isArray(rules.data)) { setNames({ state: "failed" }); return; }
      const loaded = { groupsLoaded: groups.ok, resourcesLoaded: true, membersLoaded: members.ok, sitesLoaded: sites.ok, fqdnResourcesLoaded: fqdn.ok };
      const map = new Map<string, string>();
      for (const rule of rules.data as PolicyRule[]) {
        if (!ids.includes(rule.id)) continue;
        const row = ruleRow(rule, groups.ok && Array.isArray(groups.data) ? groups.data as UserGroup[] : [], [], members.ok && Array.isArray(members.data) ? members.data as Member[] : [], sites.ok && Array.isArray(sites.data) ? sites.data as Site[] : [], loaded, [], fqdn.ok ? asFQDNResources(fqdn.data) : []);
        map.set(rule.id, `${row.src.label} → ${row.dst.label}`);
      }
      setNames({ state: "ready", names: map });
    });
    return () => { cancelled = true; };
  }, [orgId, key]);
  if (!ids.length) return null;
  if (names.state === "loading") return <p role="status" className="text-xs text-ink-tertiary">Loading rule names…</p>;
  if (names.state === "failed") return <p className="text-xs text-ink-tertiary">{ids.length} {ids.length === 1 ? "rule" : "rules"}; their names could not be loaded. <Link className="text-accent-400 hover:underline" to="/access">Open Access rules</Link></p>;
  return <div className="space-y-1 text-xs"><ul className="space-y-1">{ids.map(id => <li key={id} className="text-ink-heading">{names.names.get(id) ?? "A rule you cannot see"}</li>)}</ul>{truncated && <p className="text-ink-tertiary">More rules are affected than are listed here.</p>}<Link className="text-accent-400 hover:underline" to="/access">Open Access rules</Link></div>;
}

/** Rule builder: a hostname rule allows traffic only while FQDN access and Zero Trust enforcement are on. */
export function FQDNRuleWarning({ orgId, resource }: { orgId: string; resource?: FQDNResourceView }) {
  const [fqdnOn, setFqdnOn] = useState<boolean | null>(null);
  const zeroTrust = useZeroTrustMode(orgId);
  useEffect(() => {
    let cancelled = false;
    void loadOne(() => api.GET("/api/v1/organizations/{orgId}/fqdn-resources/setting", { params: { path: { orgId } } })).then(result => {
      if (!cancelled) setFqdnOn(result.ok && typeof (result.data as { enabled?: unknown })?.enabled === "boolean" ? (result.data as { enabled: boolean }).enabled : null);
    });
    return () => { cancelled = true; };
  }, [orgId]);
  const problems = [
    fqdnOn === false && <>FQDN access is off, so this rule allows no traffic until it is turned on. <Link className="underline" to="/settings?section=features&feature=fqdn">Open Features</Link></>,
    zeroTrust === "off" && <>Zero Trust enforcement is off. It is required for hostname access, so this rule allows no traffic until it is on. <Link className="underline" to="/settings?section=features&feature=zero-trust">Open Features</Link></>,
    resource && resource.state !== "healthy" && <>{resource.name}: {stateLabel(resource.state)}. {nextStep(resource)}</>,
  ].filter(Boolean);
  return <div role="status" data-testid="fqdn-rule-warning" className={`space-y-1 rounded-md border px-3 py-2 text-xs ${problems.length ? "border-warn/30 bg-warn/5 text-warn" : "border-line text-ink-tertiary"}`}>
    {problems.length ? problems.map((problem, index) => <p key={index}>{problem}</p>) : <p>Traffic is allowed only to the addresses this hostname resolves to, inside the site's approved ranges.</p>}
  </div>;
}
