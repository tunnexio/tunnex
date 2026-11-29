import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { Button } from "./ui";

type Assignment = { device_id: string; team_id: string; enabled: boolean };
type Member = { device_id: string; status: string };

/**
 * AI-UX-2 D5. A saved group model policy gives no agent a model by itself: each
 * agent also needs an assignment. This panel says how many active members of
 * the group have one and offers to give the rest the group's models. It never
 * changes an agent that already has an assignment, enabled or not.
 */
export function TeamMembersAccess({ orgId, teamID, assignments, agentName, disabled, onChanged }: {
  orgId: string;
  teamID: string;
  assignments: readonly Assignment[];
  agentName: (deviceID: string) => string;
  disabled?: boolean;
  onChanged: () => void | Promise<void>;
}) {
  const [members, setMembers] = useState<Member[] | null | "error">(null);
  const [attempt, setAttempt] = useState(0);
  const [working, setWorking] = useState(false);
  const [failed, setFailed] = useState<string[]>([]);
  useEffect(() => {
    let live = true;
    setMembers(null);
    void api.GET("/api/v1/organizations/{orgId}/agent-groups/{groupId}/members", { params: { path: { orgId, groupId: teamID } } })
      .then(({ data, error }) => { if (live) setMembers(error || !data ? "error" : (data as Member[])); })
      .catch(() => { if (live) setMembers("error"); });
    return () => { live = false; };
  }, [orgId, teamID, attempt]);
  if (members === null) return <p role="status">Checking which members have model access…</p>;
  if (members === "error") return <p>Could not check which members have model access. <Button size="sm" variant="ghost" onClick={() => setAttempt((value) => value + 1)}>Retry</Button></p>;
  const active = members.filter((member) => member.status === "active");
  const assigned = new Map(assignments.map((assignment) => [assignment.device_id, assignment]));
  const withAccess = active.filter((member) => { const a = assigned.get(member.device_id); return a?.team_id === teamID && a.enabled; });
  const missing = active.filter((member) => !assigned.has(member.device_id));
  const give = async () => {
    if (working || disabled) return;
    setWorking(true); setFailed([]);
    const refused: string[] = [];
    for (const member of missing) {
      try {
        const result = await api.PUT("/api/v1/organizations/{orgId}/ai-gateway/agents/{deviceId}", { params: { path: { orgId, deviceId: member.device_id } }, body: { team_id: teamID, enabled: true, models_override: [], expected_revision: 0 } });
        if (result.error || !result.data) refused.push(agentName(member.device_id));
      } catch { refused.push(agentName(member.device_id)); }
    }
    setFailed(refused); setWorking(false);
    await onChanged();
  };
  return <section className="ai-team-members-access" aria-label="Members with model access">
    <h3>Members with model access</h3>
    {active.length === 0
      ? <p>This group has no active agents yet. Add agents under Agent groups; each one then needs model access here.</p>
      : <p>{withAccess.length} of {active.length} active {active.length === 1 ? "member" : "members"} of this group can use these models.</p>}
    {missing.length > 0 && <>
      <p>A policy alone gives no agent a model. {missing.length === 1 ? "This agent is" : "These agents are"} in the group but {missing.length === 1 ? "has" : "have"} no model access yet: {missing.map((member) => agentName(member.device_id)).join(", ")}.</p>
      <Button disabled={working || disabled} onClick={() => void give()}>{working ? "Giving access…" : `Give ${missing.length} ${missing.length === 1 ? "agent" : "agents"} access`}</Button>
    </>}
    {failed.length > 0 && <p role="alert">Access could not be given to {failed.join(", ")}. Open Agent assignments to retry for {failed.length === 1 ? "that agent" : "those agents"}.</p>}
  </section>;
}
