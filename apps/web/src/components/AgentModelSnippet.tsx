import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";

/** The model address the managed runtime serves on the agent host (AI-UX-2 D6). */
export const AGENT_MODEL_BASE_URL = "http://127.0.0.1:17100/ai/v1";

type Assignment = { device_id: string; team_id: string; enabled: boolean; status: string; models_override: string[] };
type Team = { team_id: string; models: string[] };
type State = { kind: "loading" } | { kind: "hidden" } | { kind: "none" } | { kind: "pending" } | { kind: "ready"; models: string[] };

export function agentModelExample(model: string) {
  return `from openai import OpenAI

client = OpenAI(
    base_url="${AGENT_MODEL_BASE_URL}",
    api_key="unused",  # Required by the SDK; access uses this agent's Tunnex identity
)

response = client.chat.completions.create(
    model="${model}",
    messages=[{"role": "user", "content": "Hello"}],
)
print(response.choices[0].message.content)`;
}

/**
 * How code on the agent host calls the agent's models. The runtime obtains the
 * agent's short-lived credential itself, so the snippet carries no secret.
 */
export function AgentModelSnippet({ orgId, deviceId }: { orgId: string; deviceId: string }) {
  const [state, setState] = useState<State>({ kind: "loading" });
  useEffect(() => {
    let live = true;
    setState({ kind: "loading" });
    const params = { params: { path: { orgId } } };
    void Promise.all([api.GET("/api/v1/organizations/{orgId}/ai-gateway/agents", params), api.GET("/api/v1/organizations/{orgId}/ai-gateway/teams", params)]).then(([a, t]) => {
      if (!live) return;
      // No permission to read model policy, or AI Gateway is not set up: say nothing here.
      if (a.error || t.error || !Array.isArray(a.data) || !Array.isArray(t.data)) { setState({ kind: "hidden" }); return; }
      const assignment = (a.data as Assignment[]).find((item) => item.device_id === deviceId);
      if (!assignment || !assignment.enabled) { setState({ kind: "none" }); return; }
      if (assignment.status !== "applied") { setState({ kind: "pending" }); return; }
      const team = (t.data as Team[]).find((item) => item.team_id === assignment.team_id);
      const models = assignment.models_override.length ? assignment.models_override : team?.models ?? [];
      setState(models.length ? { kind: "ready", models } : { kind: "none" });
    }).catch(() => { if (live) setState({ kind: "hidden" }); });
    return () => { live = false; };
  }, [orgId, deviceId]);
  if (state.kind === "loading" || state.kind === "hidden") return null;
  return <section className="agent-model-snippet" aria-label="Use a model">
    <h3>Use a model</h3>
    {state.kind === "none" && <p>This agent has no model access. <Link to="/agents/model-access">Give it access under Model access</Link>.</p>}
    {state.kind === "pending" && <p>Model access for this agent is not applied yet. Check its synchronization under <Link to="/agents/model-access">Model access</Link>.</p>}
    {state.kind === "ready" && <>
      <p>Code on the agent host calls models through the Tunnex runtime on a local address. The runtime uses this agent's identity, so there is no API key to store.</p>
      <dl className="agent-detail-facts tnx-resource-facts">
        <div><dt>Base URL</dt><dd><code>{AGENT_MODEL_BASE_URL}</code></dd></div>
        <div><dt>{state.models.length === 1 ? "Model ID" : "Model IDs"}</dt><dd>{state.models.map((model) => <code key={model} className="block">{model}</code>)}</dd></div>
      </dl>
      <pre className="agent-model-snippet-code"><code>{agentModelExample(state.models[0])}</code></pre>
      <p>The address answers on hosts running the current Tunnex runtime. If it does not, use Update runtime on the Runtime tab.</p>
    </>}
  </section>;
}
