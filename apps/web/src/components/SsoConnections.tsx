import { RefreshButton, SecretInput } from "./ui";
import { CopyableValue } from "./CopyableValue";
import {
  CONNECTION_DISABLE_BEFORE_REMOVING,
  CONNECTION_DISABLE_CONSEQUENCES,
  CONNECTION_REMOVE_CONSEQUENCE,
  CONNECTION_USAGE_UNKNOWN,
  CONNECTION_USED_BY_DIRECTORY,
  SSO_SECRET_REQUIRED,
  connectionCallbackUrl,
  connectionUsageSentence,
} from "../lib/ssoview";
import {
  readSsoTestResult,
  ssoResultMessages,
  ssoResultOwner,
  withoutSsoTestParams,
} from "../lib/ssoerrors";
import { ConfirmRemoval } from "./ConfirmRemoval";
import { SiOkta, SiOpenid } from "react-icons/si";
import { useEffect, useId, useRef, useState } from "react";
import { api, apiErrorMessage } from "../lib/api";
import type { components } from "@tunnex/shared";
import "./sso-connections.css";

type Connection = components["schemas"]["SsoConnection"];
type Draft = components["schemas"]["SsoConnectionRequest"];
type Usage = components["schemas"]["SsoConnectionUsage"];
export interface SsoConnectionTransport {
  list(org: string): Promise<Connection[]>;
  save(org: string, id: string, draft: Draft): Promise<Connection>;
  test(org: string, id: string, link: boolean): Promise<string>;
  activate(org: string, c: Connection, enabled: boolean): Promise<Connection>;
  /** How many people sign in through the connection, and how many of them have no password. */
  usage(org: string, id: string): Promise<Usage>;
  /** Removes a disabled connection that directory sync does not use, with its links. */
  remove(org: string, id: string): Promise<void>;
  /**
   * The connection Okta directory sync is bound to, or null. Such a connection cannot be removed, and
   * the panel says so before the confirmation and not after it.
   */
  directoryConnection?(org: string): Promise<string | null>;
}
function failure(error: unknown): never {
  throw new Error(
    apiErrorMessage(error, "Could not complete the SSO request. Please retry."),
  );
}
const liveTransport: SsoConnectionTransport = {
  async list(orgId) {
    const { data, error } = await api.GET(
      "/api/v1/organizations/{orgId}/sso-connections",
      { params: { path: { orgId } } },
    );
    if (error || !data) return failure(error);
    return data.items;
  },
  async save(orgId, connectionId, body) {
    const { data, error } = await api.PUT(
      "/api/v1/organizations/{orgId}/sso-connections/{connectionId}",
      { params: { path: { orgId, connectionId } }, body },
    );
    if (error || !data) return failure(error);
    return data;
  },
  async test(orgId, connectionId, link_account) {
    const { data, error } = await api.POST(
      "/api/v1/organizations/{orgId}/sso-connections/{connectionId}/test",
      { params: { path: { orgId, connectionId } }, body: { link_account } },
    );
    if (error || !data) return failure(error);
    return data.redirect_url;
  },
  async activate(orgId, c, enabled) {
    const { data, error } = await api.POST(
      "/api/v1/organizations/{orgId}/sso-connections/{connectionId}/activation",
      {
        params: { path: { orgId, connectionId: c.id } },
        body: { enabled, revision: c.revision },
      },
    );
    if (error || !data) return failure(error);
    return data;
  },
  async usage(orgId, connectionId) {
    const { data, error } = await api.GET(
      "/api/v1/organizations/{orgId}/sso-connections/{connectionId}/usage",
      { params: { path: { orgId, connectionId } } },
    );
    if (error || !data) return failure(error);
    return data;
  },
  async remove(orgId, connectionId) {
    // The refusals carry the sentence to show: "Disable the connection before removing it.",
    // "Directory sync uses this connection. Remove directory sync for Okta first."
    const { error } = await api.DELETE(
      "/api/v1/organizations/{orgId}/sso-connections/{connectionId}",
      { params: { path: { orgId, connectionId } } },
    );
    if (error) return failure(error);
  },
  async directoryConnection(orgId) {
    // Not configured, not permitted or not readable all mean "nothing known to be bound"; the server
    // still refuses the removal of a bound connection.
    try {
      const { data } = await api.GET(
        "/api/v1/organizations/{orgId}/idp-sync/{provider}/health",
        { params: { path: { orgId, provider: "okta" } } },
      );
      return data?.sso_connection_id ?? null;
    } catch {
      return null;
    }
  },
};
// The sentences are in lib/ssoerrors, beside the sign-in page's, so the two stay in step.
export { ssoResultMessages };
const empty: Draft = {
  name: "",
  provider: "okta",
  issuer_url: "",
  client_id: "",
};
export function SsoConnections({
  orgId,
  canEdit,
  transport = liveTransport,
  preview = false,
  publicBaseUrl,
  licensed = true,
  onCount,
}: {
  orgId: string;
  canEdit: boolean;
  transport?: SsoConnectionTransport;
  preview?: boolean;
  /** `public_base_url` of `GET /api/v1/meta`, for the redirect URI shown before the first save. */
  publicBaseUrl?: string;
  /**
   * False on a deployment whose licence does not cover company sign-in (SSO-UX-1 D21). The
   * connections that exist are then listed and can be disabled and removed; adding, editing, testing
   * and enabling are not offered, and with no connection the panel is not shown at all.
   */
  licensed?: boolean;
  /** Told how many connections exist, once they have been read. */
  onCount?: (count: number) => void;
}) {
  const [items, setItems] = useState<Connection[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState(false);
  const [current, setCurrent] = useState<Connection | null>(null);
  const [draft, setDraft] = useState<Draft>(empty);
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState(false);
  const [link, setLink] = useState(false);
  const [notice, setNotice] = useState("");
  // SSO-UX-1 D16: the confirmation of a removal, and the count it shows. `null` is "not counted yet",
  // "failed" is a count that could not be read; neither is zero.
  const [removing, setRemoving] = useState(false);
  const [usage, setUsage] = useState<Usage | "failed" | null>(null);
  const [removeError, setRemoveError] = useState("");
  // SSO-UX-1 D21: turning a connection off without a licence is confirmed first, because without
  // one it cannot be turned back on.
  const [disabling, setDisabling] = useState(false);
  const [disableError, setDisableError] = useState("");
  const count = useRef(onCount);
  count.current = onCount;
  const [directoryBound, setDirectoryBound] = useState<string | null>(null);
  const removeReasonId = useId();
  // The result of a connection flow for this organization (`ssoResultOwner`). Read once, when the
  // panel is mounted; its parameters are then taken out of the address so a reload does not show
  // the result again.
  const [returned] = useState(() => {
    const read = readSsoTestResult(window.location.search);
    const owner = ssoResultOwner(read);
    return read && read.orgId === orgId && (owner === "connections" || owner === "connection-flow")
      ? read
      : null;
  });
  useEffect(() => {
    if (!returned) return;
    const now = readSsoTestResult(window.location.search);
    if (!now || now.result !== returned.result || now.orgId !== orgId) return;
    window.history.replaceState(
      window.history.state,
      "",
      withoutSsoTestParams(
        `${window.location.pathname}${window.location.search}${window.location.hash}`,
      ),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  async function countUsage(id: string) {
    setUsage(null);
    try {
      setUsage(await transport.usage(orgId, id));
    } catch {
      setUsage("failed");
    }
  }
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    setEditing(false);
    setCurrent(null);
    setDraft(empty);
    transport
      .list(orgId)
      .then((v) => {
        if (!cancelled) {
          setItems(v);
          // The connection a returned test was of opens in the wizard.
          const selected = returned
            ? v.find((c) => c.id === returned.connectionId)
            : undefined;
          if (selected) {
            setCurrent(selected);
            setDraft({
              name: selected.name,
              provider: selected.provider,
              issuer_url: selected.issuer_url,
              client_id: selected.client_id,
            });
            setStep(selected.verified ? 3 : 2);
            setEditing(true);
          }
        }
      })
      .catch((e) => {
        if (!cancelled) setError(String(e.message));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    setDirectoryBound(null);
    transport
      .directoryConnection?.(orgId)
      .then((id) => {
        if (!cancelled) setDirectoryBound(id);
      })
      .catch(() => {
        // Unknown is not "bound"; the server refuses a bound connection in any case.
      });
    return () => {
      cancelled = true;
    };
  }, [orgId, transport]);
  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }
  function retain(c: Connection) {
    setItems((v) => [...v.filter((i) => i.id !== c.id), c]);
    setCurrent(c);
  }
  function open(c?: Connection) {
    setCurrent(c ?? null);
    setDraft(
      c
        ? {
            name: c.name,
            provider: c.provider,
            issuer_url: c.issuer_url,
            client_id: c.client_id,
          }
        : { ...empty },
    );
    setStep(c ? (c.verified ? 3 : 2) : 0);
    setEditing(true);
    setLink(false);
    setError("");
    setNotice("");
    setRemoving(false);
    setDisabling(false);
  }
  // SSO-UX-1 D4: a saved connection carries the server's own callback address. Before the first save
  // it is built from the server's public address, not from the address the console was opened with.
  const callback =
    current?.callback_url ??
    connectionCallbackUrl(publicBaseUrl, window.location.origin);
  const usedByDirectory = Boolean(current && directoryBound === current.id);
  useEffect(() => {
    if (!loading && !error) count.current?.(items.length);
  }, [items.length, loading, error]);
  // Without a licence nothing can be added, so a panel with no connection has nothing to offer.
  if (!licensed && (loading || (items.length === 0 && !error))) return null;
  return (
    <section className="sso-workspace" aria-label="Company single sign-on">
      <fieldset disabled={busy} className="sso-request-boundary">
        <header className="sso-heading">
          <div>
            <span className="sso-eyebrow">IDENTITY PROVIDERS</span>
            <h3>Your identity. One secure sign-in.</h3>
            <p>Connect your company’s Okta or OpenID Connect provider.</p>
          </div>
          {licensed && (
            <button
              disabled={!canEdit || loading || (!!error && !editing)}
              onClick={() => open()}
            >
              ＋ Add connection
            </button>
          )}
        </header>
        {preview && (
          <div className="sso-preview-label">
            LOCAL DESIGN PREVIEW · Sample connections. No provider credentials
            are sent.
          </div>
        )}
        {/* The result of a connection test. A link's result is the link panel's, and a test of Google
            or Microsoft sign-in is shown on that provider's row (SSO-UX-1 D15). */}
        {returned && (
          <p role="status">
            {ssoResultMessages[returned.result] ?? ssoResultMessages.sso_failed}
          </p>
        )}
        <RefreshButton label="Refresh status" disabled={loading} onClick={() =>
            run(async () => {
              const fresh = await transport.list(orgId);
              setItems(fresh);
              if (current) {
                const updated = fresh.find((c) => c.id === current.id);
                if (updated) {
                  setCurrent(updated);
                  setStep(updated.verified ? 3 : 2);
                }
              }
            })
          } />
        {error && (
          <div className="sso-error" role="alert">
            {error}
            <button
              onClick={() =>
                run(async () => setItems(await transport.list(orgId)))
              }
            >
              Retry
            </button>
          </div>
        )}
        {loading ? (
          <p>Loading connections…</p>
        ) : (
          <div className="sso-connection-list">
            {items.map((c) => (
              <div className="sso-connection" key={c.id}>
                <span className={`sso-provider-mark ${c.provider}`}>
                  {c.provider === "okta" ? <SiOkta aria-hidden="true" /> : <SiOpenid aria-hidden="true" />}
                </span>
                <div className="sso-connection-name">
                  <strong>{c.name}</strong>
                  <span>
                    {c.provider === "okta" ? "Okta" : "OpenID Connect"} ·{" "}
                    {c.issuer_url}
                  </span>
                </div>
                <span className={`sso-status ${c.enabled ? "active" : ""}`}>
                  {c.enabled
                    ? "Enabled"
                    : c.verified
                      ? "Verified · disabled"
                      : "Test required"}
                </span>
                <button onClick={() => open(c)}>Manage</button>
              </div>
            ))}
            {items.length === 0 && !error && (
              <p className="sso-empty">
                No custom connections yet. Add a provider to get started.
              </p>
            )}
          </div>
        )}
        {editing && (
          <div className="sso-setup" aria-label="SSO connection setup">
            <header>
              <div>
                <span className="sso-eyebrow">{licensed ? "GUIDED SETUP" : "CONNECTION"}</span>
                <h3>{current?.name ?? "Connect your identity provider"}</h3>
              </div>
              <button
                aria-label="Close setup"
                onClick={() => {
                  setEditing(false);
                  setDraft(empty);
                }}
                disabled={busy}
              >
                ×
              </button>
            </header>
            {/* SSO-UX-1 D21: without a licence the connection is shown as it is, with what reduces:
                Disable (confirmed, because it cannot be undone without a licence) and Remove. */}
            {!licensed && current && !removing && !disabling && (
              <>
                <p>
                  {current.provider === "okta" ? "Okta" : "OpenID Connect"} · {current.issuer_url}
                  <br />
                  {current.enabled
                    ? "Company sign-in through this connection is on."
                    : "Company sign-in through this connection is off."}
                </p>
                {current.enabled && (
                  <footer>
                    <span />
                    <button
                      type="button"
                      disabled={!canEdit || busy}
                      onClick={() => {
                        setDisableError("");
                        setDisabling(true);
                      }}
                    >
                      Disable connection
                    </button>
                  </footer>
                )}
              </>
            )}
            {!licensed && current && disabling && (
              <ConfirmRemoval
                data-testid="sso-connection-disable"
                question={`Disable ${current.name}?`}
                consequences={CONNECTION_DISABLE_CONSEQUENCES}
                actionLabel="Disable connection"
                busyLabel="Disabling…"
                busy={busy}
                onConfirm={async () => {
                  // A refusal is shown here, where it was asked for; there is nothing to retry.
                  setBusy(true);
                  setDisableError("");
                  try {
                    retain(await transport.activate(orgId, current, false));
                    setDisabling(false);
                  } catch (e) {
                    setDisableError(
                      e instanceof Error && e.message
                        ? e.message
                        : "Could not disable the connection.",
                    );
                  } finally {
                    setBusy(false);
                  }
                }}
                onCancel={() => setDisabling(false)}
              >
                {disableError && <p role="alert">{disableError}</p>}
              </ConfirmRemoval>
            )}
            {licensed && <ol className="sso-steps">
              {["Provider", "Configure", "Test sign-in", "Enable"].map(
                (s, i) => (
                  <li
                    key={s}
                    className={
                      i === step ? "selected" : i < step ? "complete" : ""
                    }
                  >
                    <span>{i < step ? "✓" : i + 1}</span>
                    {s}
                  </li>
                ),
              )}
            </ol>}
            {licensed && !removing && step === 0 && (
              <>
                <h4>Choose your provider</h4>
                <p>
                  Use a guided Okta setup or connect another standards-based
                  provider.
                </p>
                <div className="sso-provider-choices">
                  {(["okta", "oidc"] as const).map((p) => (
                    <button
                      key={p}
                      className={draft.provider === p ? "chosen" : ""}
                      onClick={() => setDraft((v) => ({ ...v, provider: p }))}
                    >
                      <span className={`sso-provider-mark ${p}`}>
                        {p === "okta" ? <SiOkta aria-hidden="true" /> : <SiOpenid aria-hidden="true" />}
                      </span>
                      <strong>{p === "okta" ? "Okta" : "Generic OIDC"}</strong>
                      <span>
                        {p === "okta"
                          ? "Your workforce identity, connected."
                          : "Bring your own identity provider."}
                      </span>
                    </button>
                  ))}
                </div>
                <footer>
                  <span>
                    Google and Microsoft remain available in Authentication.
                  </span>
                  <button onClick={() => setStep(1)}>Continue →</button>
                </footer>
              </>
            )}
            {licensed && !removing && step === 1 && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  // A first save needs the secret. `required` is the browser's check and a form
                  // can be submitted round it, so the wizard says it itself.
                  if (!current && !draft.client_secret)
                    return setError(SSO_SECRET_REQUIRED);
                  run(async () => {
                    const c = await transport.save(
                      orgId,
                      current?.id ?? crypto.randomUUID(),
                      draft,
                    );
                    retain(c);
                    setDraft((v) => ({ ...v, client_secret: undefined }));
                    setStep(2);
                  });
                }}
              >
                <h4>
                  Configure{" "}
                  {draft.provider === "okta" ? "Okta" : "OpenID Connect"}
                </h4>
                <p>
                  Create an OIDC web application in your provider and add this
                  exact sign-in redirect URI.
                </p>
                <CopyableValue
                  variant="sso"
                  value={callback}
                  onNotice={setNotice}
                />
                <div className="sso-fields">
                  <label>
                    Connection name
                    <input
                      required
                      maxLength={80}
                      placeholder="Acme workforce"
                      value={draft.name}
                      disabled={!canEdit || busy}
                      onChange={(e) =>
                        setDraft((v) => ({ ...v, name: e.target.value }))
                      }
                    />
                  </label>
                  <label>
                    Issuer URL
                    <input
                      required
                      type="url"
                      placeholder={
                        draft.provider === "okta"
                          ? "https://your-company.okta.com"
                          : "https://identity.example.com/realms/company"
                      }
                      value={draft.issuer_url}
                      disabled={!canEdit || busy}
                      onChange={(e) =>
                        setDraft((v) => ({ ...v, issuer_url: e.target.value }))
                      }
                    />
                    <small>
                      Public HTTPS issuer. Endpoints are discovered
                      automatically.
                    </small>
                  </label>
                  <label>
                    Client ID
                    <input
                      required
                      autoComplete="off"
                      value={draft.client_id}
                      disabled={!canEdit || busy}
                      onChange={(e) =>
                        setDraft((v) => ({ ...v, client_id: e.target.value }))
                      }
                    />
                  </label>
                  <label>
                    Client secret
                    {/* SSO-UX-1 D3: a password field that refuses what the person did not put there. */}
                    <SecretInput
                      unstyled
                      required={!current}
                      placeholder={
                        current
                          ? "Leave blank to keep the saved secret"
                          : "Paste your application secret"
                      }
                      value={draft.client_secret ?? ""}
                      disabled={!canEdit || busy}
                      onChange={(e) =>
                        setDraft((v) => ({
                          ...v,
                          client_secret: e.target.value || undefined,
                        }))
                      }
                    />
                  </label>
                </div>
                <p className="sso-hint">
                  Saving keeps this connection disabled until you test and
                  enable it.
                  {current?.enabled
                    ? " Existing sign-ins through this connection will stop after saving."
                    : ""}
                </p>
                <footer>
                  <button type="button" onClick={() => setStep(0)}>
                    ← Back
                  </button>
                  <button disabled={!canEdit || busy}>
                    {busy ? "Saving…" : "Save and continue →"}
                  </button>
                </footer>
              </form>
            )}
            {licensed && !removing && step === 2 && current && (
              <>
                <div className="sso-test-symbol">↗</div>
                <h4>Make sure sign-in works.</h4>
                <p>
                  Sign in with your provider. Tunnex will verify the identity
                  and this exact configuration before you can enable it.
                </p>
                <label className="sso-link-choice">
                  <input
                    type="checkbox"
                    checked={link}
                    disabled={!canEdit || busy}
                    onChange={(e) => setLink(e.target.checked)}
                  />
                  Also link this identity to my account. The verified email must
                  match.
                </label>
                <p className="sso-hint">
                  Testing does not enable SSO or replace your current session.
                </p>
                <footer>
                  <button onClick={() => setStep(1)}>
                    ← Edit configuration
                  </button>
                  <button
                    disabled={!canEdit || busy}
                    onClick={() =>
                      run(async () => {
                        const redirect = await transport.test(
                          orgId,
                          current.id,
                          link,
                        );
                        if (preview) {
                          const fresh = await transport.list(orgId);
                          setItems(fresh);
                          setCurrent(
                            fresh.find((c) => c.id === current.id) ?? current,
                          );
                          setStep(3);
                        } else window.location.assign(redirect);
                      })
                    }
                  >
                    {busy
                      ? "Preparing sign-in…"
                      : preview
                        ? "Simulate test sign-in ↗"
                        : "Test sign-in ↗"}
                  </button>
                </footer>
              </>
            )}
            {licensed && !removing && step === 3 && current && (
              <>
                <div className="sso-test-symbol success">✓</div>
                <h4>
                  {current.enabled
                    ? "Your connection is live."
                    : "Verified. Ready when you are."}
                </h4>
                <p>
                  {preview
                    ? "Simulated verification for local design review."
                    : "The saved configuration passed an OIDC sign-in test."}{" "}
                  {current.enabled
                    ? "Company sign-in through this connection is on."
                    : "Enable it when you’re ready to share company sign-in."}
                </p>
                <CopyableValue
                  variant="sso"
                  value={current.login_url}
                  label="Copy sign-in link"
                  onNotice={setNotice}
                />
                <p className="sso-hint">
                  Password sign-in stays available. Enabling this connection
                  does not enforce SSO.
                </p>
                <footer>
                  <button onClick={() => setStep(1)}>Edit configuration</button>
                  <button
                    disabled={
                      !canEdit ||
                      busy ||
                      (!current.enabled && !current.verified)
                    }
                    onClick={() =>
                      run(async () =>
                        retain(
                          await transport.activate(
                            orgId,
                            current,
                            !current.enabled,
                          ),
                        ),
                      )
                    }
                  >
                    {busy
                      ? "Saving…"
                      : current.enabled
                        ? "Disable connection"
                        : "Enable connection →"}
                  </button>
                </footer>
              </>
            )}
            {/* SSO-UX-1 D16: a connection that is disabled can be removed, from any step of managing
                it. The confirmation says who signs in through it before anything is deleted, and
                is shown instead of the step, as its own step with "Back". */}
            {current && !removing && !disabling && (
              <div className="sso-remove">
                <button
                  type="button"
                  className="sso-danger"
                  disabled={!canEdit || busy || current.enabled || usedByDirectory}
                  aria-describedby={
                    current.enabled || usedByDirectory ? removeReasonId : undefined
                  }
                  onClick={() => {
                    setError("");
                    setRemoveError("");
                    setRemoving(true);
                    void countUsage(current.id);
                  }}
                >
                  Remove connection
                </button>
                {(current.enabled || usedByDirectory) && (
                  <p id={removeReasonId} className="sso-hint">
                    {usedByDirectory
                      ? CONNECTION_USED_BY_DIRECTORY
                      : CONNECTION_DISABLE_BEFORE_REMOVING}
                  </p>
                )}
              </div>
            )}
            {current && removing && (
              <ConfirmRemoval
                data-testid="sso-connection-remove"
                question={`Remove ${current.name}?`}
                consequences={[CONNECTION_REMOVE_CONSEQUENCE]}
                confirmName={current.name}
                actionLabel="Remove connection"
                busyLabel="Removing…"
                busy={busy}
                blocked={usage === null || usage === "failed"}
                onConfirm={async () => {
                  // A refusal is shown here, in the confirmation: it is about this removal, and
                  // the panel's "Retry" would only read the list again.
                  setBusy(true);
                  setRemoveError("");
                  try {
                    await transport.remove(orgId, current.id);
                    setItems((v) => v.filter((i) => i.id !== current.id));
                    setRemoving(false);
                    setEditing(false);
                    setCurrent(null);
                    setDraft(empty);
                    setNotice("Connection removed.");
                  } catch (e) {
                    setRemoveError(
                      e instanceof Error && e.message
                        ? e.message
                        : "Could not remove the connection.",
                    );
                  } finally {
                    setBusy(false);
                  }
                }}
                onCancel={() => setRemoving(false)}
              >
                {removeError && <p role="alert">{removeError}</p>}
                {usage === null ? (
                  <p role="status">Counting the people who sign in through it…</p>
                ) : usage === "failed" ? (
                  <p role="status">
                    {CONNECTION_USAGE_UNKNOWN}{" "}
                    <button type="button" onClick={() => void countUsage(current.id)}>
                      Count again
                    </button>
                  </p>
                ) : (
                  <p role="status">
                    {connectionUsageSentence(usage.linked_people, usage.without_password)}
                  </p>
                )}
              </ConfirmRemoval>
            )}
          </div>
        )}
        {notice && <p role="status">{notice}</p>}
      </fieldset>
    </section>
  );
}
