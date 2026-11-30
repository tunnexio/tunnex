import { useEffect, useState } from "react";
import { api, apiErrorCode, apiErrorMessage } from "../lib/api";
import type { components } from "@tunnex/shared";
import { ssoResultMessages } from "./SsoConnections";
import { ssoProviderName } from "../lib/ssoview";

type ProviderLink = components["schemas"]["SsoProviderLink"];

export function SsoSelfLink({ orgId }: { orgId: string }) {
  const [items, setItems] = useState<components["schemas"]["SsoConnection"][]>(
    [],
  );
  // SSO-SEC-1 D5: Google and Microsoft sign-in of the organization, and whether this person linked each.
  const [providers, setProviders] = useState<ProviderLink[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let gone = false;
    api
      .GET("/api/v1/organizations/{orgId}/sso-connections/available", {
        params: { path: { orgId } },
      })
      .then(({ data, error }) => {
        if (gone) return;
        if (error) {
          setError(
            apiErrorMessage(
              error,
              "Company sign-in links could not be loaded.",
            ),
          );
          return;
        }
        setItems(data?.items ?? []);
      })
      .catch(() => {
        if (!gone) setError("Company sign-in links could not be loaded.");
      });
    api
      .GET("/api/v1/organizations/{orgId}/sso-links", {
        params: { path: { orgId } },
      })
      .then(({ data, error }) => {
        if (gone) return;
        if (error) {
          // A deployment without SSO has nothing to link; that is an answer, not a failed read.
          if (apiErrorCode(error) !== "edition_required")
            setError(
              apiErrorMessage(
                error,
                "Google and Microsoft sign-in links could not be loaded.",
              ),
            );
          return;
        }
        setProviders(data?.items ?? []);
      })
      .catch(() => {
        if (!gone)
          setError("Google and Microsoft sign-in links could not be loaded.");
      });
    return () => {
      gone = true;
    };
  }, [orgId]);
  const query = new URLSearchParams(window.location.search);
  const result = query.get("sso_test");
  if (
    !items.length &&
    !providers.length &&
    !error &&
    !(result && query.get("sso_org") === orgId)
  )
    return null;

  async function link(start: () => Promise<{ data?: { redirect_url: string }; error?: unknown }>) {
    setBusy(true);
    setError("");
    try {
      const { data, error } = await start();
      if (error || !data)
        throw new Error(
          apiErrorMessage(error, "Could not start identity linking."),
        );
      window.location.assign(data.redirect_url);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not link identity");
      setBusy(false);
    }
  }

  return (
    <section className="sso-workspace" aria-label="Link company sign-in">
      <h3>Link company sign-in</h3>
      <p>
        Keep your existing account and connect your company identity. Sign in
        with the same verified email address.
      </p>
      {result && query.get("sso_org") === orgId && (
        <p role="status">
          {ssoResultMessages[result] ?? ssoResultMessages.sso_failed}
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      {providers.map((p) => (
        <div
          className="sso-connection"
          key={p.provider}
          data-testid={`sso-link-${p.provider}`}
        >
          <div className="sso-connection-name">
            <strong>{ssoProviderName(p.provider)}</strong>
            <span>
              {p.linked
                ? `Linked. You can sign in with ${ssoProviderName(p.provider)}.`
                : `Not linked. ${ssoProviderName(p.provider)} sign-in will not open this account until you link it.`}
            </span>
          </div>
          <button
            disabled={busy}
            onClick={() =>
              void link(() =>
                api.POST(
                  "/api/v1/organizations/{orgId}/sso/{provider}/link",
                  { params: { path: { orgId, provider: p.provider } } },
                ),
              )
            }
          >
            {p.linked ? "Link again ↗" : "Link my account ↗"}
          </button>
        </div>
      ))}
      {items.map((c) => (
        <div className="sso-connection" key={c.id}>
          <div className="sso-connection-name">
            <strong>{c.name}</strong>
            <span>{c.issuer_url}</span>
          </div>
          <button
            disabled={busy}
            onClick={() =>
              void link(() =>
                api.POST(
                  "/api/v1/organizations/{orgId}/sso-connections/{connectionId}/link",
                  { params: { path: { orgId, connectionId: c.id } } },
                ),
              )
            }
          >
            Link my account ↗
          </button>
        </div>
      ))}
    </section>
  );
}
