import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  databaseAddress,
  databaseConnectionsText,
  databaseModeLabel,
  databasePoolingLine,
  databaseSchedulerLine,
  databaseTlsLine,
  type DatabaseLine,
  type DatabaseStatus,
} from "../lib/databaseview";
import { LoadRetry } from "./LoadRetry";
import { Loading, RefreshButton, SettingRow, SettingValue } from "./ui";

export const DATABASE_LOAD_ERROR = "Could not load database status.";

function Value({ line, testId }: { line: DatabaseLine; testId: string }) {
  return <span data-testid={testId} data-tone={line.tone}><SettingValue tone={line.tone}>{line.text}</SettingValue></span>;
}

/**
 * BYODB-UX-1 D5: Settings, Installation, Database. Server administrators only.
 *
 * What this API server sees of its database: which one, where (never the credentials), whether the
 * connection is verified, whether scheduled work can run, and how many connections it holds.
 */
export function DatabaseSettings() {
  const { state } = useAuth();
  const cpAdmin = state.status === "authed" && Boolean(state.user.cp_admin);
  const [status, setStatus] = useState<DatabaseStatus | null>(null);
  const [loadError, setLoadError] = useState("");
  const [loading, setLoading] = useState(false);
  const asked = useRef(0);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const load = useCallback(async () => {
    const turn = ++asked.current;
    setLoading(true);
    let next: DatabaseStatus | undefined;
    try {
      next = (await api.GET("/api/v1/admin/database-status")).data;
    } catch {
      next = undefined;
    }
    if (!alive.current || turn !== asked.current) return;
    setLoading(false);
    if (next) { setStatus(next); setLoadError(""); }
    else setLoadError(DATABASE_LOAD_ERROR);
  }, []);

  useEffect(() => { if (cpAdmin) void load(); }, [cpAdmin, load]);

  if (!cpAdmin) return null;
  const tls = status ? databaseTlsLine(status) : null;
  const pooling = status ? databasePoolingLine(status.pooling) : null;
  const scheduler = status ? databaseSchedulerLine(status) : null;

  return (
    <div className="space-y-3" data-testid="database-settings">
      {loadError && <LoadRetry error={loadError} onRetry={() => { setLoadError(""); void load(); }} />}
      {!status && !loadError && <Loading label="Reading the database status…" />}
      {status && tls && pooling && scheduler && (
        <section aria-labelledby="database-status-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 id="database-status-heading" className="text-sm font-semibold text-ink-heading">Database status</h3>
            <RefreshButton label="Refresh database status" disabled={loading} onClick={() => void load()} />
          </div>
          {!status.reachable && (
            <p role="alert" data-testid="database-unreachable" className="mt-2 text-sm text-danger">
              This API server cannot reach the database right now. Check that the database server is running and reachable from this server.
            </p>
          )}
          <SettingRow label="Database" description="Where this server keeps its data." data-testid="database-mode-row">
            <span data-testid="database-mode"><SettingValue>{databaseModeLabel(status.mode)}</SettingValue></span>
          </SettingRow>
          <SettingRow label="Address" description="Host, port and database name. Credentials are never shown.">
            <code data-testid="database-address" className="text-cell text-ink-secondary">{databaseAddress(status)}</code>
          </SettingRow>
          <SettingRow label="PostgreSQL version">
            <span data-testid="database-version"><SettingValue tone={status.server_version ? "muted" : "warn"}>{status.server_version ?? "Not known: the database cannot be reached"}</SettingValue></span>
          </SettingRow>
          <SettingRow label="Encryption" detail={tls.detail}>
            <Value line={tls} testId="database-tls" />
          </SettingRow>
          <SettingRow label="Connection pooling" detail={pooling.detail && <span role={pooling.tone === "danger" ? "alert" : undefined} data-testid="database-pooling-detail">{pooling.detail}</span>}>
            <Value line={pooling} testId="database-pooling" />
          </SettingRow>
          <SettingRow label="Scheduled work" description="Alert checks, clean-up and other scheduled work run on one API server at a time." detail={scheduler.detail}>
            <Value line={scheduler} testId="database-scheduler" />
          </SettingRow>
          <SettingRow label="Connections" description="This API server's connections to the database.">
            <span data-testid="database-connections"><SettingValue>{databaseConnectionsText(status)}</SettingValue></span>
          </SettingRow>
        </section>
      )}
    </div>
  );
}
