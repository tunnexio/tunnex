import type { DatabaseStatus } from "./api";

export type { DatabaseStatus } from "./api";

// BYODB-UX-1 D5: the database as this API server sees it, in an administrator's words.

export type DatabaseTone = "muted" | "live" | "warn" | "danger";
export type DatabaseLine = { tone: DatabaseTone; text: string; detail?: string };

/** The same fix the preflight and the Alert give (apps/api/internal/dbpooling). */
export const TRANSACTION_POOLING_FIX =
  "Connect the control plane to PostgreSQL directly, or set the pooler to session mode (PgBouncer pool_mode=session), then restart the API.";

export function databaseModeLabel(mode: DatabaseStatus["mode"]): string {
  return mode === "external" ? "External PostgreSQL" : "Bundled database";
}

/** host:port / database. Never credentials: the API does not send them. */
export function databaseAddress(status: Pick<DatabaseStatus, "host" | "port" | "database">): string {
  const host = status.host.includes(":") && !status.host.startsWith("[") ? `[${status.host}]` : status.host;
  return `${status.port ? `${host}:${status.port}` : host} / ${status.database}`;
}

export function databaseTlsLine(status: Pick<DatabaseStatus, "mode" | "tls_verified">): DatabaseLine {
  if (status.tls_verified) return { tone: "live", text: "TLS verified" };
  if (status.mode === "bundled")
    return { tone: "muted", text: "Not used", detail: "The bundled database is reached only inside this installation." };
  return {
    tone: "warn",
    text: "Not verified",
    detail: "The connection is not encrypted with a verified server certificate. Use sslmode=verify-full with the database server's CA certificate: the installer sets this up when you give it the CA file (TUNNEX_DATABASE_CA_FILE).",
  };
}

export function databasePoolingLine(pooling: DatabaseStatus["pooling"]): DatabaseLine {
  switch (pooling) {
    case "direct_or_session":
      return { tone: "muted", text: "Direct or session pooling" };
    case "transaction":
      return {
        tone: "danger",
        text: "Transaction pooling: scheduled work is paused",
        detail: `Scheduled work needs a persistent connection to the database. ${TRANSACTION_POOLING_FIX}`,
      };
    default:
      return { tone: "warn", text: "Unknown", detail: "The connection could not be checked. It is checked again when this page is refreshed." };
  }
}

export function databaseSchedulerLine(status: Pick<DatabaseStatus, "scheduler_state" | "scheduler_elected">): DatabaseLine {
  switch (status.scheduler_state) {
    case "leading":
      return { tone: "live", text: "Running on this API server" };
    case "following":
      return status.scheduler_elected
        ? { tone: "muted", text: "Running on another API server" }
        : { tone: "warn", text: "Not running yet", detail: "No API server runs scheduled work at the moment. One takes over within a minute." };
    case "paused_transaction_pooling":
      return { tone: "danger", text: "Paused: the connection uses transaction pooling" };
    case "database_unavailable":
      return { tone: "danger", text: "Paused: the database cannot be reached" };
    default:
      return status.scheduler_elected
        ? { tone: "muted", text: "Running on another API server" }
        : { tone: "muted", text: "Starting" };
  }
}

export function databaseConnectionsText(status: Pick<DatabaseStatus, "connections_in_use" | "connections_open" | "pool_max">): string {
  return `${status.connections_in_use} in use, ${status.connections_open} open, ${status.pool_max} at most`;
}
