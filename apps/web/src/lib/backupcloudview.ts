import type { components } from "@tunnex/shared";
import { age } from "./upgradeview";

// BKP-UX-2 D13: words for the "Cloud copy" part of Settings, Backups. No requests here.

export type HostBackupDestination = components["schemas"]["HostBackupDestination"];
export type HostBackupDestinationInput = components["schemas"]["HostBackupDestinationInput"];
export type HostBackupCloud = components["schemas"]["HostBackupCloud"];
export type CloudProvider = "s3" | "gcs" | "azure";

export const CLOUD_PROVIDERS: ReadonlyArray<{ value: CloudProvider; label: string }> = [
  { value: "s3", label: "Amazon S3 or S3-compatible" },
  { value: "gcs", label: "Google Cloud Storage" },
  { value: "azure", label: "Azure Blob Storage" },
];

export const LOCK_DAYS_MAX = 365;
/** The prefix a new destination starts with; an empty prefix is refused (F12). */
export const DEFAULT_PREFIX = "tunnex-backups";
export const KEEP_IN_CLOUD_MAX = 365;

export const CLOUD_GUIDE_URL = "https://tunnex.io/docs/backup-restore/#copying-backups-to-the-cloud";
export const LIST_CLOUD_COMMAND = "./upgrade.sh --list-cloud";
export const FETCH_COMMAND = "./upgrade.sh --fetch NAME";
export const DESTINATION_FILE = "/root/tunnex-backup-destination.json";
export const NEW_SERVER_LIST_COMMAND = `./upgrade.sh --list-cloud --destination-file ${DESTINATION_FILE}`;
export const NEW_SERVER_FETCH_COMMAND = `./upgrade.sh --fetch NAME --destination-file ${DESTINATION_FILE}`;

export const CLOUD_KEY_NOTE =
  "Every copy is encrypted on this server before it is sent, with a key derived from the master key. Without this server's master key the cloud copies cannot be read, so keep the exported key somewhere other than the bucket.";

/** The public endpoint of a provider, filled in when the provider is chosen. */
export function defaultEndpoint(provider: CloudProvider, region = "", account = ""): string {
  if (provider === "gcs") return "https://storage.googleapis.com";
  if (provider === "azure") return `https://${account.trim() || "ACCOUNT"}.blob.core.windows.net`;
  return `https://s3.${region.trim() || "us-east-1"}.amazonaws.com`;
}

/** A whole number from 0 to max, as typed. Null otherwise. */
export function parseDays(text: string, max: number): number | null {
  const t = text.trim();
  if (!/^\d{1,4}$/.test(t)) return null;
  const n = Number(t);
  return n <= max ? n : null;
}

/** Why the last copy failed, as the end of "The last copy to the cloud failed: …", with what to do. */
export function cloudFailureSentence(reason: string | undefined): string {
  switch (reason) {
    case "cloud_denied":
      return "the storage service refused the credentials. Check the access key and its permissions below, then test the connection.";
    case "cloud_not_found":
      return "the bucket or container does not exist. Check its name and the endpoint below.";
    case "cloud_unreachable":
      return "the storage service could not be reached from this server. Check the endpoint and the server's outbound network.";
    case "cloud_too_large":
      return "the backup is larger than a cloud copy can be (156 GiB).";
    case "cloud_integrity_failed":
      return "the copy did not arrive whole. It is tried again with the next backup.";
    case "cloud_key_mismatch":
      return "the copy cannot be opened with this server's master key.";
    case "cloud_destination_invalid":
      return "the saved destination is no longer valid. Open Change destination below and save it again.";
    case "cloud_too_many_objects":
      return "there are more objects under the prefix than Tunnex reads. Give the copies a prefix of their own below.";
    default:
      return "the storage service did not accept it. Check the destination below and test the connection.";
  }
}

export interface CloudStatusLine {
  tone: "ok" | "neutral" | "warning" | "problem";
  role: "status" | "alert";
  text: string;
}

/** The one line about cloud copies. */
export function cloudStatusLine(destination: Pick<HostBackupDestination, "configured"> | null, cloud: HostBackupCloud | undefined, now = Date.now()): CloudStatusLine {
  if (destination && !destination.configured) return { tone: "neutral", role: "status", text: "Cloud copies are off. The backups are kept on this server only." };
  if (cloud?.state === "uploading") return { tone: "neutral", role: "status", text: "A backup is being copied to the cloud." };
  const success = cloud?.last_success_at ? new Date(cloud.last_success_at).getTime() : NaN;
  const failure = cloud?.last_failure ? new Date(cloud.last_failure.at).getTime() : NaN;
  if (Number.isFinite(failure) && (!Number.isFinite(success) || failure >= success)) {
    return { tone: "problem", role: "alert", text: `The last copy to the cloud failed: ${cloudFailureSentence(cloud?.last_failure?.reason_code)} The backups on this server are kept, and the copy is tried again with the next backup.` };
  }
  if (Number.isFinite(success)) return { tone: "ok", role: "status", text: `Last copy to the cloud: ${age(cloud?.last_success_at, now)}.` };
  return { tone: "neutral", role: "status", text: "No backup has been copied to the cloud yet. The next backup is copied after it is verified." };
}

/** What a refused save or test means, by the answer's code. The server's own sentence names the field. */
export function destinationRefusal(code: string | undefined, message: string | undefined, test: boolean): string {
  switch (code) {
    case "invalid_backup_destination":
      return message || "The destination is not valid. Check every field.";
    case "validation_failed":
      return "The server did not accept these values. Check every field: lock days and keep in the cloud are each at most 365.";
    case "backup_destination_lock_unavailable":
      return "The storage did not accept a locked test copy. Turn on Object Lock for the bucket (version-level immutability for an Azure container), or set lock days to 0.";
    case "backup_destination_multipart_denied":
      return "The storage refused a multipart upload, which copies larger than 16 MiB need. Allow it, then test again.";
    case "rate_limited":
      return "Six connection tests a minute are allowed. Wait a moment and test again.";
    case "backup_destination_denied":
      return "The storage service refused these credentials. Check the access key and its permissions (write, read and list on the bucket and prefix), then test again.";
    case "backup_destination_not_found":
      return "The storage service has no such bucket or container. Check its name and the endpoint, then test again.";
    case "backup_destination_unreachable":
      return "The storage service did not accept a test object, or could not be reached from this server. Check the endpoint, the region and the server's outbound network, then test again.";
    case "backup_destination_unavailable":
      return "Cloud copies cannot be set up on this server.";
    case "human_session_required":
      return "Sign in to the console in a browser to change cloud copies.";
    default:
      return test ? "The test could not be run. Try again." : "The destination was not saved. Try again.";
  }
}

/** What a passed test means. */
export function testPassedSentence(canDelete: boolean, keepInCloud: number): string {
  if (canDelete) return "The destination accepted a test copy and returned it. Save to copy every backup there.";
  const base = "The destination accepted a test copy and returned it. Tunnex cannot delete there, which is the least-privilege setup; a small test object stays under .tunnex-probe/.";
  return keepInCloud > 0 ? `${base} Keep in the cloud needs delete permission: without it, older copies stay.` : `${base} Save to copy every backup there.`;
}

/**
 * The destination file for restoring on a new server: the saved destination without its secret. The
 * administrator puts the secret in on the server.
 */
export function destinationFileTemplate(d: HostBackupDestination): string {
  const doc: Record<string, unknown> = { provider: d.provider, endpoint: d.endpoint ?? "", bucket: d.bucket ?? "" };
  if (d.region) doc.region = d.region;
  if (d.prefix) doc.prefix = d.prefix;
  if (d.provider === "azure") {
    doc.account_name = d.account_name ?? "";
    doc.account_key = "PUT-THE-ACCOUNT-KEY-HERE";
  } else {
    doc.access_key_id = d.access_key_id ?? "";
    doc.secret_access_key = "PUT-THE-SECRET-ACCESS-KEY-HERE";
  }
  return JSON.stringify(doc, null, 2);
}

/** The date a copy written now stays locked until, in UTC, as people read it. */
export function lockUntilDate(days: number, now = Date.now()): string {
  return new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "numeric", month: "long", year: "numeric" }).format(new Date(now + days * 86400000));
}

/** What raising lock days means, by provider (F1). */
export function lockConfirmSentence(provider: CloudProvider, days: number, now = Date.now()): string {
  const until = lockUntilDate(days, now);
  if (provider === "azure") return `Each new copy is locked until ${until}. Nobody, including the account owner, can delete or shorten the lock on it before that date, and the storage it uses is billed until then.`;
  return `Each new copy is locked until ${until}. Nobody holding Tunnex's credentials can delete it before that date. The bucket owner can remove a governance lock with the s3:BypassGovernanceRetention permission.`;
}

/** The fields that, changed, need the secret typed again (the server's rule). */
export function sameDestination(a: Partial<HostBackupDestination>, b: Partial<HostBackupDestination>): boolean {
  const keys = ["provider", "endpoint", "bucket", "region", "prefix", "access_key_id", "account_name"] as const;
  return keys.every((k) => (a[k] ?? "") === (b[k] ?? ""));
}
