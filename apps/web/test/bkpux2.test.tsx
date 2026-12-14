import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import {
  CLOUD_KEY_NOTE,
  cloudFailureSentence,
  cloudStatusLine,
  defaultEndpoint,
  destinationFileTemplate,
  destinationRefusal,
  parseDays,
  testPassedSentence,
  type HostBackupDestination,
} from "../src/lib/backupcloudview";
import { auditActionLabel, auditChangeLabel } from "../src/lib/auditview";
import type { HostBackups } from "../src/lib/backupview";

// BKP-UX-2 D13: Settings, Backups, "Cloud copy".

const mocks = vi.hoisted(() => ({
  backups: null as unknown,
  destination: null as unknown,
  destinationError: null as Record<string, unknown> | null,
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
}));

vi.mock("../src/lib/auth", () => ({
  useOptionalAuth: () => null,
  useAuth: () => ({ state: { status: "authed", user: { id: "u-1", email: "admin@example.com", email_verified: true, cp_admin: true } } }),
}));
vi.mock("../src/lib/api", async () => {
  const actual = await vi.importActual<typeof import("../src/lib/api")>("../src/lib/api");
  return { ...actual, api: { GET: mocks.get, POST: mocks.post, PUT: mocks.put } };
});

import { BackupsSettings } from "../src/components/BackupsSettings";

const NOW = Date.now();
const ago = (hours: number) => new Date(NOW - hours * 3600 * 1000).toISOString();
const OFF: HostBackupDestination = { configured: false, provider: "none", credentials_configured: false, lock_days: 0, keep_in_cloud: 0 };
const S3: HostBackupDestination = {
  configured: true, provider: "s3", endpoint: "https://s3.eu-west-1.amazonaws.com", bucket: "acme-backups", region: "eu-west-1",
  prefix: "tunnex", access_key_id: "AKIAEXAMPLE", credentials_configured: true, lock_days: 30, keep_in_cloud: 14,
};
const backups = (over: Partial<HostBackups> = {}): HostBackups => ({
  available: true, directory: "/opt/tunnex/backups", schedule: "daily", keep: 7, restore_test: "weekly", timer: "on", state: "idle",
  updated_at: ago(1), last_success_at: ago(1),
  items: [
    { name: "tunnex-20261213T100000Z-scheduled.dump", kind: "scheduled", taken_at: ago(1), size_bytes: 1000, verified: true, cloud: { uploaded_at: ago(1) } },
    { name: "tunnex-20261212T100000Z-manual.dump", kind: "manual", taken_at: ago(25), size_bytes: 1000, verified: true },
  ],
  ...over,
});

afterEach(() => cleanup());
beforeEach(() => {
  mocks.backups = backups({ cloud: { state: "idle", last_success_at: ago(1) } });
  mocks.destination = S3;
  mocks.destinationError = null;
  mocks.get.mockReset();
  mocks.post.mockReset();
  mocks.put.mockReset();
  mocks.get.mockImplementation(async (path: string) => {
    if (path === "/api/v1/admin/backups") return { data: mocks.backups };
    if (path === "/api/v1/admin/backups/destination") return mocks.destinationError ?? { data: mocks.destination };
    if (path === "/api/v1/admin/upgrade") return { data: { available: true, state: "idle" } };
    // BKP-UX-3: the alert organization part lists the caller's organizations.
    if (path === "/api/v1/organizations") return { data: [{ id: "org-home", name: "Home" }] };
    throw new Error(`unexpected GET ${path}`);
  });
  mocks.post.mockImplementation(async (path: string) => { throw new Error(`unexpected POST ${path}`); });
  mocks.put.mockImplementation(async (path: string) => { throw new Error(`unexpected PUT ${path}`); });
});

const show = () => render(<BackupsSettings pollMs={5} startTimeoutMs={60} />);
const cloud = async () => within(await screen.findByTestId("backup-cloud"));

describe("BKP-UX-2 D13: the words", () => {
  it("says each copy failure with what to do", () => {
    expect(cloudFailureSentence("cloud_denied")).toBe("the storage service refused the credentials. Check the access key and its permissions below, then test the connection.");
    expect(cloudFailureSentence("cloud_not_found")).toBe("the bucket or container does not exist. Check its name and the endpoint below.");
    expect(cloudFailureSentence("cloud_unreachable")).toContain("could not be reached from this server");
    expect(cloudFailureSentence("cloud_too_large")).toContain("156 GiB");
    expect(cloudFailureSentence("cloud_integrity_failed")).toContain("tried again with the next backup");
    expect(cloudFailureSentence("cloud_key_mismatch")).toContain("master key");
    expect(cloudFailureSentence("cloud_destination_invalid")).toBe("the saved destination is no longer valid. Open Change destination below and save it again.");
    expect(cloudFailureSentence("cloud_too_many_objects")).toContain("prefix of their own");
    expect(cloudFailureSentence("something_new")).toBe("the storage service did not accept it. Check the destination below and test the connection.");
  });

  it("decides the one line about cloud copies", () => {
    expect(cloudStatusLine(OFF, undefined, NOW)).toEqual({ tone: "neutral", role: "status", text: "Cloud copies are off. The backups are kept on this server only." });
    expect(cloudStatusLine(S3, undefined, NOW).text).toBe("No backup has been copied to the cloud yet. The next backup is copied after it is verified.");
    expect(cloudStatusLine(S3, { state: "idle", last_success_at: ago(3) }, NOW)).toEqual({ tone: "ok", role: "status", text: "Last copy to the cloud: 3 hours ago." });
    expect(cloudStatusLine(S3, { state: "uploading", last_success_at: ago(3) }, NOW).text).toBe("A backup is being copied to the cloud.");
    const failed = cloudStatusLine(S3, { state: "idle", last_success_at: ago(30), last_failure: { at: ago(2), reason_code: "cloud_denied" } }, NOW);
    expect(failed.tone).toBe("problem");
    expect(failed.role).toBe("alert");
    expect(failed.text).toBe("The last copy to the cloud failed: the storage service refused the credentials. Check the access key and its permissions below, then test the connection. The backups on this server are kept, and the copy is tried again with the next backup.");
    // A success after the failure is the newer fact.
    expect(cloudStatusLine(S3, { state: "idle", last_success_at: ago(1), last_failure: { at: ago(2), reason_code: "cloud_denied" } }, NOW).tone).toBe("ok");
  });

  it("reads each refusal", () => {
    expect(destinationRefusal("invalid_backup_destination", "Enter the bucket's region, for example eu-west-1.", false)).toBe("Enter the bucket's region, for example eu-west-1.");
    expect(destinationRefusal("backup_destination_denied", "x", true)).toContain("refused these credentials");
    expect(destinationRefusal("backup_destination_not_found", "x", true)).toContain("no such bucket or container");
    expect(destinationRefusal("backup_destination_unreachable", "x", true)).toContain("outbound network");
    expect(destinationRefusal("validation_failed", undefined, false)).toContain("365");
    expect(destinationRefusal("backup_destination_lock_unavailable", "x", true)).toContain("Object Lock");
    expect(destinationRefusal("backup_destination_multipart_denied", "x", true)).toContain("multipart");
    expect(destinationRefusal("rate_limited", "x", true)).toContain("Six connection tests a minute");
    expect(destinationRefusal(undefined, undefined, true)).toBe("The test could not be run. Try again.");
    expect(destinationRefusal(undefined, undefined, false)).toBe("The destination was not saved. Try again.");
  });

  it("explains a passed test, with and without delete permission", () => {
    expect(testPassedSentence(true, 0)).toBe("The destination accepted a test copy and returned it. Save to copy every backup there.");
    expect(testPassedSentence(false, 0)).toContain("least-privilege setup");
    expect(testPassedSentence(false, 7)).toContain("Keep in the cloud needs delete permission");
  });

  it("fills in each provider's endpoint and reads day counts", () => {
    expect(defaultEndpoint("s3", "eu-west-1")).toBe("https://s3.eu-west-1.amazonaws.com");
    expect(defaultEndpoint("s3")).toBe("https://s3.us-east-1.amazonaws.com");
    expect(defaultEndpoint("gcs")).toBe("https://storage.googleapis.com");
    expect(defaultEndpoint("azure", "", "acme")).toBe("https://acme.blob.core.windows.net");
    expect(parseDays("30", 365)).toBe(30);
    expect(parseDays("366", 365)).toBeNull();
    expect(parseDays("0", 365)).toBe(0);
    expect(parseDays("366", 365)).toBeNull();
    expect(parseDays("-1", 365)).toBeNull();
    expect(parseDays("1.5", 365)).toBeNull();
  });

  it("writes a destination file without any secret", () => {
    const file = destinationFileTemplate(S3);
    expect(JSON.parse(file)).toEqual({ provider: "s3", endpoint: S3.endpoint, bucket: "acme-backups", region: "eu-west-1", prefix: "tunnex", access_key_id: "AKIAEXAMPLE", secret_access_key: "PUT-THE-SECRET-ACCESS-KEY-HERE" });
    const azure = JSON.parse(destinationFileTemplate({ ...OFF, configured: true, provider: "azure", endpoint: "https://acme.blob.core.windows.net", bucket: "backups", account_name: "acme", credentials_configured: true }));
    expect(azure.account_key).toBe("PUT-THE-ACCOUNT-KEY-HERE");
    expect(azure.access_key_id).toBeUndefined();
  });

  it("titles the two audit actions", () => {
    expect(auditActionLabel("control_plane.backup_destination_updated")).toBe("Cloud copy destination changed");
    expect(auditActionLabel("control_plane.backup_destination_tested")).toBe("Cloud copy destination tested");
    expect(auditChangeLabel({ action: "control_plane.backup_destination_updated", details: { provider: "s3", lock_days: 30 } })).toBe("Cloud copy destination changed · Amazon S3");
    expect(auditChangeLabel({ action: "control_plane.backup_destination_updated", details: { provider: "none", previous_provider: "azure" } })).toBe("Cloud copy destination changed · turned off");
    expect(auditChangeLabel({ action: "control_plane.backup_destination_tested", details: { provider: "gcs", result: "failed", reason_code: "cloud_denied" } })).toBe("Cloud copy destination tested · Google Cloud Storage, failed");
    expect(auditChangeLabel({ action: "control_plane.backup_destination_tested", details: { provider: "azure", result: "passed" } })).toBe("Cloud copy destination tested · Azure Blob Storage, passed");
  });
});

describe("BKP-UX-2 F1, F12: lock days, prefix, endpoint", () => {
  it("asks for the secret and a confirmation before lock days go up; Azure says nobody can undo it", async () => {
    mocks.destination = { ...OFF, configured: true, provider: "azure", endpoint: "https://acme.blob.core.windows.net", bucket: "backups", prefix: "tunnex-backups", account_name: "acme", credentials_configured: true, lock_days: 7 };
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Change destination" }));
    const key = () => part.getByLabelText("Storage account key") as HTMLInputElement;
    expect(key().required).toBe(false);
    fireEvent.change(part.getByLabelText("Lock each copy for (days)"), { target: { value: "90" } });
    expect(key().required).toBe(true);
    expect(part.getByTestId("backup-cloud-secret-again").textContent).toContain("lock days");
    fireEvent.change(key(), { target: { value: "a2V5" } });
    fireEvent.click(part.getByRole("button", { name: "Save" }));
    const confirm = await part.findByTestId("backup-cloud-confirm-lock");
    expect(confirm.textContent).toContain("Nobody, including the account owner, can delete or shorten");
    fireEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
    expect(part.queryByTestId("backup-cloud-confirm-lock")).toBeNull();
    expect(mocks.put).not.toHaveBeenCalled();
    // Lowering needs nothing extra.
    fireEvent.change(key(), { target: { value: "" } });
    fireEvent.change(part.getByLabelText("Lock each copy for (days)"), { target: { value: "3" } });
    expect(key().required).toBe(false);
    mocks.put.mockImplementationOnce(async (_p: string, init: { body: Record<string, unknown> }) => {
      expect(init.body.lock_days).toBe(3);
      expect(init.body.account_key).toBeUndefined();
      return { data: { ...(mocks.destination as HostBackupDestination), lock_days: 3 } };
    });
    fireEvent.click(part.getByRole("button", { name: "Save" }));
    expect((await part.findByTestId("backup-cloud-result")).textContent).toContain("Saved.");
    expect(part.queryByTestId("backup-cloud-confirm-lock")).toBeNull();
  });

  it("refuses more than 365 lock days and an empty prefix, and the endpoint follows the account name", async () => {
    mocks.destination = OFF;
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Set up cloud copies" }));
    expect((part.getByLabelText("Prefix") as HTMLInputElement).value).toBe("tunnex-backups");
    fireEvent.change(part.getByLabelText("Lock each copy for (days)"), { target: { value: "366" } });
    expect(part.getByText("Lock days is a whole number from 0 to 365.")).toBeTruthy();
    fireEvent.change(part.getByLabelText("Lock each copy for (days)"), { target: { value: "0" } });
    fireEvent.change(part.getByLabelText("Prefix"), { target: { value: " " } });
    expect(part.getByTestId("backup-cloud-prefix-required")).toBeTruthy();
    expect((part.getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(part.getByLabelText("Provider"), { target: { value: "azure" } });
    fireEvent.change(part.getByLabelText("Storage account name"), { target: { value: "acme" } });
    expect((part.getByLabelText("Endpoint") as HTMLInputElement).value).toBe("https://acme.blob.core.windows.net");
    // A typed endpoint is not replaced.
    fireEvent.change(part.getByLabelText("Endpoint"), { target: { value: "https://azurite.example.test" } });
    fireEvent.change(part.getByLabelText("Storage account name"), { target: { value: "other" } });
    expect((part.getByLabelText("Endpoint") as HTMLInputElement).value).toBe("https://azurite.example.test");
  });
});

describe("BKP-UX-2 D13: the Cloud copy part", () => {
  it("shows a saved destination, the last copy, the key note and the restore commands", async () => {
    show();
    const part = await cloud();
    expect((await part.findByTestId("backup-cloud-status")).textContent).toMatch(/^Last copy to the cloud: /);
    const facts = part.getByTestId("backup-cloud-destination").textContent ?? "";
    expect(facts).toContain("acme-backups/tunnex");
    expect(facts).toContain("locked for 30 days");
    expect(facts).toContain("The newest 14 scheduled copies");
    expect(part.getByTestId("backup-cloud-key-note").textContent).toBe(CLOUD_KEY_NOTE);
    expect(part.getByTestId("backup-cloud-list-command").textContent).toBe("./upgrade.sh --list-cloud");
    expect(part.getByTestId("backup-cloud-fetch-command").textContent).toBe("./upgrade.sh --fetch NAME");
    expect(part.getByTestId("backup-cloud-new-list-command").textContent).toBe("./upgrade.sh --list-cloud --destination-file /root/tunnex-backup-destination.json");
    expect(part.getByTestId("backup-cloud-new-fetch-command").textContent).toBe("./upgrade.sh --fetch NAME --destination-file /root/tunnex-backup-destination.json");
    expect(part.getByTestId("backup-cloud-destination-file").textContent).toContain("PUT-THE-SECRET-ACCESS-KEY-HERE");
    // Each backup in the list says whether it is in the cloud.
    expect(screen.getAllByTestId("backup-in-cloud")).toHaveLength(1);
    expect(screen.getByText("Not copied")).toBeTruthy();
  });

  it("says when cloud copies are off and offers to set them up; no Cloud column", async () => {
    mocks.destination = OFF;
    mocks.backups = backups({ items: [{ name: "tunnex-20261213T100000Z-manual.dump", kind: "manual", taken_at: ago(1), size_bytes: 10, verified: true }] });
    show();
    const part = await cloud();
    expect((await part.findByTestId("backup-cloud-status")).textContent).toBe("Cloud copies are off. The backups are kept on this server only.");
    expect(part.getByRole("button", { name: "Set up cloud copies" })).toBeTruthy();
    expect(part.queryByTestId("backup-cloud-list-command")).toBeNull();
    expect(screen.queryByText("Not copied")).toBeNull();
    expect(screen.queryByRole("columnheader", { name: "Cloud" })).toBeNull();
  });

  it("says the last failure and what to do", async () => {
    mocks.backups = backups({ cloud: { state: "idle", last_success_at: ago(48), last_failure: { at: ago(1), reason_code: "cloud_unreachable" } } });
    show();
    const status = await (await cloud()).findByTestId("backup-cloud-status");
    expect(status.getAttribute("role")).toBe("alert");
    expect(status.textContent).toContain("could not be reached from this server");
    expect(status.textContent).toContain("tried again with the next backup");
  });

  it("sets up S3: the secret is sent once, never shown, and the saved state follows", async () => {
    mocks.destination = OFF;
    mocks.put.mockImplementation(async (path: string, init: { body: Record<string, unknown> }) => {
      expect(path).toBe("/api/v1/admin/backups/destination");
      expect(init.body).toEqual({ provider: "s3", endpoint: "https://s3.eu-west-1.amazonaws.com", bucket: "acme-backups", prefix: "tunnex-backups", lock_days: 30, keep_in_cloud: 0, region: "eu-west-1", access_key_id: "AKIAEXAMPLE", secret_access_key: "typed-secret" });
      return { data: { ...S3, keep_in_cloud: 0 } };
    });
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Set up cloud copies" }));
    fireEvent.change(part.getByLabelText("Region"), { target: { value: "eu-west-1" } });
    // F12: the filled-in endpoint follows the region while it is still the default.
    expect((part.getByLabelText("Endpoint") as HTMLInputElement).value).toBe("https://s3.eu-west-1.amazonaws.com");
    fireEvent.change(part.getByLabelText("Bucket"), { target: { value: "acme-backups" } });
    fireEvent.change(part.getByLabelText("Access key ID"), { target: { value: "AKIAEXAMPLE" } });
    fireEvent.change(part.getByLabelText("Secret access key"), { target: { value: "typed-secret" } });
    fireEvent.change(part.getByLabelText("Lock each copy for (days)"), { target: { value: "30" } });
    fireEvent.click(part.getByRole("button", { name: "Save" }));
    // F1: raising lock days (here from none) is confirmed in place, with the date.
    const confirm = await part.findByTestId("backup-cloud-confirm-lock");
    const until = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "numeric", month: "long", year: "numeric" }).format(new Date(Date.now() + 30 * 86400000));
    expect(confirm.textContent).toContain(until);
    expect(confirm.textContent).toContain("The bucket owner can remove a governance lock");
    expect(mocks.put).not.toHaveBeenCalled();
    fireEvent.click(within(confirm).getByRole("button", { name: /^Lock copies until/ }));
    expect((await part.findByTestId("backup-cloud-result")).textContent).toBe("Saved. The next verified backup is copied to this destination, encrypted.");
    expect(part.getByTestId("backup-cloud-destination")).toBeTruthy();
    expect(document.body.textContent).not.toContain("typed-secret");
  });

  it("keeps the saved secret for the same destination, and asks again when the destination changes", async () => {
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Change destination" }));
    const secret = part.getByLabelText("Secret access key") as HTMLInputElement;
    expect(secret.placeholder).toBe("Saved. Type a new one to replace it.");
    expect(secret.required).toBe(false);
    expect(secret.value).toBe("");
    fireEvent.change(part.getByLabelText("Bucket"), { target: { value: "other-bucket" } });
    expect((part.getByLabelText("Secret access key") as HTMLInputElement).required).toBe(true);
    expect(part.getByTestId("backup-cloud-secret-again")).toBeTruthy();
    // Saved unchanged without typing the secret: no secret is sent.
    fireEvent.change(part.getByLabelText("Bucket"), { target: { value: "acme-backups" } });
    mocks.put.mockImplementation(async (_path: string, init: { body: Record<string, unknown> }) => {
      expect(init.body.secret_access_key).toBeUndefined();
      return { data: S3 };
    });
    fireEvent.click(part.getByRole("button", { name: "Save" }));
    await part.findByTestId("backup-cloud-result");
    expect(mocks.put).toHaveBeenCalledTimes(1);
  });

  it("shows only the chosen provider's fields; GCS cannot lock per copy", async () => {
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Change destination" }));
    fireEvent.change(part.getByLabelText("Provider"), { target: { value: "gcs" } });
    expect((part.getByLabelText("Endpoint") as HTMLInputElement).value).toBe("https://storage.googleapis.com");
    expect(part.getByLabelText("HMAC access key ID")).toBeTruthy();
    expect((part.getByLabelText("Lock each copy for (days)") as HTMLInputElement).disabled).toBe(true);
    expect(part.getByTestId("backup-cloud-gcs-lock").textContent).toContain("retention policy");
    fireEvent.change(part.getByLabelText("Provider"), { target: { value: "azure" } });
    expect(part.getByLabelText("Container")).toBeTruthy();
    expect(part.getByTestId("backup-cloud-azure-lock").textContent).toContain("by anyone, you included");
    expect(part.getByLabelText("Storage account name")).toBeTruthy();
    expect(part.getByLabelText("Storage account key")).toBeTruthy();
    expect(part.queryByLabelText("Access key ID")).toBeNull();
    expect(part.queryByLabelText("Region")).toBeNull();
    fireEvent.change(part.getByLabelText("Storage account name"), { target: { value: "acme" } });
    fireEvent.change(part.getByLabelText("Scheduled copies to keep in the cloud (0 keeps all)"), { target: { value: "400" } });
    expect(part.getByText("Keep in the cloud is a whole number from 0 to 365.")).toBeTruthy();
    expect((part.getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("tests the connection and says what it found", async () => {
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Change destination" }));
    mocks.post.mockImplementationOnce(async (path: string) => {
      expect(path).toBe("/api/v1/admin/backups/destination/test");
      return { data: { ok: true, can_delete: false } };
    });
    fireEvent.click(part.getByRole("button", { name: "Test connection" }));
    expect((await part.findByTestId("backup-cloud-result")).textContent).toContain("least-privilege setup");
    expect((await part.findByTestId("backup-cloud-result")).textContent).toContain("Keep in the cloud needs delete permission");
    mocks.post.mockImplementationOnce(async () => ({ error: { error: { code: "backup_destination_denied", message: "x" } } }));
    fireEvent.click(part.getByRole("button", { name: "Test connection" }));
    await waitFor(() => expect(part.getByTestId("backup-cloud-result").textContent).toContain("refused these credentials"));
    expect(part.getByTestId("backup-cloud-result").getAttribute("role")).toBe("alert");
    expect(mocks.put).not.toHaveBeenCalled();
  });

  it("names the field the server refused", async () => {
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Change destination" }));
    mocks.put.mockImplementationOnce(async () => ({ error: { error: { code: "invalid_backup_destination", message: "Enter the bucket's region, for example eu-west-1." } } }));
    fireEvent.click(part.getByRole("button", { name: "Save" }));
    expect((await part.findByTestId("backup-cloud-result")).textContent).toBe("Enter the bucket's region, for example eu-west-1.");
    expect(part.getByTestId("backup-cloud-form")).toBeTruthy();
  });

  it("turns cloud copies off only after a confirmation that says the copies stay", async () => {
    show();
    const part = await cloud();
    fireEvent.click(await part.findByRole("button", { name: "Turn off cloud copies" }));
    const confirm = part.getByTestId("backup-cloud-confirm-off");
    expect(confirm.textContent).toContain("The copies already in the cloud stay there.");
    fireEvent.click(within(confirm).getByRole("button", { name: "Keep them on" }));
    expect(mocks.put).not.toHaveBeenCalled();
    fireEvent.click(part.getByRole("button", { name: "Turn off cloud copies" }));
    mocks.put.mockImplementationOnce(async (_path: string, init: { body: Record<string, unknown> }) => {
      expect(init.body).toEqual({ provider: "none" });
      return { data: OFF };
    });
    fireEvent.click(within(part.getByTestId("backup-cloud-confirm-off")).getByRole("button", { name: "Turn off" }));
    expect((await part.findByTestId("backup-cloud-result")).textContent).toContain("Tunnex does not delete them");
    expect(part.getByTestId("backup-cloud-status").textContent).toBe("Cloud copies are off. The backups are kept on this server only.");
  });

  it("says when the settings cannot be read, with Retry", async () => {
    mocks.destinationError = { error: { error: { code: "backup_destination_unreadable", message: "The saved cloud copy destination cannot be opened with this server's master key. Enter the destination again and save it." } } };
    show();
    const part = await cloud();
    expect(await part.findByText(/cannot be opened with this server's master key/)).toBeTruthy();
    mocks.destinationError = null;
    fireEvent.click(part.getByRole("button", { name: /retry/i }));
    expect(await part.findByTestId("backup-cloud-destination")).toBeTruthy();
  });
});
