import { api } from "./api";
import type { HostBackupDestinationInput } from "./backupcloudview";

// BKP-UX-2 D13: the three requests of the "Cloud copy" part. A secret is sent only when it was typed,
// and never read back: the server answers whether one is saved.

export function readDestination() {
  return api.GET("/api/v1/admin/backups/destination");
}

/** Save the destination, or turn cloud copies off with provider "none". */
export function saveDestination(body: HostBackupDestinationInput) {
  return api.PUT("/api/v1/admin/backups/destination", { body });
}

/** Write, read back and delete a small test object with this destination, without saving it. */
export function testDestination(body: HostBackupDestinationInput) {
  return api.POST("/api/v1/admin/backups/destination/test", { body });
}
