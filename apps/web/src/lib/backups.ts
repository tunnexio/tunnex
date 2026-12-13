import { api, type BackupSchedule } from "./api";

// BKP-UX-1 D11: the three requests of the Backups section, and nothing else: there is no download,
// restore or delete to ask for.

export function readBackups() {
  return api.GET("/api/v1/admin/backups");
}

/** Ask the server for a verified backup now. The request carries nothing. */
export function requestBackup() {
  return api.POST("/api/v1/admin/backups", {});
}

/** Save how often a scheduled backup is taken and how many are kept. */
export function saveBackupSchedule(schedule: BackupSchedule, keep: number) {
  return api.PUT("/api/v1/admin/backups/schedule", { body: { schedule, keep } });
}
