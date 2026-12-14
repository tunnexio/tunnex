package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
)

func backupScrape(t *testing.T, read BackupIndexFunc, settings BackupSettingsFunc) string {
	t.Helper()
	reg := prometheus.NewRegistry()
	RegisterBackup(reg, read, settings)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range families {
		for _, m := range f.GetMetric() {
			b.WriteString(f.GetName())
			for _, l := range m.GetLabel() {
				b.WriteString("{" + l.GetName() + "=" + l.GetValue() + "}")
			}
			b.WriteString(" ")
			b.WriteString(strings.TrimSpace(strings.TrimPrefix(m.GetGauge().String(), "value:")))
			b.WriteString("\n")
		}
	}
	return b.String()
}

var (
	metricSuccess = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	metricTested  = time.Date(2026, 12, 13, 3, 10, 0, 0, time.UTC)
)

func on() (bool, bool, bool) { return true, true, true }

// BKP-UX-3 D13: the backup series as a monitoring system sees them.
func TestBackupMetrics(t *testing.T) {
	got := backupScrape(t, func() (hostupgrade.Backups, error) {
		return hostupgrade.Backups{State: "failed", ReasonCode: "backup_failed", Directory: "/opt/secret-dir/backups", LastSuccessAt: metricSuccess, UpdatedAt: metricSuccess,
			RestoreTest: hostupgrade.RestoreTestRecord{At: metricTested, Result: "passed", Dump: "tunnex-20261213T030000Z-scheduled.dump"}}, nil
	}, on)
	for _, want := range []string{
		"tunnex_backup_status_available 1",
		"tunnex_backup_last_success_timestamp_seconds 1.797156e+09",
		"tunnex_backup_last_restore_test_timestamp_seconds 1.7971314e+09",
		"tunnex_backup_last_restore_test_success 1",
		"tunnex_backup_state{state=failed} 1",
		"tunnex_backup_state{state=idle} 0",
		"tunnex_backup_state{state=running} 0",
		"tunnex_backup_schedule_enabled 1",
		"tunnex_backup_restore_test_enabled 1",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "secret-dir") || strings.Contains(got, "tunnex-2026") {
		t.Fatalf("a path or file name reached the metrics:\n%s", got)
	}
	// A failed test is 0; no test and no success are absent, not 0; settings off are 0;
	// unreadable settings are absent.
	got = backupScrape(t, func() (hostupgrade.Backups, error) {
		return hostupgrade.Backups{State: "idle", UpdatedAt: metricSuccess, RestoreTest: hostupgrade.RestoreTestRecord{At: metricTested, Result: "failed"}}, nil
	}, func() (bool, bool, bool) { return false, false, true })
	if !strings.Contains(got, "tunnex_backup_last_restore_test_success 0\n") || strings.Contains(got, "last_success_timestamp") ||
		!strings.Contains(got, "tunnex_backup_schedule_enabled 0\n") || !strings.Contains(got, "tunnex_backup_restore_test_enabled 0\n") {
		t.Fatalf("failed test:\n%s", got)
	}
	got = backupScrape(t, func() (hostupgrade.Backups, error) {
		return hostupgrade.Backups{State: "idle", UpdatedAt: metricSuccess}, nil
	},
		func() (bool, bool, bool) { return false, false, false })
	if strings.Contains(got, "restore_test_timestamp") || strings.Contains(got, "restore_test_success") || strings.Contains(got, "_enabled") {
		t.Fatalf("no test, settings unreadable:\n%s", got)
	}
	// A backup refused because an upgrade ran is not a failure (as the alert).
	got = backupScrape(t, func() (hostupgrade.Backups, error) {
		return hostupgrade.Backups{State: "failed", ReasonCode: "upgrade_running", UpdatedAt: metricSuccess}, nil
	}, nil)
	if !strings.Contains(got, "tunnex_backup_state{state=idle} 1\n") || !strings.Contains(got, "tunnex_backup_state{state=failed} 0\n") {
		t.Fatalf("upgrade refusal:\n%s", got)
	}
}

// No bridge (Kubernetes): no backup series at all. An index never written or
// unreadable: only the availability gauge, at 0.
func TestBackupMetricsWithoutEvidence(t *testing.T) {
	if got := backupScrape(t, func() (hostupgrade.Backups, error) { return hostupgrade.Backups{}, hostupgrade.ErrUnavailable }, on); got != "" {
		t.Fatalf("no bridge emitted:\n%s", got)
	}
	if got := backupScrape(t, nil, on); got != "" {
		t.Fatalf("no reader emitted:\n%s", got)
	}
	if got := backupScrape(t, func() (hostupgrade.Backups, error) { return hostupgrade.Backups{}, hostupgrade.ErrInvalid }, on); got != "tunnex_backup_status_available 0\n" {
		t.Fatalf("unreadable index emitted:\n%s", got)
	}
	if got := backupScrape(t, func() (hostupgrade.Backups, error) { return hostupgrade.Backups{State: "idle"}, nil }, on); got != "tunnex_backup_status_available 0\n" {
		t.Fatalf("index never written emitted:\n%s", got)
	}
}
