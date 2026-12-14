package metrics

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
)

// BKP-UX-3 D13: backup health for monitoring, read from the host's index at
// scrape time without side effects. No path, file name, host name,
// organization or secret is a label or a value; the only label is a bounded
// state. The same "no evidence" rule as the alerts: a server without the host
// bridge (Kubernetes) emits no backup series, and an index the host never
// wrote, or cannot be read, emits only availability 0. A timestamp is emitted
// only when the host recorded one.

// BackupIndexFunc reads the host's index (hostupgrade.Service.BackupIndex).
type BackupIndexFunc func() (hostupgrade.Backups, error)

// BackupSettingsFunc reports whether scheduled backups and the restore test are
// turned on; ok is false when the settings cannot be read.
type BackupSettingsFunc func() (scheduleOn, restoreTestOn, ok bool)

var backupStates = []string{hostupgrade.BackupStateIdle, hostupgrade.BackupStateRunning, hostupgrade.BackupStateFailed}

type backupCollector struct {
	read                                                   BackupIndexFunc
	settings                                               BackupSettingsFunc
	available, lastSuccess, lastTest, lastTestOK, stateOne *prometheus.Desc
	scheduleOn, restoreTestOn                              *prometheus.Desc
}

// RegisterBackup adds the backup collector to reg. read and settings may be nil.
func RegisterBackup(reg *prometheus.Registry, read BackupIndexFunc, settings BackupSettingsFunc) {
	reg.MustRegister(&backupCollector{
		read: read, settings: settings,
		available: prometheus.NewDesc("tunnex_backup_status_available",
			"1 when the control plane reads the backup state its server writes; 0 when the server's backup bridge exists and the state was never written or cannot be read. Absent where there is no bridge (Kubernetes).", nil, nil),
		lastSuccess: prometheus.NewDesc("tunnex_backup_last_success_timestamp_seconds",
			"Unix time of the newest verified backup. Absent when none is recorded.", nil, nil),
		lastTest: prometheus.NewDesc("tunnex_backup_last_restore_test_timestamp_seconds",
			"Unix time the last restore test finished. Absent when none is recorded.", nil, nil),
		lastTestOK: prometheus.NewDesc("tunnex_backup_last_restore_test_success",
			"1 when the last restore test passed, 0 when it failed. Absent when no restore test is recorded.", nil, nil),
		stateOne: prometheus.NewDesc("tunnex_backup_state",
			"The backup state of the server: exactly one of idle, running and failed is 1. A backup refused because an upgrade was running is not a failure.", []string{"state"}, nil),
		scheduleOn: prometheus.NewDesc("tunnex_backup_schedule_enabled",
			"1 when scheduled backups are on (Daily, Weekly or Monthly), 0 when Off.", nil, nil),
		restoreTestOn: prometheus.NewDesc("tunnex_backup_restore_test_enabled",
			"1 when the restore test is on (Weekly or Monthly), 0 when Off.", nil, nil),
	})
}

func (c *backupCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{c.available, c.lastSuccess, c.lastTest, c.lastTestOK, c.stateOne, c.scheduleOn, c.restoreTestOn} {
		ch <- d
	}
}

func (c *backupCollector) Collect(ch chan<- prometheus.Metric) {
	if c.read == nil {
		return
	}
	index, err := c.read()
	if errors.Is(err, hostupgrade.ErrUnavailable) {
		return
	}
	if err != nil || index.UpdatedAt.IsZero() {
		ch <- prometheus.MustNewConstMetric(c.available, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.available, prometheus.GaugeValue, 1)
	if !index.LastSuccessAt.IsZero() {
		ch <- prometheus.MustNewConstMetric(c.lastSuccess, prometheus.GaugeValue, float64(index.LastSuccessAt.Unix()))
	}
	if rt := index.RestoreTest; !rt.At.IsZero() && rt.Result != "" {
		ch <- prometheus.MustNewConstMetric(c.lastTest, prometheus.GaugeValue, float64(rt.At.Unix()))
		ok := 0.0
		if rt.Result == hostupgrade.RestoreTestPassed {
			ok = 1
		}
		ch <- prometheus.MustNewConstMetric(c.lastTestOK, prometheus.GaugeValue, ok)
	}
	state := index.State
	if state == hostupgrade.BackupStateFailed && index.ReasonCode == "upgrade_running" {
		state = hostupgrade.BackupStateIdle
	}
	for _, s := range backupStates {
		v := 0.0
		if state == s {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.stateOne, prometheus.GaugeValue, v, s)
	}
	if c.settings != nil {
		if scheduleOn, restoreTestOn, ok := c.settings(); ok {
			ch <- prometheus.MustNewConstMetric(c.scheduleOn, prometheus.GaugeValue, boolGauge(scheduleOn))
			ch <- prometheus.MustNewConstMetric(c.restoreTestOn, prometheus.GaugeValue, boolGauge(restoreTestOn))
		}
	}
}

func boolGauge(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
