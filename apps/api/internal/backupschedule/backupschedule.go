// Package backupschedule is the deployment's scheduled-backup setting
// (BKP-UX-1 D9, D10): how often the server takes a verified backup by itself
// and how many scheduled backups it keeps. The console writes it, and the
// host's daily timer reads it through `backupctl schedule`.
package backupschedule

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	Off     = "off"
	Daily   = "daily"
	Weekly  = "weekly"
	Monthly = "monthly"

	MinKeep     = 1
	MaxKeep     = 90
	DefaultKeep = 7

	// SettingKey is the row in system_settings. Its value is `<schedule>:<keep>`,
	// one value so the two are always saved together.
	SettingKey = "backup_schedule"

	// AuditAction is the deployment audit action of a changed setting.
	AuditAction = "control_plane.backup_schedule_updated"
)

type Setting struct {
	Schedule string
	Keep     int
}

// Default is what an install that never saved the setting has: a new install
// and an upgraded one both start at daily, keep 7, with no row.
func Default() Setting { return Setting{Schedule: Daily, Keep: DefaultKeep} }

func (s Setting) Valid() bool {
	switch s.Schedule {
	case Off, Daily, Weekly, Monthly:
	default:
		return false
	}
	return s.Keep >= MinKeep && s.Keep <= MaxKeep
}

func (s Setting) Encode() string { return s.Schedule + ":" + strconv.Itoa(s.Keep) }

// Parse reads a stored value. Only the exact form Encode writes is accepted.
func Parse(value string) (Setting, bool) {
	schedule, keepText, ok := strings.Cut(value, ":")
	if !ok {
		return Setting{}, false
	}
	keep, err := strconv.Atoi(keepText)
	if err != nil {
		return Setting{}, false
	}
	s := Setting{Schedule: schedule, Keep: keep}
	if !s.Valid() || s.Encode() != value {
		return Setting{}, false
	}
	return s, true
}

type Reader interface {
	GetSystemSetting(ctx context.Context, key string) (string, error)
}

// Read returns the saved setting, or the default when none was saved or the
// stored value is not understood. A database error is returned as it is.
func Read(ctx context.Context, q Reader) (Setting, error) {
	value, err := q.GetSystemSetting(ctx, SettingKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Default(), nil
		}
		return Setting{}, err
	}
	if s, ok := Parse(value); ok {
		return s, nil
	}
	return Default(), nil
}
