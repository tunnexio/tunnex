package hostupgrade

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BKP-UX-2 D12/F4. The host writes the cloud copy's state to its own file,
// `backups-cloud`, beside the index in the status directory, once it has
// copied, or tried to copy, a backup. Only the copy writes it, so it never
// races the index's writers, and the BKP-UX-1 index is unchanged.

const (
	CloudStateIdle      = "idle"
	CloudStateUploading = "uploading"
	cloudReasonFallback = "cloud_failed"
)

var cloudReasons = map[string]bool{"cloud_denied": true, "cloud_not_found": true, "cloud_unreachable": true,
	"cloud_too_large": true, "cloud_integrity_failed": true, "cloud_key_mismatch": true, "cloud_failed": true,
	"cloud_destination_invalid": true, "cloud_too_many_objects": true}

const backupCloudName = "backups-cloud"

// BackupCloud reads the host's cloud copy state. Nil, without error, when the
// host wrote none (cloud copies off, or a BKP-UX-1 host).
func (s *Service) BackupCloud() (*BackupCloud, error) {
	if !s.Available() {
		return nil, ErrUnavailable
	}
	path := filepath.Join(filepath.Dir(s.statusPath), backupCloudName)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBackupIndexBytes {
		return nil, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBackupIndexBytes+1))
	if err != nil || len(raw) > maxBackupIndexBytes {
		return nil, ErrInvalid
	}
	var index cloudIndex
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		if key, value, ok := strings.Cut(scanner.Text(), "="); ok {
			readCloudLine(&index, key, value)
		}
	}
	if scanner.Err() != nil {
		return nil, ErrInvalid
	}
	if index.cloud == nil {
		index.cloud = &BackupCloud{State: CloudStateIdle, Items: map[string]time.Time{}}
	}
	finishCloud(&index)
	return index.cloud, nil
}

type cloudIndex struct{ cloud *BackupCloud }

// BackupCloud is the sanitized cloud copy state.
type BackupCloud struct {
	State             string
	UpdatedAt         time.Time
	LastSuccessAt     time.Time
	LastFailureAt     time.Time
	LastFailureReason string
	// Items maps a listed dump's name to when its dump and manifest were both
	// confirmed in the cloud.
	Items map[string]time.Time

	seen          map[string]bool
	failureReason string
}

// At is the view at now: a copy that has not refreshed the index for fifteen
// minutes is not running any more.
func (c *BackupCloud) At(now time.Time) BackupCloud {
	out := *c
	if out.State == CloudStateUploading && (out.UpdatedAt.IsZero() || now.Sub(out.UpdatedAt) > staleBackupRequestAfter) {
		out.State = CloudStateIdle
	}
	return out
}

// readCloudLine takes the cloud keys of the index. It returns false for any
// other key, which the BKP-UX-1 reader then handles.
func readCloudLine(index *cloudIndex, key, value string) bool {
	if !strings.HasPrefix(key, "cloud_") {
		return false
	}
	if index.cloud == nil {
		index.cloud = &BackupCloud{State: CloudStateIdle, Items: map[string]time.Time{}, seen: map[string]bool{}}
	}
	c := index.cloud
	if key == "cloud_item" {
		name, at, ok := strings.Cut(value, "|")
		if !ok || strings.Contains(at, "|") || !backupDumpName(name) || len(c.Items) >= MaxBackupItems {
			return true
		}
		when, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return true
		}
		if _, dup := c.Items[name]; !dup {
			c.Items[name] = when.UTC()
		}
		return true
	}
	if c.seen[key] || !backupValue(value) {
		return true
	}
	accepted := true
	parseTime := func(dst *time.Time) bool {
		at, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return false
		}
		*dst = at.UTC()
		return true
	}
	switch key {
	case "cloud_state":
		if accepted = value == CloudStateIdle || value == CloudStateUploading; accepted {
			c.State = value
		}
	case "cloud_updated_at":
		accepted = parseTime(&c.UpdatedAt)
	case "cloud_last_success_at":
		accepted = parseTime(&c.LastSuccessAt)
	case "cloud_last_failure_at":
		accepted = parseTime(&c.LastFailureAt)
	case "cloud_last_failure_reason":
		c.failureReason = value
	default:
		accepted = false
	}
	if accepted {
		c.seen[key] = true
	}
	return true
}

// finishCloud settles what depends on more than one line.
func finishCloud(index *cloudIndex) {
	c := index.cloud
	if c == nil {
		return
	}
	if !c.LastFailureAt.IsZero() {
		if cloudReasons[c.failureReason] {
			c.LastFailureReason = c.failureReason
		} else {
			c.LastFailureReason = cloudReasonFallback
		}
	}
	c.seen, c.failureReason = nil, ""
}
