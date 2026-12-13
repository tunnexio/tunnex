package hostupgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const cloudStatus = `cloud_state=uploading
cloud_updated_at=2026-12-13T10:05:00Z
cloud_last_success_at=2026-12-13T10:01:00Z
cloud_last_failure_at=2026-12-12T10:01:00Z
cloud_last_failure_reason=cloud_denied
cloud_item=tunnex-20261213T100000Z-scheduled.dump|2026-12-13T10:01:00Z
cloud_item=tunnex-20261212T090000Z-manual.dump|2026-12-12T09:03:00Z
`

func writeCloudStatus(t *testing.T, statusDir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(statusDir, "backups-cloud"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// BKP-UX-2 D12/F4: the cloud copy's state is its own file beside the index,
// written only by the copy, so it never races the index's writers.
func TestBackupCloudReadsItsOwnFile(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeIndex(t, status, sampleIndex)
	writeCloudStatus(t, status, cloudStatus)
	c, err := svc.BackupCloud()
	if err != nil || c == nil {
		t.Fatalf("cloud view %v %v", c, err)
	}
	if c.State != CloudStateUploading || !c.LastSuccessAt.Equal(time.Date(2026, 12, 13, 10, 1, 0, 0, time.UTC)) || c.LastFailureReason != "cloud_denied" {
		t.Fatalf("cloud view %+v", c)
	}
	if at, ok := c.Items["tunnex-20261213T100000Z-scheduled.dump"]; !ok || !at.Equal(time.Date(2026, 12, 13, 10, 1, 0, 0, time.UTC)) || len(c.Items) != 2 {
		t.Fatalf("cloud items %v", c.Items)
	}
	// The BKP-UX-1 index is read exactly as before, and ignores cloud keys put in it.
	writeIndex(t, status, sampleIndex+cloudStatus)
	index, err := svc.Backups()
	if err != nil || len(index.Items) != 3 {
		t.Fatalf("index: %+v %v", index, err)
	}
}

func TestBackupCloudAbsentOrUnreadable(t *testing.T) {
	svc, _, status := backupBridge(t)
	if c, err := svc.BackupCloud(); err != nil || c != nil {
		t.Fatalf("no file: %v %v", c, err)
	}
	writeCloudStatus(t, status, strings.Repeat("cloud_item=x\n", 3000))
	if c, err := svc.BackupCloud(); err == nil || c != nil {
		t.Fatal("an oversized file was read")
	}
	if c, err := New("", "", nil).BackupCloud(); err == nil || c != nil {
		t.Fatal("read without a bridge")
	}
}

func TestBackupCloudDropsMalformedLines(t *testing.T) {
	svc, _, status := backupBridge(t)
	writeCloudStatus(t, status, strings.Join([]string{
		"cloud_state=exploding",
		"cloud_state=idle",
		"cloud_updated_at=yesterday",
		"cloud_last_failure_at=2026-12-12T10:01:00Z",
		"cloud_last_failure_reason=rm -rf /",
		"cloud_item=../etc/passwd|2026-12-13T10:01:00Z",
		"cloud_item=tunnex-20261213T100000Z-scheduled.dump",
		"cloud_item=tunnex-20261213T100000Z-scheduled.dump|not-a-time",
		"cloud_item=tunnex-20261213T100000Z-scheduled.dump|2026-12-13T10:01:00Z|extra",
		"cloud_item=tunnex-20261213T100000Z-scheduled.manifest.json|2026-12-13T10:01:00Z",
		"cloud_item=tunnex-20261212T090000Z-manual.dump|2026-12-12T09:03:00Z",
		"cloud_secret=AKIA",
		"dir=/etc",
	}, "\n")+"\n")
	c, err := svc.BackupCloud()
	if err != nil || c == nil || c.State != CloudStateIdle || !c.UpdatedAt.IsZero() {
		t.Fatalf("cloud view %+v %v", c, err)
	}
	if c.LastFailureReason != "cloud_failed" || len(c.Items) != 1 {
		t.Fatalf("reason %q items %v", c.LastFailureReason, c.Items)
	}
	for _, reason := range []string{"cloud_destination_invalid", "cloud_too_many_objects"} {
		writeCloudStatus(t, status, "cloud_last_failure_at=2026-12-12T10:01:00Z\ncloud_last_failure_reason="+reason+"\n")
		if c, _ := svc.BackupCloud(); c.LastFailureReason != reason {
			t.Fatalf("%s read as %q", reason, c.LastFailureReason)
		}
	}
}

func TestCloudItemsAreBounded(t *testing.T) {
	svc, _, status := backupBridge(t)
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString("cloud_item=tunnex-20261213T1000" + twoDigits(i) + "Z-manual.dump|2026-12-13T10:01:00Z\n")
	}
	writeCloudStatus(t, status, b.String())
	c, err := svc.BackupCloud()
	if err != nil || c == nil || len(c.Items) != MaxBackupItems {
		t.Fatalf("items err %v", err)
	}
}

func twoDigits(i int) string { return string(rune('0'+i/10)) + string(rune('0'+i%10)) }

// A copy that stopped refreshing its state for fifteen minutes is not running.
func TestStaleUploadReadsIdle(t *testing.T) {
	c := &BackupCloud{State: CloudStateUploading, UpdatedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	if c.At(time.Date(2026, 12, 13, 10, 14, 0, 0, time.UTC)).State != CloudStateUploading {
		t.Fatal("a live upload read idle")
	}
	if c.At(time.Date(2026, 12, 13, 10, 16, 0, 0, time.UTC)).State != CloudStateIdle {
		t.Fatal("a dead upload read uploading")
	}
	if (&BackupCloud{State: CloudStateUploading}).At(time.Now()).State != CloudStateIdle {
		t.Fatal("an upload with no time read uploading")
	}
}
