package backupcloud

import (
	"regexp"
	"strings"
)

// BKP-UX-2 D7. Object names come only from backup names the host writes:
// tunnex-<UTC stamp>-<kind>[-N].dump or .manifest.json, where kind is manual,
// scheduled, prerestore or an upgrade request id.
var backupName = regexp.MustCompile(`^tunnex-[0-9]{8}T[0-9]{6}Z-(manual|scheduled|prerestore|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(-[1-9][0-9]{0,3})?\.(dump|manifest\.json)$`)

var scheduledName = regexp.MustCompile(`^tunnex-[0-9]{8}T[0-9]{6}Z-scheduled(-[1-9][0-9]{0,3})?\.dump$`)

// ValidName reports whether name is a backup dump or manifest name.
func ValidName(name string) bool { return len(name) <= 128 && backupName.MatchString(name) }

// IsDump reports whether name is a valid dump name.
func IsDump(name string) bool { return ValidName(name) && strings.HasSuffix(name, ".dump") }

// IsScheduled reports whether name is a scheduled backup's dump.
func IsScheduled(name string) bool { return scheduledName.MatchString(name) }

// ManifestOf is the manifest name of a dump name.
func ManifestOf(dump string) string { return strings.TrimSuffix(dump, ".dump") + ".manifest.json" }

// objectName is the object key's last part for a backup file name.
func objectName(name string) string { return name + ".enc" }
