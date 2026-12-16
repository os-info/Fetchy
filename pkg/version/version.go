package version

import (
	"fmt"
	"regexp"
	"strings"
)

// These are set via -ldflags -X at build time (Makefile / scripts/build-release.sh).
// The git tag is the source of truth; nothing here is a release number.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

var semverLike = regexp.MustCompile(`^[0-9]+\.[0-9]+`)

// Display returns Version with exactly one leading "v" when it looks like
// SemVer (v1.4.4, v1.4.4-13-g79b69bd-dirty); other values (dev, agent, a
// bare SHA from git describe --always) are returned unchanged.
func Display() string {
	v := strings.TrimPrefix(Version, "v")
	if semverLike.MatchString(v) {
		return "v" + v
	}
	return Version
}

// String is the one-line identity: "fetchy v1.4.4 (abc1234, built 2026-11-02T10:00:00Z)".
func String() string {
	return fmt.Sprintf("fetchy %s (%s, built %s)", Display(), Commit, BuildDate)
}
