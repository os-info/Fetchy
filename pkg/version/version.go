package version

import "fmt"

// These are overridden via ldflags at build time (make VERSION=… / build-release.sh).
var (
	Version   = "1.4.4"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

func GetVersionInfo() string {
	return fmt.Sprintf("fetchy %s (commit: %s, built: %s)\nBuilt by osinfo.com. License: Apache-2.0.", Version, GitCommit, BuildTime)
}
