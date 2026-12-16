//go:build !(linux || darwin || freebsd)

package receiver

import "os"

// dataExtents is unknown on this platform: every piece may match.
func dataExtents(_ *os.File, _ int64) ([][2]int64, bool) {
	return nil, false
}
