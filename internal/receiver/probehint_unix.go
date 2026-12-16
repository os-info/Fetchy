//go:build linux || darwin || freebsd

package receiver

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// dataExtents walks SEEK_DATA / SEEK_HOLE up to end. A file system without
// hole support reports the whole file as data, which is still correct.
func dataExtents(f *os.File, end int64) ([][2]int64, bool) {
	var ext [][2]int64
	off := int64(0)
	for off < end {
		if len(ext) >= maxHintExtents {
			return nil, false
		}
		d, err := f.Seek(off, unix.SEEK_DATA)
		if err != nil {
			if errors.Is(err, syscall.ENXIO) {
				break // only a hole from off to EOF
			}
			return nil, false
		}
		if d >= end {
			break
		}
		h, err := f.Seek(d, unix.SEEK_HOLE)
		if err != nil {
			return nil, false
		}
		if h > end {
			h = end
		}
		if h <= d {
			return nil, false
		}
		ext = append(ext, [2]int64{d, h})
		off = h
	}
	return ext, true
}
