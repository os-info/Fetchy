package receiver

import "os"

// truncateUp extends f to size (sparse); a larger file is left for the
// caller to cut. Failure is not fatal: writes extend the file anyway.
func truncateUp(f *os.File, size int64) error {
	if info, err := f.Stat(); err == nil && info.Size() >= size {
		return nil
	}
	_ = f.Truncate(size)
	return nil
}
