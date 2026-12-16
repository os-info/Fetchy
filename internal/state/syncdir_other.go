//go:build !unix

package state

// Windows cannot fsync a directory handle; rename durability is the
// filesystem's.
func syncDirUnsupported(error) bool { return true }
