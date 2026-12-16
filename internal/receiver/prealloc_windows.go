//go:build windows

package receiver

import (
	"errors"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllocationInfo is FILE_ALLOCATION_INFO: the allocation size to reserve.
type fileAllocationInfo struct {
	AllocationSize int64
}

// preallocate reserves space for [0,size) with SetFileInformationByHandle
// (FileAllocationInfo), then sets the end of file. NTFS and ReFS reserve the
// clusters, so a full disk is reported here instead of mid-file. A volume
// that cannot (some network shares) falls back to a sparse Truncate.
func preallocate(f *os.File, size int64) error {
	info, err := f.Stat()
	if err != nil {
		return truncateUp(f, size)
	}
	if info.Size() >= size {
		return nil
	}
	ai := fileAllocationInfo{AllocationSize: size}
	err = windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileAllocationInfo,
		(*byte)(unsafe.Pointer(&ai)), uint32(unsafe.Sizeof(ai)))
	if err != nil {
		if isNoSpace(err) {
			return err
		}
		return truncateUp(f, size)
	}
	return f.Truncate(size)
}

func isNoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) ||
		errors.Is(err, windows.ERROR_DISK_FULL) ||
		errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}
