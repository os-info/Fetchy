package acquire

// DiscoverDisks returns all physical disks on the system.
// Platform-specific implementations in disk_linux.go, disk_windows.go, disk_darwin.go.

// OpenDisk opens a disk for read-only raw access.
// Platform-specific implementations provided via build tags.

// OpenDiskPath opens a device path for read-only access with a known size.
// Platform-specific implementations provided via build tags.
