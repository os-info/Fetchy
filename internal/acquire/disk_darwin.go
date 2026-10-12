//go:build darwin

package acquire

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

type darwinDiskReader struct {
	file       *os.File
	info       DiskInfo
	sizeBytes  int64
	mu         sync.Mutex
	badSectors []BadSector
}

// DiscoverDisks lists all physical disks on macOS with model, serial,
// partitions, mount points, filesystem types, and encryption status.
func DiscoverDisks() ([]DiskInfo, error) {
	var disks []DiskInfo
	for i := 0; i < 16; i++ {
		diskID := fmt.Sprintf("disk%d", i)
		rawPath := fmt.Sprintf("/dev/r%s", diskID)
		if _, err := os.Stat(rawPath); err != nil {
			continue
		}

		// Parse whole-disk info from diskutil info
		info := parseDiskutilInfo(diskID)
		if info.Path == "" {
			info.Path = rawPath
		}

		// Discover partitions (disk0s1, disk0s2, etc.)
		info.Partitions = discoverDarwinPartitions(diskID)

		// Detect encryption at disk level
		info.EncryptionStatus = DetectEncryption(rawPath)

		// Check per-partition APFS encryption
		checkAPFSEncryption(&info)

		disks = append(disks, info)
	}
	return disks, nil
}

// parseDiskutilInfo parses `diskutil info <diskID>` output for a whole disk.
func parseDiskutilInfo(diskID string) DiskInfo {
	out, err := exec.Command("/usr/sbin/diskutil", "info", diskID).Output()
	if err != nil {
		return DiskInfo{Path: "/dev/r" + diskID, SectorSize: 512}
	}

	di := DiskInfo{
		Path:       "/dev/r" + diskID,
		SectorSize: 512,
	}

	for _, line := range strings.Split(string(out), "\n") {
		key, val := parseDiskutilLine(line)
		switch key {
		case "Device / Media Name":
			di.Model = val
		case "Disk Size":
			di.SizeBytes = parseBytesFromDiskutil(val)
		case "Device Block Size":
			if n, err := strconv.Atoi(strings.Fields(val)[0]); err == nil {
				di.SectorSize = n
			}
		case "Removable Media":
			di.Removable = strings.Contains(strings.ToLower(val), "removable")
		case "Media Name":
			if di.Model == "" {
				di.Model = val
			}
		}
	}

	// Try to get serial from system_profiler (diskutil doesn't always expose it)
	di.Serial = getDarwinDiskSerial(diskID)

	return di
}

// parseDiskutilLine splits a "   Key:   Value" line.
func parseDiskutilLine(line string) (string, string) {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return "", ""
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
}

// parseBytesFromDiskutil extracts bytes from strings like "1.0 TB (1000204886016 Bytes)".
func parseBytesFromDiskutil(val string) int64 {
	// Look for the "(NNN Bytes)" pattern
	start := strings.Index(val, "(")
	end := strings.Index(val, " Bytes)")
	if start >= 0 && end > start {
		s := strings.TrimSpace(val[start+1 : end])
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n
		}
	}
	// Fallback: try parsing fields
	fields := strings.Fields(val)
	for j, f := range fields {
		if (f == "Bytes)" || f == "Bytes") && j > 0 {
			cleaned := strings.Trim(fields[j-1], "()")
			if n, err := strconv.ParseInt(cleaned, 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

// getDarwinDiskSerial tries to find a serial number for the disk.
// diskutil doesn't reliably expose serial numbers, so we check ioreg.
func getDarwinDiskSerial(diskID string) string {
	// ioreg can sometimes provide serial info for the disk's IOService
	out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOAHCIBlockStorageDevice").Output()
	if err != nil {
		// Try NVMe class
		out, err = exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IONVMeBlockStorageDevice").Output()
		if err != nil {
			return ""
		}
	}
	// Parse for "Serial Number" in the ioreg output
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Serial Number") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				return strings.Trim(strings.TrimSpace(parts[1]), "\" ")
			}
		}
	}
	return ""
}

// discoverDarwinPartitions enumerates partitions for a disk using diskutil info.
func discoverDarwinPartitions(diskID string) []PartitionInfo {
	var parts []PartitionInfo

	// Try partitions disk0s1, disk0s2, ..., disk0s10
	for s := 1; s <= 10; s++ {
		partID := fmt.Sprintf("%ss%d", diskID, s)
		out, err := exec.Command("/usr/sbin/diskutil", "info", partID).Output()
		if err != nil {
			continue
		}

		pi := PartitionInfo{Index: s}
		for _, line := range strings.Split(string(out), "\n") {
			key, val := parseDiskutilLine(line)
			switch key {
			case "Volume Name":
				pi.Label = val
			case "File System Personality", "Type (Bundle)":
				if pi.FSType == "" {
					pi.FSType = val
				}
			case "Disk Size", "Total Size":
				pi.SizeBytes = parseBytesFromDiskutil(val)
			case "Partition Offset":
				pi.StartByte = parseBytesFromDiskutil(val)
			case "Mount Point":
				pi.MountPoint = val
			case "Mounted":
				// Just informational, mount point is the key field
			}
		}
		parts = append(parts, pi)
	}
	return parts
}

// checkAPFSEncryption checks APFS volumes for encryption status.
func checkAPFSEncryption(di *DiskInfo) {
	out, err := exec.Command("/usr/sbin/diskutil", "apfs", "list").Output()
	if err != nil {
		return
	}

	// Parse APFS container list for encryption info
	// Lines like: "FileVault:  Yes" or "Encrypted:  Yes"
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "FileVault:") && strings.Contains(trimmed, "Yes") {
			if di.EncryptionStatus == "" || di.EncryptionStatus == "none detected" {
				di.EncryptionStatus = "APFS FileVault encrypted"
			}
			// Mark matching partitions as encrypted
			for i := range di.Partitions {
				if di.Partitions[i].FSType == "APFS" || strings.Contains(di.Partitions[i].FSType, "APFS") {
					di.Partitions[i].Encrypted = true
				}
			}
		}
	}
}

// OpenDisk opens a macOS disk for read-only access.
func OpenDisk(di DiskInfo) (DiskReader, error) {
	return OpenDiskPath(di.Path, di.SizeBytes)
}

// OpenDiskPath opens a device path for read-only access with a known size.
func OpenDiskPath(path string, sizeBytes int64) (DiskReader, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s (root required): %w", path, err)
	}
	return &darwinDiskReader{
		file:      f,
		sizeBytes: sizeBytes,
		info:      DiskInfo{Path: path, SizeBytes: sizeBytes, SectorSize: 512},
	}, nil
}

func (r *darwinDiskReader) Read(p []byte) (int, error) { return r.file.Read(p) }
func (r *darwinDiskReader) Close() error               { return r.file.Close() }
func (r *darwinDiskReader) Info() DiskInfo             { return r.info }
func (r *darwinDiskReader) SizeBytes() int64           { return r.sizeBytes }
func (r *darwinDiskReader) BadSectors() []BadSector {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]BadSector, len(r.badSectors))
	copy(result, r.badSectors)
	return result
}
