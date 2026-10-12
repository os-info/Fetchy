//go:build linux

package acquire

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

type linuxDiskReader struct {
	file       *os.File
	info       DiskInfo
	sizeBytes  int64
	mu         sync.Mutex
	badSectors []BadSector
	readSize   int // read block size for bad sector granularity
}

// DiscoverDisks lists all physical disks on Linux, including partitions,
// mount points, filesystem types, and encryption status.
func DiscoverDisks() ([]DiskInfo, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, fmt.Errorf("failed to read /sys/block: %w", err)
	}

	// Build mount table: device path -> (mount point, fs type)
	mounts := parseProcMounts()

	var disks []DiskInfo
	for _, entry := range entries {
		name := entry.Name()
		// Skip loop, ram, dm devices
		if len(name) >= 4 && name[:4] == "loop" {
			continue
		}
		if len(name) >= 3 && name[:3] == "ram" {
			continue
		}
		if len(name) >= 2 && name[:2] == "dm" {
			continue
		}

		devPath := "/dev/" + name
		sizeStr, err := os.ReadFile("/sys/block/" + name + "/size")
		if err != nil {
			continue
		}

		var sectors int64
		fmt.Sscanf(string(sizeStr), "%d", &sectors)
		sizeBytes := sectors * 512

		model := readSysFile("/sys/block/" + name + "/device/model")
		serial := readSysFile("/sys/block/" + name + "/device/serial")
		firmware := readSysFile("/sys/block/" + name + "/device/firmware_rev")

		removableStr := readSysFile("/sys/block/" + name + "/removable")
		removable := removableStr == "1"

		// Discover partitions from /sys/block/<disk>/<disk>N subdirs
		partitions := discoverLinuxPartitions(name, mounts)

		// Detect encryption at disk level
		encStatus := DetectEncryption(devPath)

		// Also check if any partition is encrypted
		for i := range partitions {
			partPath := "/dev/" + name + strconv.Itoa(partitions[i].Index)
			partEnc := DetectEncryption(partPath)
			if partEnc != "none detected" && partEnc != "" {
				partitions[i].Encrypted = true
				if encStatus == "none detected" {
					encStatus = partEnc + " (partition)"
				}
			}
		}

		disks = append(disks, DiskInfo{
			Path:             devPath,
			Model:            model,
			Serial:           serial,
			Firmware:         firmware,
			SizeBytes:        sizeBytes,
			SectorSize:       512,
			Removable:        removable,
			Partitions:       partitions,
			EncryptionStatus: encStatus,
		})
	}

	return disks, nil
}

// mountEntry holds parsed /proc/mounts info.
type mountEntry struct {
	mountPoint string
	fsType     string
}

// parseProcMounts parses /proc/mounts into a map keyed by device path.
func parseProcMounts() map[string]mountEntry {
	result := make(map[string]mountEntry)
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return result
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		dev := fields[0]
		mp := fields[1]
		fs := fields[2]
		// Only care about /dev/ entries
		if strings.HasPrefix(dev, "/dev/") {
			// Resolve symlinks (e.g. /dev/disk/by-uuid/... -> /dev/sdaN)
			resolved, err := filepath.EvalSymlinks(dev)
			if err == nil {
				dev = resolved
			}
			result[dev] = mountEntry{mountPoint: mp, fsType: fs}
		}
	}
	return result
}

// discoverLinuxPartitions enumerates partitions for a disk from sysfs.
func discoverLinuxPartitions(diskName string, mounts map[string]mountEntry) []PartitionInfo {
	sysDir := "/sys/block/" + diskName
	entries, err := os.ReadDir(sysDir)
	if err != nil {
		return nil
	}

	var parts []PartitionInfo
	for _, e := range entries {
		pName := e.Name()
		// Partitions are subdirs that start with the disk name (e.g. sda1, nvme0n1p1)
		if !strings.HasPrefix(pName, diskName) {
			continue
		}
		// Must have a "partition" file in sysfs
		partitionFile := sysDir + "/" + pName + "/partition"
		idxStr := readSysFile(partitionFile)
		if idxStr == "" {
			continue
		}
		idx, err := strconv.Atoi(idxStr)
		if err != nil {
			continue
		}

		// Size in 512-byte sectors
		partSizeStr := readSysFile(sysDir + "/" + pName + "/size")
		var partSize int64
		fmt.Sscanf(partSizeStr, "%d", &partSize)
		partSizeBytes := partSize * 512

		// Start offset
		startStr := readSysFile(sysDir + "/" + pName + "/start")
		var startSectors int64
		fmt.Sscanf(startStr, "%d", &startSectors)
		startByte := startSectors * 512

		devPath := "/dev/" + pName
		pi := PartitionInfo{
			Index:     idx,
			SizeBytes: partSizeBytes,
			StartByte: startByte,
		}

		// Look up mount point and FS type
		if m, ok := mounts[devPath]; ok {
			pi.MountPoint = m.mountPoint
			pi.FSType = m.fsType
		}

		parts = append(parts, pi)
	}
	return parts
}

func readSysFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := string(data)
	// Trim whitespace
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

// OpenDisk opens a disk by DiskInfo for read-only access.
func OpenDisk(di DiskInfo) (DiskReader, error) {
	return OpenDiskPath(di.Path, di.SizeBytes)
}

// OpenDiskPath opens a device path for read-only access with a known size.
// SECURITY: Validates path is a block device to prevent arbitrary file reads (C2 — CRITICAL).
func OpenDiskPath(path string, sizeBytes int64) (DiskReader, error) {
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", path, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFBLK {
		return nil, fmt.Errorf("%s is not a block device", path)
	}

	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", path, err)
	}

	return &linuxDiskReader{
		file:      f,
		sizeBytes: sizeBytes,
		readSize:  512, // sector size for bad sector granularity
		info: DiskInfo{
			Path:       path,
			SizeBytes:  sizeBytes,
			SectorSize: 512,
		},
	}, nil
}

func (r *linuxDiskReader) Read(p []byte) (int, error) {
	return r.file.Read(p)
}

func (r *linuxDiskReader) Close() error {
	return r.file.Close()
}

func (r *linuxDiskReader) Info() DiskInfo {
	return r.info
}

func (r *linuxDiskReader) SizeBytes() int64 {
	return r.sizeBytes
}

func (r *linuxDiskReader) BadSectors() []BadSector {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]BadSector, len(r.badSectors))
	copy(result, r.badSectors)
	return result
}
