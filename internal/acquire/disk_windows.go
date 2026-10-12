//go:build windows

package acquire

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

type windowsDiskReader struct {
	file       *os.File
	info       DiskInfo
	sizeBytes  int64
	mu         sync.Mutex
	badSectors []BadSector
}

// Windows constants
const (
	IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0
	FILE_FLAG_NO_BUFFERING           = 0x20000000
	FILE_FLAG_SEQUENTIAL_SCAN        = 0x08000000
)

// wmiDiskDrive is the JSON shape from Get-CimInstance Win32_DiskDrive.
type wmiDiskDrive struct {
	DeviceID     string `json:"DeviceID"`
	Model        string `json:"Model"`
	SerialNumber string `json:"SerialNumber"`
	FirmwareRev  string `json:"FirmwareRevision"`
	MediaType    string `json:"MediaType"`
	Index        int    `json:"Index"`
	Size         int64  `json:"Size"`
}

// wmiPartition is the JSON shape for partition-to-drive-letter mapping.
type wmiPartition struct {
	DiskIndex   int    `json:"DiskIndex"`
	Index       int    `json:"Index"`
	Size        int64  `json:"Size"`
	StartOffset int64  `json:"StartingOffset"`
	DriveLetter string `json:"DriveLetter"`
	VolumeName  string `json:"VolumeName"`
	FileSystem  string `json:"FileSystem"`
}

// DiscoverDisks lists all physical disks on Windows with model, serial,
// partitions, drive letters, filesystem types, and BitLocker status.
func DiscoverDisks() ([]DiskInfo, error) {
	// Phase 1: IOCTL-based discovery for reliable disk detection + sizes
	ioctlDisks := discoverDisksIOCTL()

	// Phase 2: WMI enrichment for model/serial/firmware
	wmiMap := queryWMIDiskDrives()

	// Phase 3: Partition/volume mapping from WMI
	partMap := queryWMIPartitions()

	// Merge IOCTL data with WMI data
	var disks []DiskInfo
	for _, d := range ioctlDisks {
		// Extract drive index from path (\\.\PhysicalDriveN)
		idx := parseDriveIndex(d.Path)

		// Enrich from WMI
		if wmi, ok := wmiMap[idx]; ok {
			d.Model = strings.TrimSpace(wmi.Model)
			d.Serial = strings.TrimSpace(wmi.SerialNumber)
			d.Firmware = strings.TrimSpace(wmi.FirmwareRev)
			if d.SizeBytes == 0 && wmi.Size > 0 {
				d.SizeBytes = wmi.Size
			}
		}

		// Add partitions with drive letters
		if parts, ok := partMap[idx]; ok {
			for _, p := range parts {
				pi := PartitionInfo{
					Index:       p.Index + 1, // 1-based for display
					SizeBytes:   p.Size,
					StartByte:   p.StartOffset,
					Label:       p.VolumeName,
					FSType:      p.FileSystem,
					DriveLetter: p.DriveLetter,
				}
				// Detect BitLocker per volume
				if p.DriveLetter != "" {
					blStatus := detectBitLockerVolume(p.DriveLetter)
					if blStatus != "" && blStatus != "none" {
						pi.Encrypted = true
						if d.EncryptionStatus == "" || d.EncryptionStatus == "none detected" {
							d.EncryptionStatus = blStatus
						}
					}
				}
				d.Partitions = append(d.Partitions, pi)
			}
		}

		// Fallback encryption detection if no per-volume check found anything
		if d.EncryptionStatus == "" {
			d.EncryptionStatus = DetectEncryption(d.Path)
		}

		disks = append(disks, d)
	}

	return disks, nil
}

// discoverDisksIOCTL uses the IOCTL method to enumerate physical drives and get their sizes.
func discoverDisksIOCTL() []DiskInfo {
	var disks []DiskInfo

	for i := 0; i < 32; i++ {
		path := fmt.Sprintf(`\\.\PhysicalDrive%d`, i)
		handle, err := syscall.CreateFile(
			syscall.StringToUTF16Ptr(path),
			syscall.GENERIC_READ,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
			nil,
			syscall.OPEN_EXISTING,
			0,
			0,
		)
		if err != nil {
			continue // Drive doesn't exist
		}

		// SECURITY: Use a properly-sized buffer for the IOCTL response (H8 — HIGH).
		var geomBuf [256]byte
		var returnedBytes uint32
		err = syscall.DeviceIoControl(
			handle,
			IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
			nil, 0,
			&geomBuf[0], uint32(len(geomBuf)),
			&returnedBytes, nil,
		)
		syscall.CloseHandle(handle)

		var diskSize int64
		if err != nil || returnedBytes < 32 {
			diskSize = 0
		} else {
			// DiskSize is at offset 24 in DISK_GEOMETRY_EX
			diskSize = int64(binary.LittleEndian.Uint64(geomBuf[24:32]))
		}

		disks = append(disks, DiskInfo{
			Path:       path,
			SizeBytes:  diskSize,
			SectorSize: 512,
		})
	}

	return disks
}

// parseDriveIndex extracts the drive index from \\.\PhysicalDriveN.
func parseDriveIndex(path string) int {
	prefix := `\\.\PhysicalDrive`
	if strings.HasPrefix(path, prefix) {
		if n, err := strconv.Atoi(path[len(prefix):]); err == nil {
			return n
		}
	}
	return -1
}

// queryWMIDiskDrives gets model/serial/firmware from WMI via PowerShell.
// Returns a map keyed by disk index.
func queryWMIDiskDrives() map[int]wmiDiskDrive {
	result := make(map[int]wmiDiskDrive)

	// PowerShell one-liner to get disk info as JSON
	psCmd := `Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,Model,SerialNumber,FirmwareRevision,MediaType,Index,Size | ConvertTo-Json -Compress`
	out, err := exec.Command(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-Command", psCmd).Output()
	if err != nil {
		return result
	}

	outStr := strings.TrimSpace(string(out))
	if outStr == "" {
		return result
	}

	// PowerShell returns a single object (not array) when there's only one disk
	if strings.HasPrefix(outStr, "[") {
		var drives []wmiDiskDrive
		if err := json.Unmarshal([]byte(outStr), &drives); err == nil {
			for _, d := range drives {
				result[d.Index] = d
			}
		}
	} else {
		var d wmiDiskDrive
		if err := json.Unmarshal([]byte(outStr), &d); err == nil {
			result[d.Index] = d
		}
	}

	return result
}

// queryWMIPartitions queries WMI for the partition-to-logical-disk mapping.
// Joins Win32_DiskDriveToDiskPartition -> Win32_LogicalDiskToPartition -> Win32_LogicalDisk.
// Returns a map keyed by physical disk index.
func queryWMIPartitions() map[int][]wmiPartition {
	result := make(map[int][]wmiPartition)

	// This PowerShell script joins partition to logical disk through the WMI associations
	psCmd := `
$parts = @()
Get-CimInstance Win32_DiskDrive | ForEach-Object {
    $disk = $_
    $diskIdx = $disk.Index
    Get-CimAssociatedInstance -InputObject $disk -ResultClassName Win32_DiskPartition | ForEach-Object {
        $part = $_
        $partIdx = $part.Index
        $partSize = $part.Size
        $partOffset = $part.StartingOffset
        Get-CimAssociatedInstance -InputObject $part -ResultClassName Win32_LogicalDisk | ForEach-Object {
            $vol = $_
            $parts += [pscustomobject]@{
                DiskIndex=$diskIdx; Index=$partIdx; Size=$partSize; StartingOffset=$partOffset;
                DriveLetter=$vol.DeviceID; VolumeName=$vol.VolumeName; FileSystem=$vol.FileSystem
            }
        }
        if (-not (Get-CimAssociatedInstance -InputObject $part -ResultClassName Win32_LogicalDisk)) {
            $parts += [pscustomobject]@{
                DiskIndex=$diskIdx; Index=$partIdx; Size=$partSize; StartingOffset=$partOffset;
                DriveLetter=''; VolumeName=''; FileSystem=''
            }
        }
    }
}
$parts | ConvertTo-Json -Compress`

	out, err := exec.Command(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-Command", psCmd).Output()
	if err != nil {
		return result
	}

	outStr := strings.TrimSpace(string(out))
	if outStr == "" {
		return result
	}

	var partitions []wmiPartition
	if strings.HasPrefix(outStr, "[") {
		if err := json.Unmarshal([]byte(outStr), &partitions); err != nil {
			return result
		}
	} else {
		var p wmiPartition
		if err := json.Unmarshal([]byte(outStr), &p); err != nil {
			return result
		}
		partitions = append(partitions, p)
	}

	for _, p := range partitions {
		result[p.DiskIndex] = append(result[p.DiskIndex], p)
	}
	return result
}

// detectBitLockerVolume checks BitLocker status for a specific volume (e.g. "C:").
func detectBitLockerVolume(driveLetter string) string {
	// Ensure we have just the letter with colon
	dl := strings.TrimSuffix(driveLetter, "\\")
	if !strings.HasSuffix(dl, ":") {
		dl += ":"
	}

	out, err := exec.Command(`C:\Windows\System32\manage-bde.exe`, "-status", dl).Output()
	if err != nil {
		return ""
	}

	outStr := string(out)
	if strings.Contains(outStr, "Protection On") {
		return fmt.Sprintf("BitLocker (%s Protection On)", dl)
	}
	if strings.Contains(outStr, "Protection Off") {
		return fmt.Sprintf("BitLocker (%s Protection Off)", dl)
	}
	return "none"
}

// OpenDisk opens a Windows physical drive for read-only access.
func OpenDisk(di DiskInfo) (DiskReader, error) {
	return OpenDiskPath(di.Path, di.SizeBytes)
}

// OpenDiskPath opens a device path for read-only raw access.
func OpenDiskPath(path string, sizeBytes int64) (DiskReader, error) {
	// Use CreateFile for raw disk access
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("invalid path: %w", err)
	}

	handle, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		FILE_FLAG_NO_BUFFERING|FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s (admin required): %w", path, err)
	}

	f := os.NewFile(uintptr(handle), path)

	return &windowsDiskReader{
		file:      f,
		sizeBytes: sizeBytes,
		info: DiskInfo{
			Path:       path,
			SizeBytes:  sizeBytes,
			SectorSize: 512,
		},
	}, nil
}

func (r *windowsDiskReader) Read(p []byte) (int, error) {
	return r.file.Read(p)
}

func (r *windowsDiskReader) Close() error {
	return r.file.Close()
}

func (r *windowsDiskReader) Info() DiskInfo   { return r.info }
func (r *windowsDiskReader) SizeBytes() int64 { return r.sizeBytes }
func (r *windowsDiskReader) BadSectors() []BadSector {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]BadSector, len(r.badSectors))
	copy(result, r.badSectors)
	return result
}
