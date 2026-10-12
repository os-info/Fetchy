//go:build windows

package agent

import (
	"fmt"

	"github.com/os-info/Fetchy/internal/acquire"
)

// tuiSelectDisk on Windows falls back to simple numbered prompt since
// unix terminal raw mode is not available.
func tuiSelectDisk(disks []acquire.DiskInfo) (string, error) {
	if len(disks) == 0 {
		return "", fmt.Errorf("no disks available")
	}
	return simpleDiskPromptWindows(disks)
}

func simpleDiskPromptWindows(disks []acquire.DiskInfo) (string, error) {
	fmt.Println("\nAvailable disks:")
	for i, d := range disks {
		sizeGB := d.SizeBytes / 1024 / 1024 / 1024
		removable := ""
		if d.Removable {
			removable = " [Removable]"
		}
		enc := ""
		if d.EncryptionStatus != "" && d.EncryptionStatus != "none detected" {
			enc = " [" + d.EncryptionStatus + "]"
		}
		fmt.Printf("  [%d] %s -- %s %s (%d GB)%s%s\n",
			i+1, d.Path, d.Model, d.Serial, sizeGB, removable, enc)

		// Show partitions with drive letters
		for _, p := range d.Partitions {
			loc := p.DriveLetter
			if loc == "" {
				loc = "(no letter)"
			}
			label := p.FSType
			if p.Label != "" {
				label = p.Label + " " + p.FSType
			}
			partEnc := ""
			if p.Encrypted {
				partEnc = " [encrypted]"
			}
			pSize := p.SizeBytes / 1024 / 1024 / 1024
			fmt.Printf("       Part %d: %s  %s  %d GB%s\n",
				p.Index, loc, label, pSize, partEnc)
		}
	}
	fmt.Println()
	fmt.Print("Select disk number: ")

	var choice int
	if _, err := fmt.Scan(&choice); err != nil {
		return "", fmt.Errorf("failed to read selection: %w", err)
	}
	if choice < 1 || choice > len(disks) {
		return "", fmt.Errorf("invalid selection: %d", choice)
	}

	d := disks[choice-1]
	fmt.Printf("\nWARNING: This will image %s (%s, %d GB)\n", d.Path, d.Model, d.SizeBytes/1024/1024/1024)
	if d.EncryptionStatus != "" && d.EncryptionStatus != "none detected" {
		fmt.Printf("ENCRYPTION: %s\n", d.EncryptionStatus)
	}
	fmt.Print("Proceed? [y/N]: ")

	var response string
	if _, err := fmt.Scan(&response); err != nil {
		return "", fmt.Errorf("failed to read confirmation: %w", err)
	}
	if response != "y" && response != "Y" && response != "yes" {
		return "", fmt.Errorf("acquisition cancelled by user")
	}

	return d.Path, nil
}
