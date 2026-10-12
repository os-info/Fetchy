//go:build linux || darwin

package agent

import (
	"fmt"
	"os"
	"strings"

	"github.com/os-info/Fetchy/internal/acquire"
	"golang.org/x/sys/unix"
)

// tuiSelectDisk presents an interactive TUI for disk selection using
// ANSI escape sequences and raw terminal mode. Arrow keys navigate,
// Enter selects, and a confirmation prompt prevents accidental imaging.
func tuiSelectDisk(disks []acquire.DiskInfo) (string, error) {
	if len(disks) == 0 {
		return "", fmt.Errorf("no disks available")
	}

	// Set terminal to raw mode
	fd := int(os.Stdin.Fd())
	oldState, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		// Fall back to simple mode if raw mode fails
		return simpleDiskPrompt(disks)
	}

	raw := *oldState
	raw.Lflag &^= unix.ECHO | unix.ICANON
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &raw); err != nil {
		return simpleDiskPrompt(disks)
	}
	defer unix.IoctlSetTermios(fd, ioctlWriteTermios, oldState)

	selected := 0
	buf := make([]byte, 3)

	for {
		renderDiskMenu(disks, selected)

		n, err := os.Stdin.Read(buf)
		if err != nil {
			return "", fmt.Errorf("failed to read input: %w", err)
		}

		switch {
		case n == 1 && buf[0] == '\r', n == 1 && buf[0] == '\n':
			// Enter pressed — confirm selection
			unix.IoctlSetTermios(fd, ioctlWriteTermios, oldState)
			return confirmSelection(disks[selected], fd, oldState)

		case n == 1 && buf[0] == 'q', n == 1 && buf[0] == 3: // q or Ctrl+C
			fmt.Print("\033[?25h") // Show cursor
			return "", fmt.Errorf("selection cancelled")

		case n == 1 && buf[0] == 'k', // vim up
			n == 3 && buf[0] == 27 && buf[1] == 91 && buf[2] == 65: // Arrow up
			if selected > 0 {
				selected--
			}

		case n == 1 && buf[0] == 'j', // vim down
			n == 3 && buf[0] == 27 && buf[1] == 91 && buf[2] == 66: // Arrow down
			if selected < len(disks)-1 {
				selected++
			}
		}
	}
}

// renderDiskMenu draws the disk selection menu using ANSI escape codes.
func renderDiskMenu(disks []acquire.DiskInfo, selected int) {
	// Hide cursor and move to top
	fmt.Print("\033[?25l") // hide cursor
	fmt.Print("\033[H")    // move to top-left
	fmt.Print("\033[2J")   // clear screen

	fmt.Println("\033[1;36m  Fetchy — Disk Selection\033[0m")
	fmt.Println("\033[90m  Use arrow keys to navigate, Enter to select, q to cancel\033[0m")
	fmt.Println()

	// Column headers
	fmt.Printf("  \033[90m%-4s %-28s %-18s %-14s %10s  %s\033[0m\n",
		"", "PATH", "MODEL", "SERIAL", "SIZE", "ENCRYPTION")
	fmt.Printf("  \033[90m%s\033[0m\n", strings.Repeat("─", 95))

	for i, d := range disks {
		sizeStr := formatSize(d.SizeBytes)
		flags := ""
		if d.Removable {
			flags += " [R]"
		}

		enc := d.EncryptionStatus
		if enc == "" || enc == "none detected" {
			enc = "-"
		}
		enc = truncate(enc, 22)

		if i == selected {
			// Highlighted row
			fmt.Printf("  \033[1;44;97m > %-28s %-18s %-14s %10s  %s%s \033[0m\n",
				d.Path, truncate(d.Model, 18), truncate(d.Serial, 14), sizeStr, enc, flags)
		} else {
			fmt.Printf("    %-28s %-18s %-14s %10s  %s%s\n",
				d.Path, truncate(d.Model, 18), truncate(d.Serial, 14), sizeStr, enc, flags)
		}
	}

	// Detail panel for selected disk
	fmt.Println()
	if selected < len(disks) {
		d := disks[selected]
		fmt.Printf("  \033[33mSelected: %s\033[0m", d.Path)
		if d.Model != "" {
			fmt.Printf("  (%s)", d.Model)
		}
		fmt.Println()

		if d.EncryptionStatus != "" && d.EncryptionStatus != "none detected" {
			fmt.Printf("  \033[31mEncryption: %s\033[0m\n", d.EncryptionStatus)
		}

		// Show partitions
		if len(d.Partitions) > 0 {
			fmt.Printf("  \033[90mPartitions:\033[0m\n")
			for _, p := range d.Partitions {
				loc := p.MountPoint
				if p.DriveLetter != "" {
					loc = p.DriveLetter
					if p.MountPoint != "" && p.MountPoint != p.DriveLetter {
						loc += " (" + p.MountPoint + ")"
					}
				}
				if loc == "" {
					loc = "(unmounted)"
				}

				encFlag := ""
				if p.Encrypted {
					encFlag = " \033[31m[encrypted]\033[0m"
				}

				label := p.FSType
				if p.Label != "" {
					label = p.Label
					if p.FSType != "" {
						label += " " + p.FSType
					}
				}
				if label == "" {
					label = "unknown"
				}

				fmt.Printf("    \033[90m├─\033[0m Part %d: %-20s %10s  %s%s\n",
					p.Index, truncate(label, 20), formatSize(p.SizeBytes), loc, encFlag)
			}
		}
	}
}

// confirmSelection asks the user to confirm their disk selection.
func confirmSelection(disk acquire.DiskInfo, fd int, oldState *unix.Termios) (string, error) {
	fmt.Print("\033[?25h") // Show cursor
	fmt.Println()
	fmt.Printf("\033[1;33m  WARNING: This will create a forensic image of:\033[0m\n")
	fmt.Printf("    Path:   %s\n", disk.Path)
	fmt.Printf("    Model:  %s\n", disk.Model)
	fmt.Printf("    Serial: %s\n", disk.Serial)
	fmt.Printf("    Size:   %s\n", formatSize(disk.SizeBytes))
	if disk.EncryptionStatus != "" && disk.EncryptionStatus != "none detected" {
		fmt.Printf("    \033[31mEncryption: %s\033[0m\n", disk.EncryptionStatus)
	}
	if len(disk.Partitions) > 0 {
		fmt.Printf("    Partitions: %d\n", len(disk.Partitions))
		for _, p := range disk.Partitions {
			loc := p.MountPoint
			if p.DriveLetter != "" {
				loc = p.DriveLetter
			}
			if loc == "" {
				loc = "(unmounted)"
			}
			encStr := ""
			if p.Encrypted {
				encStr = " [encrypted]"
			}
			fmt.Printf("      Part %d: %s %s %s%s\n", p.Index, loc, p.FSType, formatSize(p.SizeBytes), encStr)
		}
	}
	fmt.Println()
	fmt.Print("  \033[1mProceed? [y/N]: \033[0m")

	// Read confirmation in normal (cooked) mode
	var response string
	if _, err := fmt.Scan(&response); err != nil {
		return "", fmt.Errorf("failed to read confirmation: %w", err)
	}

	response = strings.TrimSpace(strings.ToLower(response))
	if response != "y" && response != "yes" {
		return "", fmt.Errorf("acquisition cancelled by user")
	}

	return disk.Path, nil
}

// simpleDiskPrompt is the fallback when raw terminal mode is unavailable.
func simpleDiskPrompt(disks []acquire.DiskInfo) (string, error) {
	fmt.Println("\nAvailable disks:")
	for i, d := range disks {
		enc := ""
		if d.EncryptionStatus != "" && d.EncryptionStatus != "none detected" {
			enc = " [" + d.EncryptionStatus + "]"
		}
		fmt.Printf("  [%d] %s -- %s %s (%s)%s\n",
			i+1, d.Path, d.Model, d.Serial, formatSize(d.SizeBytes), enc)
		for _, p := range d.Partitions {
			loc := p.MountPoint
			if loc == "" {
				loc = "(unmounted)"
			}
			partEnc := ""
			if p.Encrypted {
				partEnc = " [encrypted]"
			}
			fmt.Printf("       Part %d: %s  %s  %s%s\n",
				p.Index, loc, p.FSType, formatSize(p.SizeBytes), partEnc)
		}
	}
	fmt.Print("\nSelect disk number: ")

	var choice int
	if _, err := fmt.Scan(&choice); err != nil {
		return "", fmt.Errorf("failed to read selection: %w", err)
	}
	if choice < 1 || choice > len(disks) {
		return "", fmt.Errorf("invalid selection: %d", choice)
	}
	return disks[choice-1].Path, nil
}
