package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/i18n"
)

// ProgressBar displays transfer progress in the terminal.
type ProgressBar struct {
	totalBytes   int64
	currentBytes int64
	currentFile  string
	startTime    time.Time
	lastUpdate   time.Time
	// Speed and ETA are measured from the first Update (transfer start),
	// not bar creation: handshake/verify wait must not dilute the rate,
	// and bytes already at the receiver on resume must not inflate it.
	baseBytes int64
	baseTime  time.Time
	haveBase  bool
	mu        sync.Mutex
	barWidth  int
	disabled  bool
	finished  bool
	out       io.Writer // test hook; nil ⇒ os.Stdout
	width     int       // test hook; 0 ⇒ terminal width (or 80)
}

// NewProgressBar creates a new progress bar for tracking transfer progress.
func NewProgressBar(totalBytes int64) *ProgressBar {
	return &ProgressBar{
		totalBytes: totalBytes,
		startTime:  time.Now(),
		lastUpdate: time.Now(),
		barWidth:   40,
	}
}

// NewDisabledProgressBar creates a progress bar that doesn't output anything.
func NewDisabledProgressBar() *ProgressBar {
	return &ProgressBar{
		disabled: true,
	}
}

// Update is called by sender/receiver progress callback to update the display.
func (p *ProgressBar) Update(bytesTransferred, totalBytes int64, currentFile string) {
	if p.disabled {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.currentBytes = bytesTransferred
	p.totalBytes = totalBytes
	p.currentFile = currentFile

	now := time.Now()
	if !p.haveBase {
		p.haveBase = true
		p.baseBytes = bytesTransferred
		p.baseTime = now
	}
	if !p.shouldPaint(now) {
		return
	}
	p.lastUpdate = now
	p.render()
}

// shouldPaint reports whether the bar should be redrawn. Completion always
// paints so a daemon receiver is not left showing 99% after the last piece.
func (p *ProgressBar) shouldPaint(now time.Time) bool {
	if p.totalBytes > 0 && p.currentBytes >= p.totalBytes {
		return true
	}
	return now.Sub(p.lastUpdate) >= 100*time.Millisecond
}

// Reset prepares the bar for another transfer in a long-running receiver.
func (p *ProgressBar) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.totalBytes = 0
	p.currentBytes = 0
	p.currentFile = ""
	p.startTime = time.Now()
	p.lastUpdate = time.Time{}
	p.baseBytes = 0
	p.baseTime = time.Time{}
	p.haveBase = false
	p.finished = false
}

// movedThisRun returns bytes transferred since the first Update and the
// elapsed transfer time, excluding handshake wait and resumed bytes.
func (p *ProgressBar) movedThisRun(shown int64) (int64, time.Duration) {
	if !p.haveBase {
		return 0, 0
	}
	delta := shown - p.baseBytes
	if delta < 0 {
		delta = 0
	}
	return delta, time.Since(p.baseTime)
}

// displayBytes returns payload bytes for the bar, never above the file size.
func (p *ProgressBar) displayBytes() (shown, total int64) {
	total = p.totalBytes
	shown = p.currentBytes
	if total > 0 && shown > total {
		shown = total
	}
	if shown < 0 {
		shown = 0
	}
	return shown, total
}

func (p *ProgressBar) writer() io.Writer {
	if p.out != nil {
		return p.out
	}
	return os.Stdout
}

func (p *ProgressBar) lineWidth() int {
	if p.width > 0 {
		return p.width
	}
	if w := ioctlWidth(); w > 20 {
		return w
	}
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n > 20 {
		return n
	}
	return 80
}

// render redraws the bar on the current terminal line (CR + erase).
// The line is clipped to the terminal width so it cannot wrap and stack.
func (p *ProgressBar) render() {
	w := p.lineWidth()
	line := p.formatLine(w)
	// \r returns to column 0; EL2 clears the whole line so a shorter
	// update does not leave leftover characters. No newline.
	fmt.Fprintf(p.writer(), "\r\033[2K%s", line)
}

func (p *ProgressBar) formatLine(max int) string {
	shown, tot := p.displayBytes()
	percent := float64(0)
	if tot > 0 {
		percent = float64(shown) / float64(tot)
	}

	delta, elapsed := p.movedThisRun(shown)
	var speed float64
	if elapsed.Seconds() > 0 {
		speed = float64(delta) / elapsed.Seconds()
	}

	var eta time.Duration
	if speed > 0 && shown < tot {
		remaining := tot - shown
		eta = time.Duration(float64(remaining)/speed) * time.Second
	}

	barW := p.barWidth
	if barW <= 0 {
		barW = 40
	}
	fileBudget := 24
	if max > 0 && max < 72 {
		barW = 20
		fileBudget = 12
	}

	file := p.currentFile
	if fileBudget > 0 && len(file) > fileBudget {
		file = "..." + file[len(file)-(fileBudget-3):]
	}

	line := fmt.Sprintf("%s %s %s/%s %s ETA:%s %s",
		p.renderBarWidth(percent, barW),
		fmt.Sprintf("%5.1f%%", percent*100),
		formatBytes(shown),
		formatBytes(tot),
		formatSpeed(speed),
		formatETA(eta),
		file,
	)
	if max > 0 && len(line) > max {
		line = line[:max]
	}
	return line
}

// Finish prints the final summary and moves to a new line.
func (p *ProgressBar) Finish() {
	if p.disabled {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finished {
		return
	}
	p.finished = true

	shown, _ := p.displayBytes()
	delta, elapsed := p.movedThisRun(shown)
	if delta == 0 {
		// Single-update transfer: fall back to whole-run timing.
		delta = shown
		elapsed = time.Since(p.startTime)
	}
	var avgSpeed float64
	if elapsed.Seconds() > 0 {
		avgSpeed = float64(delta) / elapsed.Seconds()
	}

	fmt.Fprintf(p.writer(), "\r\033[2K")

	fmt.Fprint(p.writer(), i18n.T(i18n.KTransferComplete,
		formatBytes(shown),
		formatDuration(elapsed),
		formatSpeed(avgSpeed)))
}

func (p *ProgressBar) renderBar(percent float64) string {
	return p.renderBarWidth(percent, p.barWidth)
}

func (p *ProgressBar) renderBarWidth(percent float64, barWidth int) string {
	if barWidth <= 0 {
		barWidth = 40
	}
	if percent > 1 {
		percent = 1
	}
	if percent < 0 {
		percent = 0
	}

	filled := int(percent * float64(barWidth))
	empty := barWidth - filled

	bar := strings.Repeat("=", filled)
	if filled < p.barWidth {
		bar += ">"
		empty--
	}
	bar += strings.Repeat(" ", empty)

	return "[" + bar + "]"
}

// formatBytes formats a byte count as a human-readable string.
func formatBytes(n int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
		TB = GB * 1024
	)

	switch {
	case n >= TB:
		return fmt.Sprintf("%.2f TB", float64(n)/float64(TB))
	case n >= GB:
		return fmt.Sprintf("%.2f GB", float64(n)/float64(GB))
	case n >= MB:
		return fmt.Sprintf("%.2f MB", float64(n)/float64(MB))
	case n >= KB:
		return fmt.Sprintf("%.2f KB", float64(n)/float64(KB))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// formatSpeed formats bytes per second as a human-readable string.
func formatSpeed(bytesPerSec float64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)

	switch {
	case bytesPerSec >= GB:
		return fmt.Sprintf("%.2f GB/s", bytesPerSec/float64(GB))
	case bytesPerSec >= MB:
		return fmt.Sprintf("%.2f MB/s", bytesPerSec/float64(MB))
	case bytesPerSec >= KB:
		return fmt.Sprintf("%.2f KB/s", bytesPerSec/float64(KB))
	default:
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	}
}

// formatETA formats the estimated time remaining.
func formatETA(remaining time.Duration) string {
	if remaining <= 0 {
		return "--:--"
	}

	remaining = remaining.Round(time.Second)

	hours := int(remaining.Hours())
	minutes := int(remaining.Minutes()) % 60
	seconds := int(remaining.Seconds()) % 60

	if hours > 0 {
		return fmt.Sprintf("%d:%02d:%02d", hours, minutes, seconds)
	}
	return fmt.Sprintf("%02d:%02d", minutes, seconds)
}

// formatDuration formats a duration as a human-readable string.
func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)

	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	if hours > 0 {
		return fmt.Sprintf("%dh%dm%ds", hours, minutes, seconds)
	}
	if minutes > 0 {
		return fmt.Sprintf("%dm%ds", minutes, seconds)
	}
	return fmt.Sprintf("%ds", seconds)
}
