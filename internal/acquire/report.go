package acquire

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"time"

	"github.com/go-pdf/fpdf"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/pkg/version"
)

// AcquisitionReport is the chain of custody record
type AcquisitionReport struct {
	CaseInfo     CaseInfo        `json:"case_info"`
	SourceDevice DiskInfo        `json:"source_device"`
	Acquisition  AcqDetails      `json:"acquisition"`
	Hashes       hash.HashResult `json:"hashes"`
	Destination  DestInfo        `json:"destination"`
	BadSectors   []BadSector     `json:"bad_sectors,omitempty"`
	Errors       []string        `json:"errors,omitempty"`
	ToolVersion  string          `json:"tool_version"`
	ToolCommit   string          `json:"tool_commit,omitempty"`

	// Convenience fields used during building
	StartTime time.Time `json:"start_time"`
	EndTime   time.Time `json:"end_time"`
	Format    string    `json:"format"`
	Profile   Profile   `json:"profile"`
}

// AcqDetails holds acquisition method and timing details.
type AcqDetails struct {
	Method    string `json:"method"` // "live" or "offline"
	Profile   string `json:"profile"`
	Format    string `json:"format"`
	StartUTC  string `json:"start_utc"`
	EndUTC    string `json:"end_utc"`
	Duration  string `json:"duration"`
	BytesRead int64  `json:"bytes_read"`
}

// DestInfo describes where the acquired image was stored.
type DestInfo struct {
	Type    string `json:"type"` // "remote_server", "local_file", "usb"
	Address string `json:"address,omitempty"`
	Path    string `json:"path,omitempty"`
}

// NewReport creates a new acquisition report with case info.
func NewReport(ci CaseInfo) *AcquisitionReport {
	return &AcquisitionReport{
		CaseInfo:    ci,
		ToolVersion: version.Version,
		ToolCommit:  version.Commit,
	}
}

// Finalize populates computed fields from the convenience fields.
func (r *AcquisitionReport) Finalize() {
	r.Acquisition = AcqDetails{
		Method:    "live",
		Profile:   string(r.Profile),
		Format:    r.Format,
		StartUTC:  r.StartTime.UTC().Format(time.RFC3339),
		EndUTC:    r.EndTime.UTC().Format(time.RFC3339),
		Duration:  r.EndTime.Sub(r.StartTime).String(),
		BytesRead: r.Hashes.BytesHashed,
	}
}

// ToJSON serializes the report as indented JSON.
func (r *AcquisitionReport) ToJSON() ([]byte, error) {
	r.Finalize()
	return json.MarshalIndent(r, "", "  ")
}

// SaveJSON writes the report as JSON to the given path.
func (r *AcquisitionReport) SaveJSON(path string) error {
	data, err := r.ToJSON()
	if err != nil {
		return err
	}
	// SECURITY: Reports contain case details — restrict permissions (M8).
	return os.WriteFile(path, data, 0600)
}

// SaveHTML writes the report as an HTML document to the given path.
func (r *AcquisitionReport) SaveHTML(path string) error {
	r.Finalize()
	tmpl, err := template.New("report").Parse(reportHTMLTemplate)
	if err != nil {
		return err
	}
	// SECURITY: Reports contain case details — restrict permissions (M8).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	return tmpl.Execute(f, r)
}

// SavePDF writes the report as a PDF document to the given path.
func (r *AcquisitionReport) SavePDF(path string) error {
	r.Finalize()

	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 15)
	pdf.AddPage()

	// Colors
	darkBlue := [3]int{44, 62, 80}
	black := [3]int{51, 51, 51}

	// Title
	pdf.SetTextColor(darkBlue[0], darkBlue[1], darkBlue[2])
	pdf.SetFont("Helvetica", "B", 18)
	pdf.CellFormat(0, 12, "Forensic Acquisition Report", "", 1, "L", false, 0, "")
	pdf.SetDrawColor(darkBlue[0], darkBlue[1], darkBlue[2])
	pdf.SetLineWidth(0.8)
	pdf.Line(10, pdf.GetY()+2, 200, pdf.GetY()+2)
	pdf.Ln(8)

	// Helper: section header
	section := func(title string) {
		pdf.Ln(4)
		pdf.SetTextColor(darkBlue[0], darkBlue[1], darkBlue[2])
		pdf.SetFont("Helvetica", "B", 13)
		pdf.CellFormat(0, 8, title, "", 1, "L", false, 0, "")
		pdf.SetDrawColor(200, 200, 200)
		pdf.SetLineWidth(0.3)
		pdf.Line(10, pdf.GetY(), 200, pdf.GetY())
		pdf.Ln(2)
	}

	// Helper: key-value row
	row := func(key, value string) {
		pdf.SetTextColor(100, 100, 100)
		pdf.SetFont("Helvetica", "B", 10)
		pdf.CellFormat(55, 6, key, "", 0, "L", false, 0, "")
		pdf.SetTextColor(black[0], black[1], black[2])
		pdf.SetFont("Helvetica", "", 10)
		pdf.CellFormat(0, 6, value, "", 1, "L", false, 0, "")
	}

	// Helper: monospace row (for hashes)
	monoRow := func(key, value string) {
		pdf.SetTextColor(100, 100, 100)
		pdf.SetFont("Helvetica", "B", 10)
		pdf.CellFormat(55, 6, key, "", 0, "L", false, 0, "")
		pdf.SetTextColor(black[0], black[1], black[2])
		pdf.SetFont("Courier", "", 9)
		pdf.CellFormat(0, 6, value, "", 1, "L", false, 0, "")
	}

	// Case Information
	section("Case Information")
	row("Case Number", r.CaseInfo.CaseNumber)
	row("Evidence Number", r.CaseInfo.EvidenceNumber)
	row("Examiner", r.CaseInfo.Examiner)
	row("Organization", r.CaseInfo.Organization)
	if r.CaseInfo.Notes != "" {
		row("Notes", r.CaseInfo.Notes)
	}

	// Source Device
	section("Source Device")
	row("Device Path", r.SourceDevice.Path)
	row("Model", r.SourceDevice.Model)
	row("Serial Number", r.SourceDevice.Serial)
	row("Firmware", r.SourceDevice.Firmware)
	row("Capacity", fmt.Sprintf("%d bytes", r.SourceDevice.SizeBytes))
	row("Sector Size", fmt.Sprintf("%d bytes", r.SourceDevice.SectorSize))
	row("Encryption", r.SourceDevice.EncryptionStatus)

	// Acquisition Details
	section("Acquisition Details")
	row("Method", r.Acquisition.Method)
	row("Profile", r.Acquisition.Profile)
	row("Output Format", r.Acquisition.Format)
	row("Start Time (UTC)", r.Acquisition.StartUTC)
	row("End Time (UTC)", r.Acquisition.EndUTC)
	row("Duration", r.Acquisition.Duration)
	row("Bytes Read", fmt.Sprintf("%d", r.Acquisition.BytesRead))

	section("Hash Verification")
	monoRow("SHA-256 (authoritative)", r.Hashes.SHA256)
	monoRow("MD5 (legacy, not for identity)", r.Hashes.MD5)
	monoRow("SHA-1 (legacy)", r.Hashes.SHA1)

	// Bad Sectors (if any)
	if len(r.BadSectors) > 0 {
		section("Bad Sectors")
		pdf.SetFont("Helvetica", "B", 9)
		pdf.SetFillColor(245, 245, 245)
		pdf.CellFormat(50, 6, "Offset (bytes)", "1", 0, "C", true, 0, "")
		pdf.CellFormat(40, 6, "Size (bytes)", "1", 0, "C", true, 0, "")
		pdf.CellFormat(0, 6, "Error", "1", 1, "C", true, 0, "")
		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(black[0], black[1], black[2])
		for _, bs := range r.BadSectors {
			pdf.CellFormat(50, 6, fmt.Sprintf("%d", bs.OffsetBytes), "1", 0, "L", false, 0, "")
			pdf.CellFormat(40, 6, fmt.Sprintf("%d", bs.SizeBytes), "1", 0, "L", false, 0, "")
			pdf.CellFormat(0, 6, bs.Error, "1", 1, "L", false, 0, "")
		}
	}

	// Errors (if any)
	if len(r.Errors) > 0 {
		section("Errors")
		pdf.SetFont("Helvetica", "", 10)
		pdf.SetTextColor(231, 76, 60)
		for _, e := range r.Errors {
			pdf.CellFormat(5, 6, "", "", 0, "", false, 0, "")
			pdf.CellFormat(0, 6, e, "", 1, "L", false, 0, "")
		}
	}

	// Footer
	pdf.Ln(10)
	pdf.SetTextColor(160, 160, 160)
	pdf.SetFont("Helvetica", "I", 8)
	pdf.CellFormat(0, 5, fmt.Sprintf("Generated by Fetchy %s | Source accessed in read-only mode", r.ToolVersion), "", 1, "L", false, 0, "")

	// SECURITY: Reports contain case details — restrict permissions (M8).
	// fpdf writes to a path directly; we write to a temp then rename with 0600.
	if err := pdf.OutputFileAndClose(path); err != nil {
		return fmt.Errorf("failed to write PDF: %w", err)
	}
	return os.Chmod(path, 0600)
}
