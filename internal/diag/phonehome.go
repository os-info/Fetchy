// internal/diag/phonehome.go
package diag

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

// DiagReport is the payload sent to the phone-home endpoint
type DiagReport struct {
	Timestamp   time.Time         `json:"timestamp"`
	Stage       string            `json:"stage"` // preflight_failed, transfer_failed, acquisition_failed
	Error       string            `json:"error"`
	CaseNum     string            `json:"case_number,omitempty"`
	Platform    string            `json:"platform"`
	Preflight   *PreflightResults `json:"preflight,omitempty"`
	LastChunk   int               `json:"last_chunk,omitempty"` // last successfully sent chunk
	TotalChunks int               `json:"total_chunks,omitempty"`
	BytesSent   int64             `json:"bytes_sent,omitempty"`
}

// Options controls phone-home SSRF and payload policy (M-17).
type Options struct {
	AllowPrivate bool // permit loopback/link-local/RFC1918 (default false)
	IncludeCase  bool // include CaseNum in the JSON body (default false)
}

func httpsOnlyRedirect(origHost string, allowPrivate bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req.URL == nil || req.URL.Scheme != "https" {
			return fmt.Errorf("phone-home redirect must stay on HTTPS")
		}
		if !strings.EqualFold(req.URL.Hostname(), origHost) {
			return fmt.Errorf("phone-home redirect host must match endpoint")
		}
		if err := rejectPrivateURL(req.URL, allowPrivate); err != nil {
			return err
		}
		if len(via) >= 5 {
			return fmt.Errorf("phone-home too many redirects")
		}
		return nil
	}
}

func isDisallowedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast()
}

func rejectPrivateURL(u *url.URL, allowPrivate bool) error {
	if u == nil {
		return fmt.Errorf("phone-home endpoint missing host")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("phone-home endpoint missing host")
	}
	if allowPrivate {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if isDisallowedIP(ip) {
			return fmt.Errorf("phone-home endpoint host is not a public address")
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("phone-home endpoint host lookup: %w", err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("phone-home endpoint host is not a public address")
	}
	for _, ip := range ips {
		if isDisallowedIP(ip) {
			return fmt.Errorf("phone-home endpoint host is not a public address")
		}
	}
	return nil
}

func parsePhoneHomeURL(endpoint string, allowPrivate bool) (*url.URL, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("no phone-home endpoint configured")
	}
	if !strings.HasPrefix(endpoint, "https://") {
		return nil, fmt.Errorf("phone-home endpoint must use HTTPS, got: %s", endpoint)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("phone-home invalid URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("phone-home endpoint must use HTTPS, got: %s", endpoint)
	}
	if err := rejectPrivateURL(u, allowPrivate); err != nil {
		return nil, err
	}
	return u, nil
}

// SendDiagReport sends a diagnostic report to the phone-home endpoint via HTTPS POST.
// AllowPrivate and IncludeCase default to false (fail closed).
func SendDiagReport(endpoint string, report *DiagReport, httpClient *http.Client, signingKey []byte) error {
	return SendDiagReportWithOptions(endpoint, report, httpClient, signingKey, Options{})
}

// SendDiagReportWithOptions is SendDiagReport with SSRF/payload options.
// The signingKey is mandatory — an HMAC-SHA256 signature is always included (H5, H6).
func SendDiagReportWithOptions(endpoint string, report *DiagReport, httpClient *http.Client, signingKey []byte, opts Options) error {
	u, err := parsePhoneHomeURL(endpoint, opts.AllowPrivate)
	if err != nil {
		return err
	}

	// SECURITY: Require signing key for authenticated phone-home (H6 — HIGH).
	if len(signingKey) == 0 {
		return fmt.Errorf("phone-home requires a signing key")
	}

	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	if httpClient.CheckRedirect == nil {
		clone := *httpClient
		clone.CheckRedirect = httpsOnlyRedirect(u.Hostname(), opts.AllowPrivate)
		httpClient = &clone
	}

	report.Timestamp = time.Now().UTC()
	report.Platform = runtime.GOOS + "/" + runtime.GOARCH

	// SECURITY: Sanitize error message to avoid leaking internal details (H6).
	if len(report.Error) > 256 {
		report.Error = report.Error[:256]
	}
	if !opts.IncludeCase {
		report.CaseNum = ""
	}

	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("failed to marshal diagnostic report: %w", err)
	}

	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Fetchy-Agent/1.0")

	// SECURITY: Sign the body with HMAC-SHA256 (signing key is mandatory) (H5 — HIGH).
	mac := hmac.New(sha256.New, signingKey)
	mac.Write(body)
	sig := hex.EncodeToString(mac.Sum(nil))
	req.Header.Set("X-Fetchy-Signature", sig)

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("phone-home request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("phone-home server returned %d", resp.StatusCode)
	}

	return nil
}
