//go:build integration

package diag

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreflight_FullRun(t *testing.T) {
	results := RunPreflight(PreflightConfig{
		ServerAddr: "127.0.0.1:1", // will fail (connection refused)
		DiskPath:   "/dev/null",   // should succeed (readable)
	})

	if len(results.Checks) < 2 {
		t.Errorf("expected at least 2 checks, got %d", len(results.Checks))
	}

	// Privilege check should exist
	var privCheck *Check
	for i, c := range results.Checks {
		if c.Name == "privilege" {
			privCheck = &results.Checks[i]
			break
		}
	}
	if privCheck == nil {
		t.Fatal("privilege check missing")
	}

	// Network check should fail (nothing listening on port 1)
	var netCheck *Check
	for i, c := range results.Checks {
		if c.Name == "network" {
			netCheck = &results.Checks[i]
			break
		}
	}
	if netCheck == nil {
		t.Fatal("network check missing")
	}
	if netCheck.Status == StatusPass {
		t.Error("network check should fail for unreachable port")
	}

	t.Logf("Pre-flight results: %d checks, %d passed, %d failed",
		len(results.Checks), results.PassCount(), results.FailCount())
}

func TestPhoneHome_Integration(t *testing.T) {
	var received DiagReport

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	preflight := RunPreflight(PreflightConfig{ServerAddr: "127.0.0.1:1"})

	report := &DiagReport{
		Stage:     "test",
		Error:     "integration test",
		CaseNum:   "INT-001",
		Preflight: preflight,
	}

	err := SendDiagReportWithOptions(server.URL, report, server.Client(), []byte("test-signing-key-16b"), Options{AllowPrivate: true, IncludeCase: true})
	if err != nil {
		t.Fatal(err)
	}

	if received.Stage != "test" {
		t.Errorf("stage = %s, want test", received.Stage)
	}
	if received.Preflight == nil {
		t.Error("preflight results not included in phone-home report")
	}
}
