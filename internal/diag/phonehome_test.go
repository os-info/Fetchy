package diag

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPhoneHome_SendsDiagReport(t *testing.T) {
	var receivedBody []byte

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected json content type, got %s", r.Header.Get("Content-Type"))
		}
		var err error
		receivedBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	report := DiagReport{
		Stage:   "preflight_failed",
		Error:   "cannot connect to server",
		CaseNum: "TEST-001",
		Preflight: &PreflightResults{
			Checks: []Check{
				{Name: "network", Status: StatusFail, Message: "timeout"},
			},
		},
	}

	// Use the test server's client (trusts its TLS cert). Loopback needs AllowPrivate.
	signingKey := []byte("test-signing-key-at-least-16-bytes!!")
	err := SendDiagReportWithOptions(server.URL, &report, server.Client(), signingKey, Options{AllowPrivate: true, IncludeCase: true})
	if err != nil {
		t.Fatal(err)
	}

	if len(receivedBody) == 0 {
		t.Error("server received empty body")
	}

	var parsed DiagReport
	if err := json.Unmarshal(receivedBody, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Stage != "preflight_failed" {
		t.Errorf("stage = %s, want preflight_failed", parsed.Stage)
	}
	if parsed.CaseNum != "TEST-001" {
		t.Errorf("case_number = %s, want TEST-001", parsed.CaseNum)
	}
}

func TestPhoneHome_RejectsHTTP(t *testing.T) {
	err := SendDiagReport("http://127.0.0.1/diag", &DiagReport{Stage: "x", Error: "e"}, nil, []byte("test-signing-key-at-least-16-bytes!!"))
	if err == nil {
		t.Fatal("plain HTTP endpoint must be rejected")
	}
}

func TestPhoneHome_RejectsHTTPRedirect(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not follow redirect onto HTTP")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpSrv.URL, http.StatusFound)
	}))
	defer tlsSrv.Close()

	err := SendDiagReportWithOptions(tlsSrv.URL, &DiagReport{Stage: "x", Error: "e"}, tlsSrv.Client(), []byte("test-signing-key-at-least-16-bytes!!"), Options{AllowPrivate: true})
	if err == nil {
		t.Fatal("HTTPS → HTTP redirect must be rejected")
	}
}

func TestPhoneHome_RejectsPrivate(t *testing.T) {
	key := []byte("test-signing-key-at-least-16-bytes!!")
	for _, ep := range []string{
		"https://127.0.0.1/diag",
		"https://10.0.0.1/diag",
		"https://192.168.1.1/diag",
		"https://169.254.1.1/diag",
		"https://[::1]/diag",
		"https://localhost/diag",
	} {
		if err := SendDiagReport(ep, &DiagReport{Stage: "x", Error: "e"}, nil, key); err == nil {
			t.Errorf("%s: private/loopback host must be rejected", ep)
		}
	}
}

func TestPhoneHome_OmitsCaseByDefault(t *testing.T) {
	var received []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		received, err = io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	report := DiagReport{Stage: "x", Error: "e", CaseNum: "SECRET-CASE"}
	err := SendDiagReportWithOptions(server.URL, &report, server.Client(), []byte("test-signing-key-at-least-16-bytes!!"), Options{AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	var parsed DiagReport
	if err := json.Unmarshal(received, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.CaseNum != "" {
		t.Fatalf("case_number = %q, want empty", parsed.CaseNum)
	}
}

func TestPhoneHome_RejectsRedirectOffHost(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/diag", http.StatusFound)
	}))
	defer tlsSrv.Close()

	err := SendDiagReportWithOptions(tlsSrv.URL, &DiagReport{Stage: "x", Error: "e"}, tlsSrv.Client(), []byte("test-signing-key-at-least-16-bytes!!"), Options{AllowPrivate: true})
	if err == nil {
		t.Fatal("redirect to a different host must be rejected")
	}
}
