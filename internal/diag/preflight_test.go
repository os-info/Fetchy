package diag

import (
	"strings"
	"testing"
)

func TestPreflightCheck_Structure(t *testing.T) {
	check := Check{
		Name:    "privilege",
		Status:  StatusPass,
		Message: "Running as root",
	}
	if check.Name != "privilege" {
		t.Error("name mismatch")
	}
	if check.Passed() != true {
		t.Error("should pass")
	}
}

func TestPreflightCheck_Fail(t *testing.T) {
	check := Check{
		Name:    "privilege",
		Status:  StatusFail,
		Message: "Not running as root",
	}
	if check.Passed() {
		t.Error("should fail")
	}
}

func TestPreflightResults_Summary(t *testing.T) {
	results := &PreflightResults{
		Checks: []Check{
			{Name: "privilege", Status: StatusPass, Message: "ok"},
			{Name: "network", Status: StatusFail, Message: "timeout"},
			{Name: "disk", Status: StatusWarn, Message: "slow"},
		},
	}

	if results.PassCount() != 1 {
		t.Errorf("pass count = %d, want 1", results.PassCount())
	}
	if results.FailCount() != 1 {
		t.Errorf("fail count = %d, want 1", results.FailCount())
	}
	if results.AllPassed() {
		t.Error("should not all pass")
	}
}

func TestRunPreflight_PrivilegeCheck(t *testing.T) {
	results := RunPreflight(PreflightConfig{
		ServerAddr: "",
		DiskPath:   "",
	})
	// Should always have at least the privilege check
	found := false
	for _, c := range results.Checks {
		if c.Name == "privilege" {
			found = true
		}
	}
	if !found {
		t.Error("privilege check missing from results")
	}
}

func TestCheckNetwork_HostOnlyHits443(t *testing.T) {
	// unpinned "127.0.0.1" should attempt :443. We cannot assume 443 is open.
	// Assert the failure message contains ":443" (not ":0" or missing port).
	c := checkNetwork("127.0.0.1")
	if c.Status != StatusFail {
		t.Fatalf("status=%s", c.Status)
	}
	if !strings.Contains(c.Message, ":443") {
		t.Fatalf("message=%q", c.Message)
	}
}
