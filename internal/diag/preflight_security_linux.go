//go:build linux

package diag

import (
	"os"
	"strings"
)

func detectSecurityProducts() []Check {
	// Check common EDR/AV processes via /proc
	knownProducts := map[string]string{
		"clamd":         "ClamAV",
		"falcon-sensor": "CrowdStrike Falcon",
		"cbagentd":      "Carbon Black",
		"ossec":         "OSSEC/Wazuh",
		"auditd":        "Linux Audit",
		"osqueryd":      "osquery",
	}

	var checks []Check
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []Check{{Name: "security_products", Status: StatusSkip, Message: "Cannot read /proc"}}
	}

	found := make(map[string]bool)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + entry.Name() + "/cmdline")
		if err != nil {
			continue
		}
		cmdStr := strings.ToLower(string(cmdline))
		for proc, name := range knownProducts {
			if strings.Contains(cmdStr, proc) && !found[name] {
				found[name] = true
				checks = append(checks, Check{
					Name:    "security_product",
					Status:  StatusWarn,
					Message: name + " detected (may interfere with disk access)",
				})
			}
		}
	}

	if len(checks) == 0 {
		checks = append(checks, Check{
			Name:    "security_products",
			Status:  StatusPass,
			Message: "No known EDR/AV products detected",
		})
	}
	return checks
}
