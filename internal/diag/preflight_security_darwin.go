//go:build darwin

package diag

import (
	"os/exec"
	"strings"
)

func detectSecurityProducts() []Check {
	var checks []Check

	// Check for common macOS security tools
	out, err := exec.Command("/bin/ps", "aux").Output()
	if err != nil {
		return []Check{{Name: "security_products", Status: StatusSkip, Message: "Cannot list processes"}}
	}

	knownProducts := map[string]string{
		"falconctl":     "CrowdStrike Falcon",
		"cbagent":       "Carbon Black",
		"SentinelAgent": "SentinelOne",
		"jamf":          "Jamf",
		"osqueryd":      "osquery",
	}

	psOutput := string(out)
	for proc, name := range knownProducts {
		if strings.Contains(psOutput, proc) {
			checks = append(checks, Check{
				Name:    "security_product",
				Status:  StatusWarn,
				Message: name + " detected (may interfere with disk access)",
			})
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
