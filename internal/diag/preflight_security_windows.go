//go:build windows

package diag

import (
	"os/exec"
	"strings"
)

func detectSecurityProducts() []Check {
	var checks []Check

	// Query WMI for antivirus products
	out, err := exec.Command(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-Command",
		"Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName | Format-List").Output()
	if err == nil {
		lines := strings.Split(string(out), "\n")
		for _, line := range lines {
			if strings.Contains(line, "displayName") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					name := strings.TrimSpace(parts[1])
					if name != "" {
						checks = append(checks, Check{
							Name:    "security_product",
							Status:  StatusWarn,
							Message: name + " detected (may interfere with disk access)",
						})
					}
				}
			}
		}
	}

	// Check for common EDR processes
	knownProcesses := map[string]string{
		"CsFalconService": "CrowdStrike Falcon",
		"CbDefense":       "Carbon Black",
		"SentinelAgent":   "SentinelOne",
		"MsMpEng":         "Windows Defender",
		"CylanceSvc":      "Cylance",
	}

	taskOut, err := exec.Command(`C:\Windows\System32\tasklist.exe`, "/FO", "CSV", "/NH").Output()
	if err == nil {
		for proc, name := range knownProcesses {
			if strings.Contains(string(taskOut), proc) {
				checks = append(checks, Check{
					Name:    "security_product",
					Status:  StatusWarn,
					Message: name + " process detected",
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
