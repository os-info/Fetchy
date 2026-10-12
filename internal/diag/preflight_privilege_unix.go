//go:build linux || darwin

package diag

import "os"

func checkPrivilege() Check {
	if os.Geteuid() == 0 {
		return Check{Name: "privilege", Status: StatusPass, Message: "Running as root/admin"}
	}
	return Check{Name: "privilege", Status: StatusFail,
		Message: "Not running as root/admin — disk access requires elevated privileges"}
}
