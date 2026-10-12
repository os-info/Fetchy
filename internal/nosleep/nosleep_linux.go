//go:build linux

package nosleep

import (
	"os/exec"
	"syscall"
)

func acquirePlatform() (func(), bool) {
	bin, err := exec.LookPath("systemd-inhibit")
	if err != nil {
		return nil, false
	}
	cmd := exec.Command(bin,
		"--what=sleep",
		"--who=fetchy",
		"--why=transfer in progress",
		"--mode=block",
		"sleep", "infinity",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, false
	}
	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}, true
}
