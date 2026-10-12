//go:build darwin

package nosleep

import (
	"os/exec"
	"syscall"
)

func acquirePlatform() (func(), bool) {
	bin, err := exec.LookPath("caffeinate")
	if err != nil {
		return nil, false
	}
	// -i: idle sleep only. Do not pass -d (display).
	cmd := exec.Command(bin, "-i")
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
