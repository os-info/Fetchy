//go:build windows

package nosleep

import "golang.org/x/sys/windows"

const (
	esContinuous       = 0x80000000
	esSystemRequired   = 0x00000001
	esAwaymodeRequired = 0x00000040
)

var procSetThreadExecutionState = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadExecutionState")

func acquirePlatform() (func(), bool) {
	r, _, err := procSetThreadExecutionState.Call(uintptr(esContinuous | esSystemRequired | esAwaymodeRequired))
	if r == 0 {
		_ = err
		return nil, false
	}
	return func() {
		_, _, _ = procSetThreadExecutionState.Call(uintptr(esContinuous))
	}, true
}
