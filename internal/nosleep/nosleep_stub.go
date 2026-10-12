//go:build !linux && !darwin && !windows

package nosleep

func acquirePlatform() (func(), bool) {
	return nil, false
}
