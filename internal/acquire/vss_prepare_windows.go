//go:build windows

package acquire

// PrepareTriageReads snapshots each volume and remaps ReadPath onto the
// shadow so locked hives and event logs can be copied. If vssadmin fails
// for a volume, those artifacts stay on the live path and may be skipped.
func PrepareTriageReads(artifacts []TriageArtifact) ([]TriageArtifact, func(), error) {
	out := artifacts
	var cleanups []func()
	for _, vol := range uniqueVolumeLetters(artifacts) {
		shadow, cleanup, err := CreateVSSSnapshot(vol)
		if err != nil {
			continue
		}
		cleanups = append(cleanups, cleanup)
		out = ApplyShadowToArtifacts(out, vol, shadow)
	}
	done := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	return out, done, nil
}
