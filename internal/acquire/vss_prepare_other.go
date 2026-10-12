//go:build !windows

package acquire

// PrepareTriageReads is a no-op off Windows. There is no VSS.
func PrepareTriageReads(artifacts []TriageArtifact) ([]TriageArtifact, func(), error) {
	return artifacts, func() {}, nil
}
