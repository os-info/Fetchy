package state

import (
	"testing"

	"github.com/os-info/Fetchy/internal/manifest"
)

// A Windows sender before the separator fix sends 'Jira\a.html'. The
// receiver validates (normalizes) the manifest before it computes the resume
// key, so an interrupted transfer from such a sender resumes under the same
// key as the same tree sent by a current sender, and vice versa.
func TestResumeKey_OldWindowsSenderMatchesCurrent(t *testing.T) {
	build := func(paths ...string) *manifest.Manifest {
		m := manifest.NewManifest()
		m.PieceSize, m.BlockSize = 256<<10, 16<<10
		m.AddFile(manifest.FileMeta{Path: paths[0], IsDir: true})
		for _, p := range paths[1:] {
			m.AddFile(manifest.FileMeta{Path: p, Size: 300 << 10})
		}
		if err := m.Validate(); err != nil {
			t.Fatal(err)
		}
		return m
	}
	old := build(`Jira`, `Jira\a.html`, `Artifactory\sub\b.bin`)
	cur := build("Jira", "Jira/a.html", "Artifactory/sub/b.bin")
	if ResumeKey(old) != ResumeKey(cur) {
		t.Fatalf("resume key differs: old Windows sender %s, current %s", ResumeKey(old), ResumeKey(cur))
	}
	// A flat file literally named 'Jira\a.html' is not what the receiver
	// keys: the key is over nested paths only.
	flat := manifest.NewManifest()
	flat.PieceSize = 256 << 10
	flat.AddFile(manifest.FileMeta{Path: `Jira\a.html`, Size: 300 << 10})
	flat.AddFile(manifest.FileMeta{Path: `Artifactory\sub\b.bin`, Size: 300 << 10})
	if ResumeKey(flat) == ResumeKey(cur) {
		t.Fatal("unvalidated manifest must not be what the receiver keys (it always validates first)")
	}
}
