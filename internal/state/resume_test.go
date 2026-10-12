package state

import (
	"testing"

	"github.com/os-info/Fetchy/internal/manifest"
)

func TestResumeKey_StableAcrossManifestIDs(t *testing.T) {
	a := manifest.NewManifest()
	a.Case = "DE_20260815"
	a.PieceSize = 4 << 20
	a.AddFile(manifest.FileMeta{Path: "big", Size: 5 << 30})
	b := manifest.NewManifest()
	b.Case = "DE_20260815"
	b.PieceSize = 4 << 20
	b.AddFile(manifest.FileMeta{Path: "big", Size: 5 << 30})
	if a.ID == b.ID {
		t.Fatal("expected distinct transfer ids")
	}
	ka, kb := ResumeKey(a), ResumeKey(b)
	if ka == "" || ka != kb {
		t.Fatalf("ResumeKey %q vs %q", ka, kb)
	}
	if !validManifestID.MatchString(ka) {
		t.Fatalf("ResumeKey not a valid store id: %q", ka)
	}
}

func TestResumeKey_ChangesWithFileOrCase(t *testing.T) {
	base := manifest.NewManifest()
	base.Case = "A"
	base.PieceSize = 4 << 20
	base.AddFile(manifest.FileMeta{Path: "big", Size: 100})
	k := ResumeKey(base)

	otherCase := *base
	otherCase.Case = "B"
	if ResumeKey(&otherCase) == k {
		t.Fatal("case change must change resume key")
	}
	otherSize := *base
	otherSize.Files = []manifest.FileMeta{{Path: "big", Size: 101}}
	if ResumeKey(&otherSize) == k {
		t.Fatal("size change must change resume key")
	}
}
