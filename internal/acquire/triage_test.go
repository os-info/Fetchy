package acquire

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTriageManifest_AllArtifacts(t *testing.T) {
	artifacts := GetTriageArtifacts()
	if len(artifacts) == 0 {
		t.Error("expected at least one triage artifact")
	}

	for _, a := range artifacts {
		if a.Name == "" {
			t.Error("artifact name must not be empty")
		}
		if a.SourcePath == "" {
			t.Error("artifact source path must not be empty")
		}
	}
}

func TestTriageCollector_CollectsExistingFiles(t *testing.T) {
	srcDir := t.TempDir()
	outDir := t.TempDir()

	// Create some fake artifacts
	os.MkdirAll(filepath.Join(srcDir, "logs"), 0755)
	os.WriteFile(filepath.Join(srcDir, "logs", "auth.log"), []byte("login data"), 0644)
	os.WriteFile(filepath.Join(srcDir, "passwd"), []byte("root:x:0:0"), 0644)

	artifacts := []TriageArtifact{
		{Name: "auth-log", SourcePath: filepath.Join(srcDir, "logs", "auth.log")},
		{Name: "passwd", SourcePath: filepath.Join(srcDir, "passwd")},
		{Name: "missing", SourcePath: filepath.Join(srcDir, "nonexistent")},
	}

	outputPath := filepath.Join(outDir, "triage.tar.gz")
	result, err := CollectArtifacts(artifacts, outputPath)
	if err != nil {
		t.Fatal(err)
	}

	if result.Collected != 2 {
		t.Errorf("collected = %d, want 2", result.Collected)
	}
	if result.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", result.Skipped)
	}

	// Verify tarball exists and has content
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatalf("tarball not created: %v", err)
	}
	if info.Size() == 0 {
		t.Error("tarball is empty")
	}
}
