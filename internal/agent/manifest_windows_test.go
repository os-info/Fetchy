package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateManifestXML(t *testing.T) {
	xml := GenerateUACManifest("Fetchy Agent")
	if !strings.Contains(xml, "requireAdministrator") {
		t.Error("manifest should require administrator")
	}
	if !strings.Contains(xml, "Fetchy Agent") {
		t.Error("manifest should contain app name")
	}
}

func TestWriteManifestFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.exe.manifest")

	err := WriteUACManifest(path, "Fetchy Agent")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "requireAdministrator") {
		t.Error("written manifest should require administrator")
	}
}
