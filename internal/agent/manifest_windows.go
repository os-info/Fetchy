//go:build windows

package agent

import (
	"fmt"
	"html"
	"os"
)

// GenerateUACManifest returns a Windows application manifest XML that requests
// administrator elevation (UAC prompt) when the binary is executed.
func GenerateUACManifest(appName string) string {
	// SECURITY: Escape appName to prevent XML injection (M13 — MEDIUM).
	safeName := html.EscapeString(appName)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="%s"
    type="win32"/>
  <description>%s - Forensic Acquisition Agent</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>`, safeName, safeName)
}

// WriteUACManifest writes the UAC manifest to a file.
func WriteUACManifest(path, appName string) error {
	xml := GenerateUACManifest(appName)
	return os.WriteFile(path, []byte(xml), 0600)
}
