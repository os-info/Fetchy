package acquire

import (
	"path/filepath"
	"strings"
)

// RemapReadPathForShadow maps a live volume path onto a VSS shadow device.
// volumeLetter is "C:"; shadowPath is the vssadmin "Shadow Copy Volume Name".
func RemapReadPathForShadow(src, volumeLetter, shadowPath string) (string, bool) {
	if src == "" || volumeLetter == "" || !validShadowDevice(shadowPath) {
		return "", false
	}
	vol := strings.ToUpper(strings.TrimRight(volumeLetter, `\/`))
	if len(vol) != 2 || vol[1] != ':' {
		return "", false
	}
	// Do not filepath.Clean: that rewrites Windows paths on Linux testers.
	s := src
	if len(s) < 2 || strings.ToUpper(s[:2]) != vol {
		return "", false
	}
	if len(s) > 2 && s[2] != '\\' && s[2] != '/' {
		return "", false
	}
	rest := strings.TrimLeft(s[2:], `\/`)
	if hasDotDot(rest) {
		return "", false
	}
	if rest == "" {
		return strings.TrimRight(shadowPath, `\`) + `\`, true
	}
	return strings.TrimRight(shadowPath, `\`) + `\` + rest, true
}

// validShadowDevice accepts vssadmin "Shadow Copy Volume Name" only.
func validShadowDevice(p string) bool {
	p = strings.TrimRight(p, `\`)
	upper := strings.ToUpper(p)
	const prefix = `\\?\GLOBALROOT\DEVICE\HARDDISKVOLUMESHADOWCOPY`
	if !strings.HasPrefix(upper, prefix) {
		return false
	}
	n := p[len(prefix):]
	if n == "" {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func hasDotDot(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool {
		return r == '\\' || r == '/'
	}) {
		if part == ".." {
			return true
		}
	}
	return false
}

// ApplyShadowToArtifacts sets ReadPath for artifacts on volumeLetter.
// SourcePath (and thus archive names) stay the live path.
func ApplyShadowToArtifacts(artifacts []TriageArtifact, volumeLetter, shadowPath string) []TriageArtifact {
	out := make([]TriageArtifact, len(artifacts))
	copy(out, artifacts)
	for i := range out {
		mapped, ok := RemapReadPathForShadow(out[i].SourcePath, volumeLetter, shadowPath)
		if ok {
			out[i].ReadPath = mapped
		}
	}
	return out
}

// archiveNameFor is the path recorded in the tarball.
func archiveNameFor(a TriageArtifact, readMatch string) string {
	if a.ReadPath == "" {
		return readMatch
	}
	readBase := trimGlob(a.ReadPath)
	srcBase := trimGlob(a.SourcePath)
	rel, err := relSlash(readBase, readMatch)
	if err != nil {
		return a.SourcePath
	}
	if rel == "." {
		return srcBase
	}
	return joinSlash(srcBase, rel)
}

func trimGlob(p string) string {
	if strings.ContainsAny(p, `*?[`) {
		return filepath.Dir(p)
	}
	return p
}

func relSlash(base, target string) (string, error) {
	// Shadow paths use backslash; tests may mix separators.
	b := filepath.ToSlash(base)
	t := filepath.ToSlash(target)
	return filepath.Rel(b, t)
}

func joinSlash(base, rel string) string {
	if rel == "." || rel == "" {
		return base
	}
	return strings.TrimRight(base, `\/`) + `/` + strings.TrimLeft(filepath.ToSlash(rel), `/`)
}

func volumeLetter(p string) string {
	if len(p) < 2 || p[1] != ':' {
		return ""
	}
	c := p[0]
	if c >= 'a' && c <= 'z' {
		c -= 32
	}
	if c < 'A' || c > 'Z' {
		return ""
	}
	return string([]byte{c, ':'})
}

func uniqueVolumeLetters(artifacts []TriageArtifact) []string {
	seen := make(map[string]bool)
	var out []string
	for _, a := range artifacts {
		vol := volumeLetter(a.SourcePath)
		if vol == "" || seen[vol] {
			continue
		}
		seen[vol] = true
		out = append(out, vol)
	}
	return out
}
