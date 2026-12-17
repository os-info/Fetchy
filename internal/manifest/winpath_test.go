package manifest

import (
	"errors"
	"strings"
	"testing"
)

// Wire paths as a Windows sender puts them on the wire (raw strings, so the
// test is the same on every receiver OS). Senders before the separator fix,
// and any sender whose manifest went through an OS-specific clean on
// Windows, send '\'. Each must land as a nested '/' path or be refused.
func TestValidate_WindowsWirePaths(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		isDir bool
		want  string // normalized path when err is nil
		err   error
	}{
		// Accepted, normalized to '/'.
		{name: "backslash nested", path: `Jira\Rambler&Co 2020-10-22T10_03_52+0300.html`, want: "Jira/Rambler&Co 2020-10-22T10_03_52+0300.html"},
		{name: "deep backslash", path: `System Volume Information\EDP\x.bin`, want: "System Volume Information/EDP/x.bin"},
		{name: "mixed separators", path: `a\b/c`, want: "a/b/c"},
		{name: "doubled backslash", path: `a\\b`, want: "a/b"},
		{name: "doubled slash", path: `a//b`, want: "a/b"},
		{name: "dot component", path: `.\a\b`, want: "a/b"},
		{name: "trailing backslash dir", path: `Artifactory\`, isDir: true, want: "Artifactory"},
		{name: "trailing slash dir", path: `Artifactory/`, isDir: true, want: "Artifactory"},
		{name: "trailing backslash nested dir", path: `a\b\`, isDir: true, want: "a/b"},
		{name: "dots inside a name", path: `a\b.c.txt`, want: "a/b.c.txt"},

		// UNC and device paths.
		{name: "UNC", path: `\\host\share\x`, err: ErrWindowsPath},
		{name: "UNC forward slashes", path: `//host/share/x`, err: ErrWindowsPath},
		{name: "UNC mixed", path: `\/host\share`, err: ErrWindowsPath},
		{name: "device path", path: `\\?\C:\x`, err: ErrWindowsPath},
		{name: "device path dot", path: `\\.\PhysicalDrive0`, err: ErrWindowsPath},

		// Root-relative (current drive root on Windows).
		{name: "root relative", path: `\rooted.txt`, err: ErrWindowsPath},
		{name: "root relative nested", path: `\Windows\System32\x`, err: ErrWindowsPath},

		// Drive letters, absolute and drive-relative.
		{name: "drive backslash", path: `C:\Windows\x`, err: ErrWindowsPath},
		{name: "drive slash", path: `C:/Windows/x`, err: ErrWindowsPath},
		{name: "drive relative", path: `C:x`, err: ErrWindowsPath},
		{name: "drive lower", path: `d:\x`, err: ErrWindowsPath},
		{name: "drive root only", path: `I:\`, err: ErrWindowsPath},
		{name: "drive bare", path: `I:`, err: ErrWindowsPath},

		// Traversal smuggled through backslashes.
		{name: "parent backslash", path: `..\evil.txt`, err: ErrPathTraversal},
		{name: "embedded parent backslash", path: `a\..\..\b`, err: ErrPathTraversal},
		{name: "mixed parent", path: `a/..\b`, err: ErrPathTraversal},
		{name: "mixed parent 2", path: `a\../b`, err: ErrPathTraversal},
		{name: "trailing parent", path: `a\..`, err: ErrPathTraversal},
		{name: "bare parent", path: `..`, err: ErrPathTraversal},
		{name: "unix absolute", path: `/etc/passwd`, err: ErrPathTraversal},
		{name: "state dir via backslash", path: `.fetchy-state\x.bitfield`, err: ErrPathTraversal},
		{name: "state dir via dot backslash", path: `.\.fetchy-state\x.bitfield`, err: ErrPathTraversal},
		{name: "reserved name via backslash", path: `a\CON`, err: ErrWindowsPath},
		{name: "ADS via backslash", path: `a\b:stream`, err: ErrWindowsPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewManifest()
			m.Files = []FileMeta{{Path: tt.path, Size: 1, IsDir: tt.isDir}}
			if tt.isDir {
				m.Files[0].Size = 0
			}
			err := m.Validate()
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("Validate(%q) = %v, want %v", tt.path, err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate(%q) = %v", tt.path, err)
			}
			got := m.Files[0].Path
			if got != tt.want {
				t.Fatalf("Validate(%q) path = %q, want %q", tt.path, got, tt.want)
			}
			if strings.Contains(got, `\`) {
				t.Fatalf("validated path %q still contains a backslash", got)
			}
			// Validate runs again on resume and in the getter; it must not
			// change an already-normalized path.
			if err := m.Validate(); err != nil || m.Files[0].Path != got {
				t.Fatalf("second Validate: err=%v path=%q", err, m.Files[0].Path)
			}
		})
	}
}

// The stored path is '/'-separated on every OS: the receiver keys resume
// state, digests and the final hash by it, and a Windows sender sends it.
// (filepath.Clean turns '/' into '\' on Windows, so Validate must not use it
// for the stored form.)
func TestValidate_StoresForwardSlashes(t *testing.T) {
	m := NewManifest()
	m.AddFile(FileMeta{Path: "sub/deeper/note.txt", Size: 1})
	m.AddFile(FileMeta{Path: "sub", IsDir: true})
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := m.Files[0].Path; got != "sub/deeper/note.txt" {
		t.Fatalf("path = %q, want sub/deeper/note.txt on every OS", got)
	}
}

func TestWindowsRooted(t *testing.T) {
	tests := []struct {
		p    string
		want bool
	}{
		{`C:x`, true}, {`c:\x`, true}, {`Z:/x`, true}, {`I:`, true},
		{`\x`, true}, {`\\host\s`, true}, {`\/host`, true}, {`//host/s`, true}, {`/\host`, true},
		// Only a leading single-letter drive prefix: a colon later on is
		// not a drive (the ADS rule in validWindowsPath handles those).
		{`ab:c`, false}, {`1:x`, false}, {`:x`, false}, {`a/b:c`, false}, {`a\C:x`, false},
		{"\u00e9:x", false},
		// Plain relative paths, and the Unix absolute path (refused as
		// traversal, not as a Windows path).
		{`a\b`, false}, {`a/b`, false}, {`/etc/passwd`, false}, {``, false},
	}
	for _, tt := range tests {
		if got := windowsRooted(tt.p); got != tt.want {
			t.Errorf("windowsRooted(%q) = %v, want %v", tt.p, got, tt.want)
		}
	}
}

func TestNormalizeWirePath(t *testing.T) {
	tests := map[string]string{
		`sub\f.bin`:     "sub/f.bin",
		`sub/f.bin`:     "sub/f.bin",
		`a\b/c`:         "a/b/c",
		`a\\b`:          "a/b",
		`.\a`:           "a",
		`a\`:            "a",
		`f.bin`:         "f.bin",
		`a\..\..\b`:     "../b", // no checks: a manifest never holds this
		`\\host\share`:  "/host/share",
		`C:\x`:          "C:/x",
		`dir\sub\..\ok`: "dir/ok",
	}
	for in, want := range tests {
		if got := NormalizeWirePath(in); got != want {
			t.Errorf("NormalizeWirePath(%q) = %q, want %q", in, got, want)
		}
	}
}

// Validate's stored form is NormalizeWirePath of the wire path, so a digest
// path normalized the same way matches it.
func TestValidate_MatchesNormalizeWirePath(t *testing.T) {
	for _, p := range []string{`sub\f.bin`, `a\b/c`, `.\x\y`, `a\\b`, `top.txt`} {
		m := NewManifest()
		m.AddFile(FileMeta{Path: p, Size: 1})
		if err := m.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", p, err)
		}
		if m.Files[0].Path != NormalizeWirePath(p) {
			t.Errorf("Validate(%q) stored %q, NormalizeWirePath %q", p, m.Files[0].Path, NormalizeWirePath(p))
		}
	}
}
