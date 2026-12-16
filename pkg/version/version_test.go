package version

import "testing"

func withVars(t *testing.T, v, c, d string) {
	t.Helper()
	ov, oc, od := Version, Commit, BuildDate
	Version, Commit, BuildDate = v, c, d
	t.Cleanup(func() { Version, Commit, BuildDate = ov, oc, od })
}

func TestDefaults(t *testing.T) {
	// Run without -ldflags: no number is baked into the source.
	if Version != "dev" || Commit != "unknown" || BuildDate != "unknown" {
		t.Fatalf("defaults = %q %q %q", Version, Commit, BuildDate)
	}
}

func TestDisplay(t *testing.T) {
	cases := map[string]string{
		"v1.4.4":                   "v1.4.4",
		"1.4.4":                    "v1.4.4",
		"vv1.4.4":                  "vv1.4.4", // only one leading v is stripped; not SemVer-like after that
		"v1.4.4-13-g79b69bd-dirty": "v1.4.4-13-g79b69bd-dirty",
		"dev":                      "dev",
		"agent":                    "agent",
		"79b69bd":                  "79b69bd",
	}
	for in, want := range cases {
		withVars(t, in, "x", "y")
		if got := Display(); got != want {
			t.Errorf("Display(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestString(t *testing.T) {
	withVars(t, "v1.4.4", "79b69bd", "2026-11-02T10:00:00Z")
	want := "fetchy v1.4.4 (79b69bd, built 2026-11-02T10:00:00Z)"
	if got := String(); got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}

	withVars(t, "dev", "unknown", "unknown")
	if got, want := String(), "fetchy dev (unknown, built unknown)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
