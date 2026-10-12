package acquire

import "testing"

func TestParseProfile(t *testing.T) {
	cases := []struct {
		in      string
		want    Profile
		wantErr bool
	}{
		{"full-disk", ProfileFullDisk, false},
		{"triage", ProfileTriage, false},
		{"memory", ProfileMemory, false},
		{"all", ProfileAll, false},
		{"recover", ProfileRecover, false},
		{"", ProfileFullDisk, false},
		{"disk", "", true},
		{"FULL-DISK", "", true},
	}
	for _, tc := range cases {
		got, err := ParseProfile(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseProfile(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseProfile(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseProfile(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRequiresDisk(t *testing.T) {
	if !RequiresDisk(ProfileFullDisk) || !RequiresDisk(ProfileAll) || !RequiresDisk(ProfileRecover) {
		t.Fatal("full-disk, all, and recover require --disk")
	}
	if RequiresDisk(ProfileTriage) || RequiresDisk(ProfileMemory) {
		t.Fatal("triage and memory must not require --disk")
	}
}

func TestValidateAcquireArgs(t *testing.T) {
	if err := ValidateAcquireArgs(ProfileFullDisk, "", "out.raw"); err == nil {
		t.Fatal("full-disk without --disk should error")
	}
	if err := ValidateAcquireArgs(ProfileFullDisk, "/dev/sda", ""); err == nil {
		t.Fatal("full-disk without dest should error")
	}
	if err := ValidateAcquireArgs(ProfileTriage, "", "triage.tar.gz"); err != nil {
		t.Fatalf("triage without --disk should be ok: %v", err)
	}
	if err := ValidateAcquireArgs(ProfileTriage, "", ""); err == nil {
		t.Fatal("triage without dest should error")
	}
	if err := ValidateAcquireArgs(ProfileMemory, "", "mem.raw"); err != nil {
		t.Fatalf("memory without --disk should be ok: %v", err)
	}
	if err := ValidateAcquireArgs(ProfileAll, "", "out.raw"); err == nil {
		t.Fatal("all without --disk should error")
	}
}

func TestProfileOKForOS(t *testing.T) {
	if err := ProfileOKForOS(ProfileMemory, "windows"); err == nil {
		t.Fatal("memory on windows must error")
	}
	if err := ProfileOKForOS(ProfileMemory, "darwin"); err == nil {
		t.Fatal("memory on darwin must error")
	}
	if err := ProfileOKForOS(ProfileMemory, "linux"); err != nil {
		t.Fatalf("memory on linux: %v", err)
	}
	if err := ProfileOKForOS(ProfileAll, "windows"); err != nil {
		t.Fatalf("all on windows is allowed (memory skipped): %v", err)
	}
	if err := ProfileOKForOS(ProfileFullDisk, "darwin"); err != nil {
		t.Fatalf("full-disk on darwin: %v", err)
	}
}

func TestSidecarPath(t *testing.T) {
	if got := SidecarPath("image.raw", ".triage.tar.gz"); got != "image.triage.tar.gz" {
		t.Fatalf("got %q", got)
	}
	if got := SidecarPath("/data/case.raw", ".memory.raw"); got != "/data/case.memory.raw" {
		t.Fatalf("got %q", got)
	}
}

func TestMemoryPhase(t *testing.T) {
	run, err := MemoryPhase(ProfileMemory)
	if MemorySupported() {
		if err != nil || !run {
			t.Fatalf("linux memory: run=%v err=%v", run, err)
		}
	} else {
		if err == nil || run {
			t.Fatalf("non-linux memory must refuse: run=%v err=%v", run, err)
		}
	}

	run, err = MemoryPhase(ProfileAll)
	if err != nil {
		t.Fatalf("all: %v", err)
	}
	if run != MemorySupported() {
		t.Fatalf("all memory run=%v, MemorySupported=%v", run, MemorySupported())
	}

	run, err = MemoryPhase(ProfileTriage)
	if err != nil || run {
		t.Fatalf("triage should not dump memory: run=%v err=%v", run, err)
	}
}
