package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestLowKernelBufNote(t *testing.T) {
	if n := lowKernelBufNote("4096\t131072\t67108864\n", "4096 16384 67108864"); n != "" {
		t.Fatalf("64 MiB maxima must not warn: %q", n)
	}
	n := lowKernelBufNote("4096\t131072\t33554432\n", "4096\t16384\t4194304\n")
	if !strings.Contains(n, "net.ipv4.tcp_wmem max 4096 KiB") || strings.Contains(n, "tcp_rmem") {
		t.Fatalf("note %q", n)
	}
	if !strings.HasSuffix(n, "fetchy docs tuning\n") || strings.Count(n, "\n") != 1 {
		t.Fatalf("want one line pointing at the tuning doc, got %q", n)
	}
	for _, bad := range [][2]string{{"", ""}, {"junk", "1 2"}, {"1 2 x", "1 2 -5"}} {
		if n := lowKernelBufNote(bad[0], bad[1]); n != "" {
			t.Fatalf("unreadable %q must not warn: %q", bad, n)
		}
	}
}

func TestNoteKernelBuffers_AtMostOneLine(t *testing.T) {
	var b bytes.Buffer
	noteKernelBuffers(&b)
	if strings.Count(b.String(), "\n") > 1 {
		t.Fatalf("note %q", b.String())
	}
}
