package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// minKernelBufMax is the TCP buffer maximum below which a long-distance
// transfer is capped by the kernel (4 MiB at 100 ms RTT is about 42 MB/s per
// connection). See docs/tuning.md.
const minKernelBufMax = 16 << 20

// lowKernelBufNote returns a one-line note when the third (max) field of
// tcp_rmem or tcp_wmem is below minKernelBufMax, or "" when both are fine or
// cannot be read. It never changes any setting.
func lowKernelBufNote(tcpRmem, tcpWmem string) string {
	var low []string
	for _, kv := range [...]struct{ name, val string }{
		{"net.ipv4.tcp_rmem", tcpRmem},
		{"net.ipv4.tcp_wmem", tcpWmem},
	} {
		f := strings.Fields(kv.val)
		if len(f) != 3 {
			continue
		}
		limit, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || limit <= 0 || limit >= minKernelBufMax {
			continue
		}
		low = append(low, fmt.Sprintf("%s max %d KiB", kv.name, limit>>10))
	}
	if len(low) == 0 {
		return ""
	}
	return "fetchy: note: kernel " + strings.Join(low, ", ") +
		" (below 16 MiB); long-distance transfers may be slower. See: fetchy docs tuning\n"
}

// noteKernelBuffers prints lowKernelBufNote for this host, if any.
func noteKernelBuffers(w io.Writer) {
	if n := lowKernelBufNote(readKernelBufSettings()); n != "" {
		_, _ = fmt.Fprint(w, n)
	}
}
