//go:build linux

package cli

import "os"

// readKernelBufSettings reads tcp_rmem and tcp_wmem from /proc (read only).
func readKernelBufSettings() (tcpRmem, tcpWmem string) {
	if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_rmem"); err == nil {
		tcpRmem = string(b)
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_wmem"); err == nil {
		tcpWmem = string(b)
	}
	return tcpRmem, tcpWmem
}
