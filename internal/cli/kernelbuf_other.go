//go:build !linux

package cli

// readKernelBufSettings has nothing to read outside Linux.
func readKernelBufSettings() (tcpRmem, tcpWmem string) { return "", "" }
