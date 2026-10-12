//go:build !unix

package cli

func ioctlWidth() int { return 0 }
