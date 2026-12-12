//go:build linux

package sidecar

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// CheckHEPreflight inspects Linux runtime capabilities, sit module state, and binary availability.
func CheckHEPreflight(binaryBase string) PreflightReport {
	statusFile, statusErr := os.Open("/proc/self/status")
	var statusReader io.Reader
	if statusErr == nil {
		defer func() { _ = statusFile.Close() }()
		statusReader = statusFile
	}

	modulesFile, modulesErr := os.Open("/proc/modules")
	var modulesReader io.Reader
	if modulesErr == nil {
		defer func() { _ = modulesFile.Close() }()
		modulesReader = modulesFile
	}

	binPath, binErr := ResolveBinaryPath(binaryBase)
	binCap := false
	if binErr == nil {
		binCap = fileHasCapNetRaw(binPath)
	}

	return BuildHEPreflightReport(statusReader, modulesReader, os.Geteuid() == 0, binPath, binErr == nil, binCap)
}

func fileHasCapNetRaw(path string) bool {
	buf := make([]byte, 64)
	n, err := unix.Getxattr(path, "security.capability", buf)
	if err != nil || n <= 0 {
		return false
	}
	return ParseVfsCapNetRaw(buf[:n])
}
