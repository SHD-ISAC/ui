//go:build !linux

package sidecar

import "runtime"

// CheckHEPreflight reports Linux-only requirements on non-Linux hosts.
func CheckHEPreflight(binaryBase string) PreflightReport {
	binPath, binErr := ResolveBinaryPath(binaryBase)
	return PreflightReport{
		OS:          runtime.GOOS,
		BinaryPath:  binPath,
		BinaryFound: binErr == nil,
		CanStart:    false,
		Warnings:    []string{},
		FirewallHints: []string{
			"he-ipv6-pool requires Linux with CAP_NET_RAW and inbound IP protocol 41 + ICMPv4 allowed.",
		},
		Errors: []string{
			"he-ipv6-pool 6in4 raw sockets are supported only on Linux hosts.",
		},
	}
}
