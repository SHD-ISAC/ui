package sidecar

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const capNetRawBit = 13

// ProcStatusCaps captures parsed capability bits from Linux /proc/self/status.
type ProcStatusCaps struct {
	CapEff     uint64
	CapBnd     uint64
	CapPrm     uint64
	CapInh     uint64
	CapAmb     uint64
	NoNewPrivs bool
}

// PreflightReport summarizes kernel, capability, and firewall prerequisites for he-ipv6-pool.
type PreflightReport struct {
	OS                 string   `json:"os" example:"linux"`
	IsRoot             bool     `json:"isRoot" example:"true"`
	BinaryPath         string   `json:"binaryPath" example:"/usr/local/x-ui/bin/he-ipv6-pool-linux-amd64"`
	BinaryFound        bool     `json:"binaryFound" example:"true"`
	CapNetRawEffective bool     `json:"capNetRawEffective" example:"true"`
	CapNetRawBounding  bool     `json:"capNetRawBounding" example:"true"`
	NoNewPrivs         bool     `json:"noNewPrivs" example:"false"`
	BinaryCapNetRaw    bool     `json:"binaryCapNetRaw" example:"true"`
	CanStart           bool     `json:"canStart" example:"true"`
	SitModuleLoaded    bool     `json:"sitModuleLoaded" example:"false"`
	FirewallHints      []string `json:"firewallHints"`
	Warnings           []string `json:"warnings"`
	Errors             []string `json:"errors"`
}

// BuildHEPreflightReport evaluates Linux capability inheritance and sit conflict state from proc inputs.
func BuildHEPreflightReport(statusReader, modulesReader io.Reader, isRoot bool, binaryPath string, binaryFound, binaryCapNetRaw bool) PreflightReport {
	report := PreflightReport{
		OS:              "linux",
		IsRoot:          isRoot,
		BinaryPath:      binaryPath,
		BinaryFound:     binaryFound,
		BinaryCapNetRaw: binaryCapNetRaw,
		FirewallHints: []string{
			"Allow inbound IP protocol 41 (6in4) from HE Server IPv4 (nftables: ip protocol 41 accept; ufw/iptables: proto 41).",
			"Allow inbound ICMPv4 echo-request (required by Hurricane Electric tunnel broker endpoint health check).",
		},
		Warnings: []string{},
		Errors:   []string{},
	}

	if !binaryFound {
		report.Errors = append(report.Errors, fmt.Sprintf("he-ipv6-pool binary not found at %s", binaryPath))
	}

	var caps ProcStatusCaps
	if statusReader != nil {
		caps = ParseProcStatus(statusReader)
		report.CapNetRawEffective = caps.CapEff&(1<<capNetRawBit) != 0
		report.CapNetRawBounding = caps.CapBnd&(1<<capNetRawBit) != 0
		report.NoNewPrivs = caps.NoNewPrivs
	} else {
		report.Warnings = append(report.Warnings, "unable to read /proc/self/status to inspect CAP_NET_RAW")
	}

	if modulesReader != nil && ParseProcModulesHasSit(modulesReader) {
		report.SitModuleLoaded = true
		report.Warnings = append(report.Warnings, "kernel module 'sit' is loaded; inspect `ip tunnel show` so an existing sit tunnel does not conflict on protocol 41")
	}

	switch {
	case !report.CapNetRawBounding:
		report.Errors = append(report.Errors, "CAP_NET_RAW is absent from process CapBnd; container or systemd CapabilityBoundingSet blocks raw sockets")
	case isRoot && report.CapNetRawEffective:
		report.CanStart = binaryFound
	case report.NoNewPrivs && !report.CapNetRawEffective:
		report.Errors = append(report.Errors, "NoNewPrivileges=1 blocks file setcap elevation and CapEff lacks CAP_NET_RAW; add AmbientCapabilities=CAP_NET_RAW or disable NoNewPrivileges")
	case report.CapNetRawEffective && !isRoot && (caps.CapAmb&(1<<capNetRawBit) != 0 || (binaryCapNetRaw && !report.NoNewPrivs)):
		report.CanStart = binaryFound
	case !binaryCapNetRaw:
		report.Errors = append(report.Errors, fmt.Sprintf("missing CAP_NET_RAW: run `setcap cap_net_raw+ep %s` (requires NoNewPrivileges=no when non-root)", binaryPath))
	case report.NoNewPrivs:
		report.Errors = append(report.Errors, "NoNewPrivileges=1 blocks file CAP_NET_RAW across execve; add AmbientCapabilities=CAP_NET_RAW or set NoNewPrivileges=no")
	default:
		report.CanStart = binaryFound
	}

	return report
}

// ParseProcStatus parses hex capability bitmasks and NoNewPrivs from Linux /proc/self/status text.
func ParseProcStatus(r io.Reader) ProcStatusCaps {
	var caps ProcStatusCaps
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		key, val, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "NoNewPrivs":
			caps.NoNewPrivs = val == "1"
		case "CapEff":
			caps.CapEff, _ = strconv.ParseUint(val, 16, 64)
		case "CapBnd":
			caps.CapBnd, _ = strconv.ParseUint(val, 16, 64)
		case "CapPrm":
			caps.CapPrm, _ = strconv.ParseUint(val, 16, 64)
		case "CapInh":
			caps.CapInh, _ = strconv.ParseUint(val, 16, 64)
		case "CapAmb":
			caps.CapAmb, _ = strconv.ParseUint(val, 16, 64)
		}
	}
	return caps
}

// ParseProcModulesHasSit reports whether kernel module 'sit' appears in /proc/modules output.
func ParseProcModulesHasSit(r io.Reader) bool {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 0 && fields[0] == "sit" {
			return true
		}
	}
	return false
}

// ParseVfsCapNetRaw decodes Linux security.capability xattr bytes for effective CAP_NET_RAW (bit 13).
func ParseVfsCapNetRaw(raw []byte) bool {
	const (
		vfsCapRevisionMask   uint32 = 0xFF000000
		vfsCapRevision2      uint32 = 0x02000000
		vfsCapRevision3      uint32 = 0x03000000
		vfsCapFlagsEffective uint32 = 0x000001
		capNetRawMask        uint32 = 1 << capNetRawBit
	)
	if len(raw) < 20 {
		return false
	}
	magicEtc := binary.LittleEndian.Uint32(raw[0:4])
	rev := magicEtc & vfsCapRevisionMask
	if rev != vfsCapRevision2 && rev != vfsCapRevision3 {
		return false
	}
	if magicEtc&vfsCapFlagsEffective == 0 {
		return false
	}
	permittedLow := binary.LittleEndian.Uint32(raw[4:8])
	return permittedLow&capNetRawMask != 0
}
