//go:build linux

package sidecar

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func configureChildProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGTERM,
	}
}

func runOnStableChildThread(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return fn()
}

func killOrphanSidecar(binaryPath, configPath string) {
	if configPath == "" {
		return
	}
	base := filepath.Base(binaryPath)
	if base == "" || base == "." {
		return
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	self := os.Getpid()
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		if matchesOwnedSidecar(pid, base, configPath) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

func matchesOwnedSidecar(pid int, base, configPath string) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(data) == 0 {
		return false
	}
	args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	return matchesOwnedSidecarArgs(args, base, configPath)
}

func isUsqueBinaryBase(base string) bool {
	return base == "usque" || strings.HasPrefix(base, "usque-")
}

func matchesOwnedSidecarArgs(args []string, base, configPath string) bool {
	if len(args) == 0 || filepath.Base(args[0]) != base {
		return false
	}
	hasConfig := false
	subcmd := ""
	skipNext := false
	for _, arg := range args[1:] {
		if skipNext {
			if arg == configPath {
				hasConfig = true
			}
			skipNext = false
			continue
		}
		if arg == configPath {
			hasConfig = true
			continue
		}
		if strings.HasPrefix(arg, "--config=") {
			if strings.TrimPrefix(arg, "--config=") == configPath {
				hasConfig = true
			}
			continue
		}
		if arg == "-c" || arg == "--config" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if subcmd == "" {
			subcmd = arg
		}
	}
	if !hasConfig {
		return false
	}
	if isUsqueBinaryBase(base) {
		return subcmd == "socks" || subcmd == "l4-socks"
	}
	return true
}
