//go:build linux

package sidecar

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func configureChildProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGTERM,
	}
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
	if len(args) == 0 || filepath.Base(args[0]) != base {
		return false
	}
	for _, arg := range args[1:] {
		if arg == configPath {
			return true
		}
	}
	return false
}
