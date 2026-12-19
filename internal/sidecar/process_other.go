//go:build !linux

package sidecar

import "os/exec"

func configureChildProc(_ *exec.Cmd) {}

func runOnStableChildThread(fn func() error) error {
	return fn()
}

func killOrphanSidecar(_, _ string) {}
