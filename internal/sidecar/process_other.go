//go:build !linux

package sidecar

import "os/exec"

func configureChildProc(_ *exec.Cmd) {}

func killOrphanSidecar(_, _ string) {}
