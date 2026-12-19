package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestHelperSidecarProcess(t *testing.T) {
	if os.Getenv("XUI_SIDECAR_HELPER") != "1" {
		return
	}
	mode := os.Getenv("XUI_SIDECAR_HELPER_MODE")
	if mode == "exit-fast" {
		_, _ = fmt.Fprintln(os.Stderr, "secret=mySuperSecret123 starting failed")
		os.Exit(2)
	}
	_, _ = fmt.Fprintln(os.Stdout, "started helper password=topsecret")
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	_, _ = fmt.Fprintln(os.Stdout, "exiting cleanly on signal")
	os.Exit(0)
}

func TestLoopbackValidation(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "::", "192.168.1.10", "localhost", "example.com"} {
		if _, _, err := ValidateLoopbackBind(host, 10810); err == nil {
			t.Fatalf("expected non-loopback host %q to be rejected", host)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		if _, _, err := ValidateLoopbackBind("127.0.0.1", port); err == nil {
			t.Fatalf("expected invalid port %d to be rejected", port)
		}
	}
	host, addr, err := ValidateLoopbackBind("", 10800)
	if err != nil || host != "127.0.0.1" || addr != "127.0.0.1:10800" {
		t.Fatalf("got (%q, %q, %v), want (127.0.0.1, 127.0.0.1:10800, nil)", host, addr, err)
	}
	host6, addr6, err := ValidateLoopbackBind("[::1]", 10801)
	if err != nil || host6 != "::1" || addr6 != "[::1]:10801" {
		t.Fatalf("got (%q, %q, %v), want (::1, [::1]:10801, nil)", host6, addr6, err)
	}
}

func TestWritePrivateFilePermissions(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", tmp)

	dir, err := SidecarConfigDir("he-ipv6-pool")
	if err != nil {
		t.Fatalf("SidecarConfigDir: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := WritePrivateFile(cfgPath, []byte(`{"users":{"u":"secret"}}`)); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	if err := WritePrivateFile(cfgPath, []byte(`{"users":{"u":"updated"}}`)); err != nil {
		t.Fatalf("WritePrivateFile overwrite: %v", err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || string(got) != `{"users":{"u":"updated"}}` {
		t.Fatalf("unexpected file content %q: %v", string(got), err)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %04o, want 0700 (err=%v)", dirInfo.Mode().Perm(), err)
		}
		fileInfo, err := os.Stat(cfgPath)
		if err != nil || fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("file perm = %04o, want 0600 (err=%v)", fileInfo.Mode().Perm(), err)
		}
	}
}

func TestRedactSecretsAndArgs(t *testing.T) {
	msg := `cmd -u alice -w s3cr3tPass --jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345 {"password":"abc"}`
	redacted := RedactSecrets(msg, []string{"s3cr3tPass"})
	if strings.Contains(redacted, "s3cr3tPass") || strings.Contains(redacted, "sig12345") || strings.Contains(redacted, `"abc"`) {
		t.Fatalf("secret leaked in redacted output: %s", redacted)
	}
	args := RedactArgs([]string{"socks", "-b", "127.0.0.1", "-w", "s3cr3tPass", "--jwt=tok123"}, []string{"tok123"})
	if args[4] != "[REDACTED]" || args[5] != "--jwt=[REDACTED]" {
		t.Fatalf("unexpected redacted args: %#v", args)
	}
}

func TestPreflightParsersAndCapabilities(t *testing.T) {
	// Root with CapEff including bit 13 (0x2000).
	rootStatus := "NoNewPrivs:\t0\nCapPrm:\t000001ffffffffff\nCapEff:\t0000000000002000\nCapBnd:\t0000000000002000\nCapAmb:\t0000000000000000\n"
	rep := BuildHEPreflightReport(strings.NewReader(rootStatus), strings.NewReader("sit 45056 0 - Live 0x0\n"), true, "/usr/local/x-ui/bin/he-ipv6-pool", true, false)
	if !rep.CanStart || !rep.SitModuleLoaded || !rep.CapNetRawEffective {
		t.Fatalf("unexpected root preflight report: %+v", rep)
	}

	// Non-root with NoNewPrivs=1, binary has setcap, but CapEff lacks CAP_NET_RAW -> must refuse cleanly.
	noPrivStatus := "NoNewPrivs:\t1\nCapEff:\t0000000000000000\nCapBnd:\t0000000000002000\nCapAmb:\t0000000000000000\n"
	rep2 := BuildHEPreflightReport(strings.NewReader(noPrivStatus), strings.NewReader("nf_tables 123 0 - Live 0x0\n"), false, "/usr/local/x-ui/bin/he-ipv6-pool", true, true)
	if rep2.CanStart || !rep2.NoNewPrivs || len(rep2.Errors) == 0 {
		t.Fatalf("expected NoNewPrivs=1 non-root without CapEff to fail preflight: %+v", rep2)
	}

	// Non-root with NoNewPrivs=1 AND CapEff + CapAmb including CAP_NET_RAW -> allowed.
	ambStatus := "NoNewPrivs:\t1\nCapEff:\t0000000000002000\nCapBnd:\t0000000000002000\nCapAmb:\t0000000000002000\n"
	rep3 := BuildHEPreflightReport(strings.NewReader(ambStatus), nil, false, "/usr/local/x-ui/bin/he-ipv6-pool", true, false)
	if !rep3.CanStart {
		t.Fatalf("expected ambient CAP_NET_RAW to pass preflight: %+v", rep3)
	}

	// Verify vfs_cap_data v2 decoder for bit 13.
	raw := make([]byte, 20)
	binary.LittleEndian.PutUint32(raw[0:4], 0x02000001)
	binary.LittleEndian.PutUint32(raw[4:8], 1<<13)
	if !ParseVfsCapNetRaw(raw) {
		t.Fatal("expected ParseVfsCapNetRaw to detect CAP_NET_RAW")
	}
	binary.LittleEndian.PutUint32(raw[4:8], 1<<12)
	if ParseVfsCapNetRaw(raw) {
		t.Fatal("expected ParseVfsCapNetRaw to return false for CAP_NET_ADMIN only")
	}
}

func TestProbeSOCKS5AuthAndReject(t *testing.T) {
	if badBind := ProbeSOCKS5(context.Background(), "0.0.0.0", 10810, "", "", time.Second); badBind.Reachable || badBind.Error == "" {
		t.Fatalf("expected non-loopback probe refusal, got %+v", badBind)
	}

	serveMock := func() (net.Conn, func()) {
		client, server := net.Pipe()
		go func(conn net.Conn) {
			defer func() { _ = conn.Close() }()
			var hdr [2]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			methods := make([]byte, int(hdr[1]))
			if _, err := io.ReadFull(conn, methods); err != nil {
				return
			}
			hasUserPass := false
			for _, m := range methods {
				if m == 0x02 {
					hasUserPass = true
				}
			}
			if !hasUserPass {
				_, _ = conn.Write([]byte{0x05, 0xFF})
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x02})
			var verLen [2]byte
			if _, err := io.ReadFull(conn, verLen[:]); err != nil {
				return
			}
			u := make([]byte, int(verLen[1]))
			_, _ = io.ReadFull(conn, u)
			var pLen [1]byte
			_, _ = io.ReadFull(conn, pLen[:])
			p := make([]byte, int(pLen[0]))
			_, _ = io.ReadFull(conn, p)
			if string(u) == "user1" && string(p) == "pass1" {
				_, _ = conn.Write([]byte{0x01, 0x00})
			} else {
				_, _ = conn.Write([]byte{0x01, 0x01})
			}
		}(server)
		return client, func() { _ = client.Close() }
	}

	c1, cleanup1 := serveMock()
	resOK := probeSOCKS5Stream(c1, "127.0.0.1:10810", "user1", "pass1", 2*time.Second, time.Now())
	cleanup1()
	if !resOK.Reachable || !resOK.AuthOK || resOK.Error != "" {
		t.Fatalf("expected auth probe success, got %+v", resOK)
	}

	c2, cleanup2 := serveMock()
	resBad := probeSOCKS5Stream(c2, "127.0.0.1:10810", "user1", "wrong", 2*time.Second, time.Now())
	cleanup2()
	if !resBad.Reachable || resBad.AuthOK || resBad.Error == "" {
		t.Fatalf("expected auth failure, got %+v", resBad)
	}
}

func TestManagerLifecycleAndLogRedaction(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	mgr := NewManager()
	defer mgr.StopAll()

	spec := ProcessSpec{
		Name:        "test-helper",
		BinaryBase:  filepath.Base(exe),
		BinaryPath:  exe,
		Args:        []string{"-test.run=TestHelperSidecarProcess"},
		Env:         []string{"XUI_SIDECAR_HELPER=1"},
		Secrets:     []string{"topsecret"},
		Fingerprint: "v1",
		StopGrace:   2 * time.Second,
	}
	if err := mgr.EnsureRunning(spec); err != nil {
		t.Fatalf("EnsureRunning: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		lines := mgr.Logs("test-helper", 20)
		if len(lines) > 0 {
			for _, line := range lines {
				if strings.Contains(line, "topsecret") {
					t.Fatalf("secret leaked in log buffer: %q", line)
				}
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := mgr.Stop("test-helper"); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// Verify backoff restart counter increments on unexpected exits.
	crashSpec := ProcessSpec{
		Name:           "test-crash",
		BinaryBase:     filepath.Base(exe),
		BinaryPath:     exe,
		Args:           []string{"-test.run=TestHelperSidecarProcess"},
		Env:            []string{"XUI_SIDECAR_HELPER=1", "XUI_SIDECAR_HELPER_MODE=exit-fast"},
		Secrets:        []string{"mySuperSecret123"},
		InitialBackoff: 50 * time.Millisecond,
		MaxBackoff:     100 * time.Millisecond,
		StopGrace:      time.Second,
	}
	if err := mgr.EnsureRunning(crashSpec); err != nil {
		t.Fatalf("EnsureRunning crashSpec: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	st := mgr.Status("test-crash", filepath.Base(exe))
	if st.Restarts < 1 {
		t.Fatalf("expected crash restarts >= 1, got %+v", st)
	}
	for _, line := range mgr.Logs("test-crash", 20) {
		if strings.Contains(line, "mySuperSecret123") {
			t.Fatalf("secret leaked in crash log: %q", line)
		}
	}
	if err := mgr.Stop("test-crash"); err != nil {
		t.Fatalf("Stop crashSpec: %v", err)
	}
}

func TestProcessConcurrentLifecycleSerialization(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	proc := NewProcess("test-concurrent")
	defer func() { _ = proc.Stop() }()

	baseSpec := ProcessSpec{
		Name:       "test-concurrent",
		BinaryBase: filepath.Base(exe),
		BinaryPath: exe,
		Args:       []string{"-test.run=TestHelperSidecarProcess"},
		Env:        []string{"XUI_SIDECAR_HELPER=1"},
		StopGrace:  2 * time.Second,
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 30)
	for i := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			spec := baseSpec
			spec.Fingerprint = fmt.Sprintf("fp-%d", id%2)
			for step := range 5 {
				var opErr error
				switch (id + step) % 3 {
				case 0:
					opErr = proc.EnsureRunning(spec)
				case 1:
					opErr = proc.Restart(spec)
				default:
					opErr = proc.Stop()
				}
				if opErr != nil {
					errCh <- opErr
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for opErr := range errCh {
		t.Fatalf("concurrent lifecycle op failed: %v", opErr)
	}
	if err := proc.Stop(); err != nil {
		t.Fatalf("final Stop failed: %v", err)
	}
	st := proc.Status(filepath.Base(exe))
	if st.Running {
		t.Fatalf("expected stopped status after final Stop, got %+v", st)
	}
}
