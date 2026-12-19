package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

const (
	defaultStopGrace      = 5 * time.Second
	defaultForceWait      = 2 * time.Second
	defaultInitialBackoff = 1 * time.Second
	defaultMaxBackoff     = 60 * time.Second
	defaultHealthyWindow  = 30 * time.Second
)

// ProcessSpec describes how to launch and supervise one sidecar child process.
type ProcessSpec struct {
	Name           string
	BinaryBase     string
	BinaryPath     string
	Args           []string
	ConfigPath     string
	WorkDir        string
	Env            []string
	Secrets        []string
	Fingerprint    string
	StopGrace      time.Duration
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	HealthyWindow  time.Duration
}

// ProcessStatus reports sanitized supervisor state for API and health checks.
type ProcessStatus struct {
	Name        string `json:"name" example:"usque"`
	Running     bool   `json:"running" example:"true"`
	BinaryPath  string `json:"binaryPath" example:"/usr/local/x-ui/bin/usque-linux-amd64"`
	BinaryFound bool   `json:"binaryFound" example:"true"`
	PID         int    `json:"pid" example:"12345"`
	UptimeSec   int64  `json:"uptimeSec" example:"120"`
	Restarts    int    `json:"restarts" example:"0"`
	LastError   string `json:"lastError" example:""`
	StartedAt   int64  `json:"startedAt" example:"1735689600"`
}

// Process supervises a single long-running sidecar with exponential backoff restarts.
type Process struct {
	opMu        sync.Mutex
	mu          sync.RWMutex
	name        string
	spec        ProcessSpec
	fingerprint string
	running     bool
	pid         int
	restarts    int
	startedAt   time.Time
	lastError   string
	cancelLoop  context.CancelFunc
	loopDone    chan struct{}
	activeCmd   *exec.Cmd
	logBuf      *LogBuffer
}

// NewProcess initializes a supervisor for the named sidecar.
func NewProcess(name string) *Process {
	return &Process{
		name:   name,
		logBuf: NewLogBuffer(name, defaultMaxLogLines),
	}
}

func normalizeSpec(spec ProcessSpec) ProcessSpec {
	if spec.StopGrace <= 0 {
		spec.StopGrace = defaultStopGrace
	}
	if spec.InitialBackoff <= 0 {
		spec.InitialBackoff = defaultInitialBackoff
	}
	if spec.MaxBackoff <= 0 {
		spec.MaxBackoff = defaultMaxBackoff
	}
	if spec.HealthyWindow <= 0 {
		spec.HealthyWindow = defaultHealthyWindow
	}
	if spec.Fingerprint == "" {
		parts := make([]string, 0, len(spec.Args)+2)
		parts = append(parts, spec.BinaryPath)
		parts = append(parts, spec.Args...)
		parts = append(parts, spec.ConfigPath)
		spec.Fingerprint = FingerprintStrings(parts...)
	}
	return spec
}

// Start launches the supervised child process and returns immediately once supervision starts.
func (p *Process) Start(spec ProcessSpec) error {
	p.opMu.Lock()
	defer p.opMu.Unlock()
	return p.startLocked(spec)
}

func (p *Process) startLocked(spec ProcessSpec) error {
	spec = normalizeSpec(spec)
	p.mu.Lock()
	if p.loopDone != nil {
		p.mu.Unlock()
		return fmt.Errorf("sidecar %s is already running", p.name)
	}
	p.logBuf.SetSecrets(spec.Secrets...)
	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	p.spec = spec
	p.fingerprint = spec.Fingerprint
	p.cancelLoop = cancel
	p.loopDone = loopDone
	p.lastError = ""
	p.restarts = 0
	p.mu.Unlock()

	if spec.BinaryPath != "" {
		killOrphanSidecar(spec.BinaryPath, spec.ConfigPath)
	}

	logger.Infof("sidecar[%s]: starting %s %v", p.name, spec.BinaryPath, RedactArgs(spec.Args, spec.Secrets))
	go p.supervise(ctx, spec, loopDone)
	return nil
}

// EnsureRunning starts the process or restarts it when its specification changes.
func (p *Process) EnsureRunning(spec ProcessSpec) error {
	p.opMu.Lock()
	defer p.opMu.Unlock()

	spec = normalizeSpec(spec)
	p.mu.RLock()
	active := p.loopDone != nil
	sameSpec := p.fingerprint == spec.Fingerprint
	p.mu.RUnlock()

	if active && sameSpec {
		p.logBuf.SetSecrets(spec.Secrets...)
		return nil
	}
	if active {
		if err := p.stopLocked(); err != nil {
			return err
		}
	}
	return p.startLocked(spec)
}

// Restart stops any active process and starts it fresh with spec.
func (p *Process) Restart(spec ProcessSpec) error {
	p.opMu.Lock()
	defer p.opMu.Unlock()

	if err := p.stopLocked(); err != nil {
		return err
	}
	return p.startLocked(spec)
}

// Stop terminates the supervision loop and waits for the child to exit cleanly.
func (p *Process) Stop() error {
	p.opMu.Lock()
	defer p.opMu.Unlock()
	return p.stopLocked()
}

func (p *Process) stopLocked() error {
	p.mu.Lock()
	cancel := p.cancelLoop
	loopDone := p.loopDone
	cmd := p.activeCmd
	grace := p.spec.StopGrace
	p.cancelLoop = nil
	p.mu.Unlock()

	if cancel == nil || loopDone == nil {
		return nil
	}
	if grace <= 0 {
		grace = defaultStopGrace
	}

	cancel()
	signalTerminate(cmd)

	select {
	case <-loopDone:
		return nil
	case <-time.After(grace):
	}

	p.mu.RLock()
	cmd = p.activeCmd
	p.mu.RUnlock()
	if cmd != nil && cmd.Process != nil {
		logger.Warningf("sidecar[%s]: did not exit after grace period, sending SIGKILL", p.name)
		_ = cmd.Process.Kill()
	}

	select {
	case <-loopDone:
		return nil
	case <-time.After(defaultForceWait):
		return fmt.Errorf("timed out waiting for sidecar %s to stop", p.name)
	}
}

func (p *Process) supervise(ctx context.Context, spec ProcessSpec, loopDone chan struct{}) {
	defer func() {
		p.mu.Lock()
		p.running = false
		p.pid = 0
		p.startedAt = time.Time{}
		p.activeCmd = nil
		if p.loopDone == loopDone {
			p.loopDone = nil
		}
		p.mu.Unlock()
		close(loopDone)
	}()

	backoff := spec.InitialBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		runStart := time.Now()
		err := p.runOnce(ctx, spec)
		if ctx.Err() != nil {
			return
		}

		p.mu.Lock()
		if err != nil {
			p.lastError = RedactSecrets(err.Error(), spec.Secrets)
		} else {
			p.lastError = "process exited unexpectedly"
		}
		p.restarts++
		restarts := p.restarts
		p.mu.Unlock()

		if time.Since(runStart) >= spec.HealthyWindow {
			backoff = spec.InitialBackoff
		}
		logger.Warningf("sidecar[%s]: exited (%v), restart #%d in %s", p.name, RedactSecrets(fmt.Sprint(err), spec.Secrets), restarts, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > spec.MaxBackoff {
			backoff = spec.MaxBackoff
		}
	}
}

func (p *Process) runOnce(ctx context.Context, spec ProcessSpec) error {
	return runOnStableChildThread(func() error {
		args := slices.Clone(spec.Args)
		cmd := exec.CommandContext(ctx, spec.BinaryPath, args...)
		cmd.Cancel = func() error {
			signalTerminate(cmd)
			return nil
		}
		cmd.WaitDelay = spec.StopGrace
		if spec.WorkDir != "" {
			cmd.Dir = spec.WorkDir
		}
		if len(spec.Env) > 0 {
			cmd.Env = append(os.Environ(), spec.Env...)
		}
		cmd.Stdout = p.logBuf
		cmd.Stderr = p.logBuf
		configureChildProc(cmd)

		if err := cmd.Start(); err != nil {
			return err
		}

		p.mu.Lock()
		p.activeCmd = cmd
		p.running = true
		p.pid = cmd.Process.Pid
		p.startedAt = time.Now()
		p.lastError = ""
		p.mu.Unlock()

		waitDone := make(chan error, 1)
		go func() {
			waitDone <- cmd.Wait()
		}()

		var waitErr error
		select {
		case waitErr = <-waitDone:
		case <-ctx.Done():
			signalTerminate(cmd)
			select {
			case waitErr = <-waitDone:
			case <-time.After(spec.StopGrace):
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				waitErr = <-waitDone
			}
		}

		p.logBuf.Flush()
		p.mu.Lock()
		p.running = false
		p.pid = 0
		p.startedAt = time.Time{}
		p.activeCmd = nil
		p.mu.Unlock()
		return waitErr
	})
}

func signalTerminate(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			logger.Warningf("sidecar kill failed: %v", err)
		}
		return
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		_ = cmd.Process.Kill()
	}
}

// Status returns a snapshot of the sidecar process status.
func (p *Process) Status(binaryBase string) ProcessStatus {
	resolved, err := ResolveBinaryPath(binaryBase)
	p.mu.RLock()
	st := ProcessStatus{
		Name:        p.name,
		Running:     p.running,
		BinaryPath:  resolved,
		BinaryFound: err == nil,
		PID:         p.pid,
		Restarts:    p.restarts,
		LastError:   p.lastError,
	}
	if p.running && !p.startedAt.IsZero() {
		st.StartedAt = p.startedAt.Unix()
		st.UptimeSec = max(int64(time.Since(p.startedAt).Seconds()), 0)
	}
	p.mu.RUnlock()
	return st
}

// Logs returns up to limit recent sanitized log lines from the sidecar.
func (p *Process) Logs(limit int) []string {
	return p.logBuf.Lines(limit)
}

// RunOneShot executes a bounded sidecar CLI command (such as register/enroll/scout) with redacted errors.
func RunOneShot(ctx context.Context, binaryPath string, args []string, workDir string, secrets []string, timeout time.Duration) (string, string, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binaryPath, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	cleanOut := RedactSecrets(stdout.String(), secrets)
	cleanErr := RedactSecrets(stderr.String(), secrets)
	if err != nil {
		detail := cleanErr
		if detail == "" {
			detail = cleanOut
		}
		if detail != "" {
			return cleanOut, cleanErr, fmt.Errorf("%w: %s", err, detail)
		}
		return cleanOut, cleanErr, err
	}
	return cleanOut, cleanErr, nil
}
