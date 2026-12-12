package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ProbeResult describes a loopback SOCKS5 handshake latency and auth verification check.
type ProbeResult struct {
	Reachable bool   `json:"reachable" example:"true"`
	AuthOK    bool   `json:"authOk" example:"true"`
	DelayMs   int64  `json:"delayMs" example:"2"`
	Address   string `json:"address" example:"127.0.0.1:10810"`
	Error     string `json:"error,omitempty" example:""`
}

// Manager coordinates named sidecar child processes owned by the panel.
type Manager struct {
	mu    sync.Mutex
	procs map[string]*Process
}

var (
	defaultManager     *Manager
	defaultManagerOnce sync.Once
)

// GetManager returns the global sidecar supervisor manager.
func GetManager() *Manager {
	defaultManagerOnce.Do(func() {
		defaultManager = NewManager()
	})
	return defaultManager
}

// NewManager creates an isolated sidecar supervisor registry.
func NewManager() *Manager {
	return &Manager{
		procs: make(map[string]*Process),
	}
}

func (m *Manager) getOrCreate(name string) *Process {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.procs[name]; ok {
		return p
	}
	p := NewProcess(name)
	m.procs[name] = p
	return p
}

// EnsureRunning reconciles the named sidecar process against spec.
func (m *Manager) EnsureRunning(spec ProcessSpec) error {
	return m.getOrCreate(spec.Name).EnsureRunning(spec)
}

// Restart restarts the named sidecar process with spec.
func (m *Manager) Restart(spec ProcessSpec) error {
	return m.getOrCreate(spec.Name).Restart(spec)
}

// Stop stops the named sidecar if active.
func (m *Manager) Stop(name string) error {
	m.mu.Lock()
	p, ok := m.procs[name]
	m.mu.Unlock()
	if !ok {
		return nil
	}
	return p.Stop()
}

// StopAll stops every supervised sidecar concurrently on panel shutdown.
func (m *Manager) StopAll() {
	m.mu.Lock()
	snapshot := make([]*Process, 0, len(m.procs))
	for _, p := range m.procs {
		snapshot = append(snapshot, p)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, p := range snapshot {
		wg.Add(1)
		go func(proc *Process) {
			defer wg.Done()
			_ = proc.Stop()
		}(p)
	}
	wg.Wait()
}

// Status reports current status for a managed sidecar.
func (m *Manager) Status(name, binaryBase string) ProcessStatus {
	return m.getOrCreate(name).Status(binaryBase)
}

// Logs returns up to limit recent sanitized log lines for name.
func (m *Manager) Logs(name string, limit int) []string {
	m.mu.Lock()
	p, ok := m.procs[name]
	m.mu.Unlock()
	if !ok {
		return []string{}
	}
	return p.Logs(limit)
}

// ProbeSOCKS5 verifies a loopback SOCKS5 listener responds and validates optional RFC 1929 auth.
func ProbeSOCKS5(ctx context.Context, host string, port int, username, password string, timeout time.Duration) ProbeResult {
	_, addrStr, err := ValidateLoopbackBind(host, port)
	if err != nil {
		return ProbeResult{Address: net.JoinHostPort(strings.TrimSpace(host), fmt.Sprintf("%d", port)), Error: err.Error()}
	}
	if _, err := netip.ParseAddrPort(addrStr); err != nil {
		return ProbeResult{Address: addrStr, Error: err.Error()}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", addrStr)
	if err != nil {
		return ProbeResult{Address: addrStr, Error: err.Error()}
	}
	defer func() { _ = conn.Close() }()
	return probeSOCKS5Stream(conn, addrStr, username, password, timeout, start)
}

func probeSOCKS5Stream(conn net.Conn, addrStr, username, password string, timeout time.Duration, start time.Time) ProbeResult {
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	methods := []byte{0x00}
	if username != "" && password != "" {
		methods = []byte{0x02, 0x00}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return ProbeResult{Address: addrStr, Reachable: true, DelayMs: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return ProbeResult{Address: addrStr, Reachable: true, DelayMs: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	if resp[0] != 0x05 || resp[1] == 0xFF {
		return ProbeResult{Address: addrStr, Reachable: true, DelayMs: time.Since(start).Milliseconds(), Error: fmt.Sprintf("socks5 rejected auth methods (0x%02x 0x%02x)", resp[0], resp[1])}
	}

	if resp[1] == 0x02 {
		if len(username) > 255 || len(password) > 255 {
			return ProbeResult{Address: addrStr, Reachable: true, Error: "credentials exceed RFC 1929 length"}
		}
		authReq := make([]byte, 0, 3+len(username)+len(password))
		authReq = append(authReq, 0x01, byte(len(username)))
		authReq = append(authReq, []byte(username)...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, []byte(password)...)
		if _, err := conn.Write(authReq); err != nil {
			return ProbeResult{Address: addrStr, Reachable: true, Error: err.Error()}
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return ProbeResult{Address: addrStr, Reachable: true, Error: err.Error()}
		}
		if authResp[1] != 0x00 {
			return ProbeResult{Address: addrStr, Reachable: true, DelayMs: time.Since(start).Milliseconds(), Error: "socks5 authentication failed"}
		}
	} else if username != "" && password != "" && resp[1] == 0x00 {
		// Server allowed no-auth despite credentials configured, keep AuthOK true only if no auth required.
		return ProbeResult{Address: addrStr, Reachable: true, AuthOK: false, DelayMs: time.Since(start).Milliseconds(), Error: "socks5 accepted no-auth when authentication was expected"}
	}

	delayMs := max(time.Since(start).Milliseconds(), 0)
	return ProbeResult{
		Address:   addrStr,
		Reachable: true,
		AuthOK:    true,
		DelayMs:   delayMs,
	}
}

// parseVfsCapNetRaw decodes Linux security.capability xattr bytes for CAP_NET_RAW (bit 13).
func parseVfsCapNetRaw(raw []byte) bool {
	const (
		vfsCapRevisionMask   uint32 = 0xFF000000
		vfsCapRevision2      uint32 = 0x02000000
		vfsCapRevision3      uint32 = 0x03000000
		vfsCapFlagsEffective uint32 = 0x000001
		capNetRawMask        uint32 = 1 << 13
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

// BuildLoopbackSOCKSOutbound constructs an Xray SOCKS outbound pinned strictly to a loopback host.
func BuildLoopbackSOCKSOutbound(tag, host string, port int, username, password string) (map[string]any, error) {
	normHost, _, err := ValidateLoopbackBind(host, port)
	if err != nil {
		return nil, err
	}
	cleanTag := strings.TrimSpace(tag)
	if cleanTag == "" {
		return nil, errors.New("outbound tag is required")
	}
	server := map[string]any{
		"address": normHost,
		"port":    port,
	}
	if username != "" || password != "" {
		server["users"] = []map[string]any{
			{
				"user": username,
				"pass": password,
			},
		}
	}
	return map[string]any{
		"tag":      cleanTag,
		"protocol": "socks",
		"settings": map[string]any{
			"servers": []map[string]any{server},
		},
	}, nil
}

var ErrMissingConfig = errors.New("sidecar config not initialized")
