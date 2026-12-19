package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/sidecar"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

const (
	usqueBinaryBase  = "usque"
	usqueSidecarName = "usque"
	usqueConfigFile  = "config.json"
	defaultUsqueSNI  = "zt-masque.cloudflareclient.com"
	defaultUsquePort = 10810
	defaultUsqueTag  = "usque-zt"
)

// UsqueSettings stores non-runtime configuration and raw device config backup for usque in SQLite.
type UsqueSettings struct {
	Enabled         bool   `json:"enabled"`
	Mode            string `json:"mode"`
	BindHost        string `json:"bindHost"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	Password        string `json:"password,omitempty"`
	SNI             string `json:"sni"`
	ConnectPort     int    `json:"connectPort"`
	EndpointV4      string `json:"endpointV4"`
	EndpointV6      string `json:"endpointV6"`
	UseIPv6         bool   `json:"useIPv6"`
	UseHTTP2        bool   `json:"useHTTP2"`
	AlwaysReconnect bool   `json:"alwaysReconnect"`
	NoTunnelIPv4    bool   `json:"noTunnelIPv4"`
	NoTunnelIPv6    bool   `json:"noTunnelIPv6"`
	OutboundTag     string `json:"outboundTag"`
	DeviceConfigRaw string `json:"deviceConfigRaw,omitempty"`
}

// UsqueSaveInput represents user-submitted settings without returning stored secrets.
type UsqueSaveInput struct {
	Enabled         bool   `json:"enabled" form:"enabled"`
	Mode            string `json:"mode" form:"mode"`
	BindHost        string `json:"bindHost" form:"bindHost"`
	Port            int    `json:"port" form:"port"`
	Username        string `json:"username" form:"username"`
	Password        string `json:"password" form:"password"`
	ClearPassword   bool   `json:"clearPassword" form:"clearPassword"`
	SNI             string `json:"sni" form:"sni"`
	ConnectPort     int    `json:"connectPort" form:"connectPort"`
	EndpointV4      string `json:"endpointV4" form:"endpointV4"`
	EndpointV6      string `json:"endpointV6" form:"endpointV6"`
	UseIPv6         bool   `json:"useIPv6" form:"useIPv6"`
	UseHTTP2        bool   `json:"useHTTP2" form:"useHTTP2"`
	AlwaysReconnect bool   `json:"alwaysReconnect" form:"alwaysReconnect"`
	NoTunnelIPv4    bool   `json:"noTunnelIPv4" form:"noTunnelIPv4"`
	NoTunnelIPv6    bool   `json:"noTunnelIPv6" form:"noTunnelIPv6"`
	OutboundTag     string `json:"outboundTag" form:"outboundTag"`
}

// UsqueDeviceView exposes non-secret identity/IP fields from the 0600 usque config.json.
type UsqueDeviceView struct {
	Registered   bool   `json:"registered"`
	DeviceID     string `json:"deviceId,omitempty"`
	IPv4         string `json:"ipv4,omitempty"`
	IPv6         string `json:"ipv6,omitempty"`
	EndpointV4   string `json:"endpointV4,omitempty"`
	EndpointV6   string `json:"endpointV6,omitempty"`
	EndpointH2V4 string `json:"endpointH2V4,omitempty"`
	EndpointH2V6 string `json:"endpointH2V6,omitempty"`
}

// UsqueSettingsView redacts proxy passwords before returning settings to API consumers.
type UsqueSettingsView struct {
	Enabled         bool   `json:"enabled"`
	Mode            string `json:"mode"`
	BindHost        string `json:"bindHost"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	HasPassword     bool   `json:"hasPassword"`
	SNI             string `json:"sni"`
	ConnectPort     int    `json:"connectPort"`
	EndpointV4      string `json:"endpointV4"`
	EndpointV6      string `json:"endpointV6"`
	UseIPv6         bool   `json:"useIPv6"`
	UseHTTP2        bool   `json:"useHTTP2"`
	AlwaysReconnect bool   `json:"alwaysReconnect"`
	NoTunnelIPv4    bool   `json:"noTunnelIPv4"`
	NoTunnelIPv6    bool   `json:"noTunnelIPv6"`
	OutboundTag     string `json:"outboundTag"`
}

// UsqueStateView aggregates redacted settings, device registration info, and process status.
type UsqueStateView struct {
	Settings        UsqueSettingsView     `json:"settings"`
	Device          UsqueDeviceView       `json:"device"`
	Process         sidecar.ProcessStatus `json:"process"`
	ConfigPath      string                `json:"configPath"`
	OutboundPresent bool                  `json:"outboundPresent"`
}

// UsqueScoutInput configures an on-demand `usque scout` probe run.
type UsqueScoutInput struct {
	Profile   string `json:"profile" form:"profile"`
	Family    string `json:"family" form:"family"`
	Transport string `json:"transport" form:"transport"`
	Endpoints string `json:"endpoints" form:"endpoints"`
	SNI       string `json:"sni" form:"sni"`
}

// UsqueScoutCandidate summarizes one verified MASQUE endpoint from `usque scout`.
type UsqueScoutCandidate struct {
	Endpoint  string  `json:"endpoint"`
	Transport string  `json:"transport"`
	Successes int     `json:"successes"`
	Attempts  int     `json:"attempts"`
	MedianMS  float64 `json:"medianMs"`
	Country   string  `json:"country"`
	Colo      string  `json:"colo"`
}

// UsqueService manages the lifecycle, credentials, and outbound integration of usque.
type UsqueService struct {
	service.SettingService
}

type usqueDiskConfig struct {
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointV6     string `json:"endpoint_v6"`
	EndpointH2V4   string `json:"endpoint_h2_v4,omitempty"`
	EndpointH2V6   string `json:"endpoint_h2_v6,omitempty"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	ID             string `json:"id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
}

var (
	// usqueOpMu serializes config/lifecycle operations across controller and cron UsqueService instances.
	usqueOpMu          sync.Mutex
	resolveUsqueBinary = sidecar.ResolveBinaryPath
	runUsqueOneShot    = sidecar.RunOneShot
)

func defaultUsqueSettings() UsqueSettings {
	return UsqueSettings{
		Enabled:         false,
		Mode:            "socks",
		BindHost:        "127.0.0.1",
		Port:            defaultUsquePort,
		SNI:             defaultUsqueSNI,
		ConnectPort:     443,
		AlwaysReconnect: true,
		OutboundTag:     defaultUsqueTag,
	}
}

func usqueConfigPath() (string, error) {
	dir, err := sidecar.SidecarConfigDir(usqueSidecarName)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, usqueConfigFile), nil
}

func (s *UsqueService) loadSettings() (UsqueSettings, error) {
	cfg := defaultUsqueSettings()
	raw, err := s.GetUsque()
	if err != nil {
		return cfg, err
	}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return cfg, common.NewError("invalid usque settings json:", err)
		}
	}
	if cfg.Mode == "" {
		cfg.Mode = "socks"
	}
	if cfg.BindHost == "" {
		cfg.BindHost = "127.0.0.1"
	}
	if cfg.Port == 0 {
		cfg.Port = defaultUsquePort
	}
	if cfg.SNI == "" {
		cfg.SNI = defaultUsqueSNI
	}
	if cfg.ConnectPort == 0 {
		cfg.ConnectPort = 443
	}
	if cfg.OutboundTag == "" {
		cfg.OutboundTag = defaultUsqueTag
	}
	return cfg, nil
}

func validateUsqueSettings(cfg *UsqueSettings) error {
	normHost, _, err := sidecar.ValidateLoopbackBind(cfg.BindHost, cfg.Port)
	if err != nil {
		return err
	}
	cfg.BindHost = normHost

	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "socks":
		cfg.Mode = "socks"
	case "l4-socks":
		cfg.Mode = "l4-socks"
	default:
		return common.NewErrorf("unsupported usque mode %q (allowed: socks, l4-socks)", cfg.Mode)
	}

	if cfg.ConnectPort < 1 || cfg.ConnectPort > 65535 {
		return common.NewError("connectPort must be between 1 and 65535")
	}

	cfg.SNI = strings.TrimSpace(cfg.SNI)
	if cfg.SNI == "" {
		cfg.SNI = defaultUsqueSNI
	}
	if strings.ContainsAny(cfg.SNI, " \t\r\n/\\") {
		return common.NewError("invalid SNI hostname")
	}

	cfg.EndpointV4 = strings.TrimSpace(cfg.EndpointV4)
	if cfg.EndpointV4 != "" {
		ip, parseErr := netip.ParseAddr(cfg.EndpointV4)
		if parseErr != nil || !ip.Is4() {
			return common.NewErrorf("endpointV4 %q must be a valid IPv4 address", cfg.EndpointV4)
		}
		cfg.EndpointV4 = ip.String()
	}

	cfg.EndpointV6 = strings.TrimSpace(cfg.EndpointV6)
	if cfg.EndpointV6 != "" {
		ip, parseErr := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(cfg.EndpointV6, "]"), "["))
		if parseErr != nil || !ip.Is6() {
			return common.NewErrorf("endpointV6 %q must be a valid IPv6 address", cfg.EndpointV6)
		}
		cfg.EndpointV6 = ip.String()
	}

	cfg.Username = strings.TrimSpace(cfg.Username)
	if cfg.Username == "" {
		cfg.Password = ""
	} else if cfg.Password == "" {
		return common.NewError("password is required when proxy username is configured")
	}

	cfg.OutboundTag = strings.TrimSpace(cfg.OutboundTag)
	if cfg.OutboundTag == "" {
		cfg.OutboundTag = defaultUsqueTag
	}
	return nil
}

func (s *UsqueService) saveSettingsDB(cfg UsqueSettings) error {
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.SetUsque(string(encoded))
}

func usqueSecrets(cfg UsqueSettings) []string {
	var secrets []string
	if cfg.Password != "" {
		secrets = append(secrets, cfg.Password)
	}
	if strings.TrimSpace(cfg.DeviceConfigRaw) != "" {
		var dc usqueDiskConfig
		if json.Unmarshal([]byte(cfg.DeviceConfigRaw), &dc) == nil {
			if dc.PrivateKey != "" {
				secrets = append(secrets, dc.PrivateKey)
			}
			if dc.AccessToken != "" {
				secrets = append(secrets, dc.AccessToken)
			}
		}
	}
	return secrets
}

// applyEndpointOverridesJSON updates endpoint keys for the active transport without stripping unknown fields or losing large integer precision.
func applyEndpointOverridesJSON(raw []byte, endpointV4, endpointV6 string, useHTTP2 bool) ([]byte, bool, error) {
	if endpointV4 == "" && endpointV6 == "" {
		return raw, false, nil
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, false, common.NewError("usque device config is invalid JSON")
	}
	if doc == nil {
		return raw, false, nil
	}
	v4Key := "endpoint_v4"
	v6Key := "endpoint_v6"
	if useHTTP2 {
		v4Key = "endpoint_h2_v4"
		v6Key = "endpoint_h2_v6"
	}
	changed := false
	if endpointV4 != "" {
		if cur, _ := doc[v4Key].(string); cur != endpointV4 {
			doc[v4Key] = endpointV4
			changed = true
		}
	}
	if endpointV6 != "" {
		if cur, _ := doc[v6Key].(string); cur != endpointV6 {
			doc[v6Key] = endpointV6
			changed = true
		}
	}
	if !changed {
		return raw, false, nil
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return append(encoded, '\n'), true, nil
}

func ensurePrivateFileMode(path string) {
	if info, err := os.Stat(path); err == nil && info.Mode().Perm() != 0o600 {
		_ = os.Chmod(path, 0o600)
	}
}

// captureUsqueDiskToDB reads the usque CLI-generated config.json, applies endpoint overrides, and persists it to SQLite.
func (s *UsqueService) captureUsqueDiskToDB(cfg *UsqueSettings, cfgPath string) ([]byte, error) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 || !json.Valid(raw) {
		return nil, common.NewError("usque device config on disk is invalid JSON")
	}
	updated, changed, err := applyEndpointOverridesJSON(raw, cfg.EndpointV4, cfg.EndpointV6, cfg.UseHTTP2)
	if err != nil {
		return nil, err
	}
	if changed {
		if err := sidecar.WritePrivateFile(cfgPath, updated); err != nil {
			return nil, err
		}
		raw = updated
	} else {
		ensurePrivateFileMode(cfgPath)
	}
	cfg.DeviceConfigRaw = string(raw)
	if err := s.saveSettingsDB(*cfg); err != nil {
		return nil, err
	}
	return raw, nil
}

// syncUsqueDiskConfig keeps SQLite DeviceConfigRaw authoritative over disk config.json, with lazy backfill for legacy nodes.
func (s *UsqueService) syncUsqueDiskConfig(cfg *UsqueSettings, cfgPath string, requireConfig bool) ([]byte, error) {
	if strings.TrimSpace(cfg.DeviceConfigRaw) != "" {
		desired := []byte(cfg.DeviceConfigRaw)
		if !json.Valid(desired) {
			return nil, common.NewError("stored usque device config is invalid JSON")
		}
		updated, changed, err := applyEndpointOverridesJSON(desired, cfg.EndpointV4, cfg.EndpointV6, cfg.UseHTTP2)
		if err != nil {
			return nil, err
		}
		if changed {
			desired = updated
			cfg.DeviceConfigRaw = string(desired)
			if err := s.saveSettingsDB(*cfg); err != nil {
				return nil, err
			}
		}
		diskBytes, readErr := os.ReadFile(cfgPath)
		if readErr != nil || !bytes.Equal(diskBytes, desired) {
			if err := sidecar.WritePrivateFile(cfgPath, desired); err != nil {
				return nil, err
			}
		} else {
			ensurePrivateFileMode(cfgPath)
		}
		return desired, nil
	}

	diskBytes, readErr := os.ReadFile(cfgPath)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			if requireConfig {
				return nil, common.NewError("usque device config missing; register first")
			}
			return nil, nil
		}
		if !requireConfig {
			return nil, nil
		}
		return nil, readErr
	}
	if len(bytes.TrimSpace(diskBytes)) == 0 || !json.Valid(diskBytes) {
		if !requireConfig {
			return nil, nil
		}
		return nil, common.NewError("usque device config on disk is invalid JSON")
	}
	return s.captureUsqueDiskToDB(cfg, cfgPath)
}

// GetState returns the redacted settings, device summary, and supervisor status.
func (s *UsqueService) GetState() (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()
	return s.getStateLocked()
}

func (s *UsqueService) getStateLocked() (*UsqueStateView, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	cfgPath, err := usqueConfigPath()
	if err != nil {
		return nil, err
	}

	var dev UsqueDeviceView
	if rawBytes, syncErr := s.syncUsqueDiskConfig(&cfg, cfgPath, false); syncErr == nil && len(rawBytes) > 0 {
		var dc usqueDiskConfig
		if json.Unmarshal(rawBytes, &dc) == nil {
			dev = UsqueDeviceView{
				Registered:   true,
				DeviceID:     dc.ID,
				IPv4:         dc.IPv4,
				IPv6:         dc.IPv6,
				EndpointV4:   dc.EndpointV4,
				EndpointV6:   dc.EndpointV6,
				EndpointH2V4: dc.EndpointH2V4,
				EndpointH2V6: dc.EndpointH2V6,
			}
		}
	}

	xraySetting := service.XraySettingService{SettingService: s.SettingService}
	presentMap, _ := xraySetting.TemplateOutboundTagPresent(cfg.OutboundTag)

	return &UsqueStateView{
		Settings: UsqueSettingsView{
			Enabled:         cfg.Enabled,
			Mode:            cfg.Mode,
			BindHost:        cfg.BindHost,
			Port:            cfg.Port,
			Username:        cfg.Username,
			HasPassword:     cfg.Password != "",
			SNI:             cfg.SNI,
			ConnectPort:     cfg.ConnectPort,
			EndpointV4:      cfg.EndpointV4,
			EndpointV6:      cfg.EndpointV6,
			UseIPv6:         cfg.UseIPv6,
			UseHTTP2:        cfg.UseHTTP2,
			AlwaysReconnect: cfg.AlwaysReconnect,
			NoTunnelIPv4:    cfg.NoTunnelIPv4,
			NoTunnelIPv6:    cfg.NoTunnelIPv6,
			OutboundTag:     cfg.OutboundTag,
		},
		Device:          dev,
		Process:         sidecar.GetManager().Status(usqueSidecarName, usqueBinaryBase),
		ConfigPath:      cfgPath,
		OutboundPresent: presentMap[cfg.OutboundTag],
	}, nil
}

// Save validates settings, writes DB config, updates endpoint overrides on disk, and reconciles.
func (s *UsqueService) Save(input UsqueSaveInput) (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()
	return s.saveLocked(input)
}

func (s *UsqueService) saveLocked(input UsqueSaveInput) (*UsqueStateView, error) {
	cur, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	cfgPath, err := usqueConfigPath()
	if err != nil {
		return nil, err
	}
	if _, syncErr := s.syncUsqueDiskConfig(&cur, cfgPath, false); syncErr != nil {
		return nil, syncErr
	}

	next := UsqueSettings{
		Enabled:         input.Enabled,
		Mode:            input.Mode,
		BindHost:        input.BindHost,
		Port:            input.Port,
		Username:        input.Username,
		Password:        cur.Password,
		SNI:             input.SNI,
		ConnectPort:     input.ConnectPort,
		EndpointV4:      input.EndpointV4,
		EndpointV6:      input.EndpointV6,
		UseIPv6:         input.UseIPv6,
		UseHTTP2:        input.UseHTTP2,
		AlwaysReconnect: input.AlwaysReconnect,
		NoTunnelIPv4:    input.NoTunnelIPv4,
		NoTunnelIPv6:    input.NoTunnelIPv6,
		OutboundTag:     input.OutboundTag,
		DeviceConfigRaw: cur.DeviceConfigRaw,
	}
	if input.ClearPassword {
		next.Password = ""
	} else if input.Password != "" {
		next.Password = input.Password
	}

	if err := validateUsqueSettings(&next); err != nil {
		return nil, err
	}

	if strings.TrimSpace(next.DeviceConfigRaw) != "" {
		updated, _, applyErr := applyEndpointOverridesJSON([]byte(next.DeviceConfigRaw), next.EndpointV4, next.EndpointV6, next.UseHTTP2)
		if applyErr != nil {
			return nil, applyErr
		}
		next.DeviceConfigRaw = string(updated)
		if err := sidecar.WritePrivateFile(cfgPath, updated); err != nil {
			return nil, err
		}
	}
	if err := s.saveSettingsDB(next); err != nil {
		return nil, err
	}

	if next.Enabled {
		if err := s.reconcileLocked(); err != nil {
			return nil, err
		}
	} else {
		_ = sidecar.GetManager().Stop(usqueSidecarName)
	}
	return s.getStateLocked()
}

// Register exchanges an optional one-time Zero Trust JWT via `usque register` without storing JWT.
func (s *UsqueService) Register(jwt, deviceName string, acceptTOS bool) (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()

	binPath, err := resolveUsqueBinary(usqueBinaryBase)
	if err != nil {
		return nil, err
	}
	cfgPath, err := usqueConfigPath()
	if err != nil {
		return nil, err
	}
	if err := sidecar.EnsurePrivateDir(filepath.Dir(cfgPath)); err != nil {
		return nil, err
	}

	args := []string{"-c", cfgPath, "register", "-y"}
	if acceptTOS {
		args = append(args, "-a")
	}
	trimmedJWT := strings.TrimSpace(jwt)
	if trimmedJWT != "" {
		args = append(args, "--jwt", trimmedJWT)
	}
	if name := strings.TrimSpace(deviceName); name != "" {
		args = append(args, "-n", name)
	}

	secrets := []string{}
	if trimmedJWT != "" {
		secrets = append(secrets, trimmedJWT)
	}
	if _, _, err := runUsqueOneShot(context.Background(), binPath, args, "", secrets, 45*time.Second); err != nil {
		return nil, err
	}
	ensurePrivateFileMode(cfgPath)

	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	if _, err := s.captureUsqueDiskToDB(&cfg, cfgPath); err != nil {
		return nil, err
	}
	return s.getStateLocked()
}

// Enroll re-enrolls or renames the existing registered device via `usque enroll`.
func (s *UsqueService) Enroll(deviceName string, regenKey bool) (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()

	binPath, err := resolveUsqueBinary(usqueBinaryBase)
	if err != nil {
		return nil, err
	}
	cfgPath, err := usqueConfigPath()
	if err != nil {
		return nil, err
	}
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	if _, err := s.syncUsqueDiskConfig(&cfg, cfgPath, true); err != nil {
		return nil, err
	}

	args := []string{"-c", cfgPath, "enroll"}
	if name := strings.TrimSpace(deviceName); name != "" {
		args = append(args, "-n", name)
	}
	if regenKey {
		args = append(args, "-r")
	}
	if _, _, err := runUsqueOneShot(context.Background(), binPath, args, "", usqueSecrets(cfg), 45*time.Second); err != nil {
		return nil, err
	}
	ensurePrivateFileMode(cfgPath)

	if _, err := s.captureUsqueDiskToDB(&cfg, cfgPath); err != nil {
		return nil, err
	}
	if cfg.Enabled {
		_ = s.restartLocked()
	}
	return s.getStateLocked()
}

// Scout probes MASQUE endpoints using `usque scout` and parses its temporary JSON report.
func (s *UsqueService) Scout(input UsqueScoutInput) ([]UsqueScoutCandidate, error) {
	binPath, err := resolveUsqueBinary(usqueBinaryBase)
	if err != nil {
		return nil, err
	}
	cfgPath, err := usqueConfigPath()
	if err != nil {
		return nil, err
	}
	usqueOpMu.Lock()
	cfg, err := s.loadSettings()
	if err != nil {
		usqueOpMu.Unlock()
		return nil, err
	}
	if _, err := s.syncUsqueDiskConfig(&cfg, cfgPath, true); err != nil {
		usqueOpMu.Unlock()
		return nil, err
	}
	secrets := usqueSecrets(cfg)
	usqueOpMu.Unlock()

	profile := strings.TrimSpace(input.Profile)
	if profile == "" {
		profile = "team"
	}
	if profile != "team" && profile != "consumer" {
		return nil, common.NewError("scout profile must be team or consumer")
	}
	family := strings.TrimSpace(input.Family)
	if family == "" {
		family = "4"
	}
	if family != "4" && family != "6" && family != "both" {
		return nil, common.NewError("scout family must be 4, 6, or both")
	}
	transport := strings.TrimSpace(input.Transport)
	if transport == "" {
		transport = "both"
	}
	if transport != "quic" && transport != "http2" && transport != "both" {
		return nil, common.NewError("scout transport must be quic, http2, or both")
	}

	tmpDir, err := os.MkdirTemp("", "usque-scout-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	reportPath := filepath.Join(tmpDir, "report.json")

	args := []string{
		"-c", cfgPath, "scout",
		"--profile", profile,
		"--family", family,
		"--transport", transport,
		"--output-report", reportPath,
	}
	if ep := strings.TrimSpace(input.Endpoints); ep != "" {
		args = append(args, "--endpoints", ep)
	}
	if sni := strings.TrimSpace(input.SNI); sni != "" {
		if strings.ContainsAny(sni, " \t\r\n/\\") {
			return nil, common.NewError("invalid scout SNI hostname")
		}
		args = append(args, "-s", sni)
	}

	_, _, runErr := runUsqueOneShot(context.Background(), binPath, args, "", secrets, 90*time.Second)
	raw, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		if runErr != nil {
			return nil, runErr
		}
		return nil, readErr
	}

	var parsed struct {
		Results []struct {
			Target struct {
				Endpoint  string `json:"endpoint"`
				Transport string `json:"transport"`
			} `json:"target"`
			Successes int     `json:"successes"`
			Attempts  []any   `json:"attempts"`
			MedianMS  float64 `json:"median_ms"`
			Location  *struct {
				Country string `json:"country"`
				Colo    string `json:"colo"`
			} `json:"location"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]UsqueScoutCandidate, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		c := UsqueScoutCandidate{
			Endpoint:  r.Target.Endpoint,
			Transport: r.Target.Transport,
			Successes: r.Successes,
			Attempts:  len(r.Attempts),
			MedianMS:  r.MedianMS,
		}
		if r.Location != nil {
			c.Country = r.Location.Country
			c.Colo = r.Location.Colo
		}
		out = append(out, c)
	}
	return out, nil
}

// ApplyScoutEndpoint pins a verified scout endpoint host/port/transport into config and settings.
func (s *UsqueService) ApplyScoutEndpoint(endpoint string, useHTTP2 bool) (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()

	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(strings.TrimSpace(endpoint))
	if err != nil {
		return nil, common.NewErrorf("invalid endpoint %q: %v", endpoint, err)
	}
	if ap.Addr().Is4() {
		cfg.EndpointV4 = ap.Addr().String()
	} else {
		cfg.EndpointV6 = ap.Addr().String()
	}
	cfg.ConnectPort = int(ap.Port())
	if cfg.Mode == "socks" {
		cfg.UseHTTP2 = useHTTP2
	}
	return s.saveLocked(UsqueSaveInput{
		Enabled:         cfg.Enabled,
		Mode:            cfg.Mode,
		BindHost:        cfg.BindHost,
		Port:            cfg.Port,
		Username:        cfg.Username,
		SNI:             cfg.SNI,
		ConnectPort:     cfg.ConnectPort,
		EndpointV4:      cfg.EndpointV4,
		EndpointV6:      cfg.EndpointV6,
		UseIPv6:         cfg.UseIPv6,
		UseHTTP2:        cfg.UseHTTP2,
		AlwaysReconnect: cfg.AlwaysReconnect,
		NoTunnelIPv4:    cfg.NoTunnelIPv4,
		NoTunnelIPv6:    cfg.NoTunnelIPv6,
		OutboundTag:     cfg.OutboundTag,
	})
}

func (s *UsqueService) buildSpec(cfg *UsqueSettings) (sidecar.ProcessSpec, error) {
	if err := validateUsqueSettings(cfg); err != nil {
		return sidecar.ProcessSpec{}, err
	}
	binPath, err := resolveUsqueBinary(usqueBinaryBase)
	if err != nil {
		return sidecar.ProcessSpec{}, err
	}
	cfgPath, err := usqueConfigPath()
	if err != nil {
		return sidecar.ProcessSpec{}, err
	}
	diskBytes, err := s.syncUsqueDiskConfig(cfg, cfgPath, true)
	if err != nil {
		return sidecar.ProcessSpec{}, err
	}

	args := []string{
		"-c", cfgPath,
		cfg.Mode,
		"-b", cfg.BindHost,
		"-p", strconv.Itoa(cfg.Port),
		"-P", strconv.Itoa(cfg.ConnectPort),
		"-s", cfg.SNI,
	}
	if cfg.Username != "" && cfg.Password != "" {
		args = append(args, "-u", cfg.Username, "-w", cfg.Password)
	}
	if cfg.UseIPv6 {
		args = append(args, "-6")
	}
	if cfg.Mode == "socks" {
		if cfg.AlwaysReconnect {
			args = append(args, "--always-reconnect")
		}
		if cfg.UseHTTP2 {
			args = append(args, "--http2")
		}
		if cfg.NoTunnelIPv4 {
			args = append(args, "-F")
		}
		if cfg.NoTunnelIPv6 {
			args = append(args, "-S")
		}
	}

	fp := sidecar.FingerprintStrings(append([]string{binPath, cfg.DeviceConfigRaw, string(diskBytes)}, args...)...)
	return sidecar.ProcessSpec{
		Name:        usqueSidecarName,
		BinaryBase:  usqueBinaryBase,
		BinaryPath:  binPath,
		Args:        args,
		ConfigPath:  cfgPath,
		Secrets:     usqueSecrets(*cfg),
		Fingerprint: fp,
	}, nil
}

// Reconcile starts or updates usque when enabled, or stops it when disabled.
func (s *UsqueService) Reconcile() error {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()
	return s.reconcileLocked()
}

func (s *UsqueService) reconcileLocked() error {
	cfg, err := s.loadSettings()
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return sidecar.GetManager().Stop(usqueSidecarName)
	}
	spec, err := s.buildSpec(&cfg)
	if err != nil {
		return err
	}
	return sidecar.GetManager().EnsureRunning(spec)
}

// Start persists enabled=true and starts the supervised usque sidecar.
func (s *UsqueService) Start() (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()

	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	cfg.Enabled = true
	spec, err := s.buildSpec(&cfg)
	if err != nil {
		return nil, err
	}
	if err := s.saveSettingsDB(cfg); err != nil {
		return nil, err
	}
	if err := sidecar.GetManager().EnsureRunning(spec); err != nil {
		return nil, err
	}
	return s.getStateLocked()
}

// Stop persists enabled=false and stops the supervised usque sidecar.
func (s *UsqueService) Stop() (*UsqueStateView, error) {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()

	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	cfg.Enabled = false
	if err := s.saveSettingsDB(cfg); err != nil {
		return nil, err
	}
	if err := sidecar.GetManager().Stop(usqueSidecarName); err != nil {
		return nil, err
	}
	return s.getStateLocked()
}

// Restart restarts the supervised usque sidecar with current config.
func (s *UsqueService) Restart() error {
	usqueOpMu.Lock()
	defer usqueOpMu.Unlock()
	return s.restartLocked()
}

func (s *UsqueService) restartLocked() error {
	cfg, err := s.loadSettings()
	if err != nil {
		return err
	}
	spec, err := s.buildSpec(&cfg)
	if err != nil {
		return err
	}
	return sidecar.GetManager().Restart(spec)
}

// Probe tests the loopback SOCKS5 listener and credentials for usque.
func (s *UsqueService) Probe() (*sidecar.ProbeResult, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	res := sidecar.ProbeSOCKS5(context.Background(), cfg.BindHost, cfg.Port, cfg.Username, cfg.Password, 3*time.Second)
	return &res, nil
}

// Logs returns recent redacted log lines captured from usque.
func (s *UsqueService) Logs(limit int) []string {
	return sidecar.GetManager().Logs(usqueSidecarName, limit)
}

// SyncOutbound upserts the loopback SOCKS outbound for usque into xrayTemplateConfig.
func (s *UsqueService) SyncOutbound() (string, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return "", err
	}
	if err := validateUsqueSettings(&cfg); err != nil {
		return "", err
	}
	outbound, err := sidecar.BuildLoopbackSOCKSOutbound(cfg.OutboundTag, cfg.BindHost, cfg.Port, cfg.Username, cfg.Password)
	if err != nil {
		return "", err
	}
	xraySetting := service.XraySettingService{SettingService: s.SettingService}
	if err := xraySetting.UpsertTemplateOutbounds([]map[string]any{outbound}, false); err != nil {
		return "", err
	}
	return net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.Port)), nil
}
