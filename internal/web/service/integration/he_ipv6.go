package integration

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/sidecar"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

const (
	heBinaryBase      = "he-ipv6-pool"
	heSidecarName     = "he-ipv6-pool"
	heConfigFile      = "config.json"
	defaultHEBindPort = 10800
	defaultHEMTU      = 1480
	defaultHEUsername = "hepool"
	defaultHESession  = "main"
	heTagSticky       = "he-ipv6-sticky"
	heTagCidr64       = "he-ipv6-cidr64"
	heTagRotate       = "he-ipv6-rotate"
)

var (
	checkHEPreflight = sidecar.CheckHEPreflight
	resolveHEBinary  = sidecar.ResolveBinaryPath
)

// HeIpv6Settings stores configuration for the he-ipv6-pool 6in4 sidecar in SQLite.
type HeIpv6Settings struct {
	Enabled        bool     `json:"enabled"`
	ServerIPv4     string   `json:"serverIpv4"`
	LocalIPv4      string   `json:"localIpv4"`
	Prefixes       []string `json:"prefixes"`
	MTU            int      `json:"mtu"`
	BindHost       string   `json:"bindHost"`
	Port           int      `json:"port"`
	Username       string   `json:"username"`
	Password       string   `json:"password,omitempty"`
	SessionID      string   `json:"sessionId"`
	SessionTTLMins int      `json:"sessionTtlMins"`
}

// HeIpv6SaveInput represents user-submitted settings (password optional on update).
type HeIpv6SaveInput struct {
	Enabled        bool     `json:"enabled" form:"enabled"`
	ServerIPv4     string   `json:"serverIpv4" form:"serverIpv4"`
	LocalIPv4      string   `json:"localIpv4" form:"localIpv4"`
	Prefixes       []string `json:"prefixes" form:"prefixes"`
	MTU            int      `json:"mtu" form:"mtu"`
	BindHost       string   `json:"bindHost" form:"bindHost"`
	Port           int      `json:"port" form:"port"`
	Username       string   `json:"username" form:"username"`
	Password       string   `json:"password" form:"password"`
	SessionID      string   `json:"sessionId" form:"sessionId"`
	SessionTTLMins int      `json:"sessionTtlMins" form:"sessionTtlMins"`
}

// HeIpv6SettingsView redacts proxy passwords before returning settings to API consumers.
type HeIpv6SettingsView struct {
	Enabled        bool     `json:"enabled"`
	ServerIPv4     string   `json:"serverIpv4"`
	LocalIPv4      string   `json:"localIpv4"`
	Prefixes       []string `json:"prefixes"`
	MTU            int      `json:"mtu"`
	BindHost       string   `json:"bindHost"`
	Port           int      `json:"port"`
	Username       string   `json:"username"`
	HasPassword    bool     `json:"hasPassword"`
	Has48Prefix    bool     `json:"has48Prefix"`
	SessionID      string   `json:"sessionId"`
	SessionTTLMins int      `json:"sessionTtlMins"`
}

// HeIpv6StateView aggregates redacted settings, Linux preflight checks, and process status.
type HeIpv6StateView struct {
	Settings       HeIpv6SettingsView      `json:"settings"`
	Preflight      sidecar.PreflightReport `json:"preflight"`
	Process        sidecar.ProcessStatus   `json:"process"`
	ConfigPath     string                  `json:"configPath"`
	SyncedTags     []string                `json:"syncedTags"`
	StickyUsername string                  `json:"stickyUsername"`
	Cidr64Username string                  `json:"cidr64Username"`
	RotateUsername string                  `json:"rotateUsername"`
}

type heDiskConfig struct {
	ServerIPv4 string            `json:"server_ipv4"`
	LocalIPv4  string            `json:"local_ipv4,omitempty"`
	Prefixes   []string          `json:"prefixes"`
	MTU        int               `json:"mtu"`
	Listen     string            `json:"listen"`
	Users      map[string]string `json:"users"`
}

// HeIpv6Service manages he-ipv6-pool config, CAP_NET_RAW preflight, and Xray outbounds.
type HeIpv6Service struct {
	service.SettingService
}

func defaultHeIpv6Settings() HeIpv6Settings {
	return HeIpv6Settings{
		Enabled:   false,
		MTU:       defaultHEMTU,
		BindHost:  "127.0.0.1",
		Port:      defaultHEBindPort,
		Username:  defaultHEUsername,
		SessionID: defaultHESession,
		Prefixes:  []string{},
	}
}

func heConfigPath() (string, error) {
	dir, err := sidecar.SidecarConfigDir(heSidecarName)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, heConfigFile), nil
}

// ValidateHEBaseUsername enforces safe base usernames free of he-ipv6-pool suffix tokens.
func ValidateHEBaseUsername(username string) error {
	trimmed := strings.TrimSpace(username)
	if trimmed == "" || len(trimmed) > 64 {
		return common.NewError("username must be between 1 and 64 characters")
	}
	if strings.ContainsAny(trimmed, " \t\r\n:@/\\") {
		return common.NewError("username contains invalid characters")
	}
	lower := strings.ToLower(trimmed)
	for _, reserved := range []string{"-session-", "-ttl-", "-cidr-", "-ip-"} {
		if strings.Contains(lower, reserved) {
			return common.NewErrorf("username must not contain reserved selector %q", reserved)
		}
	}
	return nil
}

func has48OrWiderPrefix(prefixes []string) bool {
	for _, raw := range prefixes {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Addr().Is6() && p.Bits() <= 48 {
			return true
		}
	}
	return false
}

func (s *HeIpv6Service) loadSettings() (HeIpv6Settings, error) {
	cfg := defaultHeIpv6Settings()
	raw, err := s.GetHeIpv6Pool()
	if err != nil {
		return cfg, err
	}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return cfg, common.NewError("invalid heIpv6Pool settings json:", err)
		}
	}
	if cfg.BindHost == "" {
		cfg.BindHost = "127.0.0.1"
	}
	if cfg.Port == 0 {
		cfg.Port = defaultHEBindPort
	}
	if cfg.MTU == 0 {
		cfg.MTU = defaultHEMTU
	}
	if cfg.Username == "" {
		cfg.Username = defaultHEUsername
	}
	if cfg.SessionID == "" {
		cfg.SessionID = defaultHESession
	}
	if cfg.Prefixes == nil {
		cfg.Prefixes = []string{}
	}
	return cfg, nil
}

func validateHeIpv6Settings(cfg *HeIpv6Settings, requireComplete bool) error {
	normHost, _, err := sidecar.ValidateLoopbackBind(cfg.BindHost, cfg.Port)
	if err != nil {
		return err
	}
	cfg.BindHost = normHost

	if cfg.MTU == 0 {
		cfg.MTU = defaultHEMTU
	}
	if cfg.MTU < 1280 || cfg.MTU > 65535 {
		return common.NewError("MTU must be between 1280 and 65535")
	}

	if cfg.Username == "" {
		cfg.Username = defaultHEUsername
	}
	if err := ValidateHEBaseUsername(cfg.Username); err != nil {
		return err
	}
	cfg.Username = strings.TrimSpace(cfg.Username)

	cfg.SessionID = strings.TrimSpace(cfg.SessionID)
	if cfg.SessionID == "" {
		cfg.SessionID = defaultHESession
	}
	if err := ValidateHEBaseUsername(cfg.SessionID); err != nil {
		return common.NewErrorf("sessionId invalid: %v", err)
	}
	if cfg.SessionTTLMins < 0 {
		return common.NewError("sessionTtlMins must be >= 0")
	}

	cfg.ServerIPv4 = strings.TrimSpace(cfg.ServerIPv4)
	if cfg.ServerIPv4 != "" {
		addr, parseErr := netip.ParseAddr(cfg.ServerIPv4)
		if parseErr != nil || !addr.Is4() {
			return common.NewErrorf("serverIpv4 %q must be a valid IPv4 address", cfg.ServerIPv4)
		}
		cfg.ServerIPv4 = addr.String()
	} else if requireComplete {
		return common.NewError("serverIpv4 is required")
	}

	cfg.LocalIPv4 = strings.TrimSpace(cfg.LocalIPv4)
	if cfg.LocalIPv4 != "" {
		addr, parseErr := netip.ParseAddr(cfg.LocalIPv4)
		if parseErr != nil || !addr.Is4() {
			return common.NewErrorf("localIpv4 %q must be a valid IPv4 address", cfg.LocalIPv4)
		}
		cfg.LocalIPv4 = addr.String()
	}

	cleanPrefixes := make([]string, 0, len(cfg.Prefixes))
	for _, raw := range cfg.Prefixes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		p, parseErr := netip.ParsePrefix(trimmed)
		if parseErr != nil || !p.Addr().Is6() || p.Bits() < 16 || p.Bits() > 128 {
			return common.NewErrorf("invalid IPv6 prefix %q", trimmed)
		}
		cleanPrefixes = append(cleanPrefixes, p.Masked().String())
	}
	cfg.Prefixes = cleanPrefixes
	if requireComplete && len(cfg.Prefixes) == 0 {
		return common.NewError("at least one routed IPv6 prefix (/64 or /48) is required")
	}
	return nil
}

func writeHEDiskConfig(cfg HeIpv6Settings) (string, []byte, error) {
	if err := validateHeIpv6Settings(&cfg, true); err != nil {
		return "", nil, err
	}
	if cfg.Password == "" {
		return "", nil, common.NewError("proxy password is not initialized")
	}
	cfgPath, err := heConfigPath()
	if err != nil {
		return "", nil, err
	}
	disk := heDiskConfig{
		ServerIPv4: cfg.ServerIPv4,
		LocalIPv4:  cfg.LocalIPv4,
		Prefixes:   cfg.Prefixes,
		MTU:        cfg.MTU,
		Listen:     net.JoinHostPort(cfg.BindHost, common.IntToString(cfg.Port)),
		Users: map[string]string{
			cfg.Username: cfg.Password,
		},
	}
	encoded, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return "", nil, err
	}
	encoded = append(encoded, '\n')
	if err := sidecar.WritePrivateFile(cfgPath, encoded); err != nil {
		return "", nil, err
	}
	return cfgPath, encoded, nil
}

func (s *HeIpv6Service) stickyUser(cfg HeIpv6Settings) string {
	u := cfg.Username + "-session-" + cfg.SessionID
	if cfg.SessionTTLMins > 0 {
		u += "-ttl-" + common.IntToString(cfg.SessionTTLMins)
	}
	return u
}

// GetState returns redacted HE IPv6 Pool settings, Linux preflight checks, and status.
func (s *HeIpv6Service) GetState() (*HeIpv6StateView, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	cfgPath, err := heConfigPath()
	if err != nil {
		return nil, err
	}

	xraySetting := service.XraySettingService{SettingService: s.SettingService}
	presentMap, _ := xraySetting.TemplateOutboundTagPresent(heTagSticky, heTagCidr64, heTagRotate)
	synced := make([]string, 0, 3)
	for _, tag := range []string{heTagSticky, heTagCidr64, heTagRotate} {
		if presentMap[tag] {
			synced = append(synced, tag)
		}
	}

	return &HeIpv6StateView{
		Settings: HeIpv6SettingsView{
			Enabled:        cfg.Enabled,
			ServerIPv4:     cfg.ServerIPv4,
			LocalIPv4:      cfg.LocalIPv4,
			Prefixes:       cfg.Prefixes,
			MTU:            cfg.MTU,
			BindHost:       cfg.BindHost,
			Port:           cfg.Port,
			Username:       cfg.Username,
			HasPassword:    cfg.Password != "",
			Has48Prefix:    has48OrWiderPrefix(cfg.Prefixes),
			SessionID:      cfg.SessionID,
			SessionTTLMins: cfg.SessionTTLMins,
		},
		Preflight:      checkHEPreflight(heBinaryBase),
		Process:        sidecar.GetManager().Status(heSidecarName, heBinaryBase),
		ConfigPath:     cfgPath,
		SyncedTags:     synced,
		StickyUsername: s.stickyUser(cfg),
		Cidr64Username: cfg.Username + "-cidr-64",
		RotateUsername: cfg.Username,
	}, nil
}

// Save validates settings, generates a strong password if unset, persists DB/0600 file, and reconciles.
func (s *HeIpv6Service) Save(input HeIpv6SaveInput) (*HeIpv6StateView, error) {
	cur, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	next := HeIpv6Settings{
		Enabled:        input.Enabled,
		ServerIPv4:     input.ServerIPv4,
		LocalIPv4:      input.LocalIPv4,
		Prefixes:       input.Prefixes,
		MTU:            input.MTU,
		BindHost:       input.BindHost,
		Port:           input.Port,
		Username:       input.Username,
		Password:       cur.Password,
		SessionID:      input.SessionID,
		SessionTTLMins: input.SessionTTLMins,
	}
	if strings.TrimSpace(input.Password) != "" {
		next.Password = input.Password
	} else if next.Password == "" {
		generated, genErr := sidecar.GeneratePassword(20)
		if genErr != nil {
			return nil, genErr
		}
		next.Password = generated
	}

	if err := validateHeIpv6Settings(&next, next.Enabled || next.ServerIPv4 != "" || len(next.Prefixes) > 0); err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if err := s.SetHeIpv6Pool(string(encoded)); err != nil {
		return nil, err
	}

	if next.ServerIPv4 != "" && len(next.Prefixes) > 0 {
		if _, _, err := writeHEDiskConfig(next); err != nil {
			return nil, err
		}
	}

	if next.Enabled {
		if err := s.Reconcile(); err != nil {
			return nil, err
		}
	} else {
		_ = sidecar.GetManager().Stop(heSidecarName)
	}
	return s.GetState()
}

// RotatePassword generates a new random strong password, saves DB & 0600 file, and restarts if running.
func (s *HeIpv6Service) RotatePassword() (*HeIpv6StateView, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	pw, err := sidecar.GeneratePassword(24)
	if err != nil {
		return nil, err
	}
	cfg.Password = pw
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := s.SetHeIpv6Pool(string(encoded)); err != nil {
		return nil, err
	}
	if cfg.ServerIPv4 != "" && len(cfg.Prefixes) > 0 {
		if _, _, err := writeHEDiskConfig(cfg); err != nil {
			return nil, err
		}
	}
	if cfg.Enabled {
		if err := s.Reconcile(); err != nil {
			return nil, err
		}
	}
	return s.GetState()
}

func (s *HeIpv6Service) buildSpec(cfg HeIpv6Settings) (sidecar.ProcessSpec, error) {
	preflight := checkHEPreflight(heBinaryBase)
	if !preflight.CanStart {
		if len(preflight.Errors) > 0 {
			return sidecar.ProcessSpec{}, common.NewError(strings.Join(preflight.Errors, "; "))
		}
		return sidecar.ProcessSpec{}, common.NewError("he-ipv6-pool preflight failed")
	}

	cfgPath, diskBytes, err := writeHEDiskConfig(cfg)
	if err != nil {
		return sidecar.ProcessSpec{}, err
	}
	binPath, err := resolveHEBinary(heBinaryBase)
	if err != nil {
		return sidecar.ProcessSpec{}, err
	}
	args := []string{"-c", cfgPath}
	return sidecar.ProcessSpec{
		Name:        heSidecarName,
		BinaryBase:  heBinaryBase,
		BinaryPath:  binPath,
		Args:        args,
		ConfigPath:  cfgPath,
		Secrets:     []string{cfg.Password},
		Fingerprint: sidecar.FingerprintStrings(binPath, cfgPath, string(diskBytes)),
	}, nil
}

// Reconcile ensures he-ipv6-pool runs when enabled, or stops cleanly when disabled.
func (s *HeIpv6Service) Reconcile() error {
	cfg, err := s.loadSettings()
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return sidecar.GetManager().Stop(heSidecarName)
	}
	spec, err := s.buildSpec(cfg)
	if err != nil {
		return err
	}
	return sidecar.GetManager().EnsureRunning(spec)
}

// Start verifies preflight, enables he-ipv6-pool, and launches the sidecar.
func (s *HeIpv6Service) Start() (*HeIpv6StateView, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	if cfg.Password == "" {
		pw, genErr := sidecar.GeneratePassword(20)
		if genErr != nil {
			return nil, genErr
		}
		cfg.Password = pw
	}
	cfg.Enabled = true
	spec, err := s.buildSpec(cfg)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := s.SetHeIpv6Pool(string(encoded)); err != nil {
		return nil, err
	}
	if err := sidecar.GetManager().EnsureRunning(spec); err != nil {
		return nil, err
	}
	return s.GetState()
}

// Stop disables and stops the he-ipv6-pool sidecar.
func (s *HeIpv6Service) Stop() (*HeIpv6StateView, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	cfg.Enabled = false
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := s.SetHeIpv6Pool(string(encoded)); err != nil {
		return nil, err
	}
	if err := sidecar.GetManager().Stop(heSidecarName); err != nil {
		return nil, err
	}
	return s.GetState()
}

// Restart restarts he-ipv6-pool with the latest DB & disk configuration.
func (s *HeIpv6Service) Restart() error {
	cfg, err := s.loadSettings()
	if err != nil {
		return err
	}
	spec, err := s.buildSpec(cfg)
	if err != nil {
		return err
	}
	return sidecar.GetManager().Restart(spec)
}

// Probe verifies loopback SOCKS5 reachability and proxy authentication for he-ipv6-pool.
func (s *HeIpv6Service) Probe() (*sidecar.ProbeResult, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	res := sidecar.ProbeSOCKS5(context.Background(), cfg.BindHost, cfg.Port, cfg.Username, cfg.Password, 3*time.Second)
	return &res, nil
}

// Logs returns recent secret-redacted log lines from he-ipv6-pool.
func (s *HeIpv6Service) Logs(limit int) []string {
	return sidecar.GetManager().Logs(heSidecarName, limit)
}

// SyncOutbounds adds or updates preset pure-IPv6 SOCKS outbounds after index 0 (never as default).
func (s *HeIpv6Service) SyncOutbounds(presets []string) ([]string, error) {
	cfg, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	if err := validateHeIpv6Settings(&cfg, false); err != nil {
		return nil, err
	}
	if cfg.Password == "" {
		return nil, common.NewError("save he-ipv6-pool settings to initialize credentials before syncing outbounds")
	}

	if len(presets) == 0 {
		presets = []string{"sticky", "rotate"}
		if has48OrWiderPrefix(cfg.Prefixes) {
			presets = []string{"sticky", "cidr64", "rotate"}
		}
	}

	var items []map[string]any
	var tags []string
	seen := make(map[string]bool, len(presets))
	for _, rawPreset := range presets {
		preset := strings.ToLower(strings.TrimSpace(rawPreset))
		if preset == "" || seen[preset] {
			continue
		}
		seen[preset] = true

		var tag, user string
		switch preset {
		case "sticky":
			tag = heTagSticky
			user = s.stickyUser(cfg)
		case "cidr64":
			tag = heTagCidr64
			user = cfg.Username + "-cidr-64"
		case "rotate":
			tag = heTagRotate
			user = cfg.Username
		default:
			return nil, common.NewErrorf("unknown he-ipv6 preset %q (allowed: sticky, cidr64, rotate)", preset)
		}
		ob, buildErr := sidecar.BuildLoopbackSOCKSOutbound(tag, cfg.BindHost, cfg.Port, user, cfg.Password)
		if buildErr != nil {
			return nil, buildErr
		}
		items = append(items, ob)
		tags = append(tags, tag)
	}
	if len(items) == 0 {
		return nil, common.NewError("select at least one outbound preset")
	}

	xraySetting := service.XraySettingService{SettingService: s.SettingService}
	if err := xraySetting.UpsertTemplateOutbounds(items, true, heTagSticky, heTagCidr64, heTagRotate); err != nil {
		return nil, err
	}
	return tags, nil
}
