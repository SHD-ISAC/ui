package integration

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/sidecar"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

func TestUsqueSaveRegisterRedactsSecretsAndSyncsOutbound(t *testing.T) {
	dbDir := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	t.Setenv("XUI_BIN_FOLDER", binDir)
	t.Setenv("XRAY_LOCATION_ASSET", binDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	origResolve := resolveUsqueBinary
	origOneShot := runUsqueOneShot
	t.Cleanup(func() {
		resolveUsqueBinary = origResolve
		runUsqueOneShot = origOneShot
	})

	fakeBin := filepath.Join(binDir, "usque")
	resolveUsqueBinary = func(string) (string, error) { return fakeBin, nil }

	var capturedArgs []string
	runUsqueOneShot = func(_ context.Context, _ string, args []string, _ string, _ []string, _ time.Duration) (string, string, error) {
		capturedArgs = append([]string(nil), args...)
		cfgPath := args[1]
		payload := `{
  "private_key": "SUPER_SECRET_PRIVATE_KEY",
  "endpoint_v4": "162.159.198.1",
  "endpoint_v6": "2606:4700:103::1",
  "endpoint_pub_key": "ENDPOINT_PUB",
  "id": "dev-123",
  "access_token": "SUPER_SECRET_ACCESS_TOKEN",
  "ipv4": "172.16.0.2",
  "ipv6": "2606:4700:110::2"
}`
		return "ok", "", sidecar.WritePrivateFile(cfgPath, []byte(payload))
	}

	svc := &UsqueService{}
	if _, err := svc.Save(UsqueSaveInput{BindHost: "0.0.0.0", Port: 10810}); err == nil {
		t.Fatal("expected non-loopback bind host 0.0.0.0 to be rejected")
	}

	view, err := svc.Register("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ6dCJ9.secretSig", "my-vps", true)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !view.Device.Registered || view.Device.DeviceID != "dev-123" || view.Device.IPv4 != "172.16.0.2" {
		t.Fatalf("unexpected device view: %+v", view.Device)
	}
	if !strings.Contains(strings.Join(capturedArgs, " "), "--jwt eyJhbGciOiJIUzI1NiJ9") {
		t.Fatalf("expected --jwt passed to usque register, got %v", capturedArgs)
	}

	savedView, err := svc.Save(UsqueSaveInput{
		Enabled:         false,
		Mode:            "socks",
		BindHost:        "127.0.0.1",
		Port:            10811,
		Username:        "usqueUser",
		Password:        "usqueSecretPass!",
		SNI:             "zt-masque.cloudflareclient.com",
		ConnectPort:     4500,
		EndpointV4:      "162.159.198.2",
		AlwaysReconnect: true,
		OutboundTag:     "usque-zt",
	})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !savedView.Settings.HasPassword {
		t.Fatal("expected HasPassword=true")
	}
	encodedState, _ := json.Marshal(savedView)
	stateStr := string(encodedState)
	for _, secret := range []string{"usqueSecretPass!", "SUPER_SECRET_PRIVATE_KEY", "SUPER_SECRET_ACCESS_TOKEN", "secretSig"} {
		if strings.Contains(stateStr, secret) {
			t.Fatalf("secret %q leaked in GetState JSON: %s", secret, stateStr)
		}
	}

	storedRaw, _ := (&service.SettingService{}).GetUsque()
	if strings.Contains(storedRaw, "secretSig") {
		t.Fatalf("Zero Trust JWT must not be persisted in DB: %s", storedRaw)
	}

	diskCfg, err := os.ReadFile(filepath.Join(dbDir, "sidecars", "usque", "config.json"))
	if err != nil || !strings.Contains(string(diskCfg), `"162.159.198.2"`) {
		t.Fatalf("expected endpoint override written to disk config: %v, %s", err, string(diskCfg))
	}

	if _, err := svc.ApplyScoutEndpoint("162.159.198.99:500", true); err != nil {
		t.Fatalf("ApplyScoutEndpoint: %v", err)
	}
	st2, err := svc.GetState()
	if err != nil {
		t.Fatalf("GetState: %v", err)
	}
	if st2.Settings.EndpointV4 != "162.159.198.99" || st2.Settings.ConnectPort != 500 || !st2.Settings.UseHTTP2 {
		t.Fatalf("scout endpoint override not persisted: %+v", st2.Settings)
	}

	xraySvc := &service.XraySettingService{}
	if err := xraySvc.SaveXraySetting(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`); err != nil {
		t.Fatalf("SaveXraySetting: %v", err)
	}

	addr, err := svc.SyncOutbound()
	if err != nil {
		t.Fatalf("SyncOutbound: %v", err)
	}
	if addr != "127.0.0.1:10811" {
		t.Fatalf("SyncOutbound addr = %q, want 127.0.0.1:10811", addr)
	}
	tplRaw, _ := (&service.SettingService{}).GetXrayConfigTemplate()
	if !strings.Contains(tplRaw, `"tag": "usque-zt"`) || !strings.Contains(tplRaw, `"address": "127.0.0.1"`) {
		t.Fatalf("synced usque outbound missing in template: %s", tplRaw)
	}
}

func TestHeIpv6ValidationPreflightAndOutboundGuard(t *testing.T) {
	dbDir := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	t.Setenv("XUI_BIN_FOLDER", binDir)
	t.Setenv("XRAY_LOCATION_ASSET", binDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	origPreflight := checkHEPreflight
	origResolve := resolveHEBinary
	t.Cleanup(func() {
		checkHEPreflight = origPreflight
		resolveHEBinary = origResolve
	})

	checkHEPreflight = func(string) sidecar.PreflightReport {
		return sidecar.PreflightReport{
			OS:       "linux",
			CanStart: false,
			Errors:   []string{"missing CAP_NET_RAW under NoNewPrivileges=1"},
		}
	}
	resolveHEBinary = func(string) (string, error) {
		return filepath.Join(binDir, "he-ipv6-pool"), nil
	}

	svc := &HeIpv6Service{}
	for _, badUser := range []string{"alice-session-1", "alice-ttl-5", "alice-cidr-64", "alice-ip-2001"} {
		if _, err := svc.Save(HeIpv6SaveInput{
			ServerIPv4: "216.66.80.30",
			Prefixes:   []string{"2001:db8:1::/64"},
			BindHost:   "127.0.0.1",
			Port:       10800,
			Username:   badUser,
		}); err == nil {
			t.Fatalf("expected reserved selector username %q to be rejected", badUser)
		}
	}

	state, err := svc.Save(HeIpv6SaveInput{
		ServerIPv4:     "216.66.80.30",
		Prefixes:       []string{"2001:db8:1::/64", "2001:db8:2::/48"},
		MTU:            1480,
		BindHost:       "127.0.0.1",
		Port:           10800,
		Username:       "pooluser",
		SessionID:      "edge1",
		SessionTTLMins: 15,
	})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !state.Settings.HasPassword || !state.Settings.Has48Prefix {
		t.Fatalf("expected auto-generated password and /48 detection: %+v", state.Settings)
	}
	if state.StickyUsername != "pooluser-session-edge1-ttl-15" || state.Cidr64Username != "pooluser-cidr-64" {
		t.Fatalf("unexpected preset usernames: %+v", state)
	}

	diskCfg, err := os.ReadFile(filepath.Join(dbDir, "sidecars", "he-ipv6-pool", "config.json"))
	if err != nil {
		t.Fatalf("read he-ipv6 config.json: %v", err)
	}
	if strings.Contains(string(diskCfg), "local_ipv4") {
		t.Fatalf("expected empty local_ipv4 to be omitted from config.json: %s", string(diskCfg))
	}

	// Preflight failure must block Start cleanly.
	if _, err := svc.Start(); err == nil || !strings.Contains(err.Error(), "CAP_NET_RAW") {
		t.Fatalf("expected preflight failure on Start, got %v", err)
	}

	// Refuse empty outbounds list so pure-IPv6 never becomes outbounds[0].
	settingSvc := &service.SettingService{}
	xraySvc := &service.XraySettingService{SettingService: *settingSvc}
	if err := xraySvc.SaveXraySetting(`{"inbounds":[],"outbounds":[],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`); err != nil {
		t.Fatalf("SaveXraySetting empty outbounds: %v", err)
	}
	if _, err := svc.SyncOutbounds([]string{"sticky"}); err == nil {
		t.Fatal("expected empty outbounds list to reject HE IPv6 insertion")
	}

	// With primary direct outbound at index 0, HE presets append strictly at index >= 1.
	if err := xraySvc.SaveXraySetting(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`); err != nil {
		t.Fatalf("SaveXraySetting direct outbound: %v", err)
	}
	tags, err := svc.SyncOutbounds(nil)
	if err != nil {
		t.Fatalf("SyncOutbounds: %v", err)
	}
	if len(tags) != 3 {
		t.Fatalf("expected 3 synced tags for /48 prefix, got %v", tags)
	}
	tplRaw, _ := settingSvc.GetXrayConfigTemplate()
	var tpl struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(tplRaw), &tpl); err != nil {
		t.Fatalf("unmarshal template: %v", err)
	}
	if len(tpl.Outbounds) < 4 || tpl.Outbounds[0].Tag != "direct" {
		t.Fatalf("expected primary outbound preserved at outbounds[0], got %+v", tpl.Outbounds)
	}

	// Also refuse if an HE tag was manually moved to outbounds[0].
	if err := xraySvc.SaveXraySetting(`{"inbounds":[],"outbounds":[{"tag":"he-ipv6-sticky","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`); err != nil {
		t.Fatalf("SaveXraySetting invalid first outbound: %v", err)
	}
	if _, err := svc.SyncOutbounds([]string{"sticky"}); err == nil {
		t.Fatal("expected refusal when HE tag occupies outbounds[0]")
	}
}
