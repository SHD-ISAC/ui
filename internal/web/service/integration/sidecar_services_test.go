package integration

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestUsqueDBBackupSyncAndRollback(t *testing.T) {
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

	cfgPath := filepath.Join(dbDir, "sidecars", "usque", "config.json")
	runUsqueOneShot = func(_ context.Context, _ string, args []string, _ string, _ []string, _ time.Duration) (string, string, error) {
		target := args[1]
		sub := args[2]
		var payload string
		switch sub {
		case "register":
			payload = `{
  "private_key": "REG_PRIVATE_KEY_SECRET",
  "endpoint_v4": "162.159.198.1",
  "endpoint_h2_v4": "162.159.198.1",
  "endpoint_pub_key": "REG_ENDPOINT_PUB",
  "id": "dev-registered",
  "access_token": "REG_ACCESS_TOKEN_SECRET",
  "ipv4": "172.16.0.10",
  "ipv6": "2606:4700:110::10",
  "future_field": "preserve-register"
}`
		case "enroll":
			if _, err := os.Stat(target); err != nil {
				return "", "", err
			}
			payload = `{
  "private_key": "ENROLL_PRIVATE_KEY_SECRET",
  "endpoint_v4": "162.159.198.2",
  "endpoint_h2_v4": "162.159.198.2",
  "endpoint_pub_key": "ENROLL_ENDPOINT_PUB",
  "id": "dev-enrolled",
  "access_token": "ENROLL_ACCESS_TOKEN_SECRET",
  "ipv4": "172.16.0.20",
  "ipv6": "2606:4700:110::20",
  "future_field": "preserve-enroll"
}`
		}
		return "ok", "", sidecar.WritePrivateFile(target, []byte(payload))
	}

	svc := &UsqueService{}
	settingSvc := &service.SettingService{}

	// 1. Register stores lossless raw device config (including unknown fields) in SQLite.
	if _, err := svc.Register("", "node-a", true); err != nil {
		t.Fatalf("Register: %v", err)
	}
	rawDB, _ := settingSvc.GetUsque()
	var storedReg UsqueSettings
	if err := json.Unmarshal([]byte(rawDB), &storedReg); err != nil {
		t.Fatalf("unmarshal stored usque settings: %v", err)
	}
	if !strings.Contains(storedReg.DeviceConfigRaw, `"future_field": "preserve-register"`) {
		t.Fatalf("expected Register to persist lossless raw device config in SQLite, got %s", storedReg.DeviceConfigRaw)
	}

	// 2. Deleting disk config.json still lets Enroll rebuild from DB first and then persist updated enrolled config.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatalf("remove disk config before Enroll: %v", err)
	}
	enrollView, err := svc.Enroll("node-a-renamed", true)
	if err != nil {
		t.Fatalf("Enroll after disk removal: %v", err)
	}
	if enrollView.Device.DeviceID != "dev-enrolled" || enrollView.Device.EndpointH2V4 != "162.159.198.2" {
		t.Fatalf("unexpected enrolled view: %+v", enrollView.Device)
	}
	rawDBAfterEnroll, _ := settingSvc.GetUsque()
	if !strings.Contains(rawDBAfterEnroll, "dev-enrolled") || !strings.Contains(rawDBAfterEnroll, "preserve-enroll") {
		t.Fatalf("expected Enroll to sync updated raw config into SQLite, got %s", rawDBAfterEnroll)
	}

	// 3. Removing disk config.json and calling GetState / buildSpec reconstructs 0600 file losslessly.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatalf("remove disk config before GetState: %v", err)
	}
	rebuiltView, err := svc.GetState()
	if err != nil {
		t.Fatalf("GetState rebuild: %v", err)
	}
	if !rebuiltView.Device.Registered || rebuiltView.Device.DeviceID != "dev-enrolled" {
		t.Fatalf("expected GetState to reconstruct device from DB, got %+v", rebuiltView.Device)
	}
	info, statErr := os.Stat(cfgPath)
	if statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected rebuilt config.json with 0600 mode, statErr=%v info=%v", statErr, info)
	}
	rebuiltDisk, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rebuiltDisk), `"future_field": "preserve-enroll"`) {
		t.Fatalf("expected unknown field preserved in rebuilt config.json, got %s", string(rebuiltDisk))
	}

	// Secrets must never leak in GetState JSON or RedactSecrets with ProcessSpec.Secrets.
	stateJSON, _ := json.Marshal(rebuiltView)
	for _, secret := range []string{"ENROLL_PRIVATE_KEY_SECRET", "ENROLL_ACCESS_TOKEN_SECRET"} {
		if strings.Contains(string(stateJSON), secret) {
			t.Fatalf("secret %q leaked in GetState JSON: %s", secret, string(stateJSON))
		}
	}

	cfg1, err := svc.loadSettings()
	if err != nil {
		t.Fatalf("loadSettings: %v", err)
	}
	spec1, err := svc.buildSpec(&cfg1)
	if err != nil {
		t.Fatalf("buildSpec initial: %v", err)
	}
	redacted := sidecar.RedactSecrets("error ENROLL_PRIVATE_KEY_SECRET ENROLL_ACCESS_TOKEN_SECRET", spec1.Secrets)
	if strings.Contains(redacted, "ENROLL_PRIVATE_KEY_SECRET") || strings.Contains(redacted, "ENROLL_ACCESS_TOKEN_SECRET") {
		t.Fatalf("expected spec.Secrets to scrub raw device secrets: %s", redacted)
	}

	// 4. Stale disk file mismatching DB is overwritten from DB and rollback changes Fingerprint.
	if err := sidecar.WritePrivateFile(cfgPath, []byte(`{"id":"stale-disk","private_key":"STALE"}`)); err != nil {
		t.Fatalf("write stale disk config: %v", err)
	}
	specSynced, err := svc.buildSpec(&cfg1)
	if err != nil {
		t.Fatalf("buildSpec sync from DB: %v", err)
	}
	if specSynced.Fingerprint != spec1.Fingerprint {
		t.Fatalf("expected synced fingerprint to match authoritative DB spec")
	}
	overwrittenDisk, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(overwrittenDisk), "dev-enrolled") || strings.Contains(string(overwrittenDisk), "stale-disk") {
		t.Fatalf("expected DB to overwrite stale disk config, got %s", string(overwrittenDisk))
	}

	// Simulate DB rollback to an older device identity and verify Fingerprint changes.
	cfg1.DeviceConfigRaw = `{"private_key":"ROLLBACK_KEY","endpoint_v4":"162.159.198.9","endpoint_pub_key":"PUB","id":"dev-rollback","access_token":"ROLLBACK_TOK","ipv4":"172.16.0.99","ipv6":"2606::99"}`
	if err := svc.saveSettingsDB(cfg1); err != nil {
		t.Fatalf("save rollback DB: %v", err)
	}
	cfg2, err := svc.loadSettings()
	if err != nil {
		t.Fatalf("load rollback DB: %v", err)
	}
	specRollback, err := svc.buildSpec(&cfg2)
	if err != nil {
		t.Fatalf("buildSpec rollback: %v", err)
	}
	if specRollback.Fingerprint == spec1.Fingerprint {
		t.Fatal("expected ProcessSpec.Fingerprint to change after DB device credential rollback")
	}
	rollbackDisk, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rollbackDisk), "dev-rollback") {
		t.Fatalf("expected disk overwritten with rolled-back DB config, got %s", string(rollbackDisk))
	}

	// 5. Legacy lazy backfill: DB without deviceConfigRaw + existing disk config backfills DB once.
	cfgLegacy := defaultUsqueSettings()
	legacyRaw := `{"private_key":"LEGACY_KEY","endpoint_v4":"162.159.198.3","endpoint_pub_key":"PUB","id":"dev-legacy","access_token":"LEGACY_TOK","ipv4":"172.16.0.3","ipv6":"2606::3","future_legacy":42}`
	if err := svc.saveSettingsDB(cfgLegacy); err != nil {
		t.Fatalf("save legacy settings: %v", err)
	}
	if err := sidecar.WritePrivateFile(cfgPath, []byte(legacyRaw)); err != nil {
		t.Fatalf("write legacy disk config: %v", err)
	}
	legacyView, err := svc.GetState()
	if err != nil {
		t.Fatalf("GetState legacy backfill: %v", err)
	}
	if !legacyView.Device.Registered || legacyView.Device.DeviceID != "dev-legacy" {
		t.Fatalf("expected legacy device loaded, got %+v", legacyView.Device)
	}
	rawDBLegacy, _ := settingSvc.GetUsque()
	if !strings.Contains(rawDBLegacy, "dev-legacy") || !strings.Contains(rawDBLegacy, "future_legacy") {
		t.Fatalf("expected legacy disk config lazily backfilled into SQLite, got %s", rawDBLegacy)
	}
}

func TestUsqueEndpointOverrideTransportIsolationAndLargeInt(t *testing.T) {
	raw := []byte(`{
  "private_key": "PK",
  "endpoint_v4": "162.159.198.1",
  "endpoint_v6": "2606:4700:103::1",
  "endpoint_h2_v4": "162.159.198.10",
  "endpoint_h2_v6": "2606:4700:103::10",
  "big_int": 9007199254740993
}`)

	// QUIC override must update only endpoint_v4/endpoint_v6 and preserve endpoint_h2_* + large integer precision.
	quicUpdated, changed, err := applyEndpointOverridesJSON(raw, "162.159.198.2", "2606:4700:103::2", false)
	if err != nil || !changed {
		t.Fatalf("QUIC override failed: changed=%v err=%v", changed, err)
	}
	quicStr := string(quicUpdated)
	if !strings.Contains(quicStr, `"endpoint_v4": "162.159.198.2"`) ||
		!strings.Contains(quicStr, `"endpoint_v6": "2606:4700:103::2"`) ||
		!strings.Contains(quicStr, `"endpoint_h2_v4": "162.159.198.10"`) ||
		!strings.Contains(quicStr, `"endpoint_h2_v6": "2606:4700:103::10"`) ||
		!strings.Contains(quicStr, `"big_int": 9007199254740993`) {
		t.Fatalf("QUIC override clobbered H2 endpoints or lost big_int precision: %s", quicStr)
	}

	// HTTP/2 override must update only endpoint_h2_v4/endpoint_h2_v6 and preserve QUIC endpoints + large integer precision.
	h2Updated, changed, err := applyEndpointOverridesJSON(quicUpdated, "162.159.198.20", "2606:4700:103::20", true)
	if err != nil || !changed {
		t.Fatalf("HTTP/2 override failed: changed=%v err=%v", changed, err)
	}
	h2Str := string(h2Updated)
	if !strings.Contains(h2Str, `"endpoint_v4": "162.159.198.2"`) ||
		!strings.Contains(h2Str, `"endpoint_v6": "2606:4700:103::2"`) ||
		!strings.Contains(h2Str, `"endpoint_h2_v4": "162.159.198.20"`) ||
		!strings.Contains(h2Str, `"endpoint_h2_v6": "2606:4700:103::20"`) ||
		!strings.Contains(h2Str, `"big_int": 9007199254740993`) {
		t.Fatalf("HTTP/2 override clobbered QUIC endpoints or lost big_int precision: %s", h2Str)
	}

	// Ensure concurrent GetState/Reconcile across separate UsqueService instances never race or deadlock.
	dbDir := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	t.Setenv("XUI_BIN_FOLDER", binDir)
	t.Setenv("XRAY_LOCATION_ASSET", binDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	var s1, s2 UsqueService
	cfg := defaultUsqueSettings()
	cfg.DeviceConfigRaw = string(raw)
	if err := s1.saveSettingsDB(cfg); err != nil {
		t.Fatalf("saveSettingsDB: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 20)
	for range 5 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, gErr := s1.GetState(); gErr != nil {
				errCh <- gErr
			}
		}()
		go func() {
			defer wg.Done()
			if rErr := s2.Reconcile(); rErr != nil {
				errCh <- rErr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for cErr := range errCh {
		t.Fatalf("concurrent UsqueService op failed: %v", cErr)
	}
}
