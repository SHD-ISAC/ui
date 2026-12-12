package controller

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/web/locale"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

func setupSidecarControllerTest(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dbDir := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	t.Setenv("XUI_BIN_FOLDER", binDir)
	t.Setenv("XRAY_LOCATION_ASSET", binDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))
	xraySvc := &service.XraySettingService{}
	if err := xraySvc.SaveXraySetting(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`); err != nil {
		t.Fatalf("seed xrayTemplateConfig: %v", err)
	}

	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("I18n", func(_ locale.I18nType, key string, _ ...string) string { return key })
		c.Next()
	})
	NewXraySettingController(engine.Group("/panel/api"))
	return engine
}

func TestUsqueControllerRejectsNonLoopbackAndSaves(t *testing.T) {
	engine := setupSidecarControllerTest(t)

	reqBad := httptest.NewRequest(http.MethodPost, "/panel/api/xray/usque/save", strings.NewReader(`{"bindHost":"0.0.0.0","port":10810}`))
	reqBad.Header.Set("Content-Type", "application/json")
	wBad := httptest.NewRecorder()
	engine.ServeHTTP(wBad, reqBad)
	if !strings.Contains(wBad.Body.String(), `"success":false`) {
		t.Fatalf("expected non-loopback save rejection, got %s", wBad.Body.String())
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/panel/api/xray/usque/save", strings.NewReader(`{"bindHost":"127.0.0.1","port":10812,"mode":"l4-socks","sni":"zt-masque.cloudflareclient.com","connectPort":4500}`))
	reqOK.Header.Set("Content-Type", "application/json")
	wOK := httptest.NewRecorder()
	engine.ServeHTTP(wOK, reqOK)
	if !strings.Contains(wOK.Body.String(), `"success":true`) {
		t.Fatalf("expected valid save success, got %s", wOK.Body.String())
	}

	reqSync := httptest.NewRequest(http.MethodPost, "/panel/api/xray/usque/syncOutbound", nil)
	wSync := httptest.NewRecorder()
	engine.ServeHTTP(wSync, reqSync)
	if !strings.Contains(wSync.Body.String(), `"success":true`) {
		t.Fatalf("expected syncOutbound success, got %s", wSync.Body.String())
	}
}

func TestHeIpv6ControllerValidatesReservedUserAndSyncsAfterPrimary(t *testing.T) {
	engine := setupSidecarControllerTest(t)

	reqBad := httptest.NewRequest(http.MethodPost, "/panel/api/xray/he-ipv6/save", strings.NewReader(`{"serverIpv4":"216.66.80.30","prefixes":["2001:db8:1::/64"],"bindHost":"127.0.0.1","port":10800,"username":"u-session-x"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	wBad := httptest.NewRecorder()
	engine.ServeHTTP(wBad, reqBad)
	if !strings.Contains(wBad.Body.String(), `"success":false`) {
		t.Fatalf("expected reserved username rejection, got %s", wBad.Body.String())
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/panel/api/xray/he-ipv6/save", strings.NewReader(`{"serverIpv4":"216.66.80.30","prefixes":["2001:db8:1::/64"],"bindHost":"127.0.0.1","port":10800,"username":"hepool"}`))
	reqOK.Header.Set("Content-Type", "application/json")
	wOK := httptest.NewRecorder()
	engine.ServeHTTP(wOK, reqOK)
	if !strings.Contains(wOK.Body.String(), `"success":true`) || !strings.Contains(wOK.Body.String(), `"hasPassword":true`) {
		t.Fatalf("expected valid he-ipv6 save response, got %s", wOK.Body.String())
	}

	reqSync := httptest.NewRequest(http.MethodPost, "/panel/api/xray/he-ipv6/syncOutbound", strings.NewReader(`{"presets":["sticky","rotate"]}`))
	reqSync.Header.Set("Content-Type", "application/json")
	wSync := httptest.NewRecorder()
	engine.ServeHTTP(wSync, reqSync)
	if !strings.Contains(wSync.Body.String(), `"success":true`) || !strings.Contains(wSync.Body.String(), `"he-ipv6-sticky"`) {
		t.Fatalf("expected he-ipv6 syncOutbound success, got %s", wSync.Body.String())
	}
}
