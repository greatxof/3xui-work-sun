package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

type stubCascadeRunner struct {
	fn func(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error)
}

func (s stubCascadeRunner) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	return s.fn(ctx, stdin, args...)
}

func newTestCascadeRouter(t *testing.T, runner service.CascadeCLIRunner) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	svc := service.NewCascadeServiceForTest(runner, t.TempDir())
	NewCascadeControllerWithService(r.Group("/panel/api"), svc)
	return r
}

func TestCascadeControllerEndpointsAndSecurityHeaders(t *testing.T) {
	const bundle = `{"schemaVersion":"cascade-bundle-v1","exitNode":{"domain":"de.example.com","ipv4":"203.0.113.20"},"xrayTrunks":[{"id":"xhttp-primary","kind":"vless-reality-xhttp","port":443,"uuid":"11111111-2222-3333-4444-555555555555","serverName":"de.example.com","publicKey":"pub","shortId":"abcd"}]}`

	r := newTestCascadeRouter(t, stubCascadeRunner{
		fn: func(_ context.Context, _ []byte, args ...string) ([]byte, []byte, error) {
			switch args[1] {
			case "status":
				return []byte(`{"enabled":false,"mode":"standalone","hasSavedExit":false,"xrayTrunks":[],"trustTunnelSuite":[],"canExportDeBundle":true,"ruDirectDomains":["ru"],"ruDirectCidrs":["10.0.0.0/8"]}`), nil, nil
			case "export-bundle":
				for i := range args {
					if args[i] == "--out" && i+1 < len(args) {
						if err := os.WriteFile(args[i+1], []byte(bundle), 0o600); err != nil {
							return nil, nil, err
						}
					}
				}
				return []byte(`{"status":"EXPORTED"}`), nil, nil
			case "set-exit":
				return []byte(`{"status":"DRY_RUN_OK","mode":"cascade","ipFamily":"ipv4","resolvedExitAddress":"203.0.113.20","exitDomain":"de.example.com","xrayTrunks":["vless-reality-xhttp"],"failClosed":true,"ttPreset":"ru-direct","trustTunnelRelayed":[]}`), nil, nil
			case "mode":
				return []byte(`{"status":"SWITCHED","mode":"direct"}`), nil, nil
			case "disable":
				return []byte(`{"status":"DISABLED","purgedState":true}`), nil, nil
			case "update-exit":
				return []byte(`{"status":"UPDATED","exitId":"de119"}`), nil, nil
			case "resync", "delete":
				return []byte(`{"status":"OK"}`), nil, nil
			default:
				return nil, []byte("unexpected command"), nil
			}
		},
	})

	// 1. GET /status
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/panel/api/cascade/status", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected GET /status: code=%d cc=%q body=%s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}

	// 2. POST /export-bundle -> attachment + Cache-Control: no-store
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/cascade/export-bundle", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected POST /export-bundle: code=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("missing no-store header: %q", w.Header().Get("Cache-Control"))
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "exit-cascade-bundle.json") {
		t.Fatalf("missing attachment disposition: %q", w.Header().Get("Content-Disposition"))
	}

	// 3. POST /dry-run with stringified bundle
	bodyBytes, _ := json.Marshal(map[string]any{
		"bundle":   bundle,
		"ipFamily": "ipv4",
		"ttPreset": "ru-direct",
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/cascade/dry-run", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"DRY_RUN_OK"`) {
		t.Fatalf("unexpected POST /dry-run: code=%d body=%s", w.Code, w.Body.String())
	}

	// 4. POST /set-exit rejects oversized body (> 256 KiB + envelope)
	oversized := bytes.Repeat([]byte("a"), service.CascadeMaxBundleBytes+8192)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/cascade/set-exit", bytes.NewReader(oversized))
	r.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d (%s)", w.Code, w.Body.String())
	}

	// 5. POST /mode rejects invalid mode with 400
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/cascade/mode", strings.NewReader(`{"mode":"bogus"}`))
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", w.Code)
	}

	// 6. POST /resync, /delete, and /update-exit return 200 with Cache-Control: no-store
	for _, ep := range []string{"/panel/api/cascade/resync", "/panel/api/cascade/delete"} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, ep, nil)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected POST %s: code=%d cc=%q body=%s", ep, w.Code, w.Header().Get("Cache-Control"), w.Body.String())
		}
	}

	// 7. POST /update-exit validates exitId and returns 200
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/cascade/update-exit", strings.NewReader(`{"exitId":"de119","label":"DE-119","routingPreset":"full","enableHysteria2":true}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected POST /update-exit: code=%d cc=%q body=%s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}

	// 8. POST /update-exit rejects missing exitId with 400
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/panel/api/cascade/update-exit", strings.NewReader(`{"label":"Missing"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing exitId, got %d", w.Code)
	}
}

func TestCascadeRoutesDeniedForRestrictedTokenScopes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	apiCtrl := &APIController{}
	for _, scope := range []string{model.ApiScopeMonitor, model.ApiScopeNodeSync, model.ApiScopeNodeAdmin} {
		r := gin.New()
		g := r.Group("/panel/api")
		g.Use(func(c *gin.Context) {
			c.Set("api_authed", true)
			c.Set("api_token_scope", scope)
			c.Next()
		})
		g.Use(apiCtrl.enforceTokenScope)
		g.GET("/cascade/status", func(c *gin.Context) { c.Status(http.StatusOK) })
		g.POST("/cascade/export-bundle", func(c *gin.Context) { c.Status(http.StatusOK) })

		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/panel/api/cascade/status"},
			{http.MethodPost, "/panel/api/cascade/export-bundle"},
		} {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			r.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("scope %q should be forbidden on %s %s, got %d", scope, tc.method, tc.path, w.Code)
			}
		}
	}
}
