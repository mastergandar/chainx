package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"chainx/internal/store"
	"chainx/internal/xray"
)

func TestNewServerRoutes(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(store.Config{
		DataDir:   dir,
		AdminPass: "secret",
		SeedDemo:  true,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	xr := xray.NewManager(dir, "xray", 40999, true)
	srv, err := New(st, xr)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("/api/health = %d, want 200", rr.Code)
	}

	reqPanel := httptest.NewRequest(http.MethodGet, "/panel/", nil)
	rrPanel := httptest.NewRecorder()
	srv.ServeHTTP(rrPanel, reqPanel)
	if rrPanel.Code != http.StatusOK {
		t.Fatalf("/panel/ = %d, want 200", rrPanel.Code)
	}

	// Login and verify /api/cert/status and /api/logs
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"secret"}`))
	loginRR := httptest.NewRecorder()
	srv.ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("/api/auth/login = %d, want 200", loginRR.Code)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRR.Body.Bytes(), &loginResp); err != nil || loginResp.Token == "" {
		t.Fatalf("invalid login response: %s", loginRR.Body.String())
	}

	certReq := httptest.NewRequest(http.MethodGet, "/api/cert/status", nil)
	certReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	certRR := httptest.NewRecorder()
	srv.ServeHTTP(certRR, certReq)
	if certRR.Code != http.StatusOK {
		t.Fatalf("/api/cert/status = %d, want 200", certRR.Code)
	}

	logsReq := httptest.NewRequest(http.MethodGet, "/api/logs?source=xray", nil)
	logsReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	logsRR := httptest.NewRecorder()
	srv.ServeHTTP(logsRR, logsReq)
	if logsRR.Code != http.StatusOK {
		t.Fatalf("/api/logs = %d, want 200", logsRR.Code)
	}

	netAuditReq := httptest.NewRequest(http.MethodGet, "/api/net/audit", nil)
	netAuditReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	netAuditRR := httptest.NewRecorder()
	srv.ServeHTTP(netAuditRR, netAuditReq)
	if netAuditRR.Code != http.StatusOK {
		t.Fatalf("/api/net/audit = %d, want 200", netAuditRR.Code)
	}
}
