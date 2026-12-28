package server

import (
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
}
