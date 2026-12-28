package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"chainx/internal/server"
	"chainx/internal/store"
	"chainx/internal/xray"
)

func main() {
	dataDir := envOr("CHAINX_DATA_DIR", "/opt/chainx/data")
	listenHost := envOr("CHAINX_LISTEN", "127.0.0.1")
	panelPort := envInt("CHAINX_PORT", 48080)
	xrayAPIPort := envInt("CHAINX_XRAY_API_PORT", 40999)
	xrayBin := envOr("CHAINX_XRAY_BIN", "/opt/chainx/bin/xray")
	serverHost := envOr("CHAINX_SERVER_HOST", "127.0.0.1")
	argoDomain := os.Getenv("CHAINX_ARGO_DOMAIN")
	preferredCDN := envOr("CHAINX_CDN", "skk.moe")
	adminPass := os.Getenv("CHAINX_ADMIN_PASS")
	dryRun := strings.EqualFold(os.Getenv("CHAINX_DRY_RUN"), "true") || os.Getenv("CHAINX_DRY_RUN") == "1"
	seedDemo := strings.EqualFold(os.Getenv("CHAINX_SEED_DEMO"), "true") || os.Getenv("CHAINX_SEED_DEMO") == "1"
	panelTLS := strings.EqualFold(os.Getenv("CHAINX_PANEL_TLS"), "true") || os.Getenv("CHAINX_PANEL_TLS") == "1"

	st, err := store.Open(store.Config{
		DataDir:      dataDir,
		PanelPort:    panelPort,
		XrayAPIPort:  xrayAPIPort,
		XrayBin:      xrayBin,
		ServerHost:   serverHost,
		ArgoDomain:   argoDomain,
		PreferredCDN: preferredCDN,
		AdminPass:    adminPass,
		SeedDemo:     seedDemo,
	})
	if err != nil {
		log.Fatalf("init store: %v", err)
	}

	snap := st.Snapshot()
	xr := xray.NewManager(snap.Settings.DataDir, snap.Settings.XrayBin, snap.Settings.XrayAPIPort, dryRun)
	if err := xr.Apply(snap); err != nil {
		log.Printf("initial xray config apply warning: %v", err)
	}

	srv, err := server.New(st, xr)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	addr := fmt.Sprintf("%s:%d", listenHost, panelPort)
	log.Printf("ChainX Panel listening on http://%s/panel/ (data=%s, dryRun=%v)", addr, dataDir, dryRun)
	if pw := st.InitialPassword(); pw != "" {
		log.Printf("========================================")
		log.Printf("FIRST START — Admin Password: %s", pw)
		if len(snap.Users) > 0 {
			log.Printf("Owner Mihomo Sub: http://%s/sub/%s/mihomo-provider", addr, snap.Users[0].Token)
		}
		log.Printf("========================================")
	}

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if panelTLS && snap.Settings.TLSCertPath != "" && snap.Settings.TLSKeyPath != "" {
		log.Printf("ChainX Panel TLS enabled (cert=%s)", snap.Settings.TLSCertPath)
		if err := httpServer.ListenAndServeTLS(snap.Settings.TLSCertPath, snap.Settings.TLSKeyPath); err != nil && err != http.ErrServerClosed {
			log.Fatalf("https server: %v", err)
		}
		return
	}
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http server: %v", err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
