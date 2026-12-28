package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"chainx/internal/analyzer"
	"chainx/internal/cert"
	"chainx/internal/crypto"
	"chainx/internal/dns"
	"chainx/internal/model"
	"chainx/internal/netopt"
	"chainx/internal/parser"
	"chainx/internal/store"
	"chainx/internal/sub"
	"chainx/internal/xray"
)

// Server serves the ChainX REST API, subscription endpoints, embedded SPA, and VLESS WS reverse proxy.
type Server struct {
	store    *store.Store
	xrayMgr  *xray.Manager
	certMgr  *cert.Manager
	mux      *http.ServeMux
	sessMu   sync.RWMutex
	sessions map[string]time.Time
}

// New constructs a configured HTTP server ready to listen.
func New(st *store.Store, xr *xray.Manager) (*Server, error) {
	s := &Server{
		store:    st,
		xrayMgr:  xr,
		certMgr:  cert.NewManager(xr.Status().DryRun),
		mux:      http.NewServeMux(),
		sessions: make(map[string]time.Time),
	}
	if err := s.routes(); err != nil {
		return nil, err
	}
	if !xr.Status().DryRun {
		go func() {
			_, _ = s.probeAllExits()
		}()
	}
	return s, nil
}

// ServeHTTP dispatches HTTP requests through the server mux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() error {
	// Health
	s.mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Auth
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Protected API
	s.mux.HandleFunc("GET /api/state", s.auth(s.handleGetState))
	s.mux.HandleFunc("PATCH /api/inbounds/{id}", s.auth(s.handleUpdateInbound))
	s.mux.HandleFunc("POST /api/exits/import", s.auth(s.handleImportExit))
	s.mux.HandleFunc("DELETE /api/exits/{id}", s.auth(s.handleDeleteExit))
	s.mux.HandleFunc("POST /api/exits/ping", s.auth(s.handlePingExits))
	s.mux.HandleFunc("POST /api/chains", s.auth(s.handleCreateChain))
	s.mux.HandleFunc("PATCH /api/chains/{id}/exit", s.auth(s.handleSwapChainExit))
	s.mux.HandleFunc("DELETE /api/chains/{id}", s.auth(s.handleDeleteChain))
	s.mux.HandleFunc("POST /api/users", s.auth(s.handleCreateUser))
	s.mux.HandleFunc("PATCH /api/users/{id}", s.auth(s.handleUpdateUser))
	s.mux.HandleFunc("DELETE /api/users/{id}", s.auth(s.handleDeleteUser))
	s.mux.HandleFunc("PATCH /api/settings", s.auth(s.handleUpdateSettings))
	s.mux.HandleFunc("PATCH /api/dns", s.auth(s.handleUpdateDNS))
	s.mux.HandleFunc("POST /api/dns/servers", s.auth(s.handleAddDNSServer))
	s.mux.HandleFunc("PATCH /api/dns/servers/{id}", s.auth(s.handleUpdateDNSServer))
	s.mux.HandleFunc("DELETE /api/dns/servers/{id}", s.auth(s.handleDeleteDNSServer))
	s.mux.HandleFunc("POST /api/dns/probe", s.auth(s.handleProbeDNS))
	s.mux.HandleFunc("POST /api/xray/reload", s.auth(s.handleReloadXray))
	s.mux.HandleFunc("GET /api/cert/status", s.auth(s.handleCertStatus))
	s.mux.HandleFunc("POST /api/cert/issue", s.auth(s.handleCertIssue))
	s.mux.HandleFunc("POST /api/cert/self-signed", s.auth(s.handleCertSelfSigned))
	s.mux.HandleFunc("GET /api/logs", s.auth(s.handleGetLogs))
	s.mux.HandleFunc("POST /api/logs/clear", s.auth(s.handleClearLogs))
	s.mux.HandleFunc("GET /api/net/audit", s.auth(s.handleNetAudit))
	s.mux.HandleFunc("POST /api/net/optimize", s.auth(s.handleNetOptimize))
	s.mux.HandleFunc("POST /api/net/bench", s.auth(s.handleNetBench))

	// Dual-core subscription endpoints (secret token auth)
	s.mux.HandleFunc("GET /sub/{token}", s.handleSubAuto)
	s.mux.HandleFunc("GET /sub/{token}/mihomo", s.handleSubMihomoFull)
	s.mux.HandleFunc("GET /sub/{token}/mihomo-provider", s.handleSubMihomoProvider)
	s.mux.HandleFunc("GET /sub/{token}/xkeen-mihomo", s.handleSubXKeenMihomo)
	s.mux.HandleFunc("GET /sub/{token}/xray-outbounds", s.handleSubXrayOutbounds)
	s.mux.HandleFunc("GET /sub/{token}/xray-dns", s.handleSubXrayDNS)
	s.mux.HandleFunc("GET /sub/{token}/uri", s.handleSubURI)

	// Built-in reverse proxy for VLESS WS (replaces Nginx on single-host deploys)
	s.mux.HandleFunc("/cx-ws", s.handleWSProxy)

	// Embedded Web UI under /panel/
	subFS, err := distFS()
	if err != nil {
		return err
	}
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			http.Redirect(w, r, "/panel/", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	s.mux.HandleFunc("GET /panel", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/panel/", http.StatusMovedPermanently)
	})
	s.mux.HandleFunc("GET /panel/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/panel/")
		if rel == "" {
			rel = "index.html"
		}
		clean := path.Clean("/" + rel)
		clean = strings.TrimPrefix(clean, "/")
		data, err := fs.ReadFile(subFS, clean)
		if err != nil {
			clean = "index.html"
			data, err = fs.ReadFile(subFS, clean)
			if err != nil {
				http.NotFound(w, r)
				return
			}
		}
		if ct := mime.TypeByExtension(filepath.Ext(clean)); ct != "" {
			w.Header().Set("Content-Type", ct)
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
	return nil
}

// ---- AUTH ----
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st := s.store.Snapshot()
	if !crypto.VerifyPassword(body.Password, st.Settings.AdminPasswordHash) {
		writeErr(w, http.StatusUnauthorized, "Неверный пароль")
		return
	}
	tok := crypto.NewToken("sess_")
	s.sessMu.Lock()
	s.sessions[tok] = time.Now().Add(7 * 24 * time.Hour)
	s.sessMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"token": tok})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	tok := extractBearer(r)
	if tok != "" {
		s.sessMu.Lock()
		delete(s.sessions, tok)
		s.sessMu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := extractBearer(r)
		if tok == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		s.sessMu.RLock()
		exp, ok := s.sessions[tok]
		s.sessMu.RUnlock()
		if !ok || time.Now().After(exp) {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		next(w, r)
	}
}

func extractBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// ---- STATE ----
func (s *Server) buildAPIState(st model.State) model.APIState {
	ibMap := make(map[string]model.Inbound, len(st.Inbounds))
	for _, ib := range st.Inbounds {
		ibMap[ib.ID] = ib
	}
	exMap := make(map[string]model.ExitNode, len(st.Exits))
	for _, ex := range st.Exits {
		exMap[ex.ID] = ex
	}

	views := make([]model.ChainView, 0, len(st.Chains))
	for _, ch := range st.Chains {
		ib := ibMap[ch.InboundID]
		var exList []model.ExitNode
		for _, eid := range ch.ExitIDs {
			if ex, ok := exMap[eid]; ok {
				exList = append(exList, ex)
			}
		}
		users := 0
		for _, u := range st.Users {
			for _, cid := range u.ChainIDs {
				if cid == ch.ID {
					users++
					break
				}
			}
		}
		views = append(views, model.ChainView{
			Chain:       ch,
			Assessment:  analyzer.Assess(ib, exList),
			ActiveUsers: users,
		})
	}

	return model.APIState{
		Settings:   st.Settings,
		DNS:        st.DNS,
		Inbounds:   st.Inbounds,
		Exits:      st.Exits,
		Chains:     views,
		Users:      st.Users,
		XrayStatus: s.xrayMgr.Status(),
		ArgoXAudit: xray.AuditArgoX(st),
	}
}

func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildAPIState(s.store.Snapshot()))
}

// ---- INBOUNDS ----
func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled     *bool   `json:"enabled"`
		Port        *int    `json:"port"`
		SNI         *string `json:"sni"`
		PortHopping *string `json:"portHopping"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := s.store.Update(func(st *model.State) error {
		for i := range st.Inbounds {
			if st.Inbounds[i].ID == id {
				if req.Enabled != nil {
					st.Inbounds[i].Enabled = *req.Enabled
				}
				if req.Port != nil {
					if *req.Port < 100 || *req.Port > 65535 {
						return fmt.Errorf("port must be 100..65535")
					}
					st.Inbounds[i].Port = *req.Port
				}
				if req.SNI != nil {
					st.Inbounds[i].SNI = strings.TrimSpace(*req.SNI)
				}
				if req.PortHopping != nil {
					st.Inbounds[i].PortHopping = strings.TrimSpace(*req.PortHopping)
				}
				return nil
			}
		}
		return fmt.Errorf("inbound %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

// ---- EXITS ----
func (s *Server) handleImportExit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URI  string `json:"uri"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ex, err := parser.ParseURI(req.URI)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		ex.Name = strings.TrimSpace(req.Name)
	}
	if !s.xrayMgr.Status().DryRun {
		ex.PingMs = xray.ProbeExit(ex, 1500*time.Millisecond)
		now := time.Now()
		ex.LastCheck = &now
	}
	st, err := s.store.Update(func(st *model.State) error {
		st.Exits = append(st.Exits, ex)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusCreated, map[string]any{
		"exit":  ex,
		"state": s.buildAPIState(st),
	})
}

func (s *Server) handleDeleteExit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.Update(func(st *model.State) error {
		for i, ex := range st.Exits {
			if ex.ID == id {
				if ex.Builtin {
					return fmt.Errorf("cannot delete built-in exit")
				}
				st.Exits = append(st.Exits[:i], st.Exits[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("exit %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) probeAllExits() (model.State, error) {
	cur := s.store.Snapshot()
	results := make(map[string]int, len(cur.Exits))
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, ex := range cur.Exits {
		ex := ex
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms := xray.ProbeExit(ex, 1500*time.Millisecond)
			mu.Lock()
			results[ex.ID] = ms
			mu.Unlock()
		}()
	}
	wg.Wait()

	now := time.Now()
	return s.store.Update(func(st *model.State) error {
		for i := range st.Exits {
			if ms, ok := results[st.Exits[i].ID]; ok {
				st.Exits[i].PingMs = ms
				t := now
				st.Exits[i].LastCheck = &t
			}
		}
		return nil
	})
}

func (s *Server) handlePingExits(w http.ResponseWriter, r *http.Request) {
	st, err := s.probeAllExits()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

// ---- CHAINS ----
func (s *Server) handleCreateChain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string   `json:"name"`
		Mode      string   `json:"mode"`
		InboundID string   `json:"inboundId"`
		ExitIDs   []string `json:"exitIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.Mode != "e2e" {
		req.Mode = "server"
	}
	if len(req.ExitIDs) == 0 || len(req.ExitIDs) > 2 {
		writeErr(w, http.StatusBadRequest, "chain requires 1 or 2 exitIds")
		return
	}

	var created model.Chain
	st, err := s.store.Update(func(st *model.State) error {
		ibOK := false
		ibName := req.InboundID
		for _, ib := range st.Inbounds {
			if ib.ID == req.InboundID {
				ibOK = true
				ibName = ib.Short
				break
			}
		}
		if !ibOK {
			return fmt.Errorf("inbound %q not found", req.InboundID)
		}
		firstExitName := req.ExitIDs[0]
		for _, eid := range req.ExitIDs {
			found := false
			for _, ex := range st.Exits {
				if ex.ID == eid {
					found = true
					if eid == req.ExitIDs[0] {
						firstExitName = ex.Name
					}
					break
				}
			}
			if !found {
				return fmt.Errorf("exit %q not found", eid)
			}
		}

		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = fmt.Sprintf("%s → %s", ibName, firstExitName)
			if len(req.ExitIDs) > 1 {
				name += " (2-hop)"
			}
		}
		created = model.Chain{
			ID:        "ch-" + crypto.NewToken(""),
			Name:      name,
			Mode:      req.Mode,
			InboundID: req.InboundID,
			ExitIDs:   req.ExitIDs,
			Enabled:   true,
			CreatedAt: time.Now(),
		}
		st.Chains = append([]model.Chain{created}, st.Chains...)
		// Auto-assign to owner (first user)
		if len(st.Users) > 0 {
			st.Users[0].ChainIDs = append(st.Users[0].ChainIDs, created.ID)
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusCreated, map[string]any{
		"chain": created,
		"state": s.buildAPIState(st),
	})
}

func (s *Server) handleSwapChainExit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		ExitID string `json:"exitId"`
		Hop    int    `json:"hop"` // 0 (default) or 1
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := s.store.Update(func(st *model.State) error {
		exitExists := false
		for _, ex := range st.Exits {
			if ex.ID == req.ExitID {
				exitExists = true
				break
			}
		}
		if !exitExists {
			return fmt.Errorf("exit %q not found", req.ExitID)
		}
		for i := range st.Chains {
			if st.Chains[i].ID == id {
				hop := req.Hop
				if hop < 0 {
					hop = 0
				}
				if hop >= len(st.Chains[i].ExitIDs) {
					st.Chains[i].ExitIDs = append(st.Chains[i].ExitIDs, req.ExitID)
				} else {
					st.Chains[i].ExitIDs[hop] = req.ExitID
				}
				return nil
			}
		}
		return fmt.Errorf("chain %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) handleDeleteChain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.Update(func(st *model.State) error {
		found := false
		for i, ch := range st.Chains {
			if ch.ID == id {
				st.Chains = append(st.Chains[:i], st.Chains[i+1:]...)
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("chain %q not found", id)
		}
		for i := range st.Users {
			filtered := st.Users[i].ChainIDs[:0]
			for _, cid := range st.Users[i].ChainIDs {
				if cid != id {
					filtered = append(filtered, cid)
				}
			}
			st.Users[i].ChainIDs = filtered
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

// ---- USERS ----
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string   `json:"name"`
		CoreHint string   `json:"coreHint"`
		ChainIDs []string `json:"chainIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	core := req.CoreHint
	if core != "xray" && core != "android" {
		core = "mihomo"
	}
	u := model.User{
		ID:       "u-" + crypto.NewToken(""),
		Name:     name,
		CoreHint: core,
		Token:    crypto.NewToken("cx_"),
		UUID:     crypto.NewUUID(),
		HY2Auth:  crypto.NewPassword(20),
		ChainIDs: req.ChainIDs,
		Enabled:  true,
	}
	st, err := s.store.Update(func(st *model.State) error {
		if u.ChainIDs == nil {
			u.ChainIDs = []string{}
		}
		st.Users = append(st.Users, u)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":  u,
		"state": s.buildAPIState(st),
	})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name     *string   `json:"name"`
		CoreHint *string   `json:"coreHint"`
		Enabled  *bool     `json:"enabled"`
		ChainIDs *[]string `json:"chainIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := s.store.Update(func(st *model.State) error {
		for i := range st.Users {
			if st.Users[i].ID == id {
				if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
					st.Users[i].Name = strings.TrimSpace(*req.Name)
				}
				if req.CoreHint != nil {
					st.Users[i].CoreHint = *req.CoreHint
				}
				if req.Enabled != nil {
					st.Users[i].Enabled = *req.Enabled
				}
				if req.ChainIDs != nil {
					st.Users[i].ChainIDs = *req.ChainIDs
				}
				return nil
			}
		}
		return fmt.Errorf("user %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.Update(func(st *model.State) error {
		if len(st.Users) <= 1 {
			return fmt.Errorf("cannot delete last user")
		}
		for i, u := range st.Users {
			if u.ID == id {
				st.Users = append(st.Users[:i], st.Users[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("user %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

// ---- SETTINGS & XRAY RELOAD ----
func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerHost           *string `json:"serverHost"`
		ArgoDomain           *string `json:"argoDomain"`
		PreferredCDN         *string `json:"preferredCdn"`
		SNI                  *string `json:"sni"`
		Fingerprint          *string `json:"fingerprint"`
		IncludeLocalInbounds *bool   `json:"includeLocalInbounds"`
		XrayLogLevel         *string `json:"xrayLogLevel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := s.store.Update(func(st *model.State) error {
		if req.ServerHost != nil {
			st.Settings.ServerHost = strings.TrimSpace(*req.ServerHost)
		}
		if req.ArgoDomain != nil {
			st.Settings.ArgoDomain = strings.TrimSpace(*req.ArgoDomain)
		}
		if req.PreferredCDN != nil {
			st.Settings.PreferredCDN = strings.TrimSpace(*req.PreferredCDN)
		}
		if req.SNI != nil && strings.TrimSpace(*req.SNI) != "" {
			st.Settings.SNI = strings.TrimSpace(*req.SNI)
		}
		if req.Fingerprint != nil && strings.TrimSpace(*req.Fingerprint) != "" {
			fp := strings.ToLower(strings.TrimSpace(*req.Fingerprint))
			switch fp {
			case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized":
			default:
				return fmt.Errorf("invalid fingerprint %q", fp)
			}
			st.Settings.Fingerprint = fp
			for i := range st.Exits {
				if !st.Exits[i].Builtin && (st.Exits[i].Protocol == "vless" || st.Exits[i].Protocol == "trojan") {
					if st.Exits[i].Params == nil {
						st.Exits[i].Params = map[string]string{}
					}
					st.Exits[i].Params["fp"] = fp
				}
			}
		}
		if req.IncludeLocalInbounds != nil {
			st.Settings.IncludeLocalInbounds = *req.IncludeLocalInbounds
		}
		if req.XrayLogLevel != nil {
			lvl := strings.ToLower(strings.TrimSpace(*req.XrayLogLevel))
			if lvl != "warning" && lvl != "info" && lvl != "debug" && lvl != "error" {
				return fmt.Errorf("invalid xrayLogLevel %q", lvl)
			}
			st.Settings.XrayLogLevel = lvl
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) handleReloadXray(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	if err := s.xrayMgr.Apply(st); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

// ---- TLS CERTIFICATES & LOGS ----
func (s *Server) handleCertStatus(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	writeJSON(w, http.StatusOK, s.certMgr.Status(st.Settings.TLSCertPath))
}

func (s *Server) handleCertIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain      string `json:"domain"`
		Email       string `json:"email"`
		ApplyAsHost *bool  `json:"applyAsHost"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	applyAsHost := true
	if req.ApplyAsHost != nil {
		applyAsHost = *req.ApplyAsHost
	}
	cur := s.store.Snapshot()
	err := s.certMgr.StartIssue(
		req.Domain,
		req.Email,
		cur.Settings.TLSCertPath,
		cur.Settings.TLSKeyPath,
		cur.Settings.ServerHost,
		applyAsHost,
		func(domain, sha256 string, apply bool) error {
			updated, err := s.store.Update(func(st *model.State) error {
				st.Settings.TLSCertSHA256 = sha256
				if apply {
					st.Settings.ServerHost = domain
					for i := range st.Inbounds {
						if st.Inbounds[i].Security == "tls" {
							st.Inbounds[i].SNI = domain
						}
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
			return s.xrayMgr.Apply(updated)
		},
	)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, s.certMgr.Status(cur.Settings.TLSCertPath))
}

func (s *Server) handleCertSelfSigned(w http.ResponseWriter, r *http.Request) {
	cur := s.store.Snapshot()
	_ = os.Remove(cur.Settings.TLSCertPath)
	_ = os.Remove(cur.Settings.TLSKeyPath)
	sha, err := crypto.EnsureSelfSignedCert(cur.Settings.TLSCertPath, cur.Settings.TLSKeyPath, cur.Settings.SNI)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, err := s.store.Update(func(st *model.State) error {
		st.Settings.TLSCertSHA256 = sha
		for i := range st.Inbounds {
			if st.Inbounds[i].Security == "tls" {
				st.Inbounds[i].SNI = ""
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.xrayMgr.Apply(updated)
	writeJSON(w, http.StatusOK, s.certMgr.Status(updated.Settings.TLSCertPath))
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	source := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	if source == "" {
		source = "xray"
	}
	lines := 150
	if lStr := r.URL.Query().Get("lines"); lStr != "" {
		if n, err := strconv.Atoi(lStr); err == nil {
			lines = n
		}
	}
	st := s.store.Snapshot()
	var content string
	switch source {
	case "xray":
		content = xray.ReadXrayLogs(st.Settings.DataDir, false, lines)
	case "access":
		content = xray.ReadXrayLogs(st.Settings.DataDir, true, lines)
	case "panel":
		content = xray.ReadJournalUnit("chainx-panel", lines)
	case "cert":
		cs := s.certMgr.Status(st.Settings.TLSCertPath)
		if len(cs.Logs) == 0 {
			content = "Лог выпуска сертификатов пока пуст. Перейдите в «ArgoX & Настройки» → «SSL / TLS Сертификат»."
		} else {
			content = strings.Join(cs.Logs, "\n")
		}
	default:
		writeErr(w, http.StatusBadRequest, "invalid source (expected xray, access, panel, or cert)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source":   source,
		"content":  content,
		"logLevel": st.Settings.XrayLogLevel,
	})
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	if err := xray.ClearXrayLogs(st.Settings.DataDir); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleNetAudit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, netopt.Audit())
}

func (s *Server) handleNetOptimize(w http.ResponseWriter, r *http.Request) {
	audit, err := netopt.Optimize(s.xrayMgr.Status().DryRun)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, audit)
}

func (s *Server) handleNetBench(w http.ResponseWriter, r *http.Request) {
	cur := s.store.Snapshot()
	results := netopt.BenchmarkExits(cur.Exits, 8)
	byID := make(map[string]int, len(results))
	for _, res := range results {
		if res.Verdict == "down" {
			byID[res.ExitID] = -1
		} else {
			byID[res.ExitID] = res.AvgMs
		}
	}
	now := time.Now()
	updated, err := s.store.Update(func(st *model.State) error {
		for i := range st.Exits {
			if ms, ok := byID[st.Exits[i].ID]; ok {
				st.Exits[i].PingMs = ms
				t := now
				st.Exits[i].LastCheck = &t
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
		"state":   s.buildAPIState(updated),
	})
}

// ---- DNS ----
func (s *Server) handleUpdateDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled         *bool   `json:"enabled"`
		QueryStrategy   *string `json:"queryStrategy"`
		MihomoMode      *string `json:"mihomoMode"`
		DisableCache    *bool   `json:"disableCache"`
		DisableFallback *bool   `json:"disableFallback"`
		TestDomain      *string `json:"testDomain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := s.store.Update(func(st *model.State) error {
		if req.Enabled != nil {
			st.DNS.Enabled = *req.Enabled
		}
		if req.QueryStrategy != nil {
			qs := *req.QueryStrategy
			if qs != "UseIPv4" && qs != "UseIP" && qs != "UseIPv6" {
				return fmt.Errorf("invalid queryStrategy %q", qs)
			}
			st.DNS.QueryStrategy = qs
		}
		if req.MihomoMode != nil {
			mm := *req.MihomoMode
			if mm != "fake-ip" && mm != "redir-host" {
				return fmt.Errorf("invalid mihomoMode %q", mm)
			}
			st.DNS.MihomoMode = mm
		}
		if req.DisableCache != nil {
			st.DNS.DisableCache = *req.DisableCache
		}
		if req.DisableFallback != nil {
			st.DNS.DisableFallback = *req.DisableFallback
		}
		if req.TestDomain != nil && strings.TrimSpace(*req.TestDomain) != "" {
			st.DNS.TestDomain = strings.TrimSpace(*req.TestDomain)
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) handleAddDNSServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string   `json:"name"`
		Protocol string   `json:"protocol"`
		Address  string   `json:"address"`
		Role     string   `json:"role"`
		Domains  []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	proto, norm, err := dns.DetectProtocol(req.Address, req.Protocol)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	role := req.Role
	if role != "primary" && role != "fallback" && role != "bootstrap" {
		role = "fallback"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.ToUpper(proto) + " " + norm
	}
	var cleanedDomains []string
	for _, d := range req.Domains {
		if t := strings.TrimSpace(d); t != "" {
			cleanedDomains = append(cleanedDomains, t)
		}
	}
	srv := model.DNSServer{
		ID:       "dns-" + crypto.NewToken(""),
		Name:     name,
		Protocol: proto,
		Address:  norm,
		Role:     role,
		Domains:  cleanedDomains,
		Enabled:  true,
	}
	st, err := s.store.Update(func(st *model.State) error {
		st.DNS.Servers = append(st.DNS.Servers, srv)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusCreated, map[string]any{
		"server": srv,
		"state":  s.buildAPIState(st),
	})
}

func (s *Server) handleUpdateDNSServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name    *string   `json:"name"`
		Address *string   `json:"address"`
		Role    *string   `json:"role"`
		Domains *[]string `json:"domains"`
		Enabled *bool     `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := s.store.Update(func(st *model.State) error {
		for i := range st.DNS.Servers {
			if st.DNS.Servers[i].ID == id {
				if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
					st.DNS.Servers[i].Name = strings.TrimSpace(*req.Name)
				}
				if req.Address != nil && strings.TrimSpace(*req.Address) != "" {
					proto, norm, err := dns.DetectProtocol(*req.Address, st.DNS.Servers[i].Protocol)
					if err != nil {
						return err
					}
					st.DNS.Servers[i].Protocol = proto
					st.DNS.Servers[i].Address = norm
				}
				if req.Role != nil {
					role := *req.Role
					if role != "primary" && role != "fallback" && role != "bootstrap" {
						return fmt.Errorf("invalid role %q", role)
					}
					st.DNS.Servers[i].Role = role
				}
				if req.Domains != nil {
					var cleaned []string
					for _, d := range *req.Domains {
						if t := strings.TrimSpace(d); t != "" {
							cleaned = append(cleaned, t)
						}
					}
					st.DNS.Servers[i].Domains = cleaned
				}
				if req.Enabled != nil {
					st.DNS.Servers[i].Enabled = *req.Enabled
				}
				return nil
			}
		}
		return fmt.Errorf("DNS server %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) handleDeleteDNSServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.Update(func(st *model.State) error {
		for i, srv := range st.DNS.Servers {
			if srv.ID == id {
				if srv.Builtin {
					return fmt.Errorf("cannot delete built-in DNS server")
				}
				st.DNS.Servers = append(st.DNS.Servers[:i], st.DNS.Servers[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("DNS server %q not found", id)
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyXrayAsync(st)
	writeJSON(w, http.StatusOK, s.buildAPIState(st))
}

func (s *Server) handleProbeDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain   string `json:"domain"`
		Address  string `json:"address"`
		Protocol string `json:"protocol"`
		Name     string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	st := s.store.Snapshot()
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		domain = st.DNS.TestDomain
	}
	if domain == "" {
		domain = "cloudflare.com"
	}

	// Ad-hoc single server probe (before saving)
	if strings.TrimSpace(req.Address) != "" {
		proto, norm, err := dns.DetectProtocol(req.Address, req.Protocol)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "Ad-hoc " + strings.ToUpper(proto)
		}
		srv := model.DNSServer{ID: "adhoc", Name: name, Protocol: proto, Address: norm}
		res := dns.Probe(r.Context(), srv, domain)
		fastest := ""
		if res.OK && !res.Poisoned {
			fastest = res.ServerID
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"domain":    domain,
			"results":   []model.DNSProbeResult{res},
			"fastestId": fastest,
		})
		return
	}

	results, fastestID := dns.ProbeAll(r.Context(), st.DNS.Servers, domain)
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":    domain,
		"results":   results,
		"fastestId": fastestID,
	})
}

func (s *Server) handleSubXrayDNS(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.findUserByToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	out, err := sub.RenderXrayDNS(st)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(out))
}

// ---- SUBSCRIPTIONS ----
func (s *Server) findUserByToken(token string) (model.State, model.User, bool) {
	st := s.store.Snapshot()
	for _, u := range st.Users {
		if u.Enabled && u.Token == token {
			return st, u, true
		}
	}
	return st, model.User{}, false
}

func (s *Server) handleSubAuto(w http.ResponseWriter, r *http.Request) {
	ua := strings.ToLower(r.UserAgent())
	if strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") || strings.Contains(ua, "flclash") {
		s.handleSubMihomoFull(w, r)
		return
	}
	s.handleSubURI(w, r)
}

func (s *Server) handleSubMihomoFull(w http.ResponseWriter, r *http.Request) {
	st, u, ok := s.findUserByToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="chainx-mihomo.yaml"`)
	_, _ = w.Write([]byte(sub.RenderMihomoFull(st, u)))
}

func (s *Server) handleSubMihomoProvider(w http.ResponseWriter, r *http.Request) {
	st, u, ok := s.findUserByToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	_, _ = w.Write([]byte(sub.RenderMihomoProvider(st, u)))
}

func (s *Server) handleSubXKeenMihomo(w http.ResponseWriter, r *http.Request) {
	st, u, ok := s.findUserByToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="xkeen-mihomo.yaml"`)
	_, _ = w.Write([]byte(sub.RenderXKeenMihomo(st, u)))
}

func (s *Server) handleSubXrayOutbounds(w http.ResponseWriter, r *http.Request) {
	st, u, ok := s.findUserByToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	out, err := sub.RenderXrayOutbounds(st, u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(out))
}

func (s *Server) handleSubURI(w http.ResponseWriter, r *http.Request) {
	st, u, ok := s.findUserByToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("raw") == "1" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(sub.RenderURIList(st, u)))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(sub.RenderURIBase64(st, u)))
}

// ---- BUILT-IN VLESS WS REVERSE PROXY ----
func (s *Server) handleWSProxy(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	wsPort := 40004
	for _, ib := range st.Inbounds {
		if ib.ID == "ws" {
			wsPort = ib.Port
			break
		}
	}
	target, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", wsPort))
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ServeHTTP(w, r)
}

func (s *Server) applyXrayAsync(st model.State) {
	if err := s.xrayMgr.Apply(st); err != nil {
		log.Printf("xray apply warning: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
