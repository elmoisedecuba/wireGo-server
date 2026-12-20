package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"wgserver/internal/config"
	"wgserver/internal/store"
	"wgserver/internal/wg"
)

type Server struct {
	cfg   config.Config
	store *store.Store
	wg    *wg.Manager
	ipam  *wg.IPAllocator
	mux   *http.ServeMux
}

func New(cfg config.Config, st *store.Store, mgr *wg.Manager, ipam *wg.IPAllocator) *Server {
	s := &Server{cfg: cfg, store: st, wg: mgr, ipam: ipam, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return corsMiddleware(s.authMiddleware(s.mux))
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Max-Age", "86400")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/server", s.handleGetServer)
	s.mux.HandleFunc("GET /v1/peers", s.handleListPeers)
	s.mux.HandleFunc("POST /v1/peers", s.handleCreatePeer)
	s.mux.HandleFunc("GET /v1/peers/{id}", s.handleGetPeer)
	s.mux.HandleFunc("PATCH /v1/peers/{id}", s.handlePatchPeer)
	s.mux.HandleFunc("DELETE /v1/peers/{id}", s.handleDeletePeer)
	s.mux.HandleFunc("POST /v1/peers/{id}/rotate-preshared-key", s.handleRotatePresharedKey)
	s.mux.HandleFunc("GET /v1/peers/{id}/config", s.handleGetPeerConfig)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		if s.cfg.APIKey == "" {
			// only allowed when bound to loopback (validated at config time)
			next.ServeHTTP(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		token := strings.TrimPrefix(auth, prefix)
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.APIKey)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleGetServer(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetServer()
	priv, err := wg.ParseKey(st.PrivateKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server key not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_key":   priv.PublicKey().String(),
		"listen_port":  s.cfg.ListenPort,
		"subnet":       s.cfg.SubnetCIDR,
		"server_ip":    s.ipam.ServerAddressCIDR(),
		"tun_name":     s.wg.TunName(),
		"endpoint":     s.cfg.Endpoint,
		"api_auth":     s.cfg.APIKey != "",
	})
}

type peerResponse struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	PublicKey    string    `json:"public_key"`
	HasPreshared bool      `json:"has_preshared_key"`
	AllowedIPs   []string  `json:"allowed_ips"`
	Endpoint     string    `json:"endpoint,omitempty"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func toPeerResponse(p store.Peer) peerResponse {
	return peerResponse{
		ID:           p.ID,
		Name:         p.Name,
		PublicKey:    p.PublicKey,
		HasPreshared: p.PresharedKey != "",
		AllowedIPs:   append([]string(nil), p.AllowedIPs...),
		Endpoint:     p.Endpoint,
		Enabled:      p.Enabled,
		CreatedAt:    p.CreatedAt,
		UpdatedAt:    p.UpdatedAt,
	}
}

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	peers := s.store.ListPeers()
	out := make([]peerResponse, 0, len(peers))
	for _, p := range peers {
		out = append(out, toPeerResponse(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": out})
}

type createPeerRequest struct {
	Name         string   `json:"name"`
	PublicKey    string   `json:"public_key,omitempty"`
	PresharedKey string   `json:"preshared_key,omitempty"` // "auto" to generate
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
}

func (s *Server) handleCreatePeer(w http.ResponseWriter, r *http.Request) {
	var req createPeerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.PublicKey = strings.TrimSpace(req.PublicKey)
	req.PresharedKey = strings.TrimSpace(req.PresharedKey)
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	var (
		clientPrivKey string
		pubKey        string
	)
	if req.PublicKey == "" {
		priv, err := wg.GeneratePrivateKey()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate key")
			return
		}
		clientPrivKey = priv.String()
		pubKey = priv.PublicKey().String()
	} else {
		k, err := wg.ParseKey(req.PublicKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid public_key")
			return
		}
		pubKey = k.String()
	}

	if existing, ok := s.store.GetPeerByPublicKey(pubKey); ok {
		writeError(w, http.StatusConflict, fmt.Sprintf("public key already used by peer %s", existing.ID))
		return
	}

	var psk string
	switch strings.ToLower(req.PresharedKey) {
	case "":
		// none
	case "auto":
		k, err := wg.GeneratePresharedKey()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate preshared key")
			return
		}
		psk = k.String()
	default:
		k, err := wg.ParseKey(req.PresharedKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid preshared_key")
			return
		}
		psk = k.String()
	}

	allowedIPs := req.AllowedIPs
	if len(allowedIPs) == 0 {
		// allocate from subnet
		used := []string{}
		for _, p := range s.store.ListPeers() {
			used = append(used, p.AllowedIPs...)
		}
		ip, err := s.ipam.Next(used)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		allowedIPs = []string{ip}
	} else {
		normalized, err := wg.ValidateAllowedIPs(allowedIPs)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		allowedIPs = normalized
	}
	if err := s.ipam.ValidatePeerAllowedIPs(allowedIPs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// check overlap
	for _, p := range s.store.ListPeers() {
		if overlaps(p.AllowedIPs, allowedIPs) {
			writeError(w, http.StatusConflict, fmt.Sprintf("allowed IPs overlap with peer %s (%s)", p.ID, p.Name))
			return
		}
	}

	id, err := wg.NewPeerID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate id")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := time.Now().UTC()
	peer := store.Peer{
		ID:           id,
		Name:         req.Name,
		PublicKey:    pubKey,
		PresharedKey: psk,
		AllowedIPs:   allowedIPs,
		Endpoint:     req.Endpoint,
		Enabled:      enabled,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	// persist then apply
	if err := s.store.PutPeer(peer); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save peer")
		return
	}
	if err := s.applyAll(); err != nil {
		// rollback
		_, _, _ = s.store.DeletePeer(peer.ID)
		_ = s.applyAll()
		writeError(w, http.StatusInternalServerError, "failed to apply wireguard config: "+err.Error())
		return
	}

	resp := map[string]any{"peer": toPeerResponse(peer)}
	if clientPrivKey != "" {
		resp["client_private_key"] = clientPrivKey
		resp["client_config"] = s.buildClientConfig(clientPrivKey, peer)
		resp["note"] = "client_private_key is returned only once; store it securely."
	} else {
		resp["client_config"] = s.buildClientConfig("<CLIENT_PRIVATE_KEY>", peer)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleGetPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.store.GetPeer(id)
	if !ok {
		writeError(w, http.StatusNotFound, "peer not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"peer": toPeerResponse(p)})
}

type patchPeerRequest struct {
	Name         *string  `json:"name,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	Endpoint     *string  `json:"endpoint,omitempty"`
	PresharedKey *string  `json:"preshared_key,omitempty"` // "" to clear, "auto" to rotate/generate
}

func (s *Server) handlePatchPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.store.GetPeer(id)
	if !ok {
		writeError(w, http.StatusNotFound, "peer not found")
		return
	}
	var req patchPeerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	original := p
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "name cannot be empty")
			return
		}
		p.Name = name
	}
	if req.Enabled != nil {
		p.Enabled = *req.Enabled
	}
	if req.Endpoint != nil {
		p.Endpoint = strings.TrimSpace(*req.Endpoint)
	}
	if req.AllowedIPs != nil {
		normalized, err := wg.ValidateAllowedIPs(req.AllowedIPs)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.ipam.ValidatePeerAllowedIPs(normalized); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		for _, other := range s.store.ListPeers() {
			if other.ID == p.ID {
				continue
			}
			if overlaps(other.AllowedIPs, normalized) {
				writeError(w, http.StatusConflict, fmt.Sprintf("allowed IPs overlap with peer %s (%s)", other.ID, other.Name))
				return
			}
		}
		p.AllowedIPs = normalized
	}
	if req.PresharedKey != nil {
		v := strings.TrimSpace(*req.PresharedKey)
		switch strings.ToLower(v) {
		case "":
			p.PresharedKey = ""
		case "auto":
			k, err := wg.GeneratePresharedKey()
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to generate preshared key")
				return
			}
			p.PresharedKey = k.String()
		default:
			k, err := wg.ParseKey(v)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid preshared_key")
				return
			}
			p.PresharedKey = k.String()
		}
	}
	p.UpdatedAt = time.Now().UTC()

	if err := s.store.PutPeer(p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save peer")
		return
	}
	if err := s.applyAll(); err != nil {
		_ = s.store.PutPeer(original)
		_ = s.applyAll()
		writeError(w, http.StatusInternalServerError, "failed to apply wireguard config: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"peer": toPeerResponse(p)})
}

func (s *Server) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	peer, ok, err := s.store.DeletePeer(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete peer")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "peer not found")
		return
	}
	if err := s.applyAll(); err != nil {
		// attempt rollback
		_ = s.store.PutPeer(peer)
		_ = s.applyAll()
		writeError(w, http.StatusInternalServerError, "failed to apply wireguard config: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "peer": toPeerResponse(peer)})
}

func (s *Server) handleRotatePresharedKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.store.GetPeer(id)
	if !ok {
		writeError(w, http.StatusNotFound, "peer not found")
		return
	}
	original := p
	k, err := wg.GeneratePresharedKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate preshared key")
		return
	}
	p.PresharedKey = k.String()
	p.UpdatedAt = time.Now().UTC()
	if err := s.store.PutPeer(p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save peer")
		return
	}
	if err := s.applyAll(); err != nil {
		_ = s.store.PutPeer(original)
		_ = s.applyAll()
		writeError(w, http.StatusInternalServerError, "failed to apply wireguard config: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"peer":          toPeerResponse(p),
		"preshared_key": p.PresharedKey,
		"client_config": s.buildClientConfig("<CLIENT_PRIVATE_KEY>", p),
		"note":          "preshared_key is returned once; update the client config with it.",
	})
}

func (s *Server) handleGetPeerConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.store.GetPeer(id)
	if !ok {
		writeError(w, http.StatusNotFound, "peer not found")
		return
	}
	cfg := s.buildClientConfig("<CLIENT_PRIVATE_KEY>", p)
	format := r.URL.Query().Get("format")
	if format == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(cfg))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"peer_id": p.ID,
		"config":  cfg,
		"note":    "Replace <CLIENT_PRIVATE_KEY> with the client's private key.",
	})
}

func (s *Server) applyAll() error {
	st := s.store.GetServer()
	peers := s.store.ListPeers()
	return s.wg.Apply(st.PrivateKey, peers)
}

func (s *Server) buildClientConfig(clientPrivateKey string, peer store.Peer) string {
	server := s.store.GetServer()
	serverPriv, err := wg.ParseKey(server.PrivateKey)
	serverPub := "<SERVER_PUBLIC_KEY>"
	if err == nil {
		serverPub = serverPriv.PublicKey().String()
	}
	endpoint := s.cfg.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("<SERVER_PUBLIC_IP>:%d", s.cfg.ListenPort)
	} else if !strings.Contains(endpoint, ":") {
		endpoint = fmt.Sprintf("%s:%d", endpoint, s.cfg.ListenPort)
	}

	addr := "10.8.0.2/32"
	if len(peer.AllowedIPs) > 0 {
		addr = peer.AllowedIPs[0]
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", clientPrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", addr)
	if s.cfg.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", s.cfg.DNS)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", serverPub)
	if peer.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", peer.PresharedKey)
	}
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	fmt.Fprintf(&b, "Endpoint = %s\n", endpoint)
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

func overlaps(a, b []string) bool {
	// conservative overlap check for exact same CIDR or same IP
	set := map[string]bool{}
	for _, x := range a {
		set[strings.TrimSpace(x)] = true
	}
	for _, x := range b {
		if set[strings.TrimSpace(x)] {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

var _ = errors.New
