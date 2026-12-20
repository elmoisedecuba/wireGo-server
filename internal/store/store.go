package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type ServerState struct {
	PrivateKey string `json:"private_key"`
	ListenPort int    `json:"listen_port"`
	Subnet     string `json:"subnet"`
}

type Peer struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	PublicKey    string    `json:"public_key"`
	PresharedKey string    `json:"preshared_key,omitempty"`
	AllowedIPs   []string  `json:"allowed_ips"`
	Endpoint     string    `json:"endpoint,omitempty"` // optional peer endpoint (rare for server-managed clients)
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type State struct {
	Server ServerState `json:"server"`
	Peers  []Peer      `json:"peers"`
}

type Store struct {
	path string
	mu   sync.Mutex
	state State
}

func New(path string) *Store {
	return &Store{path: path}
}

func (s *Store) Path() string { return s.path }

func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.state = State{Peers: []Peer{}}
			return nil
		}
		return fmt.Errorf("read state: %w", err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("parse state: %w", err)
	}
	if st.Peers == nil {
		st.Peers = []Peer{}
	}
	s.state = st
	return nil
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		// filepath.Dir may be '.'; ignore MkdirAll errors only when not needed
	}
	dir := filepath.Dir(s.path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir state dir: %w", err)
		}
	}
	tmp := s.path + ".tmp"
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}

func (s *Store) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneState(s.state)
}

func (s *Store) GetServer() ServerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Server
}

func (s *Store) SetServer(server ServerState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Server = server
	return s.saveLocked()
}

func (s *Store) ListPeers() []Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Peer, len(s.state.Peers))
	for i, p := range s.state.Peers {
		out[i] = clonePeer(p)
	}
	return out
}

func (s *Store) GetPeer(id string) (Peer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.state.Peers {
		if p.ID == id {
			return clonePeer(p), true
		}
	}
	return Peer{}, false
}

func (s *Store) GetPeerByPublicKey(pub string) (Peer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.state.Peers {
		if p.PublicKey == pub {
			return clonePeer(p), true
		}
	}
	return Peer{}, false
}

func (s *Store) PutPeer(peer Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.state.Peers {
		if p.ID == peer.ID {
			s.state.Peers[i] = clonePeer(peer)
			return s.saveLocked()
		}
	}
	s.state.Peers = append(s.state.Peers, clonePeer(peer))
	return s.saveLocked()
}

func (s *Store) DeletePeer(id string) (Peer, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.state.Peers {
		if p.ID == id {
			s.state.Peers = append(s.state.Peers[:i], s.state.Peers[i+1:]...)
			if err := s.saveLocked(); err != nil {
				return Peer{}, false, err
			}
			return p, true, nil
		}
	}
	return Peer{}, false, nil
}

func cloneState(st State) State {
	out := st
	out.Peers = make([]Peer, len(st.Peers))
	for i, p := range st.Peers {
		out.Peers[i] = clonePeer(p)
	}
	return out
}

func clonePeer(p Peer) Peer {
	out := p
	out.AllowedIPs = append([]string(nil), p.AllowedIPs...)
	return out
}
