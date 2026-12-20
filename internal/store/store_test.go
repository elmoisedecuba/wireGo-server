package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s := New(path)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetServer(ServerState{PrivateKey: "abc", ListenPort: 51820, Subnet: "10.8.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	p := Peer{ID: "1", Name: "test", PublicKey: "pub", AllowedIPs: []string{"10.8.0.2/32"}, Enabled: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := s.PutPeer(p); err != nil {
		t.Fatal(err)
	}

	s2 := New(path)
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	got, ok := s2.GetPeer("1")
	if !ok || got.Name != "test" {
		t.Fatalf("got=%+v ok=%v", got, ok)
	}
	if s2.GetServer().PrivateKey != "abc" {
		t.Fatalf("server state not persisted")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		t.Fatalf("empty file")
	}
}
