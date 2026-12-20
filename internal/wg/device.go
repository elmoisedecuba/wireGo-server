package wg

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wgserver/internal/store"
)

type Manager struct {
	mu      sync.Mutex
	tunName string
	tun     tun.Device
	device  *device.Device
	logger  *device.Logger
	port    int
}

func NewManager(tunName string, port int) *Manager {
	return &Manager{tunName: tunName, port: port}
}

func (m *Manager) Start(serverPrivateKey string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.device != nil {
		return m.tunName, nil
	}

	tunDev, actualName, err := createTUN(m.tunName)
	if err != nil {
		return "", fmt.Errorf("create tun: %w", err)
	}
	m.tun = tunDev
	m.tunName = actualName

	m.logger = device.NewLogger(device.LogLevelError, fmt.Sprintf("(%s) ", actualName))
	bind := conn.NewDefaultBind()
	m.device = device.NewDevice(tunDev, bind, m.logger)

	if err := m.applyLocked(serverPrivateKey, m.port, nil, true); err != nil {
		m.device.Close()
		m.device = nil
		m.tun = nil
		return "", err
	}
	if err := m.device.Up(); err != nil {
		m.device.Close()
		m.device = nil
		m.tun = nil
		return "", fmt.Errorf("bring device up: %w", err)
	}
	return actualName, nil
}

func createTUN(requested string) (tun.Device, string, error) {
	// Try requested name, then common fallbacks for cross-platform behavior.
	candidates := []string{}
	if strings.TrimSpace(requested) != "" {
		candidates = append(candidates, requested)
	}
	// macOS uses utunN; Windows accepts friendly names but "WireGuard" style names are fine.
	for _, n := range []string{"wg0", "utun", "wgserver0"} {
		exists := false
		for _, c := range candidates {
			if c == n {
				exists = true
				break
			}
		}
		if !exists {
			candidates = append(candidates, n)
		}
	}
	var lastErr error
	for _, name := range candidates {
		dev, err := tun.CreateTUN(name, device.DefaultMTU)
		if err == nil {
			actual, err2 := dev.Name()
			if err2 == nil && actual != "" {
				name = actual
			}
			return dev, name, nil
		}
		lastErr = err
	}
	return nil, "", lastErr
}

func (m *Manager) Apply(serverPrivateKey string, peers []store.Peer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.device == nil {
		return fmt.Errorf("wireguard device not started")
	}
	return m.applyLocked(serverPrivateKey, m.port, peers, false)
}

func (m *Manager) applyLocked(serverPrivateKey string, port int, peers []store.Peer, replacePeers bool) error {
	// Validate/parse key early (state stores base64; UAPI expects hex).
	priv, err := wgtypes.ParseKey(strings.TrimSpace(serverPrivateKey))
	if err != nil {
		return fmt.Errorf("invalid server private key: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", keyToHex(priv))
	fmt.Fprintf(&b, "listen_port=%d\n", port)
	// Full sync for simplicity/correctness.
	fmt.Fprintf(&b, "replace_peers=true\n")
	_ = replacePeers

	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		if strings.TrimSpace(p.PublicKey) == "" {
			continue
		}

		pub, err := wgtypes.ParseKey(strings.TrimSpace(p.PublicKey))
		if err != nil {
			return fmt.Errorf("invalid peer public key (%s): %w", p.ID, err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", keyToHex(pub))

		if strings.TrimSpace(p.PresharedKey) != "" {
			psk, err := wgtypes.ParseKey(strings.TrimSpace(p.PresharedKey))
			if err != nil {
				return fmt.Errorf("invalid peer preshared key (%s): %w", p.ID, err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", keyToHex(psk))
		}

		if strings.TrimSpace(p.Endpoint) != "" {
			// Endpoint is expected as host:port; pass through.
			fmt.Fprintf(&b, "endpoint=%s\n", strings.TrimSpace(p.Endpoint))
		}

		fmt.Fprintf(&b, "replace_allowed_ips=true\n")
		for _, aip := range p.AllowedIPs {
			aip = strings.TrimSpace(aip)
			if aip == "" {
				continue
			}
			// Normalize plain IP to /32 or /128.
			if ip := net.ParseIP(aip); ip != nil {
				if ip4 := ip.To4(); ip4 != nil {
					aip = ip4.String() + "/32"
				} else {
					aip = ip.String() + "/128"
				}
			}
			fmt.Fprintf(&b, "allowed_ip=%s\n", aip)
		}
	}

	if err := m.device.IpcSet(b.String()); err != nil {
		return fmt.Errorf("apply wireguard config: %w", err)
	}
	return nil
}

func keyToHex(k wgtypes.Key) string {
	return hex.EncodeToString(k[:])
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.device != nil {
		m.device.Close()
		m.device = nil
	}
	// tun is owned/closed by device; nil out reference
	m.tun = nil
}

func (m *Manager) TunName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunName
}

func (m *Manager) ListenPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port
}
