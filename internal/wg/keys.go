package wg

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func GeneratePrivateKey() (wgtypes.Key, error) {
	return wgtypes.GeneratePrivateKey()
}

func GeneratePresharedKey() (wgtypes.Key, error) {
	return wgtypes.GenerateKey()
}

func ParseKey(s string) (wgtypes.Key, error) {
	return wgtypes.ParseKey(strings.TrimSpace(s))
}

func PublicKey(priv wgtypes.Key) wgtypes.Key {
	return priv.PublicKey()
}

func MustParseKey(s string) (wgtypes.Key, error) {
	k, err := ParseKey(s)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("invalid key: %w", err)
	}
	return k, nil
}

func NewPeerID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// UUID v4-ish formatting
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func ValidateAllowedIPs(cidrs []string) ([]string, error) {
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("at least one allowed IP is required")
	}
	out := make([]string, 0, len(cidrs))
	seen := map[string]bool{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		ip, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			// allow plain IP, treat as /32 or /128
			parsedIP := net.ParseIP(c)
			if parsedIP == nil {
				return nil, fmt.Errorf("invalid allowed IP %q: %w", c, err)
			}
			bits := 32
			if parsedIP.To4() == nil {
				bits = 128
			}
			ipnet = &net.IPNet{IP: parsedIP, Mask: net.CIDRMask(bits, bits)}
			ip = parsedIP
		}
		_ = ip
		norm := ipnet.String()
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one valid allowed IP is required")
	}
	return out, nil
}

func IsValidKey(s string) bool {
	_, err := wgtypes.ParseKey(strings.TrimSpace(s))
	return err == nil
}

func EncodeKey(k wgtypes.Key) string { return k.String() }

// RandomBase64 returns n random bytes base64-encoded (utility, not used for wg keys).
func RandomBase64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
