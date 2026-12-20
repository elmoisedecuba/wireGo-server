package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	ListenPort int
	APIAddr    string
	APIKey     string
	TunName    string
	SubnetCIDR string
	DataFile   string
	Endpoint   string // host:port or host; port defaults to ListenPort
	DNS        string // optional, included in generated client configs
}

func Load() (Config, error) {
	cfg := Config{
		ListenPort: 51820,
		APIAddr:    "127.0.0.1:8080",
		TunName:    "wg0",
		SubnetCIDR: "10.8.0.0/24",
		DataFile:   "./wgserver.json",
	}

	// env defaults
	if v := os.Getenv("WG_LISTEN_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("WG_LISTEN_PORT: %w", err)
		}
		cfg.ListenPort = p
	}
	if v := os.Getenv("WG_API_ADDR"); v != "" {
		cfg.APIAddr = v
	}
	if v := os.Getenv("WG_API_KEY"); v != "" {
		cfg.APIKey = v
	}
	if v := os.Getenv("WG_TUN_NAME"); v != "" {
		cfg.TunName = v
	}
	if v := os.Getenv("WG_SUBNET"); v != "" {
		cfg.SubnetCIDR = v
	}
	if v := os.Getenv("WG_DATA_FILE"); v != "" {
		cfg.DataFile = v
	}
	if v := os.Getenv("WG_ENDPOINT"); v != "" {
		cfg.Endpoint = v
	}
	if v := os.Getenv("WG_DNS"); v != "" {
		cfg.DNS = v
	}

	// simple argv parsing (flags-like) to avoid extra deps
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			return Config{}, fmt.Errorf("unexpected argument: %s", a)
		}
		key := strings.TrimPrefix(a, "--")
		var val string
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			val = key[eq+1:]
			key = key[:eq]
		} else {
			if i+1 >= len(args) {
				return Config{}, fmt.Errorf("missing value for --%s", key)
			}
			i++
			val = args[i]
		}
		switch key {
		case "listen-port":
			p, err := strconv.Atoi(val)
			if err != nil {
				return Config{}, fmt.Errorf("--listen-port: %w", err)
			}
			cfg.ListenPort = p
		case "api-addr":
			cfg.APIAddr = val
		case "api-key":
			cfg.APIKey = val
		case "tun-name":
			cfg.TunName = val
		case "subnet":
			cfg.SubnetCIDR = val
		case "data-file":
			cfg.DataFile = val
		case "endpoint":
			cfg.Endpoint = val
		case "dns":
			cfg.DNS = val
		case "help", "h":
			return Config{}, errors.New(helpText())
		default:
			return Config{}, fmt.Errorf("unknown flag: --%s", key)
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if c.ListenPort < 1 || c.ListenPort > 65535 {
		return fmt.Errorf("listen port must be 1-65535")
	}
	if c.APIAddr == "" {
		return fmt.Errorf("api addr is required")
	}
	if c.TunName == "" {
		return fmt.Errorf("tun name is required")
	}
	ip, ipnet, err := net.ParseCIDR(c.SubnetCIDR)
	if err != nil {
		return fmt.Errorf("invalid subnet CIDR: %w", err)
	}
	if ip.To4() == nil {
		return fmt.Errorf("only IPv4 subnets are supported for automatic IP allocation (got %s)", c.SubnetCIDR)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones < 8 || ones > 30 {
		return fmt.Errorf("IPv4 subnet must have prefix length between /8 and /30")
	}
	if c.DataFile == "" {
		return fmt.Errorf("data file is required")
	}
	if c.APIKey == "" {
		// allowed only when binding to loopback; enforce to avoid accidental exposure
		host, _, err := net.SplitHostPort(c.APIAddr)
		if err != nil {
			return fmt.Errorf("api addr must be host:port: %w", err)
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("api key is required when api addr is not loopback (set --api-key or WG_API_KEY)")
		}
	}
	if c.Endpoint != "" {
		// accept host or host:port; validate host part
		host := c.Endpoint
		if h, _, err := net.SplitHostPort(c.Endpoint); err == nil {
			host = h
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("endpoint host is empty")
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func helpText() string {
	return `wgserver - WireGuard server (userspace, Go) with REST API

Usage:
  wgserver [flags]

Flags:
  --listen-port <port>   WireGuard UDP listen port (default: 51820, env: WG_LISTEN_PORT)
  --api-addr <addr>      REST API listen address (default: 127.0.0.1:8080, env: WG_API_ADDR)
  --api-key <key>        API bearer token (required for non-loopback API, env: WG_API_KEY)
  --tun-name <name>      TUN interface name (default: wg0, env: WG_TUN_NAME)
  --subnet <cidr>        VPN IPv4 subnet (default: 10.8.0.0/24, env: WG_SUBNET)
  --data-file <path>     JSON state file (default: ./wgserver.json, env: WG_DATA_FILE)
  --endpoint <host[:p]>  Public endpoint for generated client configs (env: WG_ENDPOINT)
  --dns <ip>             DNS server for generated client configs (env: WG_DNS)
  --help                 Show this help
`
}
