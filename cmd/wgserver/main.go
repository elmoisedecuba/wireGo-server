package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"wgserver/internal/api"
	"wgserver/internal/config"
	"wgserver/internal/store"
	"wgserver/internal/wg"
)

func main() {
	log.SetFlags(0)

	// Support --help before config.Load returns its help error in a friendly way
	for _, a := range os.Args[1:] {
		if a == "--help" || a == "-h" || a == "help" {
			fmt.Print(configHelp())
			return
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(2)
	}

	st := store.New(cfg.DataFile)
	if err := st.Load(); err != nil {
		fmt.Fprintln(os.Stderr, "state error:", err)
		os.Exit(1)
	}

	ipam, err := wg.NewIPAllocator(cfg.SubnetCIDR)
	if err != nil {
		fmt.Fprintln(os.Stderr, "subnet error:", err)
		os.Exit(1)
	}

	// Initialize server key/state if needed
	serverState := st.GetServer()
	if serverState.PrivateKey == "" {
		priv, err := wg.GeneratePrivateKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "key generation error:", err)
			os.Exit(1)
		}
		serverState.PrivateKey = priv.String()
		serverState.ListenPort = cfg.ListenPort
		serverState.Subnet = cfg.SubnetCIDR
		if err := st.SetServer(serverState); err != nil {
			fmt.Fprintln(os.Stderr, "failed to save server state:", err)
			os.Exit(1)
		}
		log.Printf("generated new server private key (stored in %s)", cfg.DataFile)
	} else {
		// keep state in sync with configured port/subnet
		serverState.ListenPort = cfg.ListenPort
		serverState.Subnet = cfg.SubnetCIDR
		if err := st.SetServer(serverState); err != nil {
			fmt.Fprintln(os.Stderr, "failed to update server state:", err)
			os.Exit(1)
		}
	}

	mgr := wg.NewManager(cfg.TunName, cfg.ListenPort)
	actualTun, err := mgr.Start(serverState.PrivateKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "failed to start WireGuard device:", err)
		fmt.Fprintln(os.Stderr, "hint: creating a TUN device usually requires administrator/root privileges (and on Windows, wintun.dll available).")
		os.Exit(1)
	}
	defer mgr.Close()

	// Apply persisted peers
	if err := mgr.Apply(serverState.PrivateKey, st.ListPeers()); err != nil {
		fmt.Fprintln(os.Stderr, "failed to apply peer config:", err)
		os.Exit(1)
	}

	apiServer := api.New(cfg, st, mgr, ipam)
	httpSrv := &http.Server{
		Addr:              cfg.APIAddr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("WireGuard server running: tun=%s udp_port=%d subnet=%s", actualTun, cfg.ListenPort, cfg.SubnetCIDR)
		log.Printf("REST API listening on http://%s", cfg.APIAddr)
		if cfg.APIKey == "" {
			log.Printf("WARNING: API auth is disabled (loopback-only mode). Set --api-key for non-local use.")
		}
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
	case err := <-errCh:
		if err != nil {
			fmt.Fprintln(os.Stderr, "api server error:", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	mgr.Close()
	log.Printf("stopped")
}

func configHelp() string {
	// keep in sync with internal/config help text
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

var _ = flag.String
