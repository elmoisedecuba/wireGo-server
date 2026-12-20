# wgserver

A cross-platform **WireGuard VPN server written in Go** using the userspace [`wireguard-go`](https://git.zx2c4.com/wireguard-go/about/) device implementation (the same WireGuard protocol engine used by official userspace clients), plus a small REST API for key/peer management.

It is designed to be **compatible with existing WireGuard clients** (Windows/macOS/iOS/Android/Linux, `wg-quick`, etc.) because it uses the standard WireGuard protocol and normal WireGuard key/config formats.

> This project manages the WireGuard tunnel and peers. It does **not** automatically configure OS routing, IP forwarding, NAT/firewall rules (by design). You configure networking manually for your platform.

## Features

- WireGuard server (userspace, Go) via `golang.zx2c4.com/wireguard`
- Cross-platform codebase (Linux/macOS/Windows)
- REST API for peer/key management
- JSON state persistence (`wgserver.json`)
- Bearer-token API auth
- Automatic server key generation on first run
- Automatic peer IP allocation from a configured subnet
- Generates ready-to-use WireGuard client config snippets

## Project layout

```text
cmd/wgserver/        Entrypoint
internal/api/        REST API handlers/auth
internal/config/     CLI/env config
internal/store/      JSON persistence
internal/wg/         WireGuard device manager, keys, IP allocator
```

## Requirements

- Go 1.22+ (built/tested with modern Go toolchains)
- Administrator/root privileges to create a TUN interface
- Platform TUN driver support:
  - **Linux:** TUN support (`/dev/net/tun`)
  - **macOS:** `utun` (system-provided)
  - **Windows:** `wintun.dll` available (place `wintun.dll` next to the executable or in `PATH`). The `wireguard-go`/wintun package loads it at runtime.

## Build

```bash
go build -o wgserver ./cmd/wgserver
```

Windows PowerShell:

```powershell
go build -o wgserver.exe ./cmd/wgserver
```

## Run

Start the server (example):

```bash
sudo ./wgserver \
  --listen-port 51820 \
  --api-addr 127.0.0.1:8080 \
  --api-key "change-me" \
  --tun-name wg0 \
  --subnet 10.8.0.0/24 \
  --data-file ./wgserver.json \
  --endpoint vpn.example.com:51820 \
  --dns 1.1.1.1
```

PowerShell (Admin):

```powershell
.\wgserver.exe --listen-port 51820 --api-addr 127.0.0.1:8080 --api-key "change-me" --tun-name wg0 --subnet 10.8.0.0/24 --data-file .\wgserver.json --endpoint vpn.example.com:51820 --dns 1.1.1.1
```

### Configuration flags / env vars

| Flag | Env | Default | Description |
|---|---|---|---|
| `--listen-port` | `WG_LISTEN_PORT` | `51820` | WireGuard UDP port |
| `--api-addr` | `WG_API_ADDR` | `127.0.0.1:8080` | REST API listen address |
| `--api-key` | `WG_API_KEY` | *(empty)* | API bearer token. Required when API is not loopback-only |
| `--tun-name` | `WG_TUN_NAME` | `wg0` | TUN interface name (OS may adjust) |
| `--subnet` | `WG_SUBNET` | `10.8.0.0/24` | VPN IPv4 subnet (server uses `.1`) |
| `--data-file` | `WG_DATA_FILE` | `./wgserver.json` | JSON state file |
| `--endpoint` | `WG_ENDPOINT` | *(empty)* | Public endpoint for generated client configs (`host` or `host:port`) |
| `--dns` | `WG_DNS` | *(empty)* | DNS server added to generated client configs |

## Manual network setup (required)

The server creates/configures the WireGuard tunnel, but you must configure IP addressing/routing/NAT on the host OS.

### Linux (example)

Assign the server tunnel address and enable forwarding/NAT (adjust interface names):

```bash
sudo ip addr add 10.8.0.1/24 dev wg0
sudo ip link set up dev wg0

# Enable forwarding (runtime)
sudo sysctl -w net.ipv4.ip_forward=1

# NAT example (nftables/iptables depends on distro) - replace eth0 with WAN interface
sudo iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
sudo iptables -A FORWARD -i wg0 -j ACCEPT
sudo iptables -A FORWARD -o wg0 -j ACCEPT
```

Also open UDP port `51820` in your firewall/security group.

### macOS (example)

```bash
sudo ifconfig utunX 10.8.0.1 10.8.0.1 netmask 255.255.255.0 up
# Add routing/NAT via pf if you want full-tunnel internet access
```

(Interface name may differ; check the server log for the actual TUN name.)

### Windows (example)

- Ensure `wintun.dll` is available.
- Run as Administrator.
- Assign an address to the TUN adapter (name shown in logs / adapter settings), e.g.:

```powershell
netsh interface ip set address name="wg0" static 10.8.0.1 255.255.255.0
```

For routing/NAT/internet sharing, configure Windows routing/NAT manually (e.g. Internet Connection Sharing, RRAS, or your preferred method).

## REST API

All endpoints except `GET /health` require:

```text
Authorization: Bearer <API_KEY>
```

### Endpoints

- `GET /health` - health check
- `GET /v1/server` - server public info
- `GET /v1/peers` - list peers
- `POST /v1/peers` - create peer
- `GET /v1/peers/{id}` - get peer
- `PATCH /v1/peers/{id}` - update peer (`name`, `enabled`, `allowed_ips`, `endpoint`, `preshared_key`)
- `DELETE /v1/peers/{id}` - delete peer
- `POST /v1/peers/{id}/rotate-preshared-key` - generate and apply a new preshared key
- `GET /v1/peers/{id}/config` - get client config (`?format=text` for plain text)

### Examples

Create a peer (server generates keypair and returns client private key/config once):

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/peers \
  -H "Authorization: Bearer change-me" \
  -H "Content-Type: application/json" \
  -d '{"name":"laptop","preshared_key":"auto"}'
```

PowerShell:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/v1/peers `
  -Headers @{ Authorization = "Bearer change-me" } `
  -ContentType "application/json" `
  -Body '{"name":"laptop","preshared_key":"auto"}'
```

List peers:

```bash
curl -sS http://127.0.0.1:8080/v1/peers -H "Authorization: Bearer change-me"
```

Get server info (includes server public key):

```bash
curl -sS http://127.0.0.1:8080/v1/server -H "Authorization: Bearer change-me"
```

Fetch a client config as plain text:

```bash
curl -sS "http://127.0.0.1:8080/v1/peers/<peer-id>/config?format=text" \
  -H "Authorization: Bearer change-me"
```

Create peer using an existing client public key (client keeps its private key):

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/peers \
  -H "Authorization: Bearer change-me" \
  -H "Content-Type: application/json" \
  -d '{"name":"phone","public_key":"<CLIENT_PUBLIC_KEY>","allowed_ips":["10.8.0.10/32"]}'
```

## Example generated client config

```ini
[Interface]
PrivateKey = <CLIENT_PRIVATE_KEY>
Address = 10.8.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
PresharedKey = <OPTIONAL_PRESHARED_KEY>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
```

Import this into any standard WireGuard client.

## State file

The JSON state file stores the server private key and peer records. It is written atomically and created with mode `0600` where supported.

Back it up securely. Anyone with the server private key can impersonate the server.

## Notes on compatibility

- The WireGuard protocol/device is implemented using `wireguard-go` (Go userspace implementation), which is wire-compatible with standard WireGuard clients.
- Keys use standard WireGuard base64 encoding (`wgtypes`).
- The REST API is an added management layer; it does not change the WireGuard wire protocol.

## Development

```bash
go test ./...
go vet ./...
go build ./cmd/wgserver
```

## Security notes

- Bind the API to `127.0.0.1` unless you intentionally expose it.
- Set a strong `--api-key` before exposing the API beyond localhost.
- Protect `wgserver.json` (contains server private key).
- Client private keys returned by `POST /v1/peers` are only returned once.
