<p align="center">
  <img src="assets/dns-block-logo-full.png" alt="dns-block logo" width="320">
</p>

<p align="center">
  <strong>Self-hosted DNS AdBlocker, Encrypted DoH Forwarder, Local DNS &amp; Kubernetes <code>external-dns</code> Webhook Provider written in pure Go.</strong>
</p>

<p align="center">
  Zero external Go dependencies &bull; Single binary with embedded Web UI &bull; Built for 24/7 Homelab &amp; LAN use
</p>

---

## Overview

`dns-block` is a lightweight, single-binary DNS sinkhole and local DNS server built exclusively with the Go standard library (`go.mod` has zero third-party dependencies). It combines network-wide ad/tracker blocking, encrypted DNS-over-HTTPS (DoH) upstreams, parental controls, per-device filtering policies, conditional forwarding, local DNS records, a native Kubernetes `external-dns` Webhook Provider v1, 1-click JSON backup/restore, and a Prometheus `/metrics` endpoint behind a responsive web dashboard.

## Features

- **Network-Wide DNS Ad & Tracker Blocking**
  - Plain-text full domain engine (`blocklist.txt`) supporting standard hosts files, plain domain lists, and AdGuard/Adblock `||domain^` syntax.
  - Built-in integration with the official **AdGuard Home HostlistsRegistry** catalog (60+ curated lists) plus custom URLs and scheduled auto-sync (daily/weekly).
  - Supports **Null IP (`0.0.0.0` / `::`)** and **NXDOMAIN** blocking modes, plus custom **Allowlist** and **Denylist** rules.
- **Homelab-Ready DNS Server (UDP + TCP 53)**
  - Full **UDP and TCP port 53** support with automatic TCP fallback when UDP responses are truncated (`TC=1` / DNSSEC / large `TXT` or `HTTPS` records).
  - **DNS-over-HTTPS (DoH)** upstream forwarding with primary/secondary failover, or plain UDP/TCP upstream mode.
  - 4,096-entry LRU response cache (up to 4,096 bytes per DNS message), 512 concurrent query semaphore, and RFC 1035 `SERVFAIL` responses when upstreams are unreachable.
  - Built-in LAN/private IPv4 & IPv6 access control (including auto-detected local `/64` prefixes) to prevent open-resolver abuse, extendable via `-allow-cidrs`.
- **Per-Device Filtering Policies**
  - Assign friendly names, icons, and individual filtering profiles per client IP (persisted in `clients.json`):
    - **`default`** — Follows global network rules.
    - **`adblock_only`** — Blocks ads/trackers while bypassing parental controls (ideal for adult devices).
    - **`kids`** — Forces YouTube Strict Restricted Mode, SafeSearch, and Adult/Gambling/Dating category blocks regardless of global settings.
    - **`bypass`** — Skips adblocking and parental filtering completely.
- **Parental Controls & Privacy**
  - YouTube Restricted Mode (Moderate / Strict) and SafeSearch (Google, Bing, DuckDuckGo) via DNS CNAME/IP redirection.
  - One-click blocking for 20 popular apps/games, native OS/Smart TV telemetry trackers, content categories, and configurable bedtime schedules.
- **Local DNS & Kubernetes `external-dns` Webhook Provider v1**
  - Manage local `A`, `AAAA`, `CNAME`, and `TXT` records (including wildcards like `*.home.arpa`) directly from the Web UI.
  - Built-in HTTP Webhook Provider v1 (`:8888` by default) so Kubernetes `external-dns` automatically syncs `Ingress` and `Service` DNS records to `dns-block` without external databases.
- **Conditional Forwarding**
  - Forward specific internal zones to dedicated DNS servers using longest-suffix matching (e.g., `ts.net` → Tailscale `100.100.100.100`, corporate VPN zones, or reverse PTR `168.192.in-addr.arpa` → LAN router).
- **1-Click Backup & Restore (JSON)**
  - Export and restore settings, blocklist sources, allow/deny lists, local DNS records, conditional forwarding rules, and device profiles in a single JSON file. Sensitive credentials are stripped on export and current admin credentials are preserved on restore.
- **Observability & Prometheus `/metrics`**
  - Real-time query log, 24-hour and multi-day charts, top blocked/queried domains, and per-device statistics.
  - Native Prometheus/OpenMetrics `/metrics` endpoint with optional Bearer token protection (`-metrics-token`).

---

## Quick Start

### 1. Run from Source / Binary

Requires **Go 1.22+**.

```bash
# Build a single self-contained binary
go build -o dns-block .

# Run (ports 53 and 80 require elevated privileges or CAP_NET_BIND_SERVICE on Linux)
sudo ./dns-block
```

For local testing without root privileges, bind to high ports:

```bash
go run . -http :8080 -dns :5353 -webhook :8888 -data ./data
```

Open `http://localhost:8080` (or `http://<server-ip>/`) to complete the initial admin account setup wizard.

### 2. Run with Docker Compose

A multi-stage [Dockerfile](Dockerfile) and [docker-compose.yml](docker-compose.yml) are included:

```bash
docker compose up -d --build
```

Exposed ports:
- `53/udp` and `53/tcp` — DNS server
- `80/tcp` — Web Dashboard & Prometheus `/metrics`
- `8888/tcp` — Kubernetes `external-dns` Webhook Provider v1 & `/healthz`

Persistent state is stored in `./data` mounted at `/app/data`.

### 3. Run as a `systemd` Service (Linux)

A hardened unit file is provided at [deploy/dns-block.service](deploy/dns-block.service) using `CAP_NET_BIND_SERVICE` so `dns-block` binds ports `53` and `80` without running as `root`:

```bash
GOOS=linux GOARCH=amd64 go build -o dns-block .
sudo install -m 0755 dns-block /usr/local/bin/dns-block
sudo useradd --system --no-create-home --shell /usr/sbin/nologin dns-block
sudo install -m 0644 deploy/dns-block.service /etc/systemd/system/dns-block.service
sudo systemctl daemon-reload
sudo systemctl enable --now dns-block
```

> **Note for Ubuntu/Debian servers:** If `systemd-resolved` is already listening on port `53`, disable its stub listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`) before starting `dns-block` on `:53`.

### 4. Deploy with Ansible (Debian & RedHat)

An automated Ansible playbook and role are provided in [ansible/](ansible/README.md), supporting both **Debian-like** (Debian, Ubuntu, Raspberry Pi OS) and **RedHat-like** (RHEL, Rocky Linux, AlmaLinux, Fedora) hosts using only built-in `ansible.builtin` modules.

It automatically cross-compiles the static Linux binary for each target architecture (`amd64`, `arm64`, `arm`), frees port `53` if `systemd-resolved` is active, installs the hardened `systemd` unit, restores SELinux contexts (RedHat), opens **UFW** or **firewalld** ports if enabled, and verifies health after startup:

```bash
cd ansible
cp inventory.ini.example inventory.ini
# Edit inventory.ini with your host IP(s) and SSH user
ansible-playbook playbook.yml
```

See [ansible/README.md](ansible/README.md) for tags (`upgrade`, `config`, `firewall`), pre-built binary mode, and all configurable variables.

---

## Configuration (CLI Flags & Environment Variables)

CLI flags take precedence over environment variables.

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-http` | `DNS_BLOCK_HTTP_ADDR` | `:80` | Web dashboard & `/metrics` HTTP listen address |
| `-dns` | `DNS_BLOCK_DNS_ADDR` | `:53` | DNS UDP+TCP listen address (empty string disables DNS) |
| `-allow-cidrs` | `DNS_BLOCK_ALLOW_CIDRS` | `""` | Extra comma-separated CIDRs allowed to query DNS (e.g. `10.42.0.0/16,2804:1234::/64`) |
| `-webhook` | `DNS_BLOCK_WEBHOOK_ADDR` | `:8888` | Kubernetes `external-dns` Webhook Provider listen address (empty disables webhook) |
| `-webhook-domains` | `DNS_BLOCK_WEBHOOK_DOMAINS` | `""` | Comma-separated domain filter exposed to `external-dns` (e.g. `home.arpa,k8s.local`) |
| `-webhook-token` | `DNS_BLOCK_WEBHOOK_TOKEN` | `""` | Optional Bearer token required by the `external-dns` webhook |
| `-metrics-token` | `DNS_BLOCK_METRICS_TOKEN` | `""` | Optional Bearer token required to scrape `/metrics` |
| `-data` | `DNS_BLOCK_DATA_DIR` | `data` | Directory for persistent JSON/text state files |
| `-no-auto-sync` | — | `false` | Disable automatic blocklist sync on startup |

---

## Kubernetes `external-dns` Integration

`dns-block` implements the Kubernetes `external-dns` **Webhook Provider v1** specification (`GET /`, `GET /records`, `POST /records`, `POST /adjustendpoints`, `GET /healthz`).

Configure `external-dns` in your cluster with:

```yaml
args:
  - --source=ingress
  - --source=service
  - --provider=webhook
  - --webhook-provider-url=http://<DNS_BLOCK_IP>:8888
  - --registry=txt
  - --txt-owner-id=homelab-k8s
  - --domain-filter=home.arpa
```

You can inspect and manage synced records (tagged `external-dns`) alongside manual records under **Settings → Local DNS & K8s** in the Web UI.

---

## Prometheus Monitoring

Scrape `http://<DNS_BLOCK_IP>/metrics` directly from Prometheus:

```yaml
scrape_configs:
  - job_name: "dns-block"
    metrics_path: /metrics
    static_configs:
      - targets: ["192.168.1.53:80"]
    # Optional: if DNS_BLOCK_METRICS_TOKEN is set
    # authorization:
    #   credentials: "your-metrics-token"
```

Exported metrics include:
- `dns_block_queries_total{status="allowed|blocked|cached|whitelisted|safe_redirect"}`
- `dns_block_blocked_queries_total{reason="list|custom|app|native|category|bedtime"}`
- `dns_block_upstream_doh_queries_total` / `dns_block_upstream_doh_errors_total`
- `dns_block_servfail_total`
- `dns_block_avg_latency_ms`
- `dns_block_cache_entries` / `dns_block_cache_capacity`
- `dns_block_blocklist_domains` / `dns_block_local_dns_records`
- `dns_block_protection_active` / `dns_block_uptime_seconds` / `dns_block_mem_alloc_bytes` / `dns_block_goroutines`

---

## Homelab High Availability Tip

If your entire home network depends on `dns-block`, running two instances (e.g., on two mini-PCs, a Proxmox node + Raspberry Pi, or two LXC/Docker hosts) and configuring **Primary DNS** and **Secondary DNS** in your router's DHCP settings ensures zero internet downtime during host reboots or upgrades. You can keep both instances in sync in seconds using the **1-Click JSON Backup & Restore** feature.

---

## Project Structure

```text
dns-block/
├── main.go                       # Entry point, CLI/env config, graceful shutdown & schedulers
├── Dockerfile                    # Multi-stage Alpine container build
├── docker-compose.yml            # Ready-to-run Docker Compose stack
├── ansible/                      # Ansible playbook & role (Debian-like & RedHat-like Linux)
├── deploy/
│   └── dns-block.service         # Hardened systemd unit with CAP_NET_BIND_SERVICE
├── assets/                       # Project logos
└── internal/
    ├── blocklist/                # Plain-text domain engine, list sync, parental & category rules
    ├── config/                   # Persistent config.json store, PBKDF2/SHA-256 auth, sessions, SSRF guard
    ├── dnsserver/                # UDP+TCP DNS server, DoH client, LRU cache, conditional forwarding, policies
    ├── externaldns/              # Kubernetes external-dns Webhook Provider v1
    ├── localdns/                 # Local DNS record store (A, AAAA, CNAME, TXT, wildcards)
    ├── stats/                    # Metrics, query ring buffers, daily history, per-client policies (clients.json)
    └── webserver/                # REST API, /metrics, backup/restore & embedded SPA (assets/index.html)
```

---

## Development & Testing

Run static checks and the full race-enabled test suite (100% offline, no external network required):

```bash
go vet ./...
go test -race -v ./...
```

Cross-compile for Linux servers or Raspberry Pi:

```bash
# Linux x86_64
GOOS=linux GOARCH=amd64 go build -o dns-block-linux-amd64 .

# Linux ARM64 (Raspberry Pi / ARM servers)
GOOS=linux GOARCH=arm64 go build -o dns-block-linux-arm64 .
```

## License

MIT
