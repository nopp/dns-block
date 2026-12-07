# Ansible Deployment for `dns-block`

Deploy and maintain `dns-block` as a hardened `systemd` service on both **Debian-like** (Debian, Ubuntu, Raspberry Pi OS) and **RedHat-like** (RHEL, Rocky Linux, AlmaLinux, Fedora) Linux hosts.

Uses only `ansible.builtin` modules — no extra Ansible Galaxy collections required.

## What the Playbook Does

- Detects OS family (`Debian` or `RedHat`) and target CPU architecture (`amd64`, `arm64`, `arm`).
- Installs base packages (`ca-certificates`, `curl`, and `policycoreutils` on RedHat-like hosts).
- Automatically disables the `systemd-resolved` stub listener on port `53` if active (using a clean `/etc/systemd/resolved.conf.d/dns-block.conf` drop-in and fixing `/etc/resolv.conf`).
- Cross-compiles a static Go binary locally (`build_local`, default) — or deploys a pre-built binary (`binary`) — without requiring Go on target servers.
- Creates a dedicated unprivileged `dns-block` system user/group, persistent `/var/lib/dns-block` directory, `/etc/dns-block.env` (`0640`), and a hardened `systemd` unit with `CAP_NET_BIND_SERVICE` so ports `53` and `80` bind without running as `root`.
- Restores SELinux contexts automatically on RedHat-like hosts when SELinux is enabled.
- Opens required ports (`53/udp`, `53/tcp`, HTTP, and Webhook) automatically if **UFW** (Debian/Ubuntu) or **firewalld** (RHEL/Rocky/Alma/Fedora) is active.
- Verifies that `http://127.0.0.1:<port>/api/status` responds `200 OK` after startup.

## Quick Start

```bash
cd ansible
cp inventory.ini.example inventory.ini
```

Edit `inventory.ini` with your server IP(s) and SSH user, and optionally customize [group_vars/all.yml](group_vars/all.yml).

Run the playbook:

```bash
ansible-playbook playbook.yml
```

## Useful Tags

```bash
# Upgrade only the dns-block binary and restart
ansible-playbook playbook.yml --tags upgrade

# Update environment variables / systemd unit only
ansible-playbook playbook.yml --tags config

# Apply firewall rules only
ansible-playbook playbook.yml --tags firewall

# Dry-run syntax check
ansible-playbook --syntax-check -i inventory.ini.example playbook.yml
```

## Pre-Built Binary Mode

If you don't want the control node to compile Go binaries on the fly:

```bash
ansible-playbook playbook.yml \
  -e dns_block_install_method=binary \
  -e dns_block_local_binary_path=/path/to/dns-block-linux-amd64
```
