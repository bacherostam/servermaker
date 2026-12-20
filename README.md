# ServerMaker

A reusable, interactive one-command installer for a **fresh Ubuntu VPS**. It provisions Docker Engine/Compose, 3x-ui, Nginx Proxy Manager (NPM), a VLESS/WebSocket inbound and initial client, HTTPS, Cloudflare DNS records, and a Bash clear-screen alias.

## Quick start

Requirements:

- Ubuntu 22.04, 24.04 or 26.04 LTS, amd64/arm64; root or sudo; at least 1 GiB RAM (2 GiB+ recommended), and at least 3 GiB free disk.
- An active Cloudflare zone with nameservers delegated to Cloudflare.
- A Cloudflare API token scoped **only to that zone** with Zone:Zone:Read and Zone:DNS:Edit. It is necessary for DNS records and certificate renewal. Do not send tokens in chat or commit them to GitHub.
- As this repository is private, obtain a GitHub **fine-grained Personal Access Token** with repository access restricted to `servermaker`, Contents: Read-only. GitHub token is used only to download the installer.
- Public IPv4 and provider firewall/security group allowing TCP 80/443 and your existing SSH port. Ensure those ports and local 81/2053 are free. Outbound HTTPS and DNS must work.
- Accept Let's Encrypt's applicable Subscriber Agreement before requesting certificates. No public ACME HTTP challenge is needed because DNS-01 is used.

Run this **single command** on the VPS. It prompts for the GitHub token without echoing it, downloads a temporary installer over HTTPS, and runs it. It then asks for the server configuration and Cloudflare token. Review repository changes before executing the moving `main` branch as root; replace `main` with a tested commit SHA if you want a pinned release.

```bash
bash -c 'set -euo pipefail; umask 077; if ! command -v curl >/dev/null || ! command -v python3 >/dev/null; then if (( EUID == 0 )); then apt-get update && apt-get install -y curl python3 ca-certificates; else sudo apt-get update && sudo apt-get install -y curl python3 ca-certificates; fi; fi; read -rsp "GitHub read-only token: " token; echo; [[ "$token" =~ ^[A-Za-z0-9_]+$ ]] || { echo "Invalid token format"; exit 1; }; tmp=$(mktemp); trap "rm -f -- \"$tmp\"" EXIT; printf "header = \"Authorization: Bearer %s\"\n" "$token" | curl --config - --fail --silent --show-error --location --proto "=https" --proto-redir "=https" --max-time 120 --header "Accept: application/vnd.github.raw+json" --header "X-GitHub-Api-Version: 2022-11-28" "https://api.github.com/repos/bacherostam/servermaker/contents/servermaker.py?ref=main" -o "$tmp"; unset token; if (( EUID == 0 )); then python3 "$tmp" "$@"; else sudo python3 "$tmp" "$@"; fi' servermaker
```

Append `--check` after the final `servermaker` if you want to inspect a fresh host without creating a stack or DNS records. The launcher can install curl/Python if they are missing; `--check` itself is read-only. You may instead clone and inspect the repository, then run `sudo python3 servermaker.py`.

### Interactive inputs

| Prompt | Example / behavior |
|---|---|
| Cloudflare zone | `example.com` |
| Panel host | `panel.example.com` |
| Client host | `node.example.com` |
| Public IPv4 | VPS address (not a private address) |
| Administrator email | NPM account and Let's Encrypt contact |
| Cloudflare orange cloud | Optional for client only; DNS-only by default |
| SSH Fail2ban | Optional, preserves any existing Fail2ban setup |
| Cloudflare token | Hidden input |

The installer does not change zone-wide Cloudflare SSL mode or other unrelated DNS records. If you choose orange-cloud for the client host, independently confirm Full (strict) mode and use consistent with Cloudflare's terms. The panel remains DNS-only. Existing A/AAAA/CNAME conflicts cause an explicit stop; matching records are reused, not overwritten.

## Architecture

```text
Internet -> TCP 80/443 -> NPM -> xui:2053 (panel)
                              -> xui:10000 (VLESS over WS)

NPM admin   -> 127.0.0.1:81   (SSH tunnel)
3x-ui local -> 127.0.0.1:2053 (bootstrap and diagnostics only)
```

- Pinned images: `ghcr.io/mhsanaei/3x-ui:3.12.0` and `jc21/nginx-proxy-manager:2.17.1`.
- TLS is terminated by NPM; the backends communicate through the private Docker Compose network. The inbound is not published to a host port.
- The panel's username, password, URL base path, initial client UUID and WS path are randomized. A 3x-ui host rule advertises the public TLS endpoint at port 443.
- NPM requests a SAN Let's Encrypt certificate for the two hostnames via Cloudflare DNS-01 and manages renewal. It creates two HTTPS proxy hosts and enables WebSocket upgrade and HTTP-to-HTTPS redirects.
- No default NPM administrator password is used; initial setup uses the NPM API. Local 3x-ui API operations use session cookies + CSRF and do not leave a durable API token.
- Containers restart automatically. Docker logs are size-rotated; service config and databases live under `/opt/servermaker`.
- The optional SSH Fail2ban jail is installed only where Fail2ban is not already present. No automatic SSH port change, password-auth disable, UFW policy rewrite, or unrelated Docker container removal.
- Only TCP 80 and 443 are published externally by the stack. The host's pre-existing SSH and other services are unchanged. Docker-published ports may bypass UFW rules; use provider firewall and inspect Docker networking.
- The bundled 3x-ui IP-limit Fail2ban feature is disabled rather than granting the container NET_ADMIN/NET_RAW; the starter client has no IP limit, quota or expiry. Configure future limits intentionally.
- The `c` alias is installed in system Bash configuration without replacing another existing alias. It works in a new interactive Bash session; in the current terminal run `alias c='clear'` once.

## After installation

Read the root-only credentials file (do not paste it into public logs):

```bash
sudo cat /opt/servermaker/credentials.txt
sudo cat /opt/servermaker/client.txt
sudo servermaker --status
```

Open the indicated 3x-ui URL and use the randomly generated credentials. Import the VLESS URI into your client. For NPM, create an SSH tunnel **from your computer** using the VPS SSH user and address; e.g.:

```bash
ssh -N -L 8181:127.0.0.1:81 USER@VPS_IP
```

Open `http://127.0.0.1:8181` in your local browser. If your SSH server uses a non-default port, add the appropriate `-p` option.

The installer verifies the NPM configuration, local TLS hostname/certificate validation, panel HTTP accessibility, and a real TLS WebSocket upgrade before creating public DNS records. Allow time for DNS propagation and separately test the actual VLESS client from another device/network. Local origin checks do not prove external reachability or end-to-end client traffic.

## Maintenance

```bash
sudo servermaker --status
sudo servermaker --check
sudo servermaker --backup
sudo docker compose -p servermaker -f /opt/servermaker/compose.json ps
```

`--backup` stops only this stack temporarily to produce a consistent archive of the SQLite databases and certificate files, then restarts it. Copy archives securely to off-server storage. They contain credentials/private keys; keep permissions restricted. The backup verifies archive contents but is not a tested disaster-recovery restore. Backups are under `/opt/servermaker/backups`.

### Error recovery and re-runs

- No unknown host/service is automatically replaced. On a clean host, conflicts (occupied ports or a managed directory without valid state) stop execution before deployment.
- State is persisted under `/opt/servermaker/state.json` (root-only). If provisioning stops, correct the displayed error and run the same installer again. It resumes and reuses matching inbound, host rule, certificate, proxy hosts and DNS records. You will be asked for the Cloudflare token again.
- Rerunning after successful installation validates the current managed stack rather than changing credentials or duplicating resources. It is not a general declarative reconciler or upgrade/uninstaller.
- Partial installation may leave local containers, packages, configuration, an issued certificate or DNS records behind. This is intentional: no destructive blanket rollback. If you choose to abandon an interrupted installation, inspect state and DNS first; stop managed services using the Compose command below. Do not delete the directory until you have a verified copy and understand the consequences.
- If the system Docker installation stopped partway through package installation, fix apt/dpkg or Docker/Compose first, then resume.
- For certificate issuance errors, inspect NPM logs and review Cloudflare token permissions, active zone delegation, and outbound HTTPS. The token must remain valid for automatic renewal. Rotate it in NPM if needed; the issuer retains the scoped token in its certificate configuration.
- Never paste unredacted logs/credentials or API responses in chat.
- Stop and restart only the managed stack:

```bash
sudo docker compose -p servermaker -f /opt/servermaker/compose.json stop
sudo docker compose -p servermaker -f /opt/servermaker/compose.json start
sudo docker compose -p servermaker -f /opt/servermaker/compose.json logs --tail=100
```

For production servers, separately configure an external firewall, SSH public-key access, security updates, off-site backup/restore drills, and an external uptime monitor. This avoids changing existing SSH access without verifying another working session.

### Upgrades

Image versions are pinned to known API contracts rather than silently using `latest`. Before changing them, take a backup, inspect upstream release notes/API changes and perform a fresh VPS smoke test. Never blindly upgrade a production installation. The setup was designed against these upstream source versions and is not guaranteed compatible with future releases.

## Testing

```bash
python3 servermaker.py --self-test
python3 -m unittest -v test_servermaker.py
python3 -m py_compile servermaker.py test_servermaker.py
```

Offline tests mock Cloudflare/NPM/3x-ui API results and verify host/inbound reuse, conflicting DNS, permissions, and container port isolation. A real Ubuntu VPS with Docker and a Cloudflare zone is required for a live integration test. Do not consider mocked tests a live deployment certification.

## Upstream references

- [3x-ui v3.12.0](https://github.com/MHSanaei/3x-ui/tree/v3.12.0)
- [Nginx Proxy Manager v2.17.1](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1)
- [Docker Engine installation on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Cloudflare DNS records API](https://developers.cloudflare.com/api/resources/dns/subresources/records/)
