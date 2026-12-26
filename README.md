# SERMAKE 4.1.0 · پیش‌انتشار

**[چند پنل مستقل با انتخاب خودکار مسیر](FLEET.md)** روی یک سرور تازه

برای هر پنل یک دامنه، دو پورت TLS و حالت Auto، Direct یا WARP انتخاب کنید. پیش از باز کردن پورت‌ها، نصب‌کننده از خود سرور هفت سرویس عمومی، خروجی، UDP و دانلود را می‌سنجد. هر پنل پایگاه داده و حساب مدیریت خودش را دارد.

```bash
source <(curl -fsSL https://raw.githubusercontent.com/bacherostam/servermaker/v4.1.0/install.sh) --panels
```

**[راهنمای فارسی نصب نسخهٔ ۴ روی دو سرور تازه](V4.md)**

این نسخه چهار ورودی Direct، Direct IP، Relay و Relay WARP را در یک پنل 3x-ui مدیریت می‌کند. ابتدا روی هر دو ماشین تازه وضعیت را بررسی کنید.

برای Direct می‌توانید تا شش نام بدهید. نصب‌کننده از سمت سرور ایران برای هر نام سه انتقال TLS را روی پورت ۳۱۵۰۴ می‌سنجد. پس از ساخت چهار ورودی، هر دو سرور مناسب‌ترین پروفایل را پیشنهاد می‌کنند و هر چهار QR در دسترس می‌مانند. [روش انتخاب نام و محدودیت‌های آزمون](V4.md#انتخاب-خودکار-direct) را پیش از نصب بخوانید. برای جفت‌سازی از نسخهٔ یکسان روی هر دو سرور استفاده کنید.

```bash
source <(curl -fsSL https://raw.githubusercontent.com/bacherostam/servermaker/v4.1.0/install.sh) --pair-check
```

برای ادامه، [مراحل جفت‌سازی و مدیریت کاربران](V4.md) را دنبال کنید. آزمایش شبکهٔ محلی با هسته‌های واقعی انجام شده است. صدور عمومی گواهی و ثبت واقعی WARP در این نسخه هنوز روی دو سرور خام آزمایش نشده‌اند.

The [4.0 paired installer](V4.md) targets two fresh hosts. It does not import an existing installation. The standalone command below downloads stable `main`. The [3.9 guide](PAIRING.md), [Windows profile installer](PROFILES.md) and [legacy renewal add-on](CERTIFICATES.md) apply to earlier deployments only.

A reusable one-command installer and secure web/terminal manager for a **fresh Ubuntu VPS**. It provisions Docker Engine/Compose, 3x-ui, Nginx Proxy Manager (NPM), a VLESS/WebSocket inbound and initial client, HTTPS, Cloudflare DNS records, additional domains after installation, timed-rollback SSH/UFW/Docker hardening, and a Bash clear-screen alias.

## Stable standalone quick start

Requirements:

- Ubuntu 22.04, 24.04 or 26.04 LTS, amd64/arm64; root or sudo; at least 1 GiB RAM (2 GiB+ recommended), and at least 3 GiB free disk.
- An active Cloudflare zone with nameservers delegated to Cloudflare.
- A Cloudflare account with permission to manage the selected zone and create account API tokens. Prefer browser authorization (described below); a manually created zone-scoped token remains supported. DNS and certificate renewal require Zone Read and DNS Edit; orange-cloud operation also requires Zone Settings access. Do not send tokens in chat or commit them to GitHub.
- This repository is public; no GitHub token is needed. The Cloudflare credential is acquired once per zone unless a usable saved or legacy NPM credential is available.
- A public IPv4 is detected automatically from the VPS (multiple IPv4-only HTTPS probes, with a default-route fallback). No manual IP prompt. Provider firewall/security group must allow TCP 80/443 and your existing SSH port. Ensure those ports and local 81/2053 are free. Outbound HTTPS and DNS must work. On unusual NAT/multiple-IP hosts, use the explicit `--public-ip 1.2.3.4` override only after verifying the inbound address.
- Accept Let's Encrypt's applicable Subscriber Agreement before requesting certificates. No public ACME HTTP challenge is needed because DNS-01 is used.

Run this **single command** in an interactive SSH terminal:

```bash
source <(curl -fsSL https://raw.githubusercontent.com/bacherostam/servermaker/main/install.sh) --install
```

The recommended sourced launcher runs its installation work in an isolated subshell; if provisioning changes the hostname, it refreshes the current interactive Bash login shell after SERMAKE exits, without reopening SSH or rebooting. The existing `bash <(curl -fsSL https://raw.githubusercontent.com/bacherostam/servermaker/main/install.sh)` command remains compatible; after a rename it starts a fresh interactive child shell (exit returns to the original shell). Direct maintenance operations, failed installs and noninteractive execution do not trigger a shell refresh. The public launcher downloads the Python program over HTTPS, verifies its repository checksum, checks Python syntax, and runs it with root privileges (sudo when necessary). Review the repository before executing the moving `main` branch as root. The checksum detects partial/mixed releases, not compromise of the repository itself. To pin an audited release, clone that commit and run `sudo python3 servermaker.py --install`.

Replace `--install` with `--check` for the read-only Python preflight (the launcher may install missing Python/curl prerequisites). On an already provisioned VPS, the same command installs the new SERMAKE manager and adds the alias without recreating the stack or changing client credentials. An incomplete installation resumes using its saved phase and settings.

### Installation modes

| Input | Simple (recommended) | Advanced |
|---|---|---|
| Cloudflare zone | Required | Required |
| Panel and client hostnames | Auto-generated: panel-random and node-random | Random defaults; editable |
| Public IPv4 | Automatically discovered | Automatic; explicit `--public-ip` override available |
| Administrator / ACME email | Automatically detected and saved; prompt only if unavailable | Same |
| Cloudflare connection | Reuse saved token, otherwise browser authorization / QR | Reuse saved token, otherwise browser authorization / QR |
| Panel and client orange cloud | Always enabled | Always enabled |
| Fail2ban | Enabled if not already present | Configurable |
| SSH authentication | Retains existing auth to avoid lockout | Retains existing auth to avoid lockout |
| Local ports | 2053 / 81 / 10000 | Custom panel, NPM admin and WS inbound ports |
| Starter transport | VLESS + WebSocket + TLS | VLESS + WebSocket + TLS |

Selecting Simple Install asks for the Cloudflare zone only, generates distinct random panel/node subdomains, and authorizes automatic provisioning with the recommended defaults: no additional Start installation or SSL-mode confirmation. Existing installations and resumed saved configurations retain their hostnames. Automatic local SSH/firewall checks use an independent rollback timer. Advanced Install retains explicit confirmations. No second terminal is requested; existing login methods are preserved. Additional protocols can be managed inside 3x-ui, but SERMAKE's managed reverse proxy and client URI automation use VLESS/WS/TLS.

Routine install output is hidden behind one animated stage-based terminal progress row, with elapsed time and a spinner during long operations. The row is updated in place rather than printing heartbeat lines. Failures show the stage, a short sanitized reason and any recovery action; full diagnostic output is retained only in a root-only log under `/var/log/sermake/`. Private API responses and sensitive arguments are not printed as logs. Fail2ban readiness is retried for up to 60 seconds; persistent failure is logged and marked separately, rather than aborting an otherwise successful proxy installation.

### Cloudflare browser authorization

SERMAKE uses official Cloudflare OAuth authorization-code flow with PKCE. The OAuth client is public and the verified publisher is **officemart.ae**; the callback is hosted at [sermake-auth.pages.dev](https://sermake-auth.pages.dev). The installer shows the official Cloudflare authorization URL, renders a QR locally with `qrencode`, and provides a numbered **1 — Send ... to local clipboard** action. A directly attached Linux desktop uses its native clipboard; SSH uses OSC 52 (including tmux/GNU screen handling), which the local SSH terminal may block by policy. Because OSC 52 has no acknowledgement, SERMAKE reports a request rather than falsely claiming success; the displayed value and QR remain the fallback. Open the link or scan the code, sign in if necessary, select the account containing your chosen zone, review permissions and explicitly enable **Account API Tokens Write** under Sensitive scopes. Then authorize. The installer waits for up to ten minutes.

The temporary OAuth grant has account-wide Zone Read, DNS Write, Zone Settings Write and Account API Tokens Write on the selected account. These permissions are sensitive; only authorize if you trust the installer running on your own VPS. User Details Read is optional for detecting your email. The VPS exchanges the one-time authorization code directly with Cloudflare using its local PKCE verifier. It creates an account-owned API token with **only the selected zone** as its resource and exactly Zone Read, DNS Write and Zone Settings Write permissions. It validates the returned policy and DNS/SSL read access before storing the token. It attempts to revoke the temporary OAuth access immediately in a finally block; no refresh token is stored. If revocation cannot be completed, review Connected Applications in Cloudflare. The persistent token supports DNS and certificate renewals after the browser grant is revoked.

The callback relay stores only short-lived, PKCE-bound authorization codes, not passwords, API tokens or the PKCE verifier. Each session has a separate random polling secret, code pickup is atomic and single-use, and expired sessions cannot be used. The relay source and database schema are in [auth-pages](auth-pages/). The installer never asks for Cloudflare browser cookies. Users should inspect the source and verify the official Cloudflare consent page before granting access.

If the browser flow is unavailable or you prefer manual authorization, type `m` and Enter while waiting. SERMAKE then shows the official token-template URL/QR and accepts a hidden token paste. **Restrict the template to only your selected zone before creating a token.** To skip OAuth entirely, set `SERMAKE_CLOUDFLARE_MANUAL=1` when invoking the installer or manager. If the result of persistent token creation is uncertain, SERMAKE stops rather than blindly attempting another token; inspect Account API Tokens before retrying.

Cloudflare credentials are saved by zone in `/etc/sermake/cloudflare.json` (root-only directory mode 0700, file mode 0600). They are not encrypted at rest; do not copy this file into a public repository or support log. A valid scoped token is reused for resume, domain addition and cleanup. The administrator email is stored in the same private per-zone record when obtained from OAuth, the API, or manual entry. A pre-2.2.2 email can be recovered automatically from prior private SERMAKE logs when the recorded email is immediately associated with the exact zone. If the cached token cannot read the user profile and no reliable saved email can be found, a one-time email prompt is necessary. No other zone's email is substituted. For legacy installations, SERMAKE attempts to recover the existing DNS token from the managed NPM renewal credential files or its certificate metadata database. Tokens are verified against the intended Cloudflare zone before reuse.

For both panel and client hostnames, the installer reads the actual zone SSL mode through the Cloudflare API. If already Full (strict), no change is made. Otherwise Simple Install automatically plans the change to Full (strict) only if the zone has no unrelated proxied DNS records; it rechecks immediately before applying the change and stops with a clear message if other proxied records exist or cannot be verified. For a shared zone, use Advanced Install or review and configure Full (strict) yourself. Advanced Install explicitly asks for approval to change the entire zone. Both modes verify local origin HTTPS/WebSocket with certificate validation before setting Full (strict) (switching Automatic SSL to custom first if needed). The new value is read back before DNS is created. Other proxied origins must already have valid certificates. Both panel and node are always proxied, including additional managed domains. Exact matching legacy A records are upgraded to proxied; conflicting A/AAAA/CNAME records are not overwritten. Unrelated DNS records containing the origin IPv4 are reported without modification. WebSockets are enabled on the managed zone when necessary; no global WAF or TLS verification is disabled.

## Architecture

```text
Internet -> Cloudflare -> TCP 443 -> NPM -> xui:2053 (panel)
                                         -> xui:10000 (VLESS over WS)
                                         -> xui:10001+ (temporary XHTTP over H2/gRPC)
                                         -> /data/.sermake-web.sock (SERMAKE web dashboard)

NPM admin   -> 127.0.0.1:81   (SSH tunnel)
3x-ui local -> 127.0.0.1:2053 (bootstrap and diagnostics only)
```

- Pinned images: `ghcr.io/mhsanaei/3x-ui:3.12.0` and `jc21/nginx-proxy-manager:2.17.1`.
- TLS is terminated and re-encrypted by NPM; the 3x-ui panel and managed Xray WebSocket inbound use the same validated Let's Encrypt certificate on the private Docker network. NPM validates the upstream certificate and sends SNI. The inbound is not published to a host port.
- The panel's username, password, URL base path, initial client UUID and WS path are randomized. A 3x-ui host rule advertises the public TLS endpoint at port 443.
- NPM requests a SAN Let's Encrypt certificate for the two hostnames via Cloudflare DNS-01 and manages renewal. It creates two HTTPS proxy hosts and enables WebSocket upgrade and HTTP-to-HTTPS redirects.
- No default NPM administrator password is used; initial setup uses the NPM API. Local 3x-ui API operations use session cookies + CSRF and do not leave a durable API token.
- Containers restart automatically. Docker logs are size-rotated; service config and databases live under `/opt/servermaker`.
- The SERMAKE dashboard is published at a random path on the existing Cloudflare-proxied panel hostname. NPM reaches it through a Unix-domain socket inside the existing private data mount; SERMAKE does not listen on a TCP port or publish another origin port. Its username, long random password and signed-session secret are separate from 3x-ui and are stored only in root-readable managed state/credentials.
- The optional SSH Fail2ban jail is installed only where Fail2ban is not already present. The secure-host stage preserves the currently connected SSH port and configured SSH ports, and never changes those ports. It can optionally turn SSH password/keyboard-interactive authentication off if your public key is available. If no key is available, password authentication remains unchanged rather than locking you out.
- UFW is enabled with deny-incoming / allow-outgoing defaults on a previously inactive UFW host. Required TCP SSH/80/443 allow rules are prepended using UFW’s address-family-aware prepend operation, including on an empty ruleset; existing active UFW policy and rules are retained. The installer refuses an active alternate firewall manager rather than automatically combining policies.
- Published Docker ports may bypass UFW. A dedicated `DOCKER-USER` ingress chain permits established connections and TCP 80/443 only to the ServerMaker IPv4 bridge; it does not rewrite other networks or Docker-managed chains. A systemd unit re-applies the managed rule after Docker restarts. An unsupported firewall backend stops the security stage before mutation.
- No SSH port changes, automatic account deletion, arbitrary Docker removal, unapproved global Cloudflare policy changes or public exposure of NPM management are performed.
- The bundled 3x-ui IP-limit Fail2ban feature is disabled rather than granting the container NET_ADMIN/NET_RAW; the starter client has no IP limit, quota or expiry. Configure future limits intentionally.
- The `c` alias is written into the root and initiating sudo user’s `~/.bashrc` in a marked block as soon as the manager starts, even if initial provisioning is incomplete. Reset retains or restores the alias. It takes precedence over earlier definitions of `c` in that file. The same managed block installs a shell wrapper for the `sermake` command, which refreshes an interactive Bash session after a successful hostname change. The bootstrap's automatic refresh also loads the new alias on a fresh install when the hostname changes. If no hostname change occurs and the shell has not loaded its updated Bash configuration, `source ~/.bashrc` remains available to activate the alias.

## After installation

The permanent command is:

```bash
sermake
```

The management menu provides origin protection/mobile migration (13), Cloudflare/mobile diagnostics (14), server health/resource status, private 3x-ui and NPM credentials, the Docker-aware 3x-ui management submenu (including the upstream native `x-ui` menu when available), additional domains, SSH/firewall hardening, backups, reinstall/repair, SERMAKE self-update, recent diagnostics, clean uninstall, managed reset, and backup deletion. Option **18** displays the persistent SERMAKE web URL and its independent credentials.

The legacy `servermaker` command and existing direct flags remain available.

### SERMAKE web dashboard (3.0.0)

After the managed stack is complete, SERMAKE installs and verifies its own responsive RTL web dashboard. New installations enable it automatically. After upgrading an existing installation, run `sermake` once; the migration keeps the panel/node domains, client UUIDs, certificates, 3x-ui/NPM databases and orange-cloud records unchanged. Then choose **18 — Open SERMAKE web dashboard**, or read the root-only credentials file.

The first web release provides:

- live installation, container, TLS, origin-guard and host-security status;
- a direct 3x-ui link and one-click browser copy for the primary VLESS configuration;
- a graphical server test covering local TLS/WebSocket, authenticated VLESS data through Cloudflare, origin guard and container state;
- a real test from the current phone/computer browser using a 256 KiB HTTPS payload and 20 WebSocket echo/RTT checks;
- graphical creation, display, traffic status, copy and cleanup for isolated iPhone HTTP/2 and Android HTTP/3 XHTTP profiles.

The dashboard deliberately keeps terminal rescue and high-impact host operations available through `sermake`. It does not expose Docker, NPM admin, 3x-ui API or a shell to the browser. Authentication uses a random independent password, a signed 12-hour Secure/HttpOnly/SameSite=Strict cookie, same-origin checks, CSRF protection and login throttling. Responses disable caching, framing, referrers and unused browser permissions; the random dashboard route has NPM access logging disabled. Administrative values are returned only after authentication. Physical-device reports are retained as a bounded root-only history and can be cleared from the management dashboard without deleting test clients.

The route remains behind the existing orange-cloud panel DNS record and the Cloudflare-only host ingress guard. The backend binds only `/opt/servermaker/npm/data/.sermake-web.sock`; it never binds `0.0.0.0`, opens a new UFW rule or adds a Docker-published port. As with the VLESS service, this protects inbound origin access but does not hide the VPS outbound exit IP from destinations reached through the proxy.

Version 3.0.1 also recognizes and preserves an active SERMAKE-managed XHTTP compatibility route during an in-place upgrade. Only the exact route reconstructed from the root-only XHTTP state is accepted; unrelated NPM advanced configuration still stops migration instead of being overwritten.

Version 3.0.2 recognizes exact SERMAKE-generated XHTTP and physical-iPhone probe routes from their signed structure even if a temporary state file is stale. It also gives every bootstrap download a unique cache key, preventing a previously cached program/checksum pair from running after a newer launcher is fetched. Unrelated custom NPM configuration is still never overwritten.

Version 3.1.0 turns the persistent dashboard into an iPhone-first troubleshooting center. It bundles the Vazirmatn font locally, runs a sustained physical-Safari HTTPS/WebSocket test, creates isolated WebSocket and XHTTP profiles, reads authenticated per-UUID Xray traffic, renders local QR codes, records device outcomes, and explains whether a failure is before Cloudflare, on WebSocket, before Xray authentication, or after the tunnel reaches Xray. A deliberate repair action reapplies only the managed mobile/origin settings and retains the existing fail-closed protection for unrelated custom NPM configuration. No new public origin port is opened.

Version 3.1.1 restarts the persistent web daemon after every install or update instead of merely enabling an already-running service. This guarantees that the new dashboard, bundled Vazirmatn assets, lock diagnostics, and iPhone workflow are actually served. Opening the dashboard from menu option 18 also reconciles and restarts the service as a self-healing action.

Version 3.1.2 lets a web operation safely take over a verified SERMAKE terminal session that is merely waiting at an idle prompt. The existing pidfd-protected handoff still refuses to terminate a busy maintenance task, a pending SSH-security transaction, or an unrelated process, eliminating false “another operation” failures without weakening concurrency safety.

Version 3.1.3 replaces the dashboard installer’s fragile translated-text assertion with a stable machine-readable `/healthz` readiness contract. The end-to-end NPM/HTTPS check now retries through daemon and reverse-proxy restart races and requires the exact running SERMAKE version before committing dashboard readiness.

Version 3.1.4 classifies partial physical-iPhone results separately from a total Cloudflare/HTTPS failure. The dashboard now reports completed HTTPS samples out of four, preserves WebSocket evidence, labels mixed results as an intermittent edge/mobile path, and offers the iPhone HTTP/2 XHTTP profile directly instead of incorrectly recommending repeated server repair.

Version 3.2.0 adds a dashboard action that clears physical-Safari and recorded profile outcomes without deleting test clients, UUIDs, routes or configuration. It snapshots current per-client Xray counters as a new baseline, so subsequent traffic starts visually from zero and belongs to the new test round.

Version 3.3.0 separates the authenticated laptop dashboard from a passwordless physical-iPhone Safari surface. The device page is published only on the orange-cloud client hostname under a random 128-bit capability path, through the existing NPM Unix-socket route, with no origin port or IP exposure. Profiles created on the management dashboard appear automatically on the iPhone page; Safari HTTPS/WebSocket diagnostics and per-profile outcomes are posted back into a bounded root-only report history. The management dashboard shows the device-page QR and a copyable structured report, eliminating cross-device configuration copying while keeping administrative operations authenticated.

Version 3.3.1 fixes upgrades from installations with an existing web dashboard and no Safari test path. The installer writes existing credentials, creates the Safari route, and checks its HTTPS health before adding the device URL to the credentials file.

Version 3.3.2 checks the verified source version against the bootstrap and logs the executed Python file's SHA-256. A matching but stale bootstrap and source can still identify an older release. Check the logged digest against the intended commit. An interrupted upgrade can recover a missing or invalid device capability from an exact managed NPM configuration. Ambiguous or custom routes require inspection. A retry preserves existing test outcomes when the transport stays unchanged.

Choose the network and VPN state on the phone for each run. Each of four 256 KiB downloads has a 15-second deadline. Partial bytes appear in the attempt records. The WebSocket test has a 30-second deadline. The report distinguishes a requested close, a local deadline and a close observed before the page requested one. Code 1006 alone cannot locate a fault. A browser report does not prove use of a specific tunnel. Compare isolated client counters before and after a separate transfer.

Version 3.3.3 prevents overlapping device status polls. If a phone loses the response to a report upload, the next successful poll checks the saved run ID. Retrying the same report within the 20-entry history preserves its original timestamp and keeps any newer result in place. A pending report stays in memory while the page is open.

### Optional server-to-server WireGuard checks (3.4.0)

For hosts with a separately provisioned `wg-quick@sm-pair` link, the authenticated dashboard and `sermake --status` show handshake freshness and aggregate interface counters. The device page has no link controls or metadata. The installer does not create peers, open ports, or change routes for this feature.

Run `sermake --wireguard-check` or the full server check in the dashboard for an active test. It requires a single private IPv4 /32 peer routed through `sm-pair`. The CLI exits successfully only for a recent handshake and three returned ICMP echoes with 1200-byte payloads. Counters include keepalives and other tunnel traffic. Verify application transfers separately. WireGuard configuration and key backups are outside the SERMAKE stack lifecycle.

### Repair, update and cleanup

- **Reinstall / repair:** pulls the pinned images and recreates only the managed containers, retaining configuration, databases, clients, passwords and certificates. Brief interruption is expected.
- **Update SERMAKE:** downloads the public repository program, checks its checksum and self-test, and atomically replaces the installed launcher. A previous launcher is kept under `/var/backups/sermake/`. This is not a blind update of Docker image versions.
- **Clean uninstall:** requires typing `UNINSTALL`. Stops and removes only the verified managed Compose stack and its private data; removes its dedicated Docker ingress unit/rules and marked Bash alias; removes the launcher. Automatically deletes recorded DNS records by ID, only if still identical to what SERMAKE created, using saved credentials without further prompts. Older/adopted DNS records remain untouched. Removes the local Cloudflare credential store. Existing backup archives and security snapshots are moved into root-only `/var/backups/sermake/`.
- **Reset managed setup:** requires typing `RESET SERVERMAKER`. Performs the application cleanup, automatically deletes unchanged owned DNS records, preserves the launcher, Bash c alias and local Cloudflare credentials for future installation, and exits without launching a new installation wizard. Repeating reset on an already clean server succeeds without requiring a state file. If the state is missing but nonempty data or project-labeled Docker resources still remain, it reports those residual resources rather than blindly deleting data whose ownership is unknown.
- **Direct reset/uninstall:** the explicit command-line action is the confirmation, so no additional input is requested. Run `sermake --reset` or `sermake --uninstall`. For an old installed version, use the public bootstrap with the same flag, e.g. `bash <(curl -fsSL https://raw.githubusercontent.com/bacherostam/servermaker/main/install.sh) --reset`. If a DNS credential is missing, revoked or lacks authority, local cleanup still completes and any unremoved DNS record IDs are archived with a warning. If another SERMAKE session holds the installation lock, an explicit reset/uninstall/security retry identifies the actual kernel lock owner, verifies that it is SERMAKE, and closes it at a safe interactive prompt (including a suspended legacy prompt). It waits up to 90 seconds for active work to reach a safe boundary. It never unlinks the lock file, kills an unrelated process, interrupts a child package manager/Docker operation, or overrides a pending SSH rollback transaction.
- **Safety boundary:** Clean uninstall and managed reset intentionally retain SSH access, SSH hardening, UFW policy/rules, Fail2ban, Docker packages and shared images, and unrelated projects or files. Automatically reverting a whole-host firewall or deleting packages on a live VPS can lock out the operator or damage other applications. Zone-wide Cloudflare SSL mode is not automatically reverted. A pending SSH transaction blocks destructive operations.

Read the root-only credentials file (do not paste it into public logs):

```bash
sudo cat /opt/servermaker/credentials.txt
sudo cat /opt/servermaker/client.txt
sudo servermaker --status
```

Open the indicated 3x-ui URL and use the randomly generated credentials. Alternatively, in `sermake` choose **2 — View 3x-ui details**, then **2 — Create one-time panel login link**, and finally **1 — Copy ... to clipboard**. Open the copied link from your computer within two minutes (the terminal also displays the link if OSC 52 clipboard integration is unavailable). Keep SERMAKE running until the browser signs in; Ctrl+C cancels the link. Treat the link as a temporary administrator credential and do not share it. A successfully opened browser receives the normal 3x-ui session lifetime. The link itself cannot be reused.

Every interactive page that displays an import URI, browser URL, credential, reusable configuration, or SSH command also offers a numbered clipboard action. Clipboard payloads are sent only after the operator chooses the item and are never written to diagnostic logs. A remote SSH session cannot bypass a terminal that disables OSC 52, so SERMAKE never treats an unacknowledged remote request as confirmed. After installation, if the SSH terminal does not confirm clipboard integration, SERMAKE publishes a short-lived HTTPS browser-copy page on the managed Cloudflare-proxied panel hostname. The selected value stays in the URL fragment (it is not sent to Cloudflare, Nginx or SERMAKE), is removed from browser history immediately, and is copied only after the operator taps **Copy**. This provides the same fallback on Android/iOS/Windows/macOS/Linux without exposing the origin IP. The route and private Unix socket are removed after success, cancellation or expiry. Non-interactive runs do not prompt for clipboard actions.

The one-time login uses the existing managed panel's HTTPS domain, a temporary exact NPM route and a private Unix-domain socket (no newly published port). The high-entropy secret is a URL fragment, not a query parameter: the browser strips it from the visible URL, sends it in a same-origin POST, and the listener consumes it before requesting a fresh native 3x-ui login using the stored credentials and CSRF flow. A secure, HttpOnly, host-only native session cookie is delivered to the browser. The temporary route and socket are removed on completion, expiration or cancellation. There is no password, API token, or native session cookie in the URL. Normal password and 2FA checks remain enforced; if the stored password has changed or native login requires 2FA, use ordinary panel sign-in. One-time login requires verified end-to-end TLS and the unmodified managed NPM panel proxy without an access list; it does not overwrite custom proxy settings. SERMAKE checks the live local HTTPS route before displaying a link, and attempts to restore the previous NPM configuration even on error.

Import the VLESS URI into your client. For NPM, create an SSH tunnel **from your computer** using the VPS SSH user and address; e.g.:

```bash
ssh -N -L 8181:127.0.0.1:81 USER@VPS_IP
```

Open `http://127.0.0.1:8181` in your local browser. If your SSH server uses a non-default port, add the appropriate `-p` option.

The installer verifies NPM, local TLS hostname/certificate validation, panel HTTP accessibility, and an RFC 6455 WebSocket upgrade before creating public DNS records. After DNS publication it also resolves managed hosts, refuses any non-Cloudflare address, and attempts TLS/WebSocket and authenticated VLESS HTTP data transfer through public Cloudflare edge addresses. DNS propagation and IPv6 egress availability can affect the latter. The server-side test is not a test of a particular mobile device or carrier.

## Add more domains at any time

```bash
sudo servermaker --add-domain
sudo servermaker --list-domains
sudo cat /opt/servermaker/client.txt
```

Provide an active Cloudflare zone (same or different account/zone with an appropriate scoped token), then one or both new hostnames. An empty panel or client field skips that host type. The original hostnames, client UUID, WebSocket path and panel credentials remain unchanged: panel aliases serve the same panel and client aliases use the same inbound. For each additional set of domains ServerMaker issues a separate certificate, creates the necessary NPM proxy host(s), creates a matching 3x-ui public host rule for each additional client hostname, verifies the new origin and then adds the Cloudflare A records. An interrupted operation resumes rather than adding duplicates. Existing DNS record conflicts are never overwritten.

One VLESS URI per completed client hostname is available in `client.txt`. Since the UUID is shared, any usage/limits on that client apply across its domain aliases. Additional panel hostnames share the same login and database. Cookies can be separate per hostname, so a browser may require login again.

## Cloudflare-only origin and mobile compatibility (2.3.0)

- Both installation modes require orange-cloud for panel and node, including additional managed names. Existing installations can migrate in place; no new UUID, path, domain, or certificate is needed if the managed configuration is intact.
- An independent, managed IPv4/IPv6 pre-DNAT filter only permits official Cloudflare source ranges to reach TCP 80/443 at the host. This covers Docker-published web ports before NAT as well as native host web ports. It does not open or modify SSH, and it does not flush unrelated firewall chains. Use this installer on a dedicated VPS; other web services sharing host ports 80/443 must also be proxied. The validated allowlist is cached for boot and refreshed hourly; a failed refresh retains/restores the last verified list. An independent systemd service restores it before Docker at boot. Unsupported netfilter tools cause a visible error, not a bypass.
- The default mobile profile remains conventional VLESS + WebSocket + TLS (TCP 443, hostname/SNI/Host match, HTTP/1.1 ALPN, no flow or early data in the starter link, normal certificate verification). Xray sends WebSocket heartbeat frames every 30 seconds; NPM uses one-hour upstream read/send timeouts, disabled buffering and upstream TCP keepalive. The service keeps standard WebSocket framing for clients that support VLESS/WS/TLS instead of forcing experimental transports. Mux, TUN MTU, DNS routing, and UDP handling are client settings, not reliably enforceable in a VLESS URI. On iOS/Android, use a client that supports VLESS+WS+TLS; try an MTU of 1280 and Mux off for diagnosis. Neither a server-side test nor these defaults can guarantee compatibility with every app/network.
- `sermake --protect-origin` (or menu 13) enables the protected profile on an existing managed installation. The public bootstrap also migrates a complete existing installation. This may briefly reconnect clients while Xray/NPM are updated. Custom proxy settings are not silently overwritten; dynamic DNS conflicts are reported. Do not reset a working installation just to upgrade.
- `sermake --mobile-diagnostics` (or menu 14) prints a terminal-only summary of local TLS/WS, verified Cloudflare edge DNS and authenticated VLESS data on reachable IP families, plus recent NPM HTTP status/error counts. It never connects to a public non-Cloudflare IP as a fallback. It does not print the client UUID, private paths or source IPs in the report. An actual iPhone/Android test on Wi-Fi and cellular is still necessary.
- The XHTTP compatibility test creates a separate random UUID, random path and Docker-internal-only inbound; it never publishes the Xray port or disables orange cloud. SERMAKE enables and verifies the API-backed Cloudflare HTTP/2, HTTP/3 and HTTP/2-to-Origin settings. Cloudflare documents its gRPC switch in the dashboard but no longer exposes it consistently through the Zone Settings API, so an undefined `grpc` setting is recorded instead of aborting the packet-up test. NPM routes to Xray with `grpc_pass` over verified TLS/H2 and the server transport stays in automatic receive mode. Before showing any QR SERMAKE launches a temporary real Xray client, authenticates with the generated UUID through Cloudflare, requests an external HTTPS endpoint, and requires 3x-ui to record traffic for that exact client. An unauthenticated HTTP 400/405/415 is only route preflight, never proof of a working VLESS client. Device profiles are explicit: iPhone H2 packet-up, Android H3 packet-up, and experimental H2 stream-up; MTU 1280 and application-level mux off remain client settings.
- Orange cloud and the web ingress allowlist reduce origin exposure but cannot erase historical DNS, protect a publicly reachable SSH address from discovery, or hide the VPS's **outbound exit IP** from sites or clients that check it. For an undisclosed origin, audit all DNS zones/other records and use a separate outbound exit if required. Provider-level firewall and upstream DDoS protection are separate. See [Cloudflare origin protection](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/) and [WebSockets](https://developers.cloudflare.com/network/websockets/).

## SSH/firewall security and safe confirmation

The initial installer starts this stage **after** application provisioning is successful. If you skip it or are upgrading an existing deployment, run:

```bash
sudo env SSH_CONNECTION="$SSH_CONNECTION" servermaker --security
```

1. SERMAKE reads the live SSH connection, effective sshd configuration, and port(s). It preserves all existing authentication and root-login settings, does not create keys, and retains SSH forwarding settings.
2. Before touching UFW or SSH, it snapshots configuration and arms an independent eight-minute systemd rollback timer.
3. It applies UFW and isolated Docker ingress rules, disables X11 forwarding for a new managed policy, verifies sshd syntax and effective settings, reloads sshd, probes the active SSH protocol from the server with ssh-keyscan, checks UFW rules and verifies the local HTTPS/WebSocket origin.
4. It automatically finalizes the transaction on successful local checks. If any check fails, it restores the prior policy. If the process is interrupted or loses its session, the independent timer can restore the settings. No additional terminal or manual token is required.
5. The status shows locally verified, not remote authentication confirmed. Local SSH handshakes cannot prove provider firewall reachability or external authentication. Existing password login is deliberately not disabled automatically.

Run this on a fresh VPS or review unrelated service ports first. Active UFW defaults are preserved; unknown conflicts are rejected. The VPS provider firewall is managed separately. For a legacy pending transaction, wait for the eight-minute rollback; use the provider console if needed.

### Location naming and certificate lifecycle

SERMAKE estimates the VPS location using public-IP geolocation providers, preferring agreement. It sets a stable hostname like `uk-lon-a1b2c3`, with a short machine/IP-derived suffix rather than assuming a globally coordinated sequence. When providers conflict or fail, the old name is retained. The location is an estimate, not guaranteed physical datacenter location. On successful provisioning, the interactive launcher or installed Bash wrapper refreshes the shell after a hostname change; no reboot or new SSH connection is needed.

The public bootstrap migrates a completed installation to backend TLS without recreating clients. A short maintenance window is required. The managed databases and proxy settings are snapshotted before the change, and restored if TLS verification fails. An interrupted migration is recovered on the next bootstrap. The primary NPM certificate is copied to the private 3x-ui certificate directory; a root-owned systemd timer checks for renewed certificates hourly and restarts 3x-ui only when the certificate changes. Additional domains retain their own frontend certificates and use the validated primary backend SNI.

The backup manager lists managed archives and can create, delete one, or delete all listed archives. Its deletion actions do not touch unrelated files or archived backups from previous cleanups.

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
- State is persisted under `/opt/servermaker/state.json` (root-only). If provisioning stops, correct the displayed error and run the same installer again. It resumes and reuses matching inbound, host rule, certificate, proxy hosts and DNS records. A valid saved or recovered Cloudflare token is reused; input is requested only if no usable token can be recovered.
- Rerunning after successful installation refreshes the manager and Bash alias without changing credentials or duplicating resources. Use the management menu for verification, repair, self-update or managed cleanup.
- Partial installation may leave local containers, packages, configuration, an issued certificate or DNS records behind. This is intentional: no destructive blanket rollback. If you choose to abandon an interrupted installation, inspect state and DNS first; stop managed services using the Compose command below. Do not delete the directory until you have a verified copy and understand the consequences.
- If the system Docker installation stopped partway through package installation, fix apt/dpkg or Docker/Compose first, then resume.
- Certificate issuance failures display recent filtered NPM/Certbot diagnostics, including a rate-limit reason when reported by ACME. Gateway errors during an HTTPS proxy update are not assumed to be certificate rate limits. The script waits for NPM readiness after maintenance, checks the persisted proxy after transient gateway errors, and retries only an uncommitted proxy update. No automatic certificate reissuance is attempted following certificate POST failure; rerun the installer without resetting to reuse an existing matching certificate. The token must remain valid for automatic renewal. Rotate it in NPM if needed; the issuer retains the scoped token in its certificate configuration.
- Never paste unredacted logs/credentials or API responses in chat.
- Stop and restart only the managed stack:

```bash
sudo docker compose -p servermaker -f /opt/servermaker/compose.json stop
sudo docker compose -p servermaker -f /opt/servermaker/compose.json start
sudo docker compose -p servermaker -f /opt/servermaker/compose.json logs --tail=100
```

For production servers, separately configure the provider firewall, security updates, off-site backup/restore drills, and an external uptime monitor. The SSH trial protects against routine configuration lockouts, not failures of the provider network, server reboot during the trial, or unrelated network policies.

### Upgrades

Image versions are pinned to known API contracts rather than silently using `latest`. Before changing them, take a backup, inspect upstream release notes/API changes and perform a fresh VPS smoke test. Never blindly upgrade a production installation. The setup was designed against these upstream source versions and is not guaranteed compatible with future releases.

## Testing

```bash
python3 servermaker.py --self-test
python3 -m unittest -v test_servermaker.py
python3 -m py_compile servermaker.py test_servermaker.py
```

Offline tests cover one-time login (HTTP handler, replay, origin, expiry, cookie attributes and proxy restoration with mocks), the simple/advanced wizard, launcher, Bash alias, progress/log redaction, menu routing, migration, cleanup safeguards, DNS ownership, and mock Cloudflare/NPM/3x-ui API results to verify host/inbound reuse, additional domain behavior, conflicting DNS, automatic IP discovery, Cloudflare SSL mode read/write/rollback behavior, permissions, container port isolation, security timer ordering, and rejection of confirmation from the original SSH session. A real Ubuntu VPS with Docker and a Cloudflare zone is required for a live integration test. Do not consider mocked tests a live deployment certification.

## Upstream references

- [3x-ui v3.12.0](https://github.com/MHSanaei/3x-ui/tree/v3.12.0)
- [Nginx Proxy Manager v2.17.1](https://github.com/NginxProxyManager/nginx-proxy-manager/tree/v2.17.1)
- [Docker Engine installation on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Cloudflare DNS records API](https://developers.cloudflare.com/api/resources/dns/subresources/records/)
- [Cloudflare SSL/TLS encryption modes](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/)
- [Cloudflare zone settings API](https://developers.cloudflare.com/api/zones/settings/methods/edit/)
- [Docker with iptables / DOCKER-USER](https://docs.docker.com/engine/network/firewall-iptables/)
- [Ubuntu OpenSSH Server](https://documentation.ubuntu.com/server/how-to/security/openssh-server/)

### Optional IR to DE profile (3.5.0)

When an administrator has separately provisioned an isolated TLS WebSocket relay, the dashboard and existing private Safari link can display its client profile. The admin dashboard also offers a local QR code. Treat both the QR and the Safari link as credentials. The normal Cloudflare profile remains available.

The optional root-owned mode 0600 file `/etc/sermake/relay.json` contains an `enabled` boolean, a public IPv4 `entry` distinct from the server address, a numeric `port` above 1023, `sni` matching the managed client hostname, a separate UUIDv4 `client_id` and a dedicated `path` (slash followed by 32–80 URL-safe characters). Publish it only after verifying the entry, egress and failure behavior. Disable the relay on the server to revoke access. Removing this file only hides the profile and disables new QR generation. This optional integration never changes DNS, NPM, routes or the primary inbound.

### Optional client-side split routing (3.5.1)

Set `split` to true in the isolated relay file to offer full profiles under advanced options. The existing private Safari capability then serves sing-box, Xray and Mihomo profiles. Its URLs grant access to the other phone profiles too. Use only on your own devices and never submit them to conversion sites. The app must preserve the complete profile in rule mode. Xray requires local geoip.dat and geosite.dat with IR entries. Xray and Mihomo bind only local port 10828, so use one at a time. The sing-box profile uses a TUN interface. By default the relay supports external TCP and rejects external UDP. Local DNS and direct Iranian destinations use the device network. These lists approximate geographic coverage.

The optional `networks` array supplies supplemental CIDRs. The sing-box profile uses pinned [Iran sing-box rules](https://github.com/Chocolate4U/Iran-sing-box-rules). The Mihomo profile references [Iran Hosted Domains](https://github.com/bootmortis/iran-hosted-domains) and [MetaCubeX rules](https://github.com/MetaCubeX/meta-rules-dat). The first import requires network access to the rule sources. Review and update snapshots as network allocations change.

### Optional direct egress with UDP (3.6.0)

Only set the boolean `direct_udp` to true with `split` enabled after provisioning a dedicated direct TCP/UDP outbound on the relay and testing its network controls. This setting changes the generated client profiles and QR links. It does not configure the outbound service. External destinations will see the relay server's public IPs. Existing remote profile URLs follow the current settings when refreshed. The new UDP paths return 404 on installations without explicit opt-in.

The profiles retain local routing of recognized Iranian domains and IP ranges. sing-box and Mihomo use XUDP and the Xray profile accepts UDP on the local mixed port. Use a VPN or TUN mode that captures call traffic. A browser proxy alone does not capture other applications. Check actual UDP responses, latency and both directions of a call before relying on it. End-to-end UDP is carried over WebSocket and can still be delayed by loss on the underlying stream.

### One mobile QR for Android and iPhone (3.6.1)

With split routing enabled, scan **SERMAKE-Mobile** in any client that imports [VLESS links](https://github.com/XTLS/Xray-core/discussions/716) and supports WebSocket over TLS. The dashboard QR and the phone's open and copy buttons use the same node. The QR contains the relay credential. Keep it private. It grants no access to the Safari test page. Leave certificate verification on and Mux off. For calls, enable VPN mode and UDP on a compatible client and verify UDP on the relay.

A node link cannot set the app's routing rules. To bypass both servers, put DIRECT rules for the suffixes `.ir` and `.ایران` (ASCII `xn--mgba3a4f16a`), Iranian domain lists and Iranian IP ranges ahead of the proxy rule. Enable rule mode. The existing full profiles remain available under advanced options.

### Optional gateway routing for the same mobile QR (3.7.0)

An independently provisioned Iran entry can now make the route decision before handing traffic to the German relay. This also covers clients that import only the VLESS node. The URI, login, private links and primary Cloudflare transport stay unchanged. Traffic routed locally by the gateway still consumes Iranian server bandwidth. Client-side DIRECT can avoid that hop.

The entry terminates TLS with its own single-host certificate. A separate loopback Xray accepts authenticated WebSocket connections. The policy checks Iranian suffixes, the installed domain set, literal IPv4/IPv6 ranges and addresses resolved for other domains. It uses local DNS for domestic names and Google Public DNS over HTTPS directly from the entry for classification of other names. The isolated German exit rejects known Iranian destinations and checks resolved IPs again. This policy does not inspect encrypted payloads. Encrypted DNS, names hidden behind third-party proxies and incomplete geographic data can limit classification. An IPv4-only entry cannot reach IPv6-only domestic services. A failed domestic connection has no German fallback.

The optional pair tools are separate from the one-host installer. They require a pre-provisioned private peer, loopback listeners, protected state and service units. Do not run these helpers against the main Xray instance.

- `relay_policy.py` builds the isolated Xray policies, validates country ranges and encodes the domain asset. The initial local snapshot combines IR ranges from [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/country-resource-list) with existing GeoIP data. Domestic domain coverage depends on the local GeoSite snapshot.
- `relay_issue.py` renews a dedicated certificate against a fixed CSR through the existing HTTP challenge webroot. Only the public chain crosses the private link. The signing key for the entry stays there.
- `relay_maintenance.py publish` checks renewal and validates RIPEstat data against the baseline. `sync` fetches the chain and ranges over verified TLS through WireGuard. Both jobs validate files before activation and restore old files after a failed restart. The daily jobs refresh country allocations. Refresh the supplemental baseline and domain snapshot separately when needed.
- Only after checking both gateways and measuring their route counters should the operator write the root-only deployment receipt `/etc/sermake/relay-split.json` with boolean `enabled` and `node_sha256` for the exact mobile URI. Rotation invalidates the receipt. This controls the dashboard explanation only. Removing it does not change traffic.

### Optional WARP-only exit (3.8.0)

The independent relay can keep its existing QR and Iranian routing while sending external TCP and UDP through a dedicated full WARP tunnel. The main Cloudflare reverse proxy, device routing and host network are separate. No extra service starts on a normal one-host installation.

The pair operator must provision the isolated runtime, a trusted pinned local client image, an authorized WARP registration and the existing destination restrictions before switching the relay. The supervisor and units in this repository assume that setup. They contain no account, client or server credentials.

- `relay_warp_entry.sh` installs an output filter and separate IPv4 and IPv6 routing rules inside the tunnel namespace before starting WARP. The client UID can send Internet traffic only on the WARP interface. Unmatched lookups end at an unreachable rule.
- `relay_warp.py` checks the tunnel, guards and both IP families before starting a separate unprivileged Xray container. It shares the tunnel namespace, has no published ports and binds outbound sockets to the tunnel interface. The supervisor checks the guards and restarts the isolated pair after failed recovery.
- `sermake-relay-core.warp.service` is the loopback adapter template. Its only upstream is a Unix socket. If WARP is unavailable the foreign path must stay unavailable. Do not automatically restore the previous direct service. The country-list job reloads the guarded client after validated updates.
- The dashboard uses a separate root-only `/etc/sermake/relay-warp.json` receipt bound to the exact node as above. It shows the supervisor state, which does not establish end-to-end availability. Leave the existing `direct_udp` field enabled for compatible UDP profile exports. The server-side service determines the actual exit.

After deployment verify the public addresses seen by HTTPS and STUN over IPv4 and IPv6. Check a deliberate tunnel interruption and recovery on the isolated stack. Verify that domestic destinations remain local. Test audio in both directions before relying on calls. WARP sees the tunnel peer's address and provides no anonymity guarantee.

### Relay quality and Instagram diagnostics (3.8.1)

The full admin check and `sermake --wireguard-check` now include minimum, average and maximum round-trip time when the three-packet private echo test returns timing data. Passive dashboard refreshes still send no probes.

On installations with the WARP-only profile, the full admin check and `sermake --mobile-diagnostics` also request the public Instagram homepage from the isolated exit. The check verifies the container identity, output guard and both policy rules before using the restricted client UID and WARP interface. It accepts a nonempty HTTPS 200 response. It reports redirects separately and never follows them or retries from the host. This measures the web endpoint. Check actual app playback and calls on the device separately.

For an existing Iran-side carrier, `relay_link_health.py` is the optional replacement for the existing timer's `maintain.py`. The timer compares per-connection retransmitted bytes across short transfers. A sample of 64 KiB with at least 5% repeated bytes, or 16 KiB with at least 12%, marks a candidate. After at least 45 seconds of observed inactivity, ten small probes to the configured private peer must all return, with at least three taking 250 ms or longer. The timer checks for new traffic, socket changes and active relay clients again before renewing just the carrier. Renewals have a 30-minute cooldown. A new flow, a counter reset or multiple sockets prevents an immediate renewal. The helper does not change host routes, MTU, DNS, client credentials or WARP. Normal installations never install this timer by default.

### Optional capped parallel carrier (3.8.2)

The explicit WireGuard check in the admin panel and CLI adds twelve small echo requests after a successful full-size probe. It reports responses, median and maximum latency. The original three-packet check still determines the CLI exit status. Test real downloads as well, since performance just after connecting can differ from a sustained transfer.

The optional pair-specific units use the existing private WireGuard peer and mutual TLS credentials. New single-host installs do not enable them. Only the Iran-side transport needs this feature. The original carrier remains available on loopback. The dedicated client creates two WSS connections to the same restricted receiver and the distributor uses only connected IPv4 loopback UDP sockets. Small encrypted datagrams alternate in groups of four. Larger datagrams stay on the first lane. A second copy is eligible only up to 256 bytes, at a burst boundary or after a spacing interval.

The distributor charges each extra copy its length plus 128 bytes. It limits charges to 16 KiB in a rolling second, at most 10% of observed bidirectional tunnel datagram bytes and 12 MiB per UTC day. It reserves 64 KiB blocks on disk before use. After the budget runs out, the two connections continue sharing traffic without extra copies. These limits apply to duplicate datagrams. Original transfers, TLS and TCP retransmissions, and network billing are separate. The distributor records aggregate counters only.

On a compatible, already provisioned pair, install the root-owned script under `/usr/local/lib/sermake-parallel/` with read access for the unprivileged service. The initial counter file beside it, `initial.json`, contains integers `day` (UTC days since epoch) and `reserved` (already committed bytes for that day). Preserve the persistent quota in `/var/lib/sermake-parallel/`. Validate both units and the original carrier before enabling `sermake-parallel.service`. The auxiliary link starts as its dependency. Service shutdown returns the runtime peer endpoint to the original local port. An unresponsive distributor or missing return traffic under load also triggers shutdown. Stop and disable only `sermake-parallel.service` to return to the original carrier. Check the original endpoint and private pings after rollback. The original single-flow maintenance check skips ambiguous multi-flow samples.
