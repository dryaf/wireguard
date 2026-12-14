# Server — VPN gateways and Deploy hosts

Choose a workflow for each machine.

- **VPN gateway** — Follow the [gateway guide](#wireguard-gateway) below and run
  `make setup`. Existing unprofiled inventories and the `vpn` alias still work.
- **Application machine or Raspberry Pi** — Follow [runtime preparation](docs/HOSTS.md)
  and run `make host-setup`. This prepares a separate rootless account on Debian 13
  without changing SSH policy, forwarding or the firewall. Use `make host-plan`,
  `make host-apply` and `make host-check` for individual steps.
- **Deploy handoff** — After verifying the hosts, run
  `DEPLOY_SERVERS=app1,pi make deploy-export`. Review the new private inventory
  using the [application and monitoring examples](docs/HOSTS.md#handoff-to-deploy).

See [verification and outstanding hardware checks](progress.md) for qualification limits.

## WireGuard gateway

Follow these steps to install **WireGuard, a private DNS filter, a firewall,
SSH hardening, Fail2Ban and automatic security updates** on a fresh VPS.
New DNS installs block malware, ads and trackers. Adult filtering is opt-in. No setup can promise perfect security; see the
[security review](docs/SECURITY-REVIEW.md) for remaining findings and test limits.

You need:

- **Your computer:** Linux, such as Debian or Ubuntu, with a regular user account
  and `sudo`. Keep this project here. Run every `make` command here.
- **Your VPS:** a fresh **Debian 13** VM with a public IPv4 address, at least 2 GB RAM
  and about 20 GB free disk space. Use a VM with WireGuard kernel support, such as
  KVM. You must have access to your provider's web console.

These instructions use the VPS account `root` and SSH port `22`. Choose an image
that installs your SSH key for `root`. For a different account, configure that account
in the inventory and ensure it has passwordless `sudo` before applying hardening.

Python, Ansible and scanners run inside containers on your computer. On the VPS,
WireGuard and system management run natively; dnsfilter runs in a restricted container.

Run `make` or `make menu` in the project directory for an interactive menu.
Choose **Set up a new server → Guided installation — VPN gateway** after preparing your VPS
in steps 1 and 2, or **Check server health** for an existing installation.

## Security Context / Why No Curve25519-only?

On December 2, 2026, the NSA urged national security system operators to accelerate post-quantum migration. It cited recent private disclosures and adversaries collecting ciphertext for future decryption. Apple, Cloudflare, Google, Microsoft and five other companies endorsed faster migration. On December 5, Anthropic and OpenAI confirmed that unreleased models independently found mathematical weaknesses. The public statements leave the affected algorithms and attack costs unspecified. Claims of a demonstrated practical break of P-256, X25519 or Ed25519 go beyond those disclosures. [NSA advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [joint industry statement](https://openai.com/index/joint-statement-post-quantum-cryptography/), [December 5 disclosure](https://openai.com/index/joint-statement-recent-advances-cryptography/).

Vendors have announced different transition dates. Microsoft plans to remove Windows trust in ECDSA P-256 roots on February 23, 2027. Edge plans to distrust chains using P-256 CA keys by March 15. Firefox announced a preference for hybrid key exchange and, where unavailable, P-384 ahead of X25519 and P-256. These dates and changes apply to the named products. [Microsoft Trusted Root Program](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md), [Edge announcement](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/), [Mozilla announcement](https://blog.mozilla.org/en/mozilla/post-quantum-transition/).

WireGuard uses X25519 for key agreement. Someone who records a handshake and encrypted traffic today could later recover the session keys if they can solve its elliptic-curve exchanges. This deployment also requires an independent secret in WireGuard’s handshake key derivation, which protects the keys used by ChaCha20-Poly1305. [WireGuard protocol](https://www.wireguard.com/protocol/).

### Static PSK or Rosenpass?

| Feature | Static PSK (`psk`) | Rosenpass (`rosenpass`) |
| --- | --- | --- |
| Everyday VPN controls | Use the [desktop VPN app](#desktop-app-compatibility) or mobile WireGuard app | Keep Rosenpass running alongside WireGuard |
| Additional symmetric protection | Unique random 256-bit PSK per device from `wg genpsk` | Fresh PSKs negotiated with a post-quantum key exchange |
| Protection against “harvest now, decrypt later” | Breaking X25519 alone still leaves the attacker without the PSK | The attacker must also recover the secret from each Rosenpass exchange |
| Post-quantum forward secrecy | No. A later PSK leak plus a break of X25519 can expose recordings from that PSK’s lifetime | Yes, assuming ephemeral secrets are erased and the exchange remains secure |
| PSK renewal | Rotate manually and import the updated profile | Automatic, roughly every two minutes |
| Additional software | None beyond a WireGuard client | Rosenpass on both endpoints |
| Additional server port | None | UDP `9999` by default |
| Maintenance | Distribute a new profile after each rotation | Maintain the exchange service and endpoint routing on the client |

Rosenpass 0.2.3 combines static Classic McEliece with ephemeral Kyber-512, the predecessor of ML-KEM. It installs negotiated PSKs through `wg set`. See the [Rosenpass protocol](https://rosenpass.eu/whitepaper.pdf) and [WireGuard handshake](https://www.wireguard.com/protocol/).

## 1. Prepare your computer

**On your computer**, as your regular user:

```bash
sudo apt-get update
sudo apt-get install -y git make openssh-client podman uidmap fuse-overlayfs slirp4netns
git clone https://github.com/dryaf/server.git
cd server
podman info
```

`podman info` must work without `sudo`. If it fails, fix your distribution's rootless
Podman setup first. Never run the project with `sudo make ...`.

**Upgrading an existing checkout**

The repository is now `dryaf/server`. Keep your existing checkout so your local
inventory, SSH host keys, client exports and backups stay together. For a clone
that uses HTTPS, run these commands from its directory.

```bash
git remote set-url origin https://github.com/dryaf/server.git
git pull --ff-only
```

For SSH, use `git@github.com:dryaf/server.git` as the remote URL. Renaming the
local folder is optional. The WireGuard service names, configuration paths and
Make commands are unchanged.

Create a dedicated SSH key. Set a passphrase and do not overwrite an existing key:

```bash
install -d -m 700 "$HOME/.ssh"
ssh-keygen -t rsa -b 4096 -a 100 -f "$HOME/.ssh/wireguard_vps"
cat "$HOME/.ssh/wireguard_vps.pub"
```

Copy the printed **public** key into your provider's SSH-key field when creating the
VPS. The file without `.pub` is private and stays on your computer.

Start a dedicated SSH agent containing only this key:

```bash
eval "$(ssh-agent -s)"
ssh-add "$HOME/.ssh/wireguard_vps"
```

Use this terminal for the remaining local steps. In a new terminal or after restarting
your computer, run these two agent commands again.

## 2. Prepare the fresh VPS

Create the VPS with Debian 13 and your public key from step 1.
If your provider has a separate firewall, allow these incoming connections:

| Port | Protocol | Allowed source |
| --- | --- | --- |
| 22 | TCP | Your current public administrator IP |
| 9999 | UDP | Rosenpass clients only, including roaming devices |
| 51820 | UDP | Your VPN devices; usually any source for roaming/mobile devices |

Keep other incoming ports closed. **Do not expose ports 53, 1053, 8080, 18080, 18081 or 18443.**
Allow outgoing connections for package downloads and DNS. If your administrator IP
changes, update the provider's SSH firewall rule before reconnecting.

Open the **provider's web console**, log in as `root`, and run these commands
**on the VPS**:

```bash
apt-get update
apt-get upgrade -y
apt-get install -y python3 sudo ca-certificates
ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub
```

Save the displayed `SHA256:...` value. This is the **server's** fingerprint,
not your personal SSH key's fingerprint. Keep the provider console open throughout setup.

## 3. Connect to the right server

Back **on your computer**, open the project directory in the terminal with your
SSH agent. For a guided installation, run the following command.

```bash
make setup
```

The wizard covers steps 3 and 4 and runs the final SSH, update and VPN checks.
It offers to create a missing inventory or lets you select an existing server.
Check the alias and address at each confirmation. At the DNS prompt, answer
`yes` for the filtered setup described here. Enter keeps the current route
and uses external DNS on a new server.

If a command fails, fix the problem and press `r` to retry it. Stopping leaves
completed changes in place. After success, continue with the
[console checks and reboot in step 5](#5-check-the-installation-and-reboot).

### Manual setup

To run the same steps individually, start with the inventory.

```bash
make init
```

Answer the three questions:

```text
Server host:          YOUR_VPS_IP
SSH username:         root
SSH port:             22
```

Replace `YOUR_VPS_IP` with the real public IPv4 address. Pressing Enter accepts the
default username and port. The first container build takes several minutes.
Settings are saved in `inventory.ini`. An existing inventory will not be overwritten.
If you mistype a port, enter a number from 1 to 65535 at the next prompt.

**Choosing a server.** Run `make server-list` to see aliases and SSH addresses
without contacting any server. The menu, wizard and direct commands select a
single host automatically. With several hosts, enter a number or exact alias.
Press Enter to cancel. In the menu, press `s` to switch servers.

To select a host explicitly, use `WG_SERVER=vpn make vpn-check`. Scripts with
multiple servers require an exact alias. The menu remembers your choice only
for that session and stops if the selected SSH address or port changes.

Your local inventory, `clients/` exports and `.container/` state are excluded from
Git and container builds. Keep extracted VPN profiles, QR images and saved logs in
`clients/` or `private/`. If you choose another location inside this project, exclude
it in both `.gitignore` and `.dockerignore` before saving private data there. Ignore
rules do not remove data already committed or detect secrets pasted into source files.

```bash
make trust-host
```

Paste the `SHA256:...` fingerprint you obtained **from the provider console**.
You can also paste the complete `4096 SHA256:... root@server (RSA)` line;
both formats are accepted and the fingerprint must match exactly.
If it differs, stop and investigate. Do not simply accept the fingerprint shown by
the network connection you are trying to verify.

For an existing deployment with a pinned Ed25519 host key, repeat this console verification and `make trust-host` with the RSA fingerprint before applying hardening. The SSH role serves `/etc/ssh/ssh_host_rsa_key` with RSA-SHA2-512 and RSA-SHA2-256.

Test key-only SSH access using the project's patched SSH client inside its container:

```bash
make check-ssh
```

This must print `Verified key-only SSH and required administrator access`.
For a non-root inventory user it also checks passwordless `sudo`. If it fails,
check the SSH agent, public key and provider firewall. Continue only after success.

## 4. Install the firewall, VPN, DNS filter and hardening

**On your computer**, in the project directory, copy this block. The `&&` operators
stop the sequence if a step fails:

```bash
make vpn-firewall-setup &&
DNSFILTER=yes make vpn-server-setup &&
make server-hardening &&
make check-auto-upgrades
```

Check the selected host before confirming. For the alias `vpn`, type
`vpn-firewall-setup/vpn` at the firewall prompt and `server-hardening/vpn`
at the hardening prompt. Keep the provider console open. Hardening restricts
SSH access and removes previously saved iptables rules.

**Stop if a command fails.** Read the error and retry that step after resolving it.
Do not continue through a failed installation.
For `Unit ssh.socket is masked` from an earlier version, follow the
[SSH recovery steps](docs/OPERATIONS.md#ssh-recovery-after-a-failed-socket-migration)
in your VPS provider's console before retrying hardening.

This configures:

- **UFW firewall:** SSH and WireGuard are allowed; private service ports are protected.
- **WireGuard:** VPN gateway `10.99.0.1/24`, UDP port `51820`.
- **WAN detection:** the firewall hook resolves the current Internet interface
  whenever WireGuard starts, including after a reboot or interface rename.
- **AppArmor compatibility:** where a distribution WireGuard profile is enabled,
  setup installs and checks a confined firewall hook before starting the VPN.
- **dnsfilter** combines HaGeZi Normal with the Cloudflare malware and AdGuard
  resolvers. Ordinary DNS queries from VPN clients go through
  the filter, including requests addressed to another resolver such as `8.8.8.8`.
- **SSH hardening:** key-only access, restricted to your inventory user. In this guide,
  `root` remains accessible by key. Password login, compression and agent forwarding are off.
- **Fail2Ban:** SSH attempts are monitored through the system journal; repeated failures
  trigger a temporary ban.
- **Automatic security updates:** enabled. Required reboots remain your responsibility.

When `make vpn-server-setup` asks about DNS, **Enter preserves the existing
managed route**, including a custom external resolver. On a new gateway Enter
uses external DNS at `1.1.1.1`. Answer `yes` to enable filtering or `no` to
choose an external resolver. Enter at the resolver prompt reuses the saved
external address if one exists. Scripts can use `DNSFILTER=keep` to preserve the
route, `DNSFILTER=yes` to enable filtering, or `DNSFILTER=no DNS_SERVER=9.9.9.9`
to switch to an external resolver.

**Rerunning setup** keeps the deployed WireGuard address, port, MTU and
Rosenpass port unless you supply overrides. The existing automatic update
schedule stays in place, including a previous `make disable-auto-upgrades`.
Use `make enable-auto-upgrades` to turn updates back on.

## 5. Check the installation and reboot

Run `make check-ssh` again to test a **new** SSH connection. Keep the provider console open.
Then run these checks **in the VPS console**:

```bash
systemctl is-active wg-quick@wg0 wireguard-dnsfilter fail2ban
fail2ban-client status sshd
ufw status verbose
wg show
sshd -T | grep -E '^(passwordauthentication|authenticationmethods|permitrootlogin|compression|allowusers) '
```

All three services must report `active`; Fail2Ban must show the `sshd` jail and UFW must
be active. SSH must show `passwordauthentication no`, `authenticationmethods publickey`,
`compression no` and `allowusers root`. `permitrootlogin without-password` means the
intended key-only root access. If you chose another inventory user, only that user
is allowed and root login is disabled. No WireGuard handshake is expected until you add a device.

Run `reboot` once **from the provider console**. After the VPS comes back, repeat
the SSH and service checks above to verify that everything starts automatically.

## 6. Connect your phone or laptop

### Desktop app compatibility

Choose `psk` if you want to connect and disconnect entirely through a desktop app after setup. Choose `rosenpass` for [post-quantum forward secrecy](#static-psk-or-rosenpass) on a Linux desktop or router that can run the exchange service.

| Desktop app | Static PSK | Rosenpass with this project’s bundle |
| --- | --- | --- |
| Linux · GNOME Settings / NetworkManager | Use the VPN toggle. For manual setup, open **WireGuard → Peers → + → Pre-shared key**. | GNOME alone cannot run the exchange. Use the [Linux setup below](#enroll-a-device) with `wg-quick` and Rosenpass. |
| Windows · WireGuard | Import the extracted `.conf` and use **Activate** or **Deactivate**. | No built-in exchange. [Windows tunnel scripts](https://github.com/WireGuard/wireguard-windows/blob/master/docs/adminregistry.md) would need Windows routing commands in place of Linux `ip rule`. |
| macOS · WireGuard | Import the extracted `.conf` and use the app’s VPN controls. | No built-in exchange. The [macOS importer](https://github.com/WireGuard/wireguard-apple/blob/master/Sources/Shared/Model/TunnelConfiguration%2BWgQuickConfig.swift) rejects the generated `PostUp` and `PreDown` hooks. |

**Why importing only the Rosenpass `.conf` fails.** The server and client start with different PSKs. Rosenpass must negotiate a shared key and install it on both ends before WireGuard can connect. This project provides no Windows or macOS integration for that step.

Switching an existing Rosenpass peer to `psk` requires [removal and fresh enrollment](#audit-revoke-and-rotate). Removal immediately disconnects the device and deletes its saved server-side profile.

### Enroll a device

Run `make vpn-client-add` to choose a client name and protection mode interactively.
Press Enter at the protection prompt to reuse an enrolled device’s mode.
For new or previously removed devices, choose a mode explicitly.
To supply both values non-interactively, use the project controller. The examples use the inventory alias `vpn`; add `--limit vpn` to select one host in a multi-server inventory.

```bash
./scripts/container playbook wireguard_client_add.yml -e client_name=phone -e pqc_mode=psk
./scripts/container playbook wireguard_client_add.yml -e client_name=laptop -e pqc_mode=rosenpass
```

**iOS or Android.** Open the official WireGuard app, tap **+**, then scan the PNG from `clients/vpn/phone.zip` on a private screen, or import the extracted `phone.conf` using the file option. To export just the image, run `CLIENT_NAME=phone make vpn-client-qrcode` and open `clients/vpn/phone.png`. Both files contain the WireGuard private key and PSK. Keep the ZIP, PNG and profile in private storage and transfer them over a trusted channel. [WireGuard apps](https://www.wireguard.com/install/).

**Linux desktop or router.** The first Rosenpass enrollment installs the checksum-pinned official 0.2.3 release on an x86_64 Linux server. Use a reachable server endpoint with a stable public address. To select a different dedicated UDP port, set `rosenpass_port` in inventory before first enrollment. The server remembers that port for future enrollments. Allow it in your provider firewall while you use Rosenpass.

On the client, install a compatible Rosenpass binary, WireGuard tools and iproute2. Transfer `laptop.zip` privately. Run the following in a private directory on the Linux client. [Rosenpass installation guides](https://rosenpass.eu/docs/rosenpass-tool/guides/).

```bash
umask 077
unzip laptop.zip
sudo install -d -m 0700 /etc/wireguard /etc/rosenpass/laptop
sudo install -m 0600 laptop.conf /etc/wireguard/laptop.conf
sudo install -m 0600 rosenpass/{secret,public,server-public,client.toml} /etc/rosenpass/laptop/
sudo systemctl enable --now wg-quick@laptop
sudo rosenpass exchange-config /etc/rosenpass/laptop/client.toml
```

Keep the client exchange process running. For unattended operation, supervise that command with systemd after `wg-quick@laptop`, or with procd on OpenWrt. The client TOML names the WireGuard interface `laptop`. On routers using netifd, configure the same interface name, startup PSK and the endpoint-specific UDP policy route from the generated WireGuard profile. That route lets Rosenpass reach the public endpoint while the full tunnel is starting.

### Audit, revoke and rotate

Before upgrading an existing deployment, connect through the VPS management address. Revoking the peer carrying an administrator’s tunnel also revokes that tunnel. With `wg0` running, preview the public keys that would be removed, then apply the same command without `--check`.

```bash
./scripts/container playbook wireguard_disable_insecure_clients.yml --check
./scripts/container playbook wireguard_disable_insecure_clients.yml
```

Review the preview before typing `revoke-insecure/vpn` for the alias `vpn`.
Press Enter to cancel.

The audit compares the peer blocks in `/etc/wireguard/wg0.conf` with `wg show wg0 preshared-keys`. It reports public identities only.

- **Missing, invalid or all-zero PSK** on disk or in the kernel qualifies the peer for removal. Apply removes its persistent block and issues a live `wg set wg0 peer … remove`. The saved client profile remains available. Re-enrolling a removed static peer keeps its WireGuard identity and address, generates a fresh PSK and rebuilds the ZIP and QR code. Import the new profile on the device.
- **Static key mismatch** appears under `static_psk_mismatches` when the saved and live PSKs are both valid but differ. Both audit modes leave keyed peers connected. After an interrupted rotation, the old key can still work until you repeat enrollment **without** `rotate_psk` to apply the committed server key and download the updated profile. For example, run `./scripts/container playbook wireguard_client_add.yml -e client_name=phone -e pqc_mode=psk`. Import the new profile and repeat the audit. Investigate unexpected mismatches before choosing which key to keep. Rosenpass normally replaces its startup key and is excluded from this comparison.
- **Missing mode, duplicate identities and shared PSKs** are reported separately. Setup requires `# pqc_mode: psk` or `# pqc_mode: rosenpass` in every peer block, plus a unique nonzero key. For an unmanaged static peer with a unique secret, record its mode in the existing block. Replace reused keys before applying the configuration. If duplicates block individual rotations, revoke the affected clients and re-enroll them with fresh credentials.

On an existing server, rerun `make vpn-firewall-setup` and the server setup command with your existing DNS settings after resolving audit findings. UFW defaults to dropping forwarded traffic. The managed rules forward the VPN subnet to the current WAN, allow established return traffic, and masquerade traffic from that subnet. Add explicit routed rules for any other networks this host serves.

**Switching a keyed device to Rosenpass** requires fresh enrollment, including for legacy profiles without a mode. Connect through a separate management path first. Removal cuts off the old device immediately. For a managed client named `laptop`, run the following and install the new bundle on the device.

```bash
CLIENT_NAME=laptop make vpn-client-remove
./scripts/container playbook wireguard_client_add.yml -e client_name=laptop -e pqc_mode=rosenpass
```

For an existing Rosenpass client with a missing `client.toml`, repeat just the add command. The manager recovers the endpoint from the saved WireGuard route rules and keeps the original keys. If an earlier migration omitted both route rules, the same command rebuilds them from the saved `client.toml`. Install the regenerated WireGuard profile on the device. Restore the client backup if both sources are missing or the rules conflict.

Server setup installs a systemd check that rejects insecure peer configurations at boot and on restart. Use `sudo systemctl reload wg-quick@wg0` for peer-only edits. Reload preserves negotiated keys for retained peers and updates `rosenpass/server.toml`. A full interface restart uses startup keys until Rosenpass completes a fresh exchange.

**Rosenpass service and firewall.** Enrolling the first Rosenpass peer enables and starts `rosenpass.service` and allows its dedicated UDP port in UFW (default `9999`). Removing the last one stops and disables the service and removes the UFW allow for IPv4 and IPv6. The verified binary, server keys and port setting stay on disk. Static PSK clients work with Rosenpass stopped. Update any separate provider firewall yourself when the first peer joins or the last one leaves.

To apply this behavior to an existing deployment, run the following on the controller. It updates the helpers and reconciles the service and UFW rule without upgrading packages or restarting WireGuard.

```bash
./scripts/container playbook wireguard_rosenpass.yml --limit vpn
```

If a live revocation fails, the audit tries the remaining peers and reports the failed public keys. Rerun the same audit command to complete pending revocations.

To rotate one mobile PSK, use the same name and reimport the new profile or QR. The old mobile credentials stop working. A routine re-export uses the PSK in the server's peer block, even if a restored client profile contains an older PSK. To replace a Rosenpass identity, revoke the client and enroll it again.

```bash
./scripts/container playbook wireguard_client_add.yml -e client_name=phone -e pqc_mode=psk -e rotate_psk=true
```

On the VPS, verify that **each** peer shows `preshared key: (hidden)`. For a Rosenpass client, also check service health and a recent WireGuard handshake after bringing the client online. The hidden indicator alone also appears for a startup PSK.

```bash
sudo wg show wg0
sudo systemctl status rosenpass
```

Enable the VPN on the device and open a normal website. Then **on your computer**:

```bash
make vpn-server-status
```

The device should have a recent `latest handshake` and transferred data. Open
[the public IPv4 check](https://api.ipify.org) in the connected device's browser:
the displayed address must match your VPS's public IPv4 address.

To test DNS from a connected Debian/Ubuntu laptop:

```bash
sudo apt-get install -y dnsutils
dig @10.99.0.1 malware.testcategory.com A +short
dig +tcp @10.99.0.1 malware.testcategory.com A +short
dig @8.8.8.8 malware.testcategory.com A +short
dig @10.99.0.1 nudity.testcategory.com A +short
```

The first three queries must return `0.0.0.0`; the last must return a different address.
These are [harmless Cloudflare test domains](https://developers.cloudflare.com/1.1.1.1/setup/#test-1111-for-families).
An empty response or timeout does not count as a successful test.
With dnsfilter enabled, the server also rejects forwarded VPN traffic on TCP and
UDP 853 and on TCP and UDP 443 to 22 known resolver IPv4 addresses. The server
can still query Cloudflare and AdGuard. Other HTTPS destinations remain available.
On an existing filtered VPN, run `make vpn-firewall-setup` to install these rules
and `make vpn-check` to verify them. Full mode also blocks known resolver
hostnames using HaGeZi’s encrypted DNS list and nine exact DNS rules. Run
`make dnsfilter-update-resolvers` once on an existing full deployment. See
[encrypted DNS restrictions](docs/OPERATIONS.md#encrypted-dns-restrictions)
for coverage and testing.

Disable browser Secure DNS and device Private DNS if all queries should use the
VPN resolver. Apps requiring a blocked resolver may lose DNS access. Unlisted
resolvers, custom ports and traffic outside the tunnel can bypass these rules.

Generated profiles route IPv4 and IPv6 into the tunnel. This server provides IPv4
Internet access; IPv6 Internet traffic is blocked inside the tunnel. Protection when
the VPN is switched off or removed by the operating system requires your device's
Always-on VPN / kill-switch setting.

**Optional IPv4-only server.** On Debian or Ubuntu with GRUB, use
`make server-ipv6-status` and review the [boot and recovery instructions](docs/OPERATIONS.md#kernel-ipv6-policy)
before running `make server-ipv6-disable`. The command requires an IPv4 SSH
connection and confirmation. A manual reboot disables IPv6 sockets across
the server, including `::1`. Keep provider console access available. This
setting is separate from the IPv6 routes on VPN clients.

## Everyday commands and updates

In the menu, type a number and press Enter. A **>** opens a submenu.
For example, choose **DNS filtering → Filter categories → Enable ad filtering**
and confirm the server name shown in the prompt. Press `b` to go back,
`s` to switch servers, `h` to show command shortcuts and `q` to quit.
Use `make help` for the full command list. Without an interactive terminal,
`make` and `make menu` also print that list.

Interactive commands hide routine build steps and unchanged or skipped Ansible
tasks. You still see changes, reports, prompts and errors. For the full build log
and standard Ansible output, run `make vpn-check WG_VERBOSE=1` or start the
whole menu with `make menu WG_VERBOSE=1`.

To turn off color, run `make menu WG_PLAIN=1` or set `export NO_COLOR=1`
in your shell. You can combine plain text and detailed output with
`make vpn-check WG_PLAIN=1 WG_VERBOSE=1`. Redirected output stays plain.

The menu shows how long each action took. During a long check such as
`make vpn-check`, the terminal reports elapsed time every 30 seconds.
If a step fails, read the command's error above Make's final status.
In the installation wizard, fix the problem and press `r` to retry just
that step. Previous changes stay in place.

Run these **on your computer, in the project directory**:

| Task | Command |
| --- | --- |
| Check SSH and administrator access | `make check-ssh` |
| Inspect IPv6 sockets and GRUB boot policy | `make server-ipv6-status` |
| Disable kernel IPv6 on the next boot | `make server-ipv6-disable` |
| Remove the managed IPv6 boot option | `make server-ipv6-restore` |
| List devices | `make vpn-client-list` |
| Export a mobile QR image | `CLIENT_NAME=phone make vpn-client-qrcode` |
| Revoke a device | `CLIENT_NAME=phone make vpn-client-remove` |
| VPN status | `make vpn-server-status` |
| Summarize VPN health, warnings and next steps | `make vpn-check` |
| Follow logs; exit with Ctrl+C | `make vpn-monitor` |
| Configure VPN-only HTTPS administration | `make dnsfilter-admin-setup` |
| Set up HTTPS renewal on your computer via INWX | `make dnsfilter-renewal-setup` |
| Check for renewal now or disable automation | `make dnsfilter-renew` or `make dnsfilter-renewal-disable` |
| Refresh or roll back the encrypted DNS list | `make dnsfilter-update-resolvers` or `make dnsfilter-rollback-resolvers` |
| Save encrypted gateway state off the VPS | `make server-backup` |
| Authenticate and inspect a backup offline | `make server-backup-verify` |
| Recover on a fresh gateway | `make server-restore` |
| Test menus and scripted commands offline | `make cli-test` |
| Rehearse interrupted recovery on local fixtures | `make recovery-test` |
| Compare installed DNS with the project pin | `make dnsfilter-check-update` |
| Upgrade only the DNS filter | `make dnsfilter-upgrade` |
| Restore the previous DNS image, unit and SQLite snapshot | `make dnsfilter-rollback` |
| DNS filter health, settings and counters | `make dnsfilter-status` |
| Latest 100 DNS filter log entries | `make dnsfilter-logs` |
| Follow DNS filter logs; exit with Ctrl+C | `make dnsfilter-monitor` |
| Show full VPN diagnostics, routes and firewall tables | `make vpn-debug` |
| Check automatic updates | `make check-auto-upgrades` |
| Audit Python dependencies | `make audit` |
| Scan the selected server and running Podman images | `make server-security-scan` |
| Scan installed server packages only | `make server-osv-scan` |
| Scan images used by running Podman containers only | `make podman-osv-scan` |
| Review saved security reports locally | `make security-reports` |
| Review critical findings and Ubuntu advisory links offline | `make security-critical` |
| Scan Python locks and built containers with OSV | `make osv-scan` |

For destructive changes, read the warning and type the exact phrase shown.
For example, `dnsfilter-rollback/vpn` restores the previous DNS image on
`vpn` and replaces the database with its snapshot in full mode. Enter cancels.
Scripts can authorize a specific action using
[`WG_CONFIRM`](docs/OPERATIONS.md#confirming-destructive-changes).

To preview the selected server and device before revocation, use
`CLIENT_NAME=phone ./scripts/container vpn-client-remove --limit vpn --check`.
The preview leaves peers unchanged. The gateway checks eligibility during removal.

To remove a client, confirm the exact server and device shown in the prompt,
for example `vpn/phone`. Press Enter to cancel. Reassign or disable dashboard
administration before removing that device. See [revoking a client](docs/OPERATIONS.md#remove-a-client).

`make vpn-server-status` fails if it cannot read the WireGuard interface.
`make dnsfilter-status` prints its report and fails if the service is unhealthy.
Use `make vpn-check` to test routing and firewall rules.

Run `make server-backup` after enrollment, revocation and major policy changes.
Keep a copy of the encrypted `backups/*.wgbackup` file off the workstation and
store the passphrase separately. Read [Gateway backup and recovery](docs/OPERATIONS.md#gateway-backup-and-recovery)
before restoring. An old backup can reauthorize revoked peers.
If recovery stops, fix the reported error and repeat `make server-restore` on
the same replacement with the same archive. The gateway records the unfinished
step and preserves files it already installed.

If clients lose Internet access after a kernel upgrade or reboot, run
`make vpn-check` with a client connected and generating traffic. The summary
shows totals, key checks and every warning and failure for the selected server.
Redirected output stays concise and plain. Run `make vpn-debug` or
`make vpn-check WG_VERBOSE=1` for the full diagnostic report. Both modes run
the same read-only checks and return a nonzero exit code if a required check
fails. See [diagnostic details](docs/OPERATIONS.md#checking-internet-access-after-an-upgrade).

Existing servers need one setup run with the updated project to install automatic
WAN detection: `DNSFILTER=yes make vpn-server-setup` if using the DNS filter.
This also runs package updates. An interface settings change can briefly restart the VPN. Audit and migrate legacy peers first.

### DNS dashboards and installation modes

New `DNSFILTER=yes` installations get a personal dashboard at
`http://10.99.0.1:18081/` over WireGuard. Use your actual gateway IP. Each peer
can see its own recent blocks for up to 15 minutes. SQLite stores anonymous hourly
counts, rules, profiles and refreshed blocklists. Persistent collection of blocked
hostnames stays off.

For the **HTTPS admin dashboard**, point a DNS hostname to the VPN gateway and
enroll your administrator device. Run `make dnsfilter-admin-setup` from an
interactive terminal. Pick the device’s tunnel IP, choose an existing certificate
or complete a Certbot DNS challenge, and set a password. Manual DNS challenges
require manual renewal. Administration includes per-device policies, scheduled
rules, diagnostics and exception requests. See [Enable HTTPS administration](docs/OPERATIONS.md#enable-https-administration)
for certificate paths and revocation.

**Renew from your computer with INWX.** Once HTTPS works, run
`WG_SERVER=vpn make dnsfilter-renewal-setup`. Confirm the dashboard hostname
and enter your INWX credentials in the local prompts. Setup requests a certificate
and offers a twice-daily systemd user timer on Linux. An updated certificate
briefly restarts DNS. Your computer keeps the INWX credentials and ACME account
under `.container/renewal/vpn/`. Only the dashboard certificate chain and its
private key go to the gateway. Keep the computer available with an unlocked SSH
agent. Run `WG_SERVER=vpn make dnsfilter-renew` to check now. See
[controller renewal](docs/OPERATIONS.md#automatic-renewal-with-inwx) for storage,
scheduling and migration from the old gateway timer.

| Setup choice | Command |
| --- | --- |
| New full installation or keep the existing mode | `DNSFILTER=yes make vpn-server-setup` |
| Enable full mode on an existing installation | `DNSFILTER=yes DNSFILTER_MODE=full make vpn-server-setup` |
| Upstream filtering without web listeners or active SQLite storage | `DNSFILTER=yes DNSFILTER_MODE=lightweight make vpn-server-setup` |

Switching modes preserves category choices. If ads were off, run
`make dnsfilter-enable-ads` after switching to full mode to enforce the hybrid list.
Lightweight mode retains any existing database on disk. Remove admin inventory
settings before switching to lightweight mode. See [storage and peer address reuse](docs/OPERATIONS.md#full-dns-filtering).

### Upgrade DNS only

For a server already running this project's DNS filter, use the same local checkout,
inventory and SSH agent you use for other commands. This checkout pins
[dnsfilter v1.0.0](https://github.com/dryaf/dnsfilter/releases/tag/v1.0.0).
Run the read-only comparison first. It checks the reviewed project version locally
against each server, without looking up a moving release tag.

```bash
make dnsfilter-check-update
```

When the proposed release looks right, run the following. The upgrade proceeds
without another prompt, one server at a time.

```bash
make dnsfilter-upgrade
make dnsfilter-status
```

The first server build can take several minutes. The controller prints elapsed
time every 30 seconds while waiting for Ansible. Keep the terminal open.
The installed DNS service keeps running during the build. A change briefly restarts DNS and resets
in-memory counters. Repeating the upgrade skips the build and restart. Your
configuration, filtering choices, peers, keys, routing and system DNS stay in place.
An image upgrade preserves the installed mode. Full mode backs up SQLite before switching.
Check `healthy`, both VPN redirects and the UDP/TCP queries from a connected peer
in step 6, using your actual VPN gateway and expected filtering policy.

A failed switch automatically attempts to restore and verify the previous service.
To undo a **successful** change, run `make dnsfilter-rollback` and then
`make dnsfilter-status`. Rollback keeps current YAML flags and restores the previous
SQLite snapshot in full mode, including its rules, profiles and statistics. If a
deployment was interrupted or recovery failed, keep the lock and backups and
follow [DNS recovery](docs/OPERATIONS.md#dns-recovery).

### Change DNS filtering

Run these **on your computer, in the project directory**, after installing with
`DNSFILTER=yes`. These commands change the gateway defaults for all VPN clients. DNS profiles can override them for individual devices. Existing WireGuard profiles keep working.

| Filter | Enable blocking | Disable blocking |
| --- | --- | --- |
| Ads and trackers | `make dnsfilter-enable-ads` | `make dnsfilter-disable-ads` |
| Adult content | `make dnsfilter-enable-porn` | `make dnsfilter-disable-porn` |
| Malware | `make dnsfilter-enable-malware` | `make dnsfilter-disable-malware` |

Use `make dnsfilter-status` to see the selected flags, service health, counters and
VPN DNS redirect rules. Changes are validated and DNS is checked over UDP and TCP;
a failed change restores the previous configuration. A changed policy briefly
restarts DNS. Repeating an already-applied setting does not restart it. Your filter
choices survive reboot and later `DNSFILTER=yes make vpn-server-setup` runs.

The upstream policies overlap: [Cloudflare's adult-content resolver](https://developers.cloudflare.com/1.1.1.1/setup/)
also blocks malware, and [AdGuard's default resolver](https://adguard-dns.io/kb/general/dns-providers/#default)
blocks ads, trackers and phishing. Disabling the malware flag does not override
protection provided by another enabled resolver. All three flags must be off to
select only the unfiltered resolver. Explicit local rules and per-device policies can still apply.

### Check filtering from a client

Run `make dnsfilter-status` before and after the connected peer tests in step 6.
On v1.0.0, `admitted_requests_total` counts accepted questions and
`inferred_blocks_total` includes filtering replies such as `0.0.0.0`.
An NXDOMAIN response alone does not establish a block. Counters cover all clients.

`make dnsfilter-monitor` follows service events. `make dnsfilter-logs` shows recent
history. Both read the selected server. v1.0.0 omits the old per-client
block messages. Older journal entries can still contain domains and client IPs.

### Server security scans

Choose **Maintenance → Security scans** or run `WG_SERVER=vpn make server-security-scan`.
The controller checks installed distribution packages, including kernel packages,
and each distinct image used by running Podman containers. It downloads public OSV
databases and matches packages locally. Allow several minutes and enough local space
for the database cache, temporary image archives and reports.

The security overview highlights available updates, critical groups on
running and inactive kernels, affected containers, changes since the last
scan and reboot status. Run `make security-critical` to see the latest critical
groups with Ubuntu advisory links. Add `WG_SERVER=vpn` to select a saved
server or `WG_VERBOSE=1` for all matching versions and IDs. This view uses
Ubuntu priority when available and OSV severity otherwise.

The detailed report shows Ubuntu priority
alongside OSV severity and checks published fixes against cached APT security
updates. Ubuntu remediation details come from Canonical’s bulk OpenVEX feed.
The first scan after a feed change can take a few extra minutes. Check the
APT index date before acting. Scans leave package lists unchanged.

New and resolved package/advisory pairs are relative to the previous complete
scan of the same server and scope. Resolved means the scanner no longer reports
the pair. Use `make security-reports` offline or add `WG_VERBOSE=1` for all
saved findings. Interactive Make and menu scans warn on findings and succeed.
For scripting, `./scripts/container server-security-scan` returns 0 when clean,
1 for findings and 2 for an incomplete scan.
Scans never install updates or restart services. See
[scope, privacy and exit status](docs/OPERATIONS.md#server-security-scans).

### Dependency maintenance

`make osv-scan` saves JSON reports and logs under `.container/osv/run.*/`. A failing
exit status is expected while vulnerabilities remain. These reports contain no
inventory or VPN keys. See the [security review](docs/SECURITY-REVIEW.md) for the current results.

The standard `requirements.txt` and `requirements-dev.txt` files reference the full
hashed locks, so recursive OSV scans see the same Python versions as container builds.
Edit direct dependency versions in `requirements.in` / `requirements-dev.in`, then
run `make deps-lock`. `make osv-scan` checks both recursive discovery and explicit locks.

Automatic VPS updates do **not** refresh pinned controller images, Python locks or
the dnsfilter image. After updating the reviewed project pins, use
`make dnsfilter-check-update` and `make dnsfilter-upgrade` for DNS. Maintenance, dependency updates,
recovery and tests are explained in [Technical operations](docs/OPERATIONS.md).

After an interrupted DNS setup, errors may refer to recovery files or
`/run/wireguard-dnsfilter-setup.lock`. Do not delete them blindly; first check for
an active setup and inspect the current services and retained recovery state.
