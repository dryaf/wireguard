# Technical operations and recovery

For the step-by-step installation on a fresh Debian 13 VPS, use the
[quick start](../README.md). This document retains the operational details.

## Prerequisites

The local machine needs Bash, Make and Docker or Podman. Rootless Podman is preferred
when both engines are installed. Use a regular, non-root account; `CONTAINER_ENGINE`
can select another engine executable. No local Python, pip, Ansible or Galaxy
installation is needed. All Make commands that use project dependencies run inside
containers, including tests, dependency resolution and vulnerability checks.
For rootless execution with matching host-file ownership, use Podman. Docker
deployment commands assume its default UID mapping, without `userns-remap`.

The controller currently uses Python 3.14.11 and ansible-core 2.21.5. The recommended
managed host is Debian 13 with its packaged Python 3.13; for other versions consult
the [Ansible support matrix](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html).
The server playbooks use Debian/Ubuntu packages and systemd. WireGuard and the
server-side helper still run natively on the managed server.

`make build` builds the controller. Subsequent commands reuse cached build layers
and incorporate source changes. Dependencies are installed only from committed
locks, never upgraded as a side effect of a normal command.

## Setup

### Initialize
Initialize the server IP, username, and SSH port.

```shell
make init
```
The `make init` command will prompt you for the server host, server username, and SSH port (default: 22).

### SSH access

Load the deployment key into your local SSH agent, preferably a dedicated agent
containing only that key. Private key files and your home directory are not mounted
into the container. Remove `ansible_ssh_private_key_file` / `ansible_private_key_file`
entries from older inventories; authentication now uses the agent.

Verify the server's RSA host-key fingerprint through its console or your hosting
provider, then run:

```shell
make trust-host
```

Paste that independently obtained `SHA256:...` fingerprint or the complete RSA
`ssh-keygen -lf` output line when prompted. The fingerprint field is compared exactly;
malformed or ambiguous input and mismatches leave existing trust unchanged.
Verified keys are saved in `.container/known_hosts`,
which is excluded from Git and container builds. Ordinary deployment commands mount
this file read-only and require strict host-key checking. `make clean_known_hosts`
explicitly removes the inventory servers from this project-specific file.

Run `make check-ssh` before and after hardening. It uses the patched container client
to verify key-only access and, for a non-root inventory user, passwordless sudo.

You can reuse an existing verified file with `WG_KNOWN_HOSTS=/absolute/path/known_hosts`.
`WG_INVENTORY` selects another inventory file and `WG_CLIENTS_DIR` selects the export
directory. Relative paths are resolved against this project. Only the selected files
and, for exports, the output directory are mounted. Inventory sidecar directories
such as `group_vars` and `host_vars` are not mounted; keep required values in the
inventory file or pass explicit Ansible arguments.

On Linux the agent socket comes from `SSH_AUTH_SOCK`; `WG_SSH_AUTH_SOCK` overrides it.
Docker Desktop on macOS uses its `/run/host-services/ssh-auth.sock` proxy. An agent
mount permits the running deployment to authenticate with the keys loaded in that
agent, so it is provided only to commands that connect to the servers.

### VPN Server Setup
To set up the WireGuard server, run the following command:

```shell
make vpn-server-setup
```
This command first asks whether to use [dnsfilter](https://github.com/dryaf/dnsfilter)
for all VPN clients (`yes/no`, default `no`). Choosing `yes` installs or updates the
filter and enables malware blocking while allowing adult sites. Ads filtering is
off and there are no whitelist exceptions by default.

```shell
# Enable filtering without an interactive prompt.
DNSFILTER=yes make vpn-server-setup

# Use an external resolver without installing/enabling filtering.
DNSFILTER=no DNS_SERVER=9.9.9.9 make vpn-server-setup
```

Choosing `no` asks for an IPv4 DNS server (default: 1.1.1.1). The address and filter
choice are validated and passed as JSON data to Ansible.
VPN clients send DNS requests through the tunnel; the server redirects them to this resolver.
Use `10.99.0.1` only if you have separately installed a DNS service listening on that address.
The playbook preserves the host's resolver configuration and existing VPN peers when rerun.
Interface changes run in a detached systemd job, so stopping the VPN does not interrupt
the remaining setup steps on the server. If the new service fails to start, the job
restores the previous configuration and attempts to start it again. Failed runs retain
their private `/etc/wireguard/.apply-*` directory with `result.json` and, when replacing
an existing configuration, `previous.conf` for recovery. Successful runs remove it.
The setup validates DNS, subnet, port, MTU and the WAN interface before making changes.
After package installation it also checks kernel access before creating keys or
replacing the VPN configuration. Repeating setup reconciles live peers even when the
configuration file has not changed, and repairs a missing `wg0` interface.

Firewall hooks use rules tagged `wireguard-manager:wg0`. Cleanup removes only those
rules, including rules left by a failed or killed startup hook. Other firewall rules
are preserved. New hooks use `--wan auto`: at every startup and rule reconciliation,
the helper queries the local route to `1.1.1.1` and uses that interface for NAT.
This lookup sends no packets and requires no DNS. A renamed WAN is therefore
handled on the next WireGuard start, including after a reboot. Invalid/missing
routes stop the helper before it changes rules. Existing hooks with explicit
interface names remain supported. There is no background route watcher; a WAN
change while WireGuard stays running requires another hook invocation or service restart.

When AppArmor is enabled and the distribution supplies `wg-quick` or
`usr.bin.wg-quick`, setup adds a confined child profile for the firewall hook through
the distribution's local customization file. It preserves existing local rules,
compiles the policy before loading it, and checks the actual helper transition and
firewall permissions without changing rules. A failed check restores the previous
local policy. This happens before deploying DNS or changing VPN configuration. Disabled profiles
are respected. Custom profiles without the expected local include require explicit
integration. This follows the [AppArmor local override workflow](https://apparmor.dev/monitoring/denial_quick_guide/).

If setup reports a WireGuard service failure, use the VPS provider console to run:

```shell
sudo journalctl -u wg-quick@wg0 -n 60 --no-pager
sudo journalctl -k --grep='apparmor=.*DENIED' -n 30 --no-pager
```

An AppArmor denial for `wireguard_firewall.py` explains an exit status of 126 even
when Unix file permissions are correct. Rerun the updated `DNSFILTER=yes make
vpn-server-setup` to install the policy and retry setup. A receipt that has not yet
been written while the detached setup job is running is normal.

Debian security updates are matched by release codename and origin rather than a
moving suite name. Ubuntu-only packages are installed only on Ubuntu. Fail2Ban uses
the systemd journal, including on servers without `/var/log/auth.log`.

### Optional DNS filtering

The optional installer supports amd64 and arm64 Debian/Ubuntu servers. It installs
root-managed Podman and builds [dnsfilter v1.0.0](https://github.com/dryaf/dnsfilter/releases/tag/v1.0.0)
at commit `ce31607b692053742745d29cb282612fbd72ab7b`.
The [source archive](https://codeload.github.com/dryaf/dnsfilter/tar.gz/ce31607b692053742745d29cb282612fbd72ab7b)
has SHA-256 `688a831dca857e481cb8e81384e5d2336c9dbbddcf210e5234184cb9d7a030da`.
The build checks the archive before extraction. The Go 1.27.5 builder and
Distroless runtime are pinned by digest in `Dockerfile`. This project retains
`x/net` v0.65.0, `x/sys` v0.51.0, `x/crypto` v0.61.0 and `x/text` v0.45.0 with
explicit checksums. The v1.0.0 source already pins `x/sync` v0.25.0. The build
verifies the downloads, runs upstream tests offline and checks that the resulting
module files stay unchanged. No Go toolchain runs directly on the host.
The server build context contains only this pinned recipe.
The build is capped at 1 GiB of memory. Allow additional RAM for the OS and disk
space for the Go builder image and build cache. Even with storage disabled,
the executable includes SQLite. The offline Go steps use one worker, a 512 MiB
soft Go memory limit per process and matching compiler flags to reuse the
dependencies built during tests. The DNS service has a 768 MiB limit in full mode and 256 MiB in lightweight mode.

The `wireguard-dnsfilter.service` system unit supervises Podman. The DNS process runs
inside a container as UID/GID 65532, with a read-only filesystem, all capabilities
dropped, no privilege escalation, and memory/PID limits. The DNS configuration is read-only.
Full mode mounts the data volume and, when configured, read-only HTTPS credentials.
Host networking preserves client addresses. The DNS container receives no SSH
agent, WireGuard keys or container engine socket.

DNS listens on port **1053**, protected on both IPv4 and IPv6 to allow only `wg0`
and loopback. The application additionally restricts clients to the configured VPN
subnet. Metrics listen on `127.0.0.1:18080`. These ports must be available before the
first installation; the host's system resolver and privileged-port settings stay intact.

All IPv4 UDP/TCP port 53 traffic arriving through `wg0` is redirected to the filter at the
actual VPN gateway, including requests addressed to another DNS server. Existing
profiles generated by this project already use that gateway and need no re-export.
If the filter or its upstream fails, the lookup fails. Separate
[encrypted DNS restrictions](#encrypted-dns-restrictions) block common ways to
bypass port 53. Other VPNs and direct IP connections still need client policy.

The default malware resolver is [Cloudflare's malware-only service](https://developers.cloudflare.com/1.1.1.1/setup/)
at `1.1.1.2` over HTTPS. For explicit policy
changes, use `make dnsfilter-enable-malware`, `make dnsfilter-disable-malware`,
`make dnsfilter-enable-porn`, `make dnsfilter-disable-porn`, `make dnsfilter-enable-ads`
and `make dnsfilter-disable-ads`. The playbook also accepts boolean
`dnsfilter_block_malware`, `dnsfilter_block_porn` and `dnsfilter_block_ads` variables
as explicit setup overrides. Without overrides, later setup runs preserve the flags
from the installed configuration. A new full installation enables malware and
ad filtering. A new lightweight installation enables only malware filtering.
Adult filtering is opt-in in both modes.
For example, direct noninteractive execution also supports:

```shell
./scripts/container playbook wireguard_server_setup.yml \
  --extra-vars '{"dnsfilter_enabled":true,"dnsfilter_block_malware":true,"dnsfilter_block_porn":false}'
```

Configuration is validated before activation, then DNS is probed over UDP and TCP.
VPN routing changes only after those checks pass. A failed DNS deployment restores
the previous files and service state; a subsequent VPN setup failure restores the
previous DNS policy too. Incomplete recovery retains the private `.deploy-*` directory
under `/etc/wireguard-dnsfilter` and reports its path. Choosing `no` on a later setup
uses the selected external resolver; it does not uninstall an existing filter service.
Use `make vpn-monitor` to follow the service logs alongside WireGuard.

`make dnsfilter-status` reads the saved policy, service state, local `/health` and
`/metrics` endpoints, managed port-53 redirects and encrypted DNS restrictions.
It makes no configuration changes. A running filter without VPN redirect rules does not mean
VPN clients use that filter; this can happen after setup with `DNSFILTER=no`.
An unhealthy service is reported as `healthy: false`; this diagnostic command's exit
status is not a substitute for reading the health field.

Category commands use the same deployment lock, candidate validation, UDP/TCP probe
and rollback path as installation. They reuse the immutable image in the installed
managed systemd unit, preserve the other configuration fields and service definition,
and do not install packages or rebuild the server image. Enabling ads on an older
configuration adds the AdGuard HTTPS resolver if absent. A semantic no-op retains
the original configuration bytes and does not restart a healthy running service.
After success, the command displays the current status. `--check` on the management
playbook shows the existing configuration without applying a change.

Cloudflare Family blocks adult content and malware together; AdGuard's default
resolver also blocks trackers and phishing. Filter flags select these resolver
policies and are not three independent domain lists. All three flags off selects
only the unfiltered resolver. Changes restart DNS briefly and clear its cache and counters.

`make dnsfilter-logs` reads the latest 100 journal entries; `make dnsfilter-monitor`
follows them until Ctrl-C. These commands select the first inventory server and use
`sudo -n` when the SSH administrator is not root. Journal selection includes both
the systemd service and `CONTAINER_NAME=wireguard-dnsfilter`, because Podman's conmon
may log from a separate scope. Historical container entries remain available after
a managed restart, subject to the system journal's retention policy.
No new logging endpoint or public metrics port is exposed.

On v1.0.0 the journal omits individual DNS decisions. Keep old logs private.
Legacy `blocked_total` includes NXDOMAIN and excludes cache hits. Prefer
`confirmed_blocks_total` (explicit policy evidence), `inferred_blocks_total`
(e.g. unspecified addresses from filtering resolvers) and `resolution_failures_total`.
Test known domains from a peer to confirm the policy actually in use.

### Encrypted DNS restrictions

Both full and lightweight installations with the managed dnsfilter redirect
(`--dns-port 1053`) apply the following rules to IPv4 traffic forwarded from
`wg0`. They precede UFW forwarding rules, including established connections.

| Destination | Result |
| --- | --- |
| TCP or UDP 53, any IPv4 address | Redirect to the VPN gateway on port 1053 |
| TCP or UDP 853, any IPv4 address | Reject DNS over TLS and DNS over QUIC on their usual port |
| TCP or UDP 443, listed resolver IPs | Reject all connections to those addresses on that port, including HTTPS and HTTP/3 |
| Other HTTPS destinations | Continue through the normal forwarding policy |

The [address list](../files/wireguard_firewall.py) contains individual resolver
addresses from [Cloudflare](https://developers.cloudflare.com/1.1.1.1/ip-addresses/),
[Google](https://developers.google.com/speed/public-dns/docs/using),
[AdGuard](https://adguard-dns.io/en/public-dns.html) and
[Quad9](https://docs.quad9.net/services/). It ships with the firewall helper.
Changes to provider addresses require a helper update. No shared CDN ranges
are blocked. The host-network dnsfilter service uses the server's own output
path, so upstream HTTPS resolution and list downloads remain available.

Full setup also registers [HaGeZi’s encrypted DNS list](https://github.com/hagezi/dns-blocklists#doh)
as `wg-hagezi-doh` in the running filter. The service refreshes the source on
its normal schedule (24 hours by default). This blocks known hostnames on shared
hosting without denying other sites at the same IP address. Hybrid and local
profiles use their selected lists. Profiles with ad filtering off or upstream-only
skip public lists. Nine separate exact denies cover common Cloudflare, Google,
AdGuard and Quad9 names even in those modes. Existing exact exceptions are
preserved. Whitelists or profile overrides can still allow a name. Lightweight
mode gets only the firewall restrictions.

For an existing filtered VPN, run the following from the controller. The first
command reapplies the managed UFW policy and refreshes the running VPN rules.
Keep an independent SSH connection available. A DNS image upgrade alone leaves
the installed firewall helper unchanged.

```bash
make vpn-firewall-setup
make dnsfilter-update-resolvers   # full mode only
make vpn-check
make dnsfilter-status
```

Check `encrypted_dns_source` for the enabled revision, entry count and any
download errors. Setup installs missing rules and sources after the VPN is up.
An unsuccessful refresh leaves the previous revision in use. For a bad update,
`make dnsfilter-rollback-resolvers` switches to the previous revision if one
exists. It keeps the exact denies and normal update schedule. To verify the
hostname policy from a connected peer, expect `NXDOMAIN` from
`dig @10.99.0.1 cloudflare-dns.com A` and the same query with `+tcp`. Clear
cached answers before testing browsers. A connection to a cached, unlisted IP
can still succeed. Use managed device policies for browser Secure DNS, Private
DNS and always-on tunnel settings where those controls are required.

Check for a pass on **VPN encrypted DNS restrictions** and inspect
`vpn_encrypted_dns_restrictions` alongside both DNS redirects. From a connected
peer, test the gateway, port-53 interception, direct HTTPS to a listed resolver
and an ordinary website.

```bash
dig @10.99.0.1 example.org A
dig @8.8.8.8 malware.testcategory.com A
curl -4 --noproxy '*' --connect-timeout 5 -I https://1.1.1.1/
curl -4 --noproxy '*' --connect-timeout 5 -I https://example.org/
```

Expect a normal DNS answer, a blocked test name with malware filtering enabled,
a rejected connection to the resolver and an HTTP response from the ordinary
site. Firewall rejections happen before dnsfilter and do not appear in the
dashboard's recent DNS blocks. Clients configured to require a specific
encrypted resolver may need to switch to the VPN's DNS settings.

These rules follow the VPN's DNS selection independently of filter categories.
Stopping the interface or switching to an external DNS server with
`DNSFILTER=no` removes the restrictions. The managed VPN provides IPv4
forwarding only. The server cannot enforce DNS for traffic that stays on the
client's LAN. Unlisted HTTPS resolvers and nonstandard ports remain possible.

### DNS-only upgrades

Lightweight v0.1.0, v0.9.0 and v0.9.1 installations can upgrade directly to v1.0.0. The previous WireGuard
build of v0.9.0 already used Go 1.27.5 and `x/net` v0.65.0, covering
[GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051). The new upstream revision
and image labels still trigger one DNS restart. The configuration is unchanged.

Use the usual SSH agent, verified host keys and inventory from your workstation.
Only initial installation requires `DNSFILTER=yes make vpn-server-setup`.
Full setup can rerender DNS settings and change VPN state. For an existing managed
service run these commands individually, reviewing the comparison before upgrading.

```shell
make dnsfilter-check-update
make dnsfilter-upgrade
make dnsfilter-status
```

The controller runs `wireguard_dnsfilter.yml` one inventory server at a time.
To rehearse on one server, select its inventory with `WG_INVENTORY` or run
`./scripts/container dnsfilter-check-update --limit staging` followed by
`./scripts/container dnsfilter-upgrade --limit staging`. The update check only reads
local server metadata and the pinned recipe. It neither builds nor contacts a
release discovery API. Ansible `--check` also stops at the preview.

1. The installer recognizes v0.1.0 by its exact OCI revision, even without a
   version label. It checks the managed unit, immutable image, entrypoint,
   container receipt and service metadata. A hash of the DNS build stages detects
   security rebuilds at the same release. A matching installation is probed
   without rebuilding, saving a duplicate backup or restarting.
2. The apply step takes the same lock as setup and category changes and rechecks
   the plan and policy digest. Only the Dockerfile enters the server build
   context. Allow room for the build cache, two recovery sets and one pending
   archive. Until cutover the original service keeps running.
3. Validators get a read-only bind of the original YAML, no network and the
   service's non-root restrictions. v0.1.0 supports `-checkConfig` only. v1.0.0
   also runs `-checkPolicy`. Upstream `-checkGateway -wg` requires port 53.
   Instead the project verifies the wildcard listener on 1053, loopback metrics,
   the actual wg0 network and both managed port 53 DNAT rules with read-only checks.
   The unit retains its existing IPv4/IPv6 DNS port guard. No package install,
   peer, key, routing, unrelated firewall, SSH or system resolver change is part
   of this operation.
4. Before replacing the unit the module verifies the old service and saves its
   exact unit, configuration and OCI archive with checksums. Full mode also
   stops the writer and saves a verified SQLite snapshot before activation. It validates the
   archive's manifest, configuration ID and layer digests. The replacement unit
   differs only in the image ID. No systemd enablement change is required.
5. The host checks the managed container name, ID, image, label, socket owner,
   loopback HTTP health, UDP/TCP root NS responses and stable active service.
   A failed activation triggers restoration and the same checks. A successful
   switch publishes the recovery set and retains the two newest verified sets.
   The running config file is never rewritten.

Check `make dnsfilter-status` for health and both redirects. On a connected peer
use the gateway from the peer's VPN DNS setting. These commands test the example
network. Substitute your own gateway address.

```shell
gateway=10.99.0.1
dig @"$gateway" example.org A
dig +tcp @"$gateway" example.org A
dig @"$gateway" malware.testcategory.com A
dig +tcp @"$gateway" malware.testcategory.com A
```

Expect working answers over both transports and filtering consistent with your
selected flags. Local probes cannot establish that a real peer uses the tunnel.

### DNS recovery

**If the compiler was killed during the build**, the workflow has not yet
switched services. No rollback is needed. Check `make dnsfilter-status` from
your workstation. On the server, check for memory pressure around the failure.

```shell
free -h
sudo journalctl -k --since "1 hour ago" --no-pager | grep -Ei 'oom|out of memory|killed process'
```

An empty result does not rule out a memory limit. Retry `make dnsfilter-upgrade`
with the current build recipe when adequate memory is available. If this keeps
happening, review the server's available RAM and other workloads before retrying.
The elapsed time printed by the controller covers the whole Ansible run.

To reverse a successful switch, run `make dnsfilter-rollback`, then
`make dnsfilter-status` and the peer checks above. The newest verified previous
image and matching service unit are used. A missing image can be reloaded from
the local archive without downloading anything. The current policy must validate
with that image. The current YAML flags stay in place. In full mode the
database reverts to the snapshot from before the image change. A healthy
displaced release is itself saved, so another rollback can reverse the switch.
Check the preview with `./scripts/container dnsfilter-rollback --check` if unsure.

If the command reports a lock or incomplete recovery, stop other changes.
Use the VPS console or an existing administrative SSH session. Keep the following
output and backups private.

```shell
sudo systemctl status wireguard-dnsfilter --no-pager
sudo journalctl -u wireguard-dnsfilter -n 50 --no-pager
sudo ls -la /run/wireguard-dnsfilter-setup.lock /etc/wireguard-dnsfilter
sudo ls -la /etc/wireguard-dnsfilter/recovery
```

Check whether another operator, automation or remote build is still active.
Do not interrupt it or remove its lock. Preserve the entire recovery directory,
especially `pending`, and any `.deploy-*` directories. The latter belong to full
setup or policy changes and may require separate file and VPN recovery. The lock
lives in /run and can disappear on reboot. A persistent `pending` set blocks new
upgrades, setup and policy changes even then.

Only after confirming the operation has ended and securing the retained files,
remove a stale **empty** lock on the server with
`sudo rmdir /run/wireguard-dnsfilter-setup.lock` if present. For an interrupted
image change with `pending`, run `make dnsfilter-rollback` from the workstation.
It prioritizes that set and verifies it before restart. Without `pending`, inspect
the installed version and health before retrying. If checksums, unit ownership or
recovery checks fail, keep the evidence and resolve the reported problem before
retrying. Never substitute a mutable image tag or delete the recovery tree.

### Full DNS filtering

New `DNSFILTER=yes` installations use full mode. The service runs with a read-only
root filesystem and an isolated writable directory, `/var/lib/wireguard-dnsfilter`
(UID/GID 65532, mode 0700). It stores SQLite schema 7, rules, profiles, list
revisions, update history and 90 days of anonymous hourly counts. Collection of
blocked upstream hostnames is off. Protect the volume and recovery copies.

The first setup uses a one-off Podman process to download the
[HaGeZi Normal preset](https://github.com/dryaf/dnsfilter/blob/v1.0.0/docs/local-filtering.md).
Allow outbound DNS to `1.1.1.1:53` for list bootstrap and HTTPS to the list CDN
and upstream resolvers. The importer takes the SQLite lock and opens no listeners.
If it fails, check outbound connectivity and retry setup. The policy check runs
without networking against a private copy. Hybrid mode answers list matches locally
and checks misses with Cloudflare and AdGuard over HTTPS when ads are enabled.
The service refreshes the list daily and retries failures after 30 minutes.
Disabling ads skips the list and ad resolver. Custom rules can still apply.

When wg0 has no gateway address yet, setup starts and verifies DNS first, applies
WireGuard, then enables web listeners. A failed web start falls back to DNS with
the web section removed. Check the service log, correct the error and repeat
server setup. On boot the full service starts after wg-quick. Keep TCP 18081 and
18443 free at the VPN gateway and closed to the Internet. The service installs
destination-specific input guards even without UFW.

Connect a peer and visit `http://10.99.0.1:18081/` using the gateway IP from its
profile. The page uses WireGuard for transport privacy. It shows activity for
the source tunnel address, including up to 50 blocked names for 15 minutes in
memory. Devices sharing one tunnel address share this view. The service resets
this history on restart. Admins can review domain exception requests only when
HTTPS administration is configured.

The peer manager reserves retired addresses in `/etc/wireguard/.dnsfilter-reserved`
when a DNS volume exists, including after switching to lightweight mode. This
prevents a new device inheriting admin access, profiles or history. Before manually
releasing an address, remove its admin grant and profile assignments, restart DNS
to clear memory and review any backups that could restore these permissions. Edit
the reservation file only when no peer changes are in progress.

### Enable HTTPS administration

With full mode running, enroll the administrator’s device and point a dedicated
DNS hostname such as `admin.example.com` at the VPN gateway. In an interactive
terminal on your computer, run the following command using your usual SSH agent.

```bash
make dnsfilter-admin-setup
```

1. Select the inventory server if there is more than one. Enter the DNS hostname
   without a scheme, port or path. Select your device’s VPN IP from the list of
   enrolled individual IPv4 addresses. Check the address in the device’s WireGuard
   profile. Selecting a different peer replaces the previous administrator grant.
2. Select a certificate source as described below. Keep all public web ports closed.
3. Enter and confirm a unique single-line password of 12 to 1024 bytes. Input is
   hidden. You can retry invalid or mismatched entries at the same prompt. When
   a hash exists, press Enter to keep it. If you exit after Certbot issues a
   certificate, rerun setup with the same hostname and choose `certbot` to skip
   the DNS challenge. The controller sends a new password over verified SSH
   to the running filter’s `-hashPassword` command on standard input. The private
   key stays on the server. Keep passwords and private keys out of inventory.
4. Open `https://admin.example.com:18443/admin` with your own hostname from the
   selected device while connected to WireGuard. Confirm another peer cannot
   reach the page. Check `make dnsfilter-status` for the administration origin.
   The [dashboard guide](https://github.com/dryaf/dnsfilter/blob/v1.0.0/docs/dashboard.md)
   covers profiles, schedules, list management and exception requests.

The command uses the installed image and saved DNS policy. Changes briefly
restart DNS and trigger UDP/TCP checks. If startup fails, the transaction attempts
to restore the previous credentials, policy and service unit. Certbot issuance
and packages are separate and remain on the server.

#### Certificates and renewal

- **certbot** copies the gateway’s existing `/etc/letsencrypt/live/<hostname>/fullchain.pem`
  and `privkey.pem`. After a renewal, rerun setup and select `certbot` to deploy the
  updated pair before the old one expires.
- **installed** reuses `admin.crt` (full chain) and `admin.key` (unencrypted key)
  under `/etc/wireguard-dnsfilter/admin`. For externally issued certificates,
  provision that directory as root, group 65532, mode 0750 and the files as root,
  group 65532, mode 0640. Keep unrelated files out of this read-only mount.
  Ensure the selected device trusts the issuer.
- **issue** runs [Certbot’s manual DNS challenge](https://eff-certbot.readthedocs.io/en/stable/using.html#manual).
  When no pair exists, setup offers this option directly. Approving it installs
  Certbot from the gateway’s package repositories if needed. Follow the prompts
  and publish the exact TXT value at `_acme-challenge.<hostname>`. Leave the
  gateway A record in place. Wait for the TXT record to propagate before continuing.
  Public certificates disclose the hostname in certificate transparency logs.
  **Manual DNS challenges do not renew automatically.** Rerun setup and choose
  `issue` before expiry, or use a DNS provider plugin for automated issuance and
  renewal. Expired credentials can prevent DNS startup.

#### Automatic renewal with INWX

Once the administrator dashboard works, run `make dnsfilter-renewal-setup`
from an interactive terminal. This option requires a zone managed through the
[INWX DNS API supported by Lego](https://go-acme.github.io/lego/dns/inwx/).
Keep the A record pointing to the private gateway. Review the subscriber terms,
then enter an ACME contact email and dedicated INWX credentials. Grant only the
DNS access this zone needs. If required, use the TOTP seed, which grants the
server the ability to generate codes. Keep these values out of the inventory,
shell arguments and Git. The controller sends them on SSH stdin. The gateway
stores them in `/etc/wireguard-dnsfilter/renewal/inwx.json` with mode 0600,
outside the container mount.

Setup installs the packaged Lego client and requests a separate Let's Encrypt
certificate via DNS-01. It leaves the existing Certbot lineage intact. Lego
handles TXT creation and cleanup. No public HTTP listener is required. A
persistent systemd timer checks twice daily with random delay and renews within
30 days of expiry. Only a changed pair triggers a DNS restart. The helper checks
the chain, hostname, validity and private key before deployment and restores
the previous pair if the DNS health or UDP/TCP probes fail.

```bash
make dnsfilter-renew          # check now, including deployment of pending Lego output
make dnsfilter-status         # inspect certificate_expiry and certificate_renewal_timer
make dnsfilter-renewal-disable  # confirm to stop checks and delete the INWX settings
```

Check `sudo journalctl -u wireguard-dnsfilter-renew.service` on the gateway for
timer failures. Check the provider account, time, DNS delegation and outbound
connectivity. If `renewal/pending` remains after an interruption, stop changes
and preserve both the installed files and staged originals. Check the matching
pair and DNS health before clearing recovery files. Re-run setup after changing
the administrator hostname or provider credentials. Disabling renewal leaves
the installed certificate and Lego account on disk. Revoke obsolete provider
access and protect older backups containing the credentials.

#### Retrying a failed DNS challenge

If Certbot reports `NXDOMAIN` or an incorrect TXT value, rerun
`make dnsfilter-admin-setup`. Leave Certbot open at the DNS prompt. Update the
TXT record with the value from **this run**. For `admin.example.com` in a DNS
editor that appends `example.com`, the record name is `_acme-challenge.admin`.
Keep the A record unchanged.

In another terminal, substitute your full hostname in both commands.

```bash
dig @1.1.1.1 +short TXT _acme-challenge.admin.example.com.
dig @8.8.8.8 +short TXT _acme-challenge.admin.example.com.
```

Wait until both answers include the current value before pressing Enter.
Other resolvers may still have cached older answers until the previous TTL
expires. Remove the challenge TXT value after successful issuance.

#### Inventory settings and revocation

The guided command saves the grant on the gateway and leaves inventory unchanged.
If you also use `dnsfilter_admin_peer` and `dnsfilter_admin_hostname` in inventory,
keep both aligned with your choices. A later server setup applies those values.
Removing both inventory settings preserves the saved grant. To revoke access,
remove the hostname, set `dnsfilter_admin_peer=disabled` and run
`DNSFILTER=yes make vpn-server-setup` before retiring the device. Confirm that
administration is off and remove the override.

### SQLite upgrades and recovery

Use `make dnsfilter-upgrade` to change the binary of an existing full installation.
Server setup reuses its installed image. Before cutover, the release workflow runs
`-checkPolicy` on a disposable copy, stops the writer and uses the installed binary's
`-backupDatabase` to create a verified snapshot including committed WAL data. Allow
space for the 512 MiB temporary validation filesystem, database growth and backups.
Back up the recovery sets and admin credentials separately on protected storage.
An image upgrade snapshot does not replace regular off-host backups.

A rollback keeps current YAML settings and restores the matching SQLite snapshot.
Later dashboard changes and statistics roll back too. The displaced volume stays
under `/var/lib/wireguard-dnsfilter.previous-*` for manual recovery. Keep the
database and its journals together. Never copy just the main file of a running
database. Changing modes or changing listener bindings can make an old recovery
unit incompatible. Review `./scripts/container dnsfilter-rollback --check` before
a manual rollback.

For a later release, review the release notes and compatibility first. Update the
Dockerfile archive URL, SHA-256, OCI revision and version together. Resolve and
pin any new Go sums without relaxing the offline test or module checks. Run the
local and security checks below and rehearse upgrade and recovery with a staging
peer before updating production.

### Gateway backup and recovery

#### Save and verify

```bash
make server-backup
make server-backup-verify
```

Select the gateway and enter a unique passphrase of at least 16 characters.
Use a password manager and keep a separate recovery copy of the passphrase.
The controller streams the snapshot over verified SSH, encrypts it with
AES-256-GCM and a fresh scrypt salt, then authenticates and inspects the saved
data before publishing a mode-0600 file in `backups/`. Copy it to separate
protected storage. The verification command prompts for a numbered archive
and runs without network, inventory or agent access inside the cached controller.
The controller build itself may need network access if layers are missing.

The archive includes the WireGuard interface and key, peers, saved profiles,
Rosenpass identities, reserved addresses, DNS YAML, an online SQLite snapshot
including committed WAL data, dashboard credentials, Lego state and any stored
INWX credentials. It remembers the project’s disabled automatic-update setting.
Active enrollment, revocation and DNS recovery conflicts stop the backup.
Verification checks the dashboard hostname against the certificate, checks the
private key and password hash, and requires the administrator address to belong
to an enrolled peer. Stored renewal credentials must name the same hostname.
This offline check cannot confirm public trust or log in to the DNS provider.
Avoid simultaneous maintenance. The controller supports up to 192 MiB of
uncompressed file content and uses its private temporary filesystem for checks.

This covers the project-managed VPN stack. Keep the matching repository
revision, inventory and SSH access separately. Preserve unrelated services,
custom OS files, Certbot accounts and image rollback sets independently.
The archive excludes operating system images, SSH host keys, running sessions
and controller-only exports. Rebuilding services requires package repositories
and the pinned source downloads.

#### Recover to a replacement VPS

1. Use a fresh supported Debian or Ubuntu host with Python 3, systemd and
   independent console access. Use x86-64 for Rosenpass. Install your SSH public
   key, update the local inventory, verify the replacement host fingerprint
   with `make trust-host` and run `make check-ssh`. Keep the old gateway offline.
2. Place the trusted archive in `backups/` and run `make server-backup-verify`.
   Confirm that the backup postdates revocations. If it predates any, block
   incoming VPN traffic at the provider until you revoke those peers again.
3. Run `make server-restore`. Select the replacement and archive, unlock it and
   type the requested confirmation. The command refuses existing VPN state.
   It enables UFW for the selected SSH and VPN ports. For a full DNS deployment
   it also protects the dashboard ports before copying the service files.
   Opt in to project OS and
   SSH hardening only with verified key access. This also installs Fail2Ban and
   limits SSH to the inventory user.
4. Recovery stages private files, rebuilds services with the saved network
   settings, starts configured renewal and runs VPN diagnostics. An expired
   admin certificate leaves HTTPS and automatic renewal off while VPN and DNS
   recover. Run `make dnsfilter-admin-setup` to install a valid pair. If you
   use INWX, run `make dnsfilter-renewal-setup` to enable renewal again.
5. Check `make vpn-client-list`, `make vpn-check` and, for filtered gateways,
   `make dnsfilter-status`. Update public endpoint DNS or client endpoint IPs
   if they changed, including Rosenpass routes. Verify a handshake, DNS over both
   transports, internet access and dashboard permissions from a real peer.
   Reboot and repeat the checks. Take a new backup after any access changes.

#### Resume an interrupted recovery

Keep the original archive. Confirm that the previous command has stopped,
correct the reported problem and rerun `make server-restore` with that archive
on the same replacement. Confirm the target again. The gateway remembers the
firewall or hardening choice and repeats the first unfinished step.

| Interrupted step | What happens on retry |
| --- | --- |
| Firewall or hardening | Reapply the selected playbook. Verify console and SSH access first. |
| File transfer | Send the archive again and verify its checksum. Keep directories already installed if their identities and contents still match. |
| Service setup | Rebuild from installed files, including the saved dashboard policy if the temporary DNS listener was still in use. |
| Renewal or diagnostics | Repeat the unfinished operation without copying the database or peer registry again. |

The root-only checkpoint at `/etc/.wireguard-restore.json` records the archive
fingerprint, step and installed file identities. A different archive, replaced
state directory or changed server key stops recovery. Preserve the checkpoint
and investigate unexpected changes from the provider console. If DNS setup
reports a retained lock or pending rollback, resolve that deployment first.
Avoid concurrent administration until recovery finishes. The checkpoint blocks
new backups until the final diagnostics succeed. After completion a new restore
refuses the occupied host. If SSH disconnected during final confirmation, check
the gateway and its diagnostics before attempting another restore.

### Firewall Setup
Secure the server by blocking external access to sensitive ports (like DNS:53 and Web:8080) while allowing VPN clients and SSH.

```shell
make vpn-firewall-setup
```

Firewall setup and server hardening share the same policy. A guard in UFW's IPv4 and
IPv6 before-rules blocks public UDP/TCP 53 and TCP 8080 even when older UFW rules allow
them. Loopback, `wg0`, the configured SSH TCP port, and the WireGuard UDP port are
exempt. These files run before UFW user rules; `ufw status` does not display their
contents. Use `ufw show raw` to inspect the loaded rules, as described in the
[UFW framework documentation](https://manpages.ubuntu.com/manpages/noble/man8/ufw-framework.8.html).

### Server Hardening
The recommended installation includes the pinned `devsec.hardening` roles,
key-only SSH, Fail2Ban and the shared UFW policy via `server_hardening.yml`.

```shell
make server-hardening
```

The SSH role refreshes systemd's unit definitions when it switches from socket
activation to a continuously running SSH service. This prevents a removed socket
dependency from remaining in systemd's cache. After applying the SSH configuration,
hardening closes its old control connection and verifies a fresh connection before
continuing with Fail2Ban and firewall setup.

#### SSH recovery after a failed socket migration

If an earlier run failed with `Unit ssh.socket is masked` and new SSH connections
are refused, open your VPS provider's web or serial console. Run these commands
**as root on the VPS**:

```bash
install -d -o root -g root -m 0755 /run/sshd &&
/usr/sbin/sshd -t &&
systemctl daemon-reload &&
systemctl enable --now ssh.service
```

The configuration check must succeed before the service starts. `daemon-reload`
refreshes the dependency graph after the old socket links have been removed;
see the [systemd documentation](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html#daemon-reload).
The intended state is `ssh.service` active and enabled, with `ssh.socket` masked.

Then run **on your computer**, using this updated checkout:

```bash
make check-ssh &&
make server-hardening &&
make check-auto-upgrades
```

Keep the provider console open until the SSH check succeeds. If the recovery
command fails, inspect `systemctl status ssh.service --no-pager` and
`journalctl -u ssh.service -n 60 --no-pager` in that console.

For additional Ansible options, use the same container launcher:

```shell
./scripts/container playbook server_hardening.yml --check --diff
```

## Checking Internet access after an upgrade

With the SSH agent loaded and a VPN client connected and generating traffic, run:

```shell
make vpn-check
```

`make vpn-debug` is an alias. Both use the normal inventory, verified SSH host keys
and sudo access. The checks leave server configuration, firewall rules and services
unchanged; Ansible transfers and removes a temporary diagnostic script. No server
private keys, preshared keys or raw WireGuard configuration are printed.

The report continues after failed checks, then returns a nonzero exit status if
any required check failed. The final error repeats the specific `FAIL` findings;
if the diagnostic crashes or cannot start, it shows the process output instead.
The normal SSH `Shared connection ... closed.` message is omitted from that error.
It includes:

- Running kernel, WireGuard service and boot enablement; module information if `wg0` is missing.
- Live interface state, address, MTU and listen port compared with `/etc/wireguard/wg0.conf`.
- Runtime global and per-interface IPv4 forwarding, IPv6 forwarding and reverse path
  filtering values (see the [kernel sysctl reference](https://docs.kernel.org/networking/ip-sysctl.html)).
- Forwarding definitions and their file/line locations in sysctl and UFW settings.
  Disabled definitions produce warnings; the report does not simulate boot-time
  precedence, masked files or later service overrides.
- Routing tables/policy and the current WAN interface compared with the managed hook.
- Firewall backend, forwarding/NAT counters, UFW policy and native nftables rules.
  Managed forwarding, masquerade and UDP/TCP DNS redirect rules are checked individually.
- DNS filter service and local health when the managed hook uses port 1053;
  server resolver lookup and a count of recent client handshakes.

Start with the `FAIL` entries and their `Next` hints. Disabled forwarding, missing
managed NAT rules and a changed WAN name are reported explicitly. An inactive
service points to the current boot's WireGuard and kernel/AppArmor journals. Inspect
these privately: startup errors can include configuration secrets. Apply repairs
only after reviewing the findings; this command does not attempt automatic recovery.

If the managed hook still names an old WAN interface (for example `eth0` while the
current route uses `ens3`), a masquerade rule for the old name cannot translate
traffic leaving the current WAN. The check validates NAT against the current
Internet route, so the obsolete rule does not count as a pass. Deploy the updated
helper and `--wan auto` hook once with `DNSFILTER=yes make vpn-server-setup` on
installations using the DNS filter. It preserves peers and installs the AppArmor
permissions for route discovery. Later interface renames are resolved at startup;
they do not require repeating the full setup. This migration runs package updates
and may briefly restart the VPN. Use the original DNS settings for installations
without the filter. Then run `make vpn-check` again and test a connected client.

Missing optional tools, idle peers and unsupported/legacy firewall hooks produce
warnings. For legacy hooks, inspect the displayed rules manually. Rule presence
does not establish that earlier UFW/nftables rules permit traffic or that return
packets are accepted. Provider firewalls also need separate review. The DNS health
and lookup checks run on the server and do not prove client DNS redirection works.
From a connected client, test a public IPv4 address, a DNS lookup and a website;
then rerun the check to compare firewall counters and handshakes.

## Managing VPN Clients

To add, remove, list, or generate QR codes for VPN clients, use the following commands:

### Add a Client
```shell
make vpn-client-add
```
The command will prompt you to enter the client name and protection mode. New names must contain 1-15
letters, digits or `_.+=-` and start with a letter or digit. `wg0` is reserved for
the server. Existing safe names, including longer names and names such as `sal.mac`,
remain usable for removal, QR codes and repeat exports. Paths and shell syntax are rejected.
The ZIP is saved to `clients/<inventory-host>/<client-name>.zip` with mode `0600`.
Its local directories use mode `0700`; this directory is excluded from Git.
Inventory aliases must be single safe directory names. IPv6 server endpoints are
written with the brackets required by WireGuard. Each inventory server produces its
own archive. Mobile archives include a private PNG. See the [enrollment and migration instructions](../README.md#enroll-a-device).
`CLIENT_NAME=phone make vpn-client-add` supplies a name without a prompt.
Addresses are allocated from the IPv4 subnet configured on `wg0`. Removed clients'
addresses can be reused; a full subnet causes an error before any keys or peers are created.

If activation or export fails, repeat the add command with the same name and mode, omitting `rotate_psk`.
For an enrolled static peer this applies the PSK committed in `wg0.conf` and recreates the archive.
Check `static_psk_mismatches` in the audit before and after recovery. A mismatch alone leaves
the peer connected and does not set the audit's `changed` flag.
When the server block is absent or its PSK is missing, invalid or zero, enrollment generates a fresh static PSK and keeps
the saved WireGuard identity and address. Only an exact retry of an unfinished enrollment
can reuse its staged PSK. A private `.enroll-*` file records the profile digest until the
server block is committed. Removal and audit revocation clear the corresponding file.

An unmarked legacy peer with an existing shared key must be removed before switching to
Rosenpass. Use an independent management connection, then follow the
[migration instructions](../README.md#audit-revoke-and-rotate). For an established Rosenpass
client, a missing `client.toml` can be reconstructed from the matching `PostUp` and
`PreDown` rules in the saved profile. This preserves the pinned address even if DNS
has changed. Older migrations of profiles with a lowercase `[peer]` header could
omit both rules. Repeat enrollment to recover those rules from the managed
`client.toml`, then install the refreshed profile. Restore the backup if a keypair
is incomplete or the routes disagree.

The peer is activated before the archive is downloaded. If a managed peer exists
but its private profile is missing, restore the profile or remove the client first;
the command will not silently replace its key.

Server setup, client creation and removal use a shared server-side file lock.
Address allocation, peer edits and activation run inside that lock. Pending client
profiles reserve their addresses until they are completed or removed. A busy operation
waits up to 60 seconds for the lock; process termination releases it automatically.

Client profiles route both IPv4 and IPv6 into the tunnel. The server provides IPv4
connectivity; IPv6 is captured but not forwarded, preventing it from bypassing the VPN.
For profiles already installed on devices, change their peer's `AllowedIPs` to
`0.0.0.0/0, ::/0` as well. Updating the template does not change existing device profiles.

### Remove a Client
```shell
make vpn-client-remove
```
You will need to enter the client name that you want to remove.
Removal reconciles the running peer configuration even when a previous attempt already
removed the on-disk entry. Recovery files are deleted only after this succeeds, or
after the helper confirms that `wg0` is stopped. Repeat the same command after an interruption.
If the private profile is missing, the managed peer still supplies its public key.
A pending `.remove-<name>.json` preserves that identity until revocation completes.
An unmanaged duplicate peer causes removal to fail. If the profile, managed block
and pending record are all absent, removal has no effect on live peers.

### List All Clients
```shell
make vpn-client-list
```

### Export a mobile QR image
```shell
make vpn-client-qrcode
```
You will be asked to enter the client name to export as a private PNG under `clients/<inventory-host>/`. This requires a static-PSK profile.

For further help and a list of all available commands, run `make help`.

## Code organization

| Responsibility | Entry points |
| --- | --- |
| Container isolation and command dispatch | `scripts/container` selects mounts and networking. `scripts/container_cli.py` dispatches commands. `scripts/gateway.py` handles inventory selection, host trust and SSH. |
| VPN configuration and enrollment | `files/wireguard_manager.py` coordinates changes under the gateway lock. `wireguard_config.py` parses and writes configuration, `wireguard_export.py` builds client bundles and `wireguard_rosenpass.py` manages Rosenpass. |
| DNS deployment | `roles/dnsfilter/tasks/main.yml` holds the deployment lock across preflight, policy, image preparation and activation. The calling playbook coordinates rollback and dashboard startup with WireGuard. |
| DNS release changes | `library/dnsfilter_release.py` selects and verifies the candidate, then performs activation and recovery on the gateway in one Ansible call. |
| Backup and recovery | `scripts/server_backup.py` handles archive selection and storage. `backup_crypto.py` authenticates and encrypts archives, `backup_validation.py` checks their contents and `server_restore.py` drives recovery. `files/server_state.py` runs on the gateway with Python's standard library. |

## Local tests

The regression tests cover peer preservation, client input handling, IPv4/IPv6
routing, address exhaustion, interrupted operations, setup rollback, concurrent
processes and firewall precedence over legacy allow rules. They use temporary files
and simulated system commands. They also exercise the container launcher, lock
consistency, rejected archive tampering and credential isolation. They do not
replace a deployment test on the intended server OS.

```shell
make test
make recovery-test
make syntax-check
make deps-check
make dnsfilter-test
```

These commands run as a non-root user with a read-only root filesystem, temporary
home and scratch directories, dropped capabilities, resource limits and no runtime
network access. They receive no inventory, SSH agent, host home directory or client
exports. The initial image build still needs network access to fetch pinned artifacts.
`recovery-test` runs the recovery subset of `make test`. It uses disposable
directories and a separate gateway process to check that only verified backups
are published. It also exercises truncated transfers,
interrupted publication, failed playbooks, retries, mismatched archives and
changed keys. External service commands and ownership changes are simulated.
`dnsfilter-test` runs the pinned Go binary with local upstream fixtures, verifies
malware/adult policy and both DNS transports, restores the gateway's online
SQLite snapshot and tests the real Ansible file recovery
workflow with simulated container/service management. It contacts no public DNS servers.

On Linux with rootless Podman, additional tests use a disposable systemd container:

```shell
make firewall-test
make integration-test
```

`firewall-test` generates a mobile bundle with real WireGuard keys, decodes its
PNG with ZBar and compares the payload byte for byte with the profile before
and after rotation. It also checks the gateway identity and profile after an
encrypted backup and restore. It kills an SSH client after file transfer and
resumes through a new connection, checking that the profile stays in place.
The fixture simulates the server interface and recovery playbooks for these checks.
It also exercises real Netfilter rollback after a partial rule update and
SIGKILL of a hook process, with a simulated WireGuard service lifecycle. It also runs
Fail2Ban, the installed unattended-upgrades matcher, and the actual Ansible/UFW tasks
for IPv4 and IPv6. `integration-test` additionally requires the host WireGuard kernel
driver and checks the native systemd service, client revocation and live peer repair.

This separate fixture runs as root inside a rootless user namespace, adds NET_ADMIN
only within its network namespace, and has a writable disposable filesystem for
systemd. It has no host mounts, credentials or external network and is removed on
exit. Regular project commands retain their stricter non-root execution settings.
Host AppArmor executable profiles can block native WireGuard tests under rootless
Podman; the test fails explicitly in that case. Run it on a compatible disposable
Linux test host. A production release still requires staging checks for SSH access,
a client handshake, DNS/NAT traffic, reboot persistence and recovery after failure.

For mobile acceptance, enroll a separate disposable client for each device.
On iOS and Android, import the extracted `.conf` and confirm a handshake and DNS
resolution over cellular data. Remove the test tunnel from the app, rotate the
test PSK, and scan the updated PNG from a private screen. Confirm the new tunnel
can pass traffic and the server shows a recent handshake. Revoke the test peer
and delete the test exports when finished.

## Dependency locks and updates

Python supports complete version locks with artifact hashes. This project keeps
the small editable inputs separate from the generated installation locks:

| File | Purpose |
| --- | --- |
| `requirements.in` | Editable exact direct controller dependencies |
| `requirements-dev.in` | Editable exact additional audit dependency |
| `requirements.txt` | Installer/scanner entry point referencing the complete runtime lock |
| `requirements-dev.txt` | Installer/scanner entry point referencing the complete development lock |
| `locks/requirements.lock` | Complete controller dependency graph with SHA-256 hashes |
| `locks/requirements-dev.lock` | Complete development graph, constrained to controller versions |
| `requirements.yml` | Exact direct Ansible collection versions |
| `locks/collections.lock.json` | Every transitive collection, artifact URL and SHA-256 |
| `locks/manifest.sha256` | Checksums tying inputs and all generated locks together |
| `Dockerfile` | Python/uv/Go/Distroless/OSV image digests, dnsfilter and OpenSSH source hashes, and a dated Debian package snapshot |

The container installs Python with `pip --require-hashes --only-binary=:all:`. Missing
hashes, changed artifacts and unavailable wheels fail the build; source-package
build scripts are not run. Collections are checked against their hashes and dependency
constraints before installation. Archives with traversal paths, unsafe links, special files,
duplicate paths or excessive unpacked sizes are rejected before Galaxy receives them.
Only direct symlinks to regular files within the archive are allowed; directory links,
link chains and members beneath a link are rejected. Collections are then installed with `--offline --no-deps` so Galaxy
cannot resolve additional dependencies during a normal build. The Debian snapshot
retains APT signature and package checksum validation; only historical metadata expiry
is disabled for the dated snapshot.

To update dependencies, edit the exact versions in the input files, then run:

```shell
make deps-lock
git diff -- requirements.in requirements-dev.in requirements.txt requirements-dev.txt requirements.yml locks/
make test syntax-check deps-check audit
make osv-scan
```

`make deps-lock` resolves transitive updates using the digest-pinned uv image and
Ansible Galaxy inside a separate container. Its only host mount is `locks/`; it gets
no inventory, agent, private keys or exports. Failed resolution preserves the existing
locks. A partially written lock set is rejected by the next build. Commit the input
changes together with every generated lock file.

Update both image digests and `DEBIAN_SNAPSHOT` in `Dockerfile` explicitly when updating
the OS/Python/toolchain baseline, then rebuild and repeat the checks. Regenerate the
locks when changing the Python major/minor version. The build context uses an allowlist;
add new source paths to `.dockerignore` when needed, and keep credentials out of source.

`make audit` checks the locked Python dependency set for known vulnerabilities. Its
container has network access for the advisory database, but no host files or SSH agent.
It does not audit Debian packages or Ansible collection source. Hashes prevent unnoticed
artifact substitution after locking; they do not establish that an upstream release
is benign. Review version and hash changes before deploying them.

`make osv-scan` runs OSV 2.7.0 from a digest-pinned image. It scans both complete
Python locks without dependency resolution and separately exercises default recursive
discovery of the dependency files, then scans the actual `runtime`, `dev` and
`dnsfilter-runtime` images exported as Docker archives. The scanner gets read-only
archives, not a container-engine socket, project checkout, inventory or SSH agent.
Each run retains raw JSON, stderr logs, image IDs and scanner exit statuses under
`.container/osv/run.*/`. Source and image scans continue after vulnerability findings;
operational scan errors remain failures. The launcher returns 0 for no active findings,
1 for findings and 2 for incomplete scans (GNU Make itself returns 2 for a failed target).
Build/export failures also fail the command; absent reports must never be read as clean.
No project suppression list is applied. OSV's own filtered/unimportant records remain
in the JSON and are counted separately in the summary.

The standard `.txt` files include the complete `.lock` files, enforce hashes and
allow wheels only. The editable direct pins live in `.in` files. This distinction
matters: recursive OSV scans do not automatically discover our custom `.lock` names.
Scanning only incomplete direct requirements can resolve a different transitive
graph from the one actually installed. The extra recursive check prevents that
discrepancy from returning. No advisory is suppressed to reconcile the reports.

The controller builds OpenSSH 10.6p1 client tools from the upstream SHA-256-pinned
archive, without zlib/compression, and runs upstream unit tests during the build.
The compiler and old Debian SSH client do not enter deployment images. OSV does not
automatically identify this custom C build; its upstream release notes and source pin
must be reviewed independently. The native SSH fixture tests the actual role template,
command execution, SFTP and host-key rejection against a disposable Debian server.
The production VPS uses Debian's SSH server and security repositories, not this custom client.

OSV does not audit Ansible role logic or the live VPS/kernel. See the
[current findings and remaining limitations](SECURITY-REVIEW.md).
