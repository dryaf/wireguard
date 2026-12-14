# Dependency security review

## DNS upgrade check on 2026-12-13

The [v0.9.1 release](https://github.com/dryaf/dnsfilter/releases/tag/v0.9.1)
addresses [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051). The WireGuard
build already used Go 1.27.5 and `x/net` v0.65.0. With those pins the v0.9.1
and v0.9.0 executables matched byte for byte on each Linux build target
(amd64 and arm64). The OCI revision and version changed.

The v0.9.1 DNS runtime scan covered 22 package/version entries with zero active
OSV advisory IDs. Both Python scans and pip-audit passed. **The overall OSV check
still fails.** The controller and development images each reported 53 active
Debian advisory IDs. The December 11 analysis below predates this scan and covers
the earlier 52 findings. Review the current reports before release.

## Baseline on 2026-12-11

The controller and audit images each had
the same 52 active Debian advisory IDs. The Python dependency scans, pip-audit and
the optional DNS image scan passed. A package match warrants review. It does
not establish whether the affected code runs in this deployment.

## OSV results

OSV Scanner 2.7.0 scanned the complete Python locks and exported images before
and after the December update. Counts are distinct active advisory IDs per
artifact. The rows overlap. No project ignore list was used.

| Scanned artifact | Before | After |
| --- | ---: | ---: |
| Python runtime and development locks | 30 | 0 |
| Default recursive Python requirements discovery | 30 | 0 |
| Deployment controller image | 98 | 52 |
| Development / pip-audit image | 128 | 52 |
| dnsfilter executable and runtime image | 7 | 0 |

The runtime lock contains 10 Python packages. The development lock includes those
packages and contains 36 total. OSV retained 26 additional advisory IDs per
controller image in the raw reports as filtered by its own analysis.

The development lock now pins filelock 4.5.1. The controller uses Python 3.14.11
and upgrades packages from the signed Debian snapshot dated December 11. The
DNS build retains the original source archive and uses Go 1.27.5, x/net v0.65.0
and x/sys v0.51.0. The Dockerfile pins the image digests and module checksums.

Run **`make osv-scan`** to reproduce the check. Each run creates a private directory
under `.container/osv/run.*/` containing:

- `locks.json`, `requirements.json`, `runtime.json`, `dev.json`, `dnsfilter-runtime.json`: complete results.
- Matching `.log` files: scanner diagnostics.
- `images.tsv`: immutable IDs of the images actually built and scanned.
- `status.tsv`: each scanner exit code. `0` means no active findings, `1` findings,
  and other codes indicate an unsuccessful scan.

The launcher continues scanning the other artifacts when findings exist, but
returns failure overall. GNU Make reports a failed target as exit 2, including
when the scanner correctly returned 1 for vulnerabilities. Missing reports or
operational errors must never be interpreted as clean results.

## Earlier hardening

**Fixed recursive source-scan coverage.** The original checks scanned explicit
locks and built images, but omitted the default `osv-scanner -r .` discovery path.
That path found only the short direct-requirements files and inferred an older
transitive graph: certifi 2026.7.22 and idna 3.9.0. The actual development lock and
image already contained certifi 2026.10.23 and idna 3.20, beyond the reported fixed
versions in [PYSEC-2026-4320](https://osv.dev/vulnerability/PYSEC-2026-4320) and
[PYSEC-2026-215](https://osv.dev/vulnerability/PYSEC-2026-215).

Editable pins now live in `.in` files. The standard `.txt` entry points reference
the complete hashed locks, and `make osv-scan` additionally tests recursive discovery
with default resolution enabled. Both OSV 2.6.0 (the locally installed version) and
2.7.0 discovered 10 runtime / 36 development packages and returned no Python
vulnerability findings with this layout. No package or advisory was ignored.

**Updated the controller's OpenSSH client to 10.6p1.** Debian 13's packaged client
`1:10.0p1-7+deb13u4` did not include the upstream fixes. For example, the client-side
host-key re-exchange use-after-free was fixed in OpenSSH 10.4.
[Debian's CVE-2026-60002 tracker](https://security-tracker.debian.org/tracker/CVE-2026-60002)
confirms the affected stable package.

The client is built from the official release archive with a checked SHA-256;
upstream unit tests run during the build. Only the client tools and helpers enter
the deployment image. The compiler, SSH daemon and old Debian SSH client do not.
Removing the old client also removes its Kerberos-library dependency. Together,
these changes remove the package matches behind 24 of the original advisory IDs.
This does not mean that all 24 were exploitable through this project.

**Disabled SSH compression and agent forwarding explicitly.** The custom client
is built without zlib. Ansible and the log-monitor command also request
`Compression=no` and `ForwardAgent=no`. OpenSSH 10.6 includes additional SFTP,
username-validation and compression fixes described in the
[official release notes](https://www.openssh.org/txt/release-10.6).

**Corrected SSH hardening variables.** The pinned role now receives the actual
settings `ssh_server_password_login`, `ssh_client_alive_count` and
`ssh_max_auth_retries`. Authentication explicitly requires a public key; only the
inventory user is allowed. Root key access is retained only when root is that user.
The quick start uses `make check-ssh` to verify access with the patched client
before and after hardening, without a password fallback.

**Added collection archive containment checks.** Before Galaxy installs any checked
archive, the installer rejects traversal paths, hard links, special files, duplicate
paths, directory/link chains and members beneath a symbolic link. Direct aliases
to regular files within the archive remain supported. This adds a local guard
against the extraction class described in
[CVE-2026-89091](https://security-tracker.debian.org/tracker/CVE-2026-89091).
The zero-finding PyPI scan alone did not establish protection against this issue.

**Fail builds on APT index failures.** Snapshot updates use `--error-on=any` so an
unavailable repository cannot silently produce an apparently updated build.

## Remaining Debian findings

The build upgrades packages against snapshot `20261211T000000Z`. None of the
52 active advisory records in the scan lists a fixed version for Debian 13.
The [Debian security tracker](https://security-tracker.debian.org/tracker/data/json)
listed 50 as open on December 11 and two as undetermined for trixie,
[CVE-2025-8941 in PAM](https://security-tracker.debian.org/tracker/CVE-2025-8941)
and [CVE-2026-119586 in SQLite](https://security-tracker.debian.org/tracker/CVE-2026-119586).
The scan still exits with findings. Review applicability before release and
recheck the tracker as fixes become available.

| Source package | Active advisory IDs |
| --- | ---: |
| sqlite3 | 15 |
| gcc-14 | 7 |
| perl | 5 |
| util-linux | 5 |
| glibc | 3 |
| tar | 3 |
| acl | 2 |
| ncurses | 2 |
| openssl | 2 |
| pam | 2 |
| systemd | 2 |
| attr | 1 |
| bzip2 | 1 |
| dpkg | 1 |
| shadow | 1 |

A source-package match can refer to an installed library even if the corresponding
daemon or compiler is absent. The controller runs without root, capabilities or
writable system files. These controls limit exposure but do not resolve the
advisories. Treat deployment inputs and the SSH agent as sensitive.

Monitor Debian security updates, advance the reviewed image digests and snapshot,
then rerun the scans and tests. The live VPS uses its normal Debian security
repositories; its SSH server is not replaced by the controller's custom client.

## Coverage and deployment checks

The scanner recognizes Python packages, Debian package metadata and dnsfilter's Go
build information. **It does not automatically identify the custom OpenSSH C build.**
Review that source pin and upstream security releases separately; the reduced
OSV count must not be treated as independent validation of the custom binary.

OSV does not audit the Ansible roles' behavior, the live VPS, the host kernel,
provider firewall rules or device kill switches. Scanner and build containers
receive no deployment credentials. Deployment containers receive the dedicated
SSH-agent socket, which is a sensitive capability even though private key files
are not mounted.

## Local release checks on 2026-12-14

Of 269 controller tests, 268 passed locally and the Netlink test passed separately
in the Debian network image. Dependency consistency and the native firewall,
SSH and encrypted recovery checks passed.

With a caller umask of `0022`, dnsfilter v1.0.0 rejected an online
SQLite snapshot. The backup helper now creates a private `0600` file and only
publishes it after the integrity check succeeds. The pinned binary restored the
snapshot and passed all eight policy combinations over UDP and TCP. All 34
Ansible DNS scenarios passed with simulated service management.

The host blocked the WireGuard phase of `make integration-test` in rootless
Podman. That phase passed separately in an offline QEMU guest with a real
WireGuard interface. Checks covered rollback after a firewall error and a
killed hook, missing-profile revocation, peer and interface repair, key
preservation on reload, audit preview and revocation, and shutdown cleanup.
The guest used a simulated Rosenpass listener. No live gateway was tested.

## Earlier December release checks

The controller ran 146 tests. One Netlink test requires Debian's pyroute2 and
passed separately in the network test image. All 14 playbooks passed syntax
checks. Dependency consistency, pip-audit, native OpenSSH and firewall checks
passed. DNS checks covered eight combinations of policy flags over UDP and TCP
and 23 Ansible deployment scenarios with simulated service management.

The mobile export check decoded the QR before and after PSK rotation and matched
both payloads to their archived profiles. A separate desktop JVM check parsed
both payloads with [WireGuard's Android tunnel library](https://repo.maven.apache.org/maven2/com/wireguard/android/tunnel/1.0.20260102/),
using stand-ins for Android's SDK version and numeric address parser. Physical
device import and tunnel activation remain separate checks.

An isolated Debian VM exercised the manager with a real WireGuard kernel
interface, Rosenpass 0.2.3 and temporary client keys. The checks verified fresh
static key generation after a damaged registry entry, rejection of a keyed
legacy migration, recovery of a missing client TOML, and removal from both
services. The client negotiated a tunnel and passed NAT traffic before and
after a reboot. Reload preserved the negotiated key on both boots.

The VM used local network namespaces. Provider firewall reachability, the
management SSH path and mobile app import still require deployment-specific
verification. Host AppArmor restrictions on the native Podman WireGuard test
remain in place.

## Earlier deployment checks

The DNS-enabled setup was also completed on an Ubuntu 26.04 VPS after adding the
confined AppArmor firewall helper. WireGuard and dnsfilter were active and enabled;
the WireGuard and helper profiles were enforcing. Live checks verified UDP/TCP DNS
redirect rules and IPv4/IPv6 private-port guards. DNS category queries through the
running filter blocked the malware test domain and allowed the adult test domain.

The SSH socket migration regression now runs the pinned role's actual tasks against
real systemd and sshd. It reproduces the masked-socket failure, then verifies recovery,
first-time migration, an unchanged repeat run and another service restart, each with
a fresh key-only login. The playbook reloads unit definitions within the SSH role
and checks a new connection after applying its SSH configuration. The full hardening
run completed on the Ubuntu 26.04 VPS with zero failed or unreachable tasks. Subsequent
checks verified effective SSH settings, the Fail2Ban SSH jail, UFW, VPN NAT/forwarding,
DNS guards and UDP/TCP resolution, AppArmor enforcement and automatic security updates.

Client handshake, client public-IP and reboot checks remain separate steps in the
README; service startup and resolver checks do not replace those checks.
