# Prepare an application machine and a Raspberry Pi

Run Server on the workstation that will administer the machines. Use
[`make setup` and the gateway guide](../README.md#wireguard-gateway) for a VPN.
Use **`make host-setup`** for one runtime host. The wizard can create a new INI
file and retries a failed step when you press **r**. For a second machine,
add another line under `[servers]` by hand. Existing inventories are never
rewritten. The individual commands below do the same work.

## Before connecting

Use Bash, Make and a container engine as a regular user. See the
[controller prerequisites](OPERATIONS.md#prerequisites). Python and Ansible
run in the controller. Have console access and configure the target with
Python 3, OpenSSH, a direct key-only administrative login, and either root
or noninteractive sudo. Refresh the image's Debian package indexes if needed.
Use a trusted inventory with explicit endpoints. Proxy hops, SSH overrides
and alternate connection plugins are unsupported for runtime hosts.

| Profile | Target and required checks |
| --- | --- |
| Both | Debian 13, matching 64-bit kernel and userspace, systemd PID 1 and cgroup v2. Bash, Python, CA roots, OpenSSH, util-linux, GNU core tools, user D-Bus, persistent delegated user manager, namespace helpers, rootless Podman networking and storage, generated Quadlet service. |
| `app` | amd64 or arm64. Podman 5.4.2+, systemd 257+, rsync, jq, flock, timeout, sync -f and curl. Backup sources need prlimit and SQLite with -nofollow. CPU and memory controllers and low port policy are reported separately. |
| `pi` | ARM64 Raspberry Pi with a readable device tree. SSH client, ssh-keygen, busctl, systemctl and a working bubblewrap sandbox. Requested backup storage must be writable local ext4 with free bytes and inodes. |

These are admission criteria. Physical hardware and reboot qualification
remain [pending](../progress.md). Raspberry Pi OS variants and 32-bit images
are outside this matrix. Preparation stops on managed gateway state or
unfinished recovery. This includes partial installations with only WireGuard
rules in UFW, a managed AppArmor block or the `/etc/.wireguard-firewall`
marker. Gateway setup writes this marker before changing firewall policy.
Investigate the interrupted setup and use a fresh machine for the runtime
profile. Relabeling an existing gateway is unsupported.
Server never partitions, formats, mounts
disks, edits fstab, configures status LEDs or starts a worker.

**Administrator checklist**

1. Review SSH key-only access, PAM sessions, `AllowUsers`, `AllowGroups` and any
   `Match` restrictions for **both** accounts. Keep the console open.
2. Review host and provider firewalls. Restrict administrative ingress and
   decide which services may be publicly reachable.
3. Review any need for ports 80 and 443, reverse proxy, NAT and resource
   limits before deployment. Runtime preparation leaves these settings,
   forwarding, IPv6, VPN rules and SSH daemon policy unchanged. It does
   not provide gateway hardening.

## Inventory and identities

Use `inventory.ini` or set `WG_INVENTORY`. This mixed example keeps a minimal
legacy gateway. A gateway may also specify `server_profile=vpn`.

```ini
[servers]
vpn ansible_host=vpn.example.net ansible_user=root ansible_port=22
app1 ansible_host=app1.example.net ansible_user=admin ansible_port=2222 server_profile=app server_deploy_user=webdeploy
pi ansible_host=192.0.2.40 ansible_user=piadmin ansible_port=22 server_profile=pi server_deploy_user=deploy
```

Only explicit app and Pi entries default `server_deploy_user` to `deploy`.
Choose a separate local user with a lowercase name, Bash, a locked password,
a normal unique UID, a safe `/home/NAME` and no privileged groups or sudo
grants. A new user receives distribution-allocated subordinate IDs. For an
existing user review at least 65536 non-overlapping IDs each in subuid and
subgid, including NSS results from getsubids. Correct incompatible mappings
with a maintenance plan for existing containers. Server never renumbers them.

Pi storage defaults to `server_pi_backup_storage=home`. For an external disk
add both `server_pi_backup_storage=mount server_pi_backup_mount=/srv/backup`.
The mount must already exist and the deployment account needs write access.
A directory left behind by a missing disk is insufficient. Choose
`server_pi_backup_storage=off` for monitoring only. No path is exported.
Assess free space against your actual retention and recovery needs.

Load the administrator and chosen operator identities in your SSH agent.
`WG_SSH_AUTH_SOCK` can select an agent. Set `DEPLOY_PUBLIC_KEY` to the absolute
path of one plain OpenSSH public key, without authorized_keys options.
The launcher makes a private snapshot of the public record without its
comment. It rejects changes during image preparation and mounts only the
snapshot read-only. The controller checks the key against the agent and
displays its SHA256 fingerprint. Confirm the displayed fingerprint before
applying. If you change the key after launch, cancel and start again.

The wizard forgets a prompted path when it returns to the menu. An explicitly
exported `DEPLOY_PUBLIC_KEY` stays in effect until you change or unset it.
The administrator's authorized keys are never copied.

## Plan, apply and verify

For each trust step, compare the RSA fingerprint through a separate provider
console using `ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub`. Investigate any
mismatch. Use the same verified file throughout the workflow, by default
`.container/known_hosts` or the file selected by `WG_KNOWN_HOSTS`.

```bash
export DEPLOY_PUBLIC_KEY="$HOME/.ssh/deploy_operator.pub"
WG_SERVER=app1 make trust-host
WG_SERVER=app1 make check-ssh
WG_SERVER=app1 make host-plan
WG_SERVER=app1 make host-apply
WG_SERVER=app1 make host-check

WG_SERVER=pi make trust-host
WG_SERVER=pi make check-ssh
WG_SERVER=pi make host-plan
WG_SERVER=pi make host-apply
WG_SERVER=pi make host-check
```

The controller also accepts `./scripts/container host-plan --limit app1`.
Use a single exact alias. The plan reads host state and lists deferred
checks. It never initializes Podman. Apply repeats the review before asking
for `host-apply/app/app1` or `host-apply/pi/pi`. For automation supply the
exact approval to just that command, for example
`WG_SERVER=app1 WG_CONFIRM=host-apply/app/app1 make host-apply`. A changed
endpoint, account, profile, plan or fingerprint requires a new review.
The controller builds a private, single-host inventory from the reviewed
endpoint and profile. Plan, apply, check and lease operations use that copy.
Only `ansible_host`, `ansible_port` and `ansible_user` are accepted as
`ansible_*` inventory settings. Unrelated variables stay out of the copy.
Ansible checks the effective inputs before its first remote task.
Apply checks the original inventory again before and after acquiring the
target lease, then repeats the host review.
It holds that lease through the new deployment login and releases it on
success or failure. Use the named host commands for app and Pi entries.
The generic `scripts/container playbook` entry point accepts arbitrary
Ansible overrides and is reserved for gateway and legacy entries.

- Review the installed and proposed versions and simulated APT actions.
  App preparation checks the Podman and systemd minimums before changes
  and again in the deployment login. Apply requests exact versions of
  missing packages together, with removals and recommendations disabled.
  An APT hook checks the package names and versions of the downloaded
  archives, including dependencies, before handing them to dpkg. A changed
  transaction needs a new review. Server checks the installed versions
  before enrolling the user and again at final verification.
- Fresh installations get a daily unattended-upgrades schedule. Server
  checks both APT timers, their services and `unattended-upgrades.service`.
  Disabled or masked timers block a new schedule. Server preserves explicit
  administrator schedules, including disabled upgrades. With updates enabled,
  the installed updater must match a Debian security origin for this release.
  Server compares its own managed origins file and the effective rules with
  the shared Debian template. The match tests configuration only. Repository
  reachability and actual update delivery need separate monitoring.
  Use one policy writer per host. Avoid running Deploy's `system-updates`
  alongside Server. Preparation performs no distribution upgrade or reboot.
- If an existing account would gain a key, review ownership, permissions,
  current access and group membership first. Set
  `server_adopt_deploy_user=true` only for that reviewed enrollment, then
  remove the flag. The default is `false`. Server appends the selected key
  to the existing file under the deployment identity. It leaves unrelated
  forced commands and file metadata intact. Coordinate other edits with
  enrollment. A root-owned receipt records account creation, the intent to
  write a key and completion separately. Once a key write could have started,
  a missing key stops preparation even with adoption enabled. Review possible
  revocation before following the [recovery procedure](OPERATIONS.md#application-and-raspberry-pi-hosts).
- After the administrator checks, apply opens a separate deployment login
  restricted to the selected agent identity. Apply may initialize the local
  Podman store. Check expects an initialized store at the resolved path.
  Server checks XDG paths and rootless storage settings in `storage.conf`,
  including an explicit `CONTAINERS_STORAGE_CONF`. If Podman reports a
  different location, review the account's storage settings. Disable remote
  Podman connections for this account. Neither command starts
  an application, pulls an image, enables the API socket or loads the
  temporary Quadlet. App checks report CPU and memory separately using
  the rootless engine's `podman info --format '{{json .Host.CgroupControllers}}'`.
  An unavailable controller rules out the corresponding resource limit.
  Applications without that limit can still pass. Only a successful combined
  result covers readiness.
- On failure, review the reported step and the [retry procedure](OPERATIONS.md#application-and-raspberry-pi-hosts).
  Backup source tools are checked separately from application deployment.
  A failed storage check can coexist with passed monitoring prerequisites.
  Any failed or unverified requested capability makes the command fail.
  After logout and reboot, repeat `host-check` before relying on persistence.

## Handoff to Deploy

```bash
DEPLOY_SERVERS=app1,pi make deploy-export
```

Use either `WG_SERVER` for one alias or `DEPLOY_SERVERS` for an explicit list.
Unset the other selector. If the menu reports that the selected address
or port has changed, select the server again and review its host key.
Export describes configured endpoints, independently
of readiness. It checks existing pins offline, including hashed entries,
without an SSH agent or network access. Building the controller may still
require cached layers or network access. The command prints a new absolute
path under `exports/deploy-XXXXXXXX/server.yaml` (0700 directory, 0600 file).
For pipelines, `DEPLOY_SERVERS=app1,pi ./scripts/container deploy-export --stdout`
emits a single YAML document. Never redirect it over a working inventory.

For a checkout at `/home/operator/server`, the candidate contains these fields.

```yaml
version: 3
servers:
  app1:
    host: app1.example.net
    user: webdeploy
    ssh_port: 2222
    ssh_known_hosts: /home/operator/server/.container/known_hosts
  pi:
    host: '192.0.2.40'
    user: deploy
    ssh_port: 22
    ssh_known_hosts: /home/operator/server/.container/known_hosts
```

Compare the listed aliases and manually merge reviewed endpoint changes into
your working inventory. Keep worker settings and application references.
Different names may still refer to the same physical machine. Absolute trust
paths reference this workstation. Establish verified trust again and adjust
paths on a different workstation. Deploy uses the agent by default. To select
one identity explicitly in your working copy, add a per-server field such as
`ssh_key: /home/operator/.ssh/deploy_operator`. Keep relative SSH paths and
application references valid when moving files.

From an application project without `deploy.yaml`, set `INV` to the printed
absolute candidate path. Choose `app1` in the application preview.

```bash
deploy --servers "$INV" validate --server
deploy --servers "$INV" init --dry-run
```

With an existing inventory, Deploy's init wizard follows the application
path. For monitoring, make a **separate working copy** and add the worker
declaration to the Pi yourself. A complete example follows.

```yaml
version: 3
servers:
  app1:
    host: app1.example.net
    user: webdeploy
    ssh_port: 2222
    ssh_known_hosts: /home/operator/server/.container/known_hosts
  pi:
    host: '192.0.2.40'
    user: deploy
    ssh_port: 22
    ssh_known_hosts: /home/operator/server/.container/known_hosts
    monitor_worker:
      targets: [app1]
```

Run the first two commands offline. The last contacts hosts and needs the
matching worker kit and loaded deployment identities.

```bash
deploy --servers ./server.yaml validate --server
deploy --servers ./server.yaml setup pi --dry-run
deploy --servers ./server.yaml workers check pi
```

Deploy owns releases, images, networks, Traefik, Quadlets, restricted source
keys, provider credentials, schedules and activation. Configure
`backup_worker`, data sources, database opt-ins, storage, retention and restore
tests there. Server does not install Deploy or obtain artifacts.

## Test fixtures

Run `make host-test` offline. On Linux, `make host-native-test` uses isolated
rootless Podman with synthetic runtime boundaries and real account and SSH
operations. For a local Deploy binary run
`make deploy-contract-test DEPLOY_BIN=/absolute/path/to/deploy`. This optional
contract test uses workstation OpenSSH tools and temporary synthetic files.
The Deploy binary remains on the workstation. See [progress.md](../progress.md)
for test evidence and the remaining VM, reboot and Pi checks.
