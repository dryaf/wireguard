# Host preparation verification

Server base `ad61964`, Deploy source and installed binary `fae9f43` (clean VCS metadata).
All fixtures are synthetic. No operator inventory or live machines are test targets.

## Baseline

- Reviewed controller, launchers, image and dependency allowlists, gateway setup,
  hardening, firewall, update and recovery sequencing, and Deploy inventory and
  session checks. The gateway currently preserves an existing periodic policy
  and can explicitly restore either schedule.
- The restricted shell could not write Podman's runtime directory. Retried with
  rootless Podman outside that shell, keeping the fixture network isolated.
- Expanded the existing schedule fixture before moving tasks. Initial enable,
  routine preservation, restore on/off and unchanged disabled rerun passed.

## Shared roles

Gateway package prerequisites remain before VPN deployment, schedule changes
remain in configuration, and the explicit toggle only sets schedule and service.
SSH socket migration, a fresh administrator login and Fail2Ban stay in sequence.

- The untouched image passed syntax, 93 CLI tests and 17 recovery tests.
  Kept a separate full-suite run on that immutable image (`fb8dc5abee51`)
  because the Make targets rebuild at each invocation.
- The extracted image passed the focused release, update and recovery gate
  (22 tests) and the rootless firewall fixture, including SSH socket migration,
  Fail2Ban, real APT origin matching, UFW and Netfilter rollback.
- Both full suites ran 326 tests with one skip and no failures. The extracted
  roles passed syntax and 93 CLI tests. Native integration fails at
  `wg show interfaces` in this environment. A separate `git archive ad61964`
  fixture reproduced that same failure after the UFW checks.

## Runtime preparation

The controller reviews an explicit profile and public-key fingerprint. A target
lease protects mutation, account writes drop privileges, and login verification
runs separately from the administrator's Ansible session.

## Role-specific checks and handoff

The isolated controller passed 14 initial focused tests, including actual
OpenSSH key parsing and agent selection, account preservation, lease expiry,
drift and failure handling, architecture and storage fixtures. Deploy
`fae9f43` accepted the exact two-host export and the separate monitoring
example. The offline preview selected `pi (deploy@192.0.2.40)` with monitoring
of `app1`. No worker was installed.

## Operator workflow and qualification

- Added `make host-setup` beside the nine-step VPN wizard. The menu tests
  exercise gateway rejection, cancellation and retry of a failed plan. Added
  the new commands to help and documented both workflows in README,
  [operations](docs/OPERATIONS.md) and [the host guide](docs/HOSTS.md).
- The host and gateway paths share APT and administrator access roles. Only
  the gateway invokes the pinned hardening collection, forwarding and VPN
  firewall tasks. No dependency or collection lock changes were needed.
- The expanded Debian 13 systemd fixture used real SSH keys, loginctl
  lingering, APT configuration, useradd, authorization and Ansible role
  dispatch. Both profiles converged after injected stops following creation,
  key installation or lingering. A repeated apply reported zero changes.
  The fixture compared Netfilter, forwarding, SSH configuration and gateway
  paths before and after each run.
- SSH sessions independently verified the new UID, username and home. A
  separate service probe confirmed that lingering can be enabled while the
  user manager fails, so a lingering flag alone never proves readiness.
- Fixed initial fixture issues with local sudo assumptions, a missing test
  import, menu coverage and the DNS preview's reference to the shared profile
  guard. The original alias, rendering and recovery assertions remain in place.

## Critical review and remediation

- Key enrollment now locks and appends to the original file as the deployment
  account. Tests interleave a forced-command append and simulate process exit
  before the first write. A pending creation record binds the chosen fingerprint
  to a per-account nonce. After enrollment the root-owned receipt retains the
  UID. Both synthetic profiles refuse to reinstall a removed key.
- The controller checks inventory classification before dispatching generic
  playbooks and resolver actions. Key mounts use a private snapshot. Tests
  cover replacement during image preparation, stale menu export and separate
  wizard invocations.
- The controller holds the target lease around the second host review,
  installation and deployment login. Regression tests exercise ownership,
  expiry, changed inputs, login failure and release. The privileged enrollment
  step compares the UID, ranges and authorization again after package work.
- Package preview and installation share one transaction with removals and
  recommendations disabled. The plan includes APT actions and hashes effective
  policy. A pending marker allows resumption after either policy file is written.
  The native fixture interrupted both stages and verified recovery.
- Session probes resolve storage settings for both apply and check. Synthetic
  tests cover custom graph paths, a changed store, and a missing SQLite client
  alongside a successful application check.
- The dedicated Debian 13 systemd image has no WireGuard tools, manager,
  configuration or wg0 interface. It exercises the gateway guard, installs
  an inert package from an offline fixture repository, verifies the schedule,
  service and timer, and compares SSH, forwarding and firewall state.
  The fixture substitutes the package list and Pi hardware identity, omits
  the systemd user-manager wait and simulates runtime capabilities. Real
  Podman, user sessions, Pi storage and worker qualification remain pending.

## Verification results after the first review

Linux amd64, rootless Podman, locked Python 3.14 controller and Debian 13
systemd fixtures. Results are from the passing reruns unless indicated.

| Command | Result |
| --- | --- |
| `make syntax-check` | Passed all 20 playbooks |
| `make cli-test` | Passed 95 tests |
| `make recovery-test` | Passed 17 tests |
| `make test` | 351 run, 350 passed, one native-only Netlink test skipped. Exit status 0 |
| `make host-test` | Passed 26 tests, including the image contents check |
| `make host-native-test` | Passed both profiles with real local SSH, an offline package install, APT retries, revoked-key refusal and zero-change reapply. Runtime limits are above |
| `make firewall-test` | Passed in the isolated rootless systemd image |
| `make integration-test` | Blocked at WireGuard Netlink after real UFW checks. The pristine baseline reproduced the same failure |
| `make deploy-contract-test DEPLOY_BIN=/home/sal/bin/deploy` | Passed candidate validation, working-copy validation and Pi monitoring preview on `fae9f43` |

The first post-review full suite reported no test failures, but its Bash
launcher encountered a parse error after the script was edited during the
run. The saved script passed `bash -n` and the focused host, CLI and recovery
commands returned zero. The complete rerun with unchanged scripts also
returned zero. A real Podman launcher smoke test with a temporary inventory
confirmed that both `host-plan` and `deploy-export` reject a stale menu
endpoint before connecting or emitting inventory.

The dev-stage image built and imported the CLI successfully. Bash syntax and
`git diff --check` passed. A separate real launcher smoke test created a
synthetic INI, rejected a stale endpoint before SSH and exported one host
with the correct workstation trust path. Deploy also validated both literal
YAML examples in the guide.

## Second review — high-priority fixes

- Enrollment records `creating` before user creation and persists
  `authorizing` with the UID and fingerprint before writing a key. An
  interrupted write or a legacy `pending` receipt blocks automatic
  reauthorization if the key is missing. Tests interrupted completion,
  removed the key and tried again with adoption enabled for both new and
  existing users. Restoring the reviewed key manually allowed completion
  without another append.
- Both gateway hardening and standalone firewall setup validate inputs and
  record `/etc/.wireguard-firewall` after confirmation, before changing
  packages or firewall policy. Runtime admission also checks for existing
  UFW and AppArmor rules and partial gateway service installations.
- All runtime playbooks and lease operations use one private inventory
  reconstructed from reviewed fields. The controller rechecks the source on
  each side of lease acquisition. The Ansible filter independently rejects
  connection overrides. The first native run exposed Ansible's own
  `ansible_limit` variable. The filter now recognizes it while the controller
  still rejects inventory-supplied overrides.

Verification used disposable containers with no external target inventory.

| Check | Result |
| --- | --- |
| `make host-test` and `make syntax-check` | 32 tests and all 20 playbooks passed |
| `make test` | Final run completed with 356 passed, one native-only Netlink test skipped and no failures |
| Direct playbook checks | Both runtime playbooks rejected each of `ansible_ssh_common_args`, `ansible_python_interpreter` and `ansible_become_exe` before the administrator SSH task |
| `make host-native-test` | Both profiles passed with real local SSH and the runtime substitutions described above. IPv4 and IPv6 firewall remnants stopped approved applies. The app case refused to reinstall a key removed after an interrupted append. Both profiles converged with zero changes on repeat apply |
| `make firewall-test` | Real UFW loaded both address families. Reapplying preserved the gateway marker content, inode and modification time |
| `make integration-test` | Passed through the real UFW checks, then stopped at the same native WireGuard Netlink restriction previously reproduced on the baseline |
| Repository checks | `git diff --check` passed. A separate whitespace and final newline check passed on all 35 untracked files |

## Second review — medium-priority fixes

- The application login now reads the rootless engine's
  `.Host.CgroupControllers` as Deploy does. Tests cover each controller
  separately, both, neither and malformed output. The same query on the
  controller's existing rootless Podman engine returned `memory` and `pids`.
  This verifies the command locally. Target delegation still needs a VM.
- Runtime preflight checks both APT timers, their triggered services and
  the unattended-upgrades service. It reports unit state and stops on a
  conflict before writing a fresh policy. Server leaves explicitly disabled
  schedules in place. The update role no longer enables a disabled timer.
- The plan includes required installed and proposed package versions.
  App checks compare Podman and systemd versions before installation and
  again at deployment login. APT receives exact direct versions. Its
  pre-install hook checks the names and versions of all archives against
  the simulation. The role verifies installed versions before enrollment
  and at final verification.
- Managed origins must match both the shared Debian template and effective
  APT configuration, including on interrupted runs. Enabled updates use the
  installed updater's own parser to test a Debian security origin. This
  read-only test does not download packages or establish mirror availability.

The archive test initially assumed Debian's Python location in the
controller and inherited an overly restrictive directory mode in the full
suite. The controller test now uses its own interpreter and gives the
temporary Debian control directory the mode required by dpkg-deb. The
native fixture exercises the unmodified installation hook under Debian.

| Check | Result |
| --- | --- |
| `make host-test` and `make syntax-check` | All 37 host tests and 20 playbooks passed |
| `make test` | 362 run, 361 passed, one native-only Netlink test skipped. Exit status 0 |
| `make host-native-test` | Both profiles passed with local SSH and the runtime substitutions described above. A disabled upgrade timer stopped fresh apply without creating policy files. Clearing effective managed origins blocked a retry and preserved the pending marker. The reviewed retry and zero-change reapply passed |
| Offline APT transaction | A changed dependency version blocked both installations. A new review installed the expected versions and preserved automatic dependency tracking |
| Repository checks | Python compilation, `git diff --check` and whitespace checks for 35 untracked files passed |

## Pending live qualification

No disposable VM or physical Pi was designated. No live SSH, provider or
worker credentials were used. For each target below use an explicitly isolated
inventory, verified host fingerprints and test identities.

| Environment | Still to verify |
| --- | --- |
| Debian 13 amd64 VM | Full runtime dependency installation from Debian repositories, fresh and disabled APT policies, normal sudo administrator, complete Podman and Quadlet login probes, application tools and backup source |
| Debian 13 arm64 and physical Raspberry Pi | Actual device tree, 64-bit userspace, bubblewrap sandbox, monitored home and removable ext4 disk including missing/full disk behavior. Raspberry Pi OS variants need separate qualification |
| Both after logout and reboot | Repeat apply, fresh SSH sessions, persistent user manager, delegated CPU/memory, unchanged SSH, forwarding, firewall and gateway state, and an interrupted live apply followed by retry |
| Deploy workers | Matching worker kit, artifact-backed workers check, cross-host reachability, image availability, activation and real recovery evidence |
| Native WireGuard | Rerun integration-test on a disposable Linux host allowing WireGuard netlink. No host kernel policy was changed to work around the baseline limitation |
