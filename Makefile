.DEFAULT_GOAL := menu
controller_commands := deploy-export host-plan host-apply host-check build init server-list trust-host check-ssh clean_known_hosts
server_commands := server-security-scan server-osv-scan podman-osv-scan security-reports security-critical \
    server-ipv6-status server-ipv6-disable server-ipv6-restore \
    server-hardening server-backup server-backup-verify server-restore \
    check-auto-upgrades enable-auto-upgrades disable-auto-upgrades
vpn_commands := vpn-server-setup vpn-server-status vpn-firewall-setup vpn-check vpn-debug vpn-monitor \
    vpn-client-add vpn-client-qrcode vpn-client-remove vpn-client-list
dns_commands := dnsfilter-admin-setup dnsfilter-check-update dnsfilter-upgrade dnsfilter-rollback \
    dnsfilter-status dnsfilter-logs dnsfilter-monitor dnsfilter-update-resolvers dnsfilter-rollback-resolvers \
    dnsfilter-renewal-setup dnsfilter-renew dnsfilter-renewal-disable \
    dnsfilter-enable-ads dnsfilter-disable-ads dnsfilter-enable-porn dnsfilter-disable-porn \
    dnsfilter-enable-malware dnsfilter-disable-malware
development_commands := host-native-test test dnsfilter-test integration-test firewall-test syntax-check deps-lock deps-check audit osv-scan
container_commands := $(controller_commands) $(server_commands) $(vpn_commands) $(dns_commands) $(development_commands)

.PHONY: $(container_commands) cli-test deploy-contract-test host-test recovery-test menu setup host-setup host-init help

menu: ## Open the interactive menu (show help without a terminal)
	@bash ./scripts/menu

setup: ## Run the guided VPN gateway installation in an interactive terminal
	@bash ./scripts/menu setup

host-setup: ## Guide runtime preparation for an application host or Raspberry Pi
	@bash ./scripts/menu host-setup

host-init:
	@./scripts/container host-init

deploy-export: ## Publish a new private Deploy v3 inventory candidate (set DEPLOY_SERVERS or WG_SERVER)
deploy-contract-test: ## Validate synthetic inventories with DEPLOY_BIN=/absolute/path/to/deploy
	@bash ./scripts/deploy_contract

host-plan: ## Inspect one app or Pi and review proposed runtime changes
host-apply: ## Confirm, prepare and verify an app or Pi
host-check: ## Check host and deployment SSH session without repairs
host-native-test: ## Exercise account creation and SSH in a disposable rootless systemd fixture
host-test: ## Run isolated runtime and inventory tests
	@./scripts/container test -p 'test_host*.py'

build: ## Build the pinned controller image
init: ## Initialize inventory.ini
server-list: ## List inventory aliases and SSH endpoints offline
trust-host: ## Verify server fingerprints and save SSH host keys
check-ssh: ## Verify key-only SSH and administrator access using the patched container client
clean_known_hosts: ## Remove the selected server from the project's known_hosts
vpn-server-setup: ## Set up WireGuard (Enter keeps the managed DNS route)
vpn-server-status: ## Get the VPN server status
vpn-firewall-setup: ## Configure the WireGuard firewall
server-ipv6-status: ## Check running kernel IPv6 support and GRUB settings
server-ipv6-disable: ## Disable kernel IPv6 at the next boot (GRUB, IPv4 SSH required)
server-ipv6-restore: ## Remove the managed IPv6 boot option for the next boot
server-hardening: ## Apply the pinned devsec.hardening roles
vpn-client-add: ## Add or re-export a client
vpn-client-qrcode: ## Export a client's private mobile QR image
vpn-client-remove: ## Confirm and revoke one client on the selected server
vpn-client-list: ## List clients
vpn-check: ## Summarize VPN health, warnings and next steps
vpn-debug: ## Show full VPN diagnostics, routes, firewall rules and counters
vpn-monitor: ## Monitor the selected server's WireGuard and DNS logs
dnsfilter-admin-setup: ## Configure HTTPS administration for one enrolled VPN peer
dnsfilter-check-update: ## Compare installed DNS with the reviewed project pin (read only)
dnsfilter-upgrade: ## Upgrade only DNS, preserving policy and verifying recovery
dnsfilter-rollback: ## Restore the previous DNS image and matching SQLite snapshot, keeping YAML flags
dnsfilter-status: ## Show DNS policy and counters, failing if the service is unhealthy
dnsfilter-logs: ## Show the selected server's latest 100 DNS filter log entries
dnsfilter-monitor: ## Follow the selected server's DNS filter logs (Ctrl-C stops)
dnsfilter-enable-ads: ## Enable ad filtering for all VPN clients
dnsfilter-disable-ads: ## Disable the additional ad filter
dnsfilter-enable-porn: ## Enable adult-content filtering for all VPN clients
dnsfilter-disable-porn: ## Disable the adult-content filter
dnsfilter-enable-malware: ## Enable the malware filter
dnsfilter-disable-malware: ## Disable the malware flag (other resolvers may also block malware)
check-auto-upgrades: ## Check unattended-upgrades on the servers
enable-auto-upgrades: ## Enable daily server auto-updates
disable-auto-upgrades: ## Disable server auto-updates
test: ## Run regression tests in a container without network or credentials
cli-test: ## Test interactive and scripted CLI workflows offline
	@./scripts/container test -k 'test_cli_*' -k 'test_menu.*' -k 'test_progress.*' -k 'test_compact.*' \
	    -k 'test_container.Container*' -k 'test_container.SSHPreflightTests.*' -k 'test_wireguard.ClientNameTests.*'

recovery-test: ## Rehearse interrupted backup and restore on disposable local gateways
	@./scripts/container test -p 'test_server_recovery.py'

dnsfilter-test: ## Test DNS filtering, HTTPS, SQLite and deployment with isolated fixtures
firewall-test: ## Test real Netfilter failure recovery in a disposable rootless container
integration-test: ## Test native WireGuard, systemd and Netfilter in a disposable rootless container
syntax-check: ## Check all playbooks in a container without contacting servers
deps-lock: ## Resolve pinned inputs and regenerate all dependency hashes
deps-check: ## Check dependency lock consistency and installed Python packages
audit: ## Check all locked Python dependencies for known vulnerabilities
server-security-scan: ## Check server packages and running Podman images with OSV
server-osv-scan: ## Check installed server packages with OSV
podman-osv-scan: ## Check images used by running Podman containers with OSV
security-reports: ## Show saved security reports offline
security-critical: ## Review critical findings in the latest saved reports offline
osv-scan: ## Scan Python locks and controller/dev/DNS images with pinned OSV; keep JSON reports

dnsfilter-update-resolvers: ## Install or refresh encrypted DNS hostname protection (full mode)
dnsfilter-rollback-resolvers: ## Revert the encrypted DNS list to its previous revision
dnsfilter-renewal-setup: ## Configure INWX HTTPS renewal on this computer
dnsfilter-renew: ## Check and renew HTTPS from this computer
dnsfilter-renewal-disable: ## Disable renewal and remove saved INWX credentials
server-backup: ## Save and verify encrypted VPN server state
server-backup-verify: ## Verify an encrypted backup offline
server-restore: ## Restore a verified backup to a fresh gateway or resume an interrupted restore

server-security-scan server-osv-scan podman-osv-scan: private export WG_SCAN_MAKE := 1

$(container_commands):
	@./scripts/container $@

help: ## Show available commands (no container required)
	@bash ./scripts/menu help $(MAKEFILE_LIST)
