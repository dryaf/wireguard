.DEFAULT_GOAL := help
controller_commands := build init trust-host check-ssh clean_known_hosts
server_commands := server-hardening server-backup server-backup-verify server-restore \
    check-auto-upgrades enable-auto-upgrades disable-auto-upgrades
vpn_commands := vpn-server-setup vpn-server-status vpn-firewall-setup vpn-check vpn-debug vpn-monitor \
    vpn-client-add vpn-client-qrcode vpn-client-remove vpn-client-list
dns_commands := dnsfilter-admin-setup dnsfilter-check-update dnsfilter-upgrade dnsfilter-rollback \
    dnsfilter-status dnsfilter-logs dnsfilter-monitor dnsfilter-update-resolvers dnsfilter-rollback-resolvers \
    dnsfilter-renewal-setup dnsfilter-renew dnsfilter-renewal-disable \
    dnsfilter-enable-ads dnsfilter-disable-ads dnsfilter-enable-porn dnsfilter-disable-porn \
    dnsfilter-enable-malware dnsfilter-disable-malware
development_commands := test dnsfilter-test integration-test firewall-test syntax-check deps-lock deps-check audit osv-scan
container_commands := $(controller_commands) $(server_commands) $(vpn_commands) $(dns_commands) $(development_commands)

.PHONY: $(container_commands) recovery-test help

build: ## Build the pinned controller image
init: ## Initialize inventory.ini
trust-host: ## Verify server fingerprints and save SSH host keys
check-ssh: ## Verify key-only SSH and administrator access using the patched container client
clean_known_hosts: ## Remove inventory servers from the project's known_hosts
vpn-server-setup: ## Set up the WireGuard server
vpn-server-status: ## Get the VPN server status
vpn-firewall-setup: ## Configure the WireGuard firewall
server-hardening: ## Apply the pinned devsec.hardening roles
vpn-client-add: ## Add or re-export a client
vpn-client-qrcode: ## Export a client's private mobile QR image
vpn-client-remove: ## Remove a client
vpn-client-list: ## List clients
vpn-check: ## Check server forwarding, WireGuard, routes, firewall/NAT and DNS without changes
vpn-debug: ## Alias for vpn-check
vpn-monitor: ## Monitor the first server's WireGuard and DNS logs
dnsfilter-admin-setup: ## Configure HTTPS administration for one enrolled VPN peer
dnsfilter-check-update: ## Compare installed DNS with the reviewed project pin (read only)
dnsfilter-upgrade: ## Upgrade only DNS, preserving policy and verifying recovery
dnsfilter-rollback: ## Restore the previous DNS image and matching SQLite snapshot, keeping YAML flags
dnsfilter-status: ## Show DNS service health, filtering policy and counters
dnsfilter-logs: ## Show the first server's latest 100 DNS filter log entries
dnsfilter-monitor: ## Follow the first server's DNS filter logs (Ctrl-C stops)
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
recovery-test: ## Rehearse interrupted backup and restore on disposable local gateways
	@./scripts/container test -p 'test_server_recovery.py'

dnsfilter-test: ## Test DNS filtering, HTTPS, SQLite and deployment with isolated fixtures
firewall-test: ## Test real Netfilter failure recovery in a disposable rootless container
integration-test: ## Test native WireGuard, systemd and Netfilter in a disposable rootless container
syntax-check: ## Check all playbooks in a container without contacting servers
deps-lock: ## Resolve pinned inputs and regenerate all dependency hashes
deps-check: ## Check dependency lock consistency and installed Python packages
audit: ## Check all locked Python dependencies for known vulnerabilities
osv-scan: ## Scan Python locks and controller/dev/DNS images with pinned OSV; keep JSON reports

dnsfilter-update-resolvers: ## Install or refresh encrypted DNS hostname protection (full mode)
dnsfilter-rollback-resolvers: ## Revert the encrypted DNS list to its previous revision
dnsfilter-renewal-setup: ## Enable automatic HTTPS renewal via INWX DNS-01
dnsfilter-renew: ## Check the automatic certificate and renew when due
dnsfilter-renewal-disable: ## Stop automatic renewal and remove stored INWX credentials
server-backup: ## Save and verify encrypted VPN server state
server-backup-verify: ## Verify an encrypted backup offline
server-restore: ## Restore a verified backup to a fresh gateway or resume an interrupted restore

$(container_commands):
	@./scripts/container $@

help: ## Show available commands (no container required)
	@awk 'BEGIN {FS = ":.*## "; print "Usage: make COMMAND\n"} /^[a-zA-Z_-]+:.*## / {printf "  %-28s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
