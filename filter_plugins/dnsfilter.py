"""Policy changes preserve unrelated DNS settings and validate flag types."""

import hashlib
import ipaddress

ADS_RESOLVER = {
    "name": "adguard",
    "addr": "94.140.14.14:443",
    "url": "https://dns.adguard-dns.com/dns-query",
}
CATEGORIES = ("ads", "porn", "malware")


def validate_policy(config):
    if not isinstance(config, dict):
        raise ValueError("DNS filter configuration must be a mapping")
    for category in CATEGORIES:
        if type(config.get("filter_" + category, False)) is not bool:
            raise ValueError(f"filter_{category} must be a YAML boolean")
    return config


def update_policy(config, category, enabled):
    validate_policy(config)
    if category not in CATEGORIES or type(enabled) is not bool:
        raise ValueError("Choose ads, porn or malware and a boolean value")
    # Only top-level entries change. Deep-copying Ansible's lazy mapping also
    # copies its templating engine and reconstructs deprecated plugin loaders.
    # Keep nested values and their Ansible data tags intact.
    candidate = dict(config)
    candidate["filter_" + category] = enabled
    if candidate.get("filter_ads", False):
        candidate.setdefault("resolver_anti_ads", dict(ADS_RESOLVER))
    return candidate


def full_mode(saved, mode=None):
    if mode is not None and mode not in ("full", "lightweight"):
        raise ValueError("dnsfilter_mode must be full or lightweight")
    if mode is not None:
        return mode == "full"
    return not saved or saved.get("database", {}).get("enabled", False)


def setup_policy(defaults, saved, admin_peer=None, hostname=None):
    """Keep installed settings, replacing only managed network and explicit choices."""
    config = dict(defaults)
    config.update(saved)
    for key in ("allowed_clients", "filter_ads", "filter_porn", "filter_malware"):
        config[key] = defaults[key]
    if "database" not in defaults:
        if admin_peer or hostname:
            raise ValueError("HTTPS administration requires full mode")
        for key in FEATURES:
            config.pop(key, None)
        return config

    dashboard = dict(config["dashboard"])
    config["dashboard"] = dashboard
    listen = defaults["dashboard"]["listen_addr"]
    dashboard["listen_addr"] = listen
    if admin_peer == "disabled" and not hostname:
        dashboard.pop("admin", None)
    elif admin_peer is not None or hostname is not None:
        if not admin_peer or not hostname:
            raise ValueError("Specify both dnsfilter_admin_peer and dnsfilter_admin_hostname")
        dashboard["admin"] = dict(enabled=True, allowed_clients=[f"{admin_peer}/32"],
                                  origin=f"https://{hostname}:18443", **ADMIN_FILES)
    if "admin" in dashboard:
        dashboard["admin"] = dict(dashboard["admin"], listen_addr=listen.split(":")[0] + ":18443")
    return config


FEATURES = {"database", "statistics", "blocklists", "profiles", "dashboard"}
ADMIN_FILES = dict(password_hash_file="/etc/dnsfilter-admin/admin.hash",
                   tls_cert_file="/etc/dnsfilter-admin/admin.crt",
                   tls_key_file="/etc/dnsfilter-admin/admin.key")


def runtime(config):
    """Only permit the fixed container paths and VPN-scoped managed listeners."""
    validate_policy(config)
    if config.get("listen_addr") != "0.0.0.0:1053" or config.get("metrics_addr") != "127.0.0.1:18080":
        raise ValueError("Expected DNS on 0.0.0.0:1053 and metrics on 127.0.0.1:18080")
    networks = config.get("allowed_clients")
    if not isinstance(networks, list) or not networks:
        raise ValueError("Set allowed_clients to the actual WireGuard network")
    if not FEATURES.intersection(config):
        return {}
    database = config.get("database", {})
    if database.get("enabled") is not True or database.get("path") != "/var/lib/dnsfilter/dnsfilter.db":
        raise ValueError("Full mode requires the managed SQLite database")
    dashboard = config.get("dashboard", {})
    gateway, _, port = dashboard.get("listen_addr", "").partition(":")
    if dashboard.get("enabled") is not True or port != "18081" or len(networks) != 1:
        raise ValueError("Full mode requires the VPN dashboard on TCP 18081")
    network = ipaddress.IPv4Network(networks[0])
    def usable(address):
        ip = ipaddress.IPv4Address(address)
        return ip in network and ip not in (network.network_address, network.broadcast_address)
    if not usable(gateway) or not any(network.subnet_of(ipaddress.IPv4Network(n))
                                      for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("The dashboard needs a private WireGuard gateway")
    result = dict(database_path=database["path"], dashboard_addr=dashboard["listen_addr"])
    if "admin" in dashboard:
        admin = dashboard["admin"]
        clients = admin.get("allowed_clients", [])
        if (admin.get("enabled") is not True or admin.get("listen_addr") != gateway + ":18443"
                or any(admin.get(k) != v for k, v in ADMIN_FILES.items())
                or not isinstance(clients, list) or len(clients) != 1 or not clients[0].endswith("/32")
                or not usable(clients[0][:-3]) or clients[0][:-3] == gateway):
            raise ValueError("Choose one WireGuard administrator peer and the managed HTTPS listener and files")
        result["admin_addr"] = admin["listen_addr"]
    return result


def recipe_hash(dockerfile):
    # Include security rebuilds at the same upstream revision, exclude controller-only edits.
    start = dockerfile.index("FROM docker.io/library/golang:")
    end = dockerfile.index("FROM ", dockerfile.index(" AS dnsfilter-runtime", start))
    return hashlib.sha256(dockerfile[start:end].encode()).hexdigest()


class FilterModule:
    def filters(self):
        return {
            "dnsfilter_validate_policy": validate_policy,
            "dnsfilter_update_policy": update_policy,
            "dnsfilter_full_mode": full_mode,
            "dnsfilter_setup_policy": setup_policy,
            "dnsfilter_runtime": runtime,
            "dnsfilter_recipe_hash": recipe_hash,
        }
