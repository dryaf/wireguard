"""Update a running peer's routes without replacing its PSK or creating a peer."""

import ipaddress
import json
import socket
import sys

from pyroute2 import WireGuard
from pyroute2.netlink import NLM_F_ACK, NLM_F_REQUEST
from pyroute2.netlink.generic.wireguard import WG_CMD_SET_DEVICE, WG_GENL_VERSION, wgmsg

# Flags from linux/wireguard.h. The high-level set() in Debian's pyroute2
# 0.7.7 cannot request UPDATE_ONLY. Encode the peer flags explicitly.
WGPEER_F_REPLACE_ALLOWEDIPS = 1 << 1
WGPEER_F_UPDATE_ONLY = 1 << 2


def update_message(fields):
    networks = []
    for line in fields.get("allowedips", []):
        for cidr in filter(None, line.split(",")):
            network = ipaddress.ip_network(cidr.strip(), strict=False)
            networks.append({"attrs": [
                ("WGALLOWEDIP_A_FAMILY", socket.AF_INET if network.version == 4 else socket.AF_INET6),
                ("WGALLOWEDIP_A_IPADDR", network.network_address.packed),
                ("WGALLOWEDIP_A_CIDR_MASK", network.prefixlen),
            ]})
    attrs = [
        ("WGPEER_A_PUBLIC_KEY", fields["publickey"][0]),
        ("WGPEER_A_FLAGS", WGPEER_F_UPDATE_ONLY | WGPEER_F_REPLACE_ALLOWEDIPS),
        ("WGPEER_A_ALLOWEDIPS", networks),
    ]
    if "endpoint" in fields:
        host, port = fields["endpoint"][-1].rsplit(":", 1)
        address = socket.getaddrinfo(host.strip("[]"), port, type=socket.SOCK_DGRAM)[0][4]
        endpoint = {"addr": address[0], "port": address[1]}
        if len(address) == 4:
            endpoint.update(flowinfo=address[2], scope_id=address[3])
        attrs.append(("WGPEER_A_ENDPOINT", endpoint))
    if "persistentkeepalive" in fields:
        value = fields["persistentkeepalive"][-1]
        attrs.append(("WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL", 0 if value.lower() == "off" else int(value)))
    message = wgmsg()
    message.update(cmd=WG_CMD_SET_DEVICE, version=WG_GENL_VERSION)
    message["attrs"] = [("WGDEVICE_A_IFNAME", "wg0"), ("WGDEVICE_A_PEERS", [{"attrs": attrs}])]
    return message


if __name__ == "__main__":
    with WireGuard() as wg:
        for fields in json.load(sys.stdin):
            tuple(wg.nlm_request(update_message(fields), msg_type=wg.prid, msg_flags=NLM_F_REQUEST | NLM_F_ACK))
