"""Address plan: VLSM subnets for every VLAN and /30s for the routed links."""
import ipaddress
import math

import yaml


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


def prefix_for(hosts, margin):
    """Smallest prefix that fits hosts * (1 + margin) plus network, broadcast and gateway."""
    need = math.ceil(hosts * (1 + margin)) + 3
    return 32 - math.ceil(math.log2(need))


def plan(spec):
    c = spec["campus"]
    block = ipaddress.ip_network(c["address_block"])
    margin = c["growth_margin"]

    # VLSM: largest subnets first, each placed at the next aligned address
    vlans = sorted(spec["vlans"], key=lambda v: (prefix_for(v["hosts"], margin), v["id"]))
    cursor = int(block.network_address)
    subnets = {}
    for v in vlans:
        p = prefix_for(v["hosts"], margin)
        size = 2 ** (32 - p)
        cursor = (cursor + size - 1) // size * size
        net = ipaddress.ip_network((cursor, p))
        if not net.subnet_of(block):
            raise ValueError(f"{v['name']} does not fit in {block}")
        hosts = list(net.hosts())
        subnets[v["name"]] = {
            **v,
            "network": net,
            "gateway": hosts[0],
            "usable": len(hosts),
            "dhcp": v.get("dhcp", True),
            "policy": v.get("policy", "normal"),
            "mgmt": v.get("mgmt", False),
        }
        cursor += size

    # point-to-point links from the top /24 of the block
    p2p = ipaddress.ip_network((int(block.broadcast_address) - 255, 24)).subnets(new_prefix=30)
    links = {}
    for peer in spec["routers"]["edge"]["links"]:
        net = next(p2p)
        a, b = list(net.hosts())
        links[peer] = {"network": net, "edge_ip": a, "peer_ip": b}

    isp = ipaddress.ip_network(c["isp_link"])
    isp_gw, edge_wan = list(isp.hosts())

    servers = {s["name"]: subnets["SERVERS"]["network"].network_address + s["host"] for s in spec["servers"]}
    return {"subnets": subnets, "links": links, "isp": {"network": isp, "gateway": isp_gw, "edge_ip": edge_wan},
            "servers": servers, "block": block}


def wildcard(net):
    return ipaddress.ip_address(int(net.hostmask))
