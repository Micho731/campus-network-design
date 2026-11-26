"""Cisco IOS configuration text for every device, generated from the plan."""
from .plan import wildcard

ROUTER_IDS = {"edge": "1.1.1.1", "core-a": "2.2.2.2", "router-b": "3.3.3.3"}


def common(hostname, domain, ssh_nets):
    lines = [
        f"hostname {hostname}",
        "no ip domain-lookup",
        f"ip domain-name {domain}",
        "enable secret CHANGE_ME",
        "username admin privilege 15 secret CHANGE_ME",
        "service password-encryption",
        "banner motd ^Authorized access only.^",
        "crypto key generate rsa general-keys modulus 2048",
        "ip ssh version 2",
        "ip access-list standard SSH-ONLY",
    ]
    lines += [f" permit {n.network_address} {wildcard(n)}" for n in ssh_nets]
    lines += [
        "line con 0",
        " logging synchronous",
        " login local",
        "line vty 0 15",
        " access-class SSH-ONLY in",
        " transport input ssh",
        " login local",
    ]
    return lines


def student_acl(plan, spec):
    denied = [plan["subnets"][n]["network"] for n in spec["policy"]["student_denied"]]
    lines = ["ip access-list extended STUDENT-IN"]
    for n in denied:   # replies to sessions those networks opened may come back
        lines += [f" permit tcp any {n.network_address} {wildcard(n)} established",
                  f" permit icmp any {n.network_address} {wildcard(n)} echo-reply"]
    lines += [f" deny ip any {n.network_address} {wildcard(n)}" for n in denied]
    lines += [" permit ip any any"]
    return lines


def dhcp_pools(plan, site, domain):
    lines = []
    dns = plan["servers"]["DNS"]
    for name, s in plan["subnets"].items():
        if s["site"] != site or not s["dhcp"]:
            continue
        net, gw = s["network"], s["gateway"]
        first, last_reserved = net.network_address + 1, net.network_address + 10
        lines.append(f"ip dhcp excluded-address {first} {last_reserved}")
    for name, s in plan["subnets"].items():
        if s["site"] != site or not s["dhcp"]:
            continue
        net = s["network"]
        lines += [f"ip dhcp pool {name}",
                  f" network {net.network_address} {net.netmask}",
                  f" default-router {s['gateway']}",
                  f" dns-server {dns}",
                  f" domain-name {domain}"]
    return lines


def ospf(router_id, networks, active_ifs, default_originate=False):
    lines = ["router ospf 1", f" router-id {router_id}", " passive-interface default"]
    lines += [f" no passive-interface {i}" for i in active_ifs]
    lines += [f" network {n.network_address} {wildcard(n)} area 0" for n in networks]
    if default_originate:
        lines.append(" default-information originate")
    return lines


def site_vlans(plan, site):
    return [s for s in plan["subnets"].values() if s["site"] == site]


def render_edge(spec, plan):
    r = spec["routers"]["edge"]
    c = spec["campus"]
    ssh = [plan["subnets"][n]["network"] for n in spec["policy"]["ssh_from"]]
    out = common(r["hostname"], c["domain"], ssh)
    isp = plan["isp"]
    out += [f"interface {r['wan']['if']}", " description WAN to ISP",
            f" ip address {isp['edge_ip']} {isp['network'].netmask}", " ip nat outside", " no shutdown"]
    for peer, l in r["links"].items():
        out += [f"interface {l['if']}", f" description Link to {spec['routers'][peer]['hostname']}",
                f" ip address {plan['links'][peer]['edge_ip']} {plan['links'][peer]['network'].netmask}",
                " ip nat inside", " no shutdown"]
    blk = plan["block"]
    out += ["ip access-list standard NAT-INSIDE", f" permit {blk.network_address} {wildcard(blk)}",
            f"ip nat inside source list NAT-INSIDE interface {r['wan']['if']} overload",
            f"ip route 0.0.0.0 0.0.0.0 {isp['gateway']}"]
    out += ospf(ROUTER_IDS["edge"], [plan["links"][p]["network"] for p in r["links"]],
                [l["if"] for l in r["links"].values()], default_originate=True)
    return out


def render_core_a(spec, plan):
    r = spec["routers"]["core-a"]
    c = spec["campus"]
    edge_if = spec["routers"]["edge"]["links"]["core-a"]["peer_if"]
    link = plan["links"]["core-a"]
    ssh = [plan["subnets"][n]["network"] for n in spec["policy"]["ssh_from"]]
    out = common(r["hostname"], c["domain"], ssh) + ["ip routing"]
    vl = site_vlans(plan, "core-a")
    for s in vl:
        out += [f"vlan {s['id']}", f" name {s['name']}"]
    out += [f"vlan {spec['native_vlan']}", " name NATIVE-UNUSED"]
    out += student_acl(plan, spec)
    out += dhcp_pools(plan, "core-a", c["domain"])
    for s in vl:
        out += [f"interface Vlan{s['id']}", f" description {s['name']} gateway",
                f" ip address {s['gateway']} {s['network'].netmask}"]
        if s["policy"] == "student":
            out.append(" ip access-group STUDENT-IN in")
        out.append(" no shutdown")
    allowed = ",".join(str(s["id"]) for s in vl)
    for t in r["trunks"]:
        out += [f"interface {t}", " switchport mode trunk", f" switchport trunk native vlan {spec['native_vlan']}",
                f" switchport trunk allowed vlan {allowed}", " no shutdown"]
    out += [f"interface {edge_if}", " description Link to EDGE-R1", " no switchport",
            f" ip address {link['peer_ip']} {link['network'].netmask}", " no shutdown"]
    out += ospf(ROUTER_IDS["core-a"], [s["network"] for s in vl] + [link["network"]], [edge_if])
    return out


def render_router_b(spec, plan):
    r = spec["routers"]["router-b"]
    c = spec["campus"]
    up = spec["routers"]["edge"]["links"]["router-b"]["peer_if"]
    link = plan["links"]["router-b"]
    ssh = [plan["subnets"][n]["network"] for n in spec["policy"]["ssh_from"]]
    out = common(r["hostname"], c["domain"], ssh)
    out += student_acl(plan, spec)
    out += dhcp_pools(plan, "router-b", c["domain"])
    out += [f"interface {up}", " description Link to EDGE-R1",
            f" ip address {link['peer_ip']} {link['network'].netmask}", " no shutdown"]
    out += [f"interface {r['trunk']}", " description Trunk to DIST-B", " no ip address", " no shutdown"]
    vl = site_vlans(plan, "router-b")
    for s in vl:
        out += [f"interface {r['trunk']}.{s['id']}", f" description {s['name']} gateway",
                f" encapsulation dot1Q {s['id']}", f" ip address {s['gateway']} {s['network'].netmask}"]
        if s["policy"] == "student":
            out.append(" ip access-group STUDENT-IN in")
    out += [f"interface {r['trunk']}.{spec['native_vlan']}", " description Native VLAN, no IP",
            f" encapsulation dot1Q {spec['native_vlan']} native"]
    out += ospf(ROUTER_IDS["router-b"], [s["network"] for s in vl] + [link["network"]], [up])
    return out


def expand_ports(rng):
    a, _, b = str(rng).partition("-")
    return list(range(int(a), int(b or a) + 1))


def switch_vlans(spec, sw, by_name):
    """VLANs carried by a switch: its own access VLANs, those of switches below it, plus management."""
    names = set(sw["ports"])
    for child in spec["switches"]:
        if child["uplink_to"] == sw["hostname"]:
            names |= switch_vlans(spec, child, by_name)
    return names


def render_switch(spec, plan, sw):
    c = spec["campus"]
    subs = plan["subnets"]
    site = sw["uplink_to"]
    while site not in spec["routers"]:
        site = next(s for s in spec["switches"] if s["hostname"] == site)["uplink_to"]
    mgmt = next(s for s in subs.values() if s["site"] == site and s["mgmt"])
    names = switch_vlans(spec, sw, subs) | {mgmt["name"]}
    ssh = [subs[n]["network"] for n in spec["policy"]["ssh_from"]]
    out = common(sw["hostname"], c["domain"], ssh)
    for n in sorted(names, key=lambda n: subs[n]["id"]):
        out += [f"vlan {subs[n]['id']}", f" name {n}"]
    out += [f"vlan {spec['native_vlan']}", " name NATIVE-UNUSED"]
    used = set()
    for vname, rng in sw["ports"].items():
        ports = expand_ports(rng)
        used |= set(ports)
        out += [f"interface range FastEthernet0/{ports[0]} - {ports[-1]}" if len(ports) > 1
                else f"interface FastEthernet0/{ports[0]}",
                " switchport mode access", f" switchport access vlan {subs[vname]['id']}",
                " spanning-tree portfast", " spanning-tree bpduguard enable"]
        if vname != "WIFI":       # an access point serves many MACs, so no port-security there
            out += [" switchport port-security", " switchport port-security maximum 2",
                    " switchport port-security mac-address sticky", " switchport port-security violation restrict"]
        out.append(" no shutdown")
    trunk_ifs = [sw["uplink"]] + sw.get("downlinks", [])
    used |= {int(t.split("/")[-1]) for t in trunk_ifs if t.startswith("FastEthernet")}
    allowed = ",".join(str(subs[n]["id"]) for n in sorted(names, key=lambda n: subs[n]["id"]))
    for t in trunk_ifs:
        out += [f"interface {t}", " switchport mode trunk", f" switchport trunk native vlan {spec['native_vlan']}",
                f" switchport trunk allowed vlan {allowed}", " no shutdown"]
    unused = [p for p in range(1, 25) if p not in used]
    for p in unused:
        out += [f"interface FastEthernet0/{p}", " description unused", " shutdown"]
    idx = [s["hostname"] for s in spec["switches"] if _site_of(spec, s) == site].index(sw["hostname"])
    ip = mgmt["network"].network_address + 2 + idx
    out += [f"interface Vlan{mgmt['id']}", f" ip address {ip} {mgmt['network'].netmask}", " no shutdown",
            f"ip default-gateway {mgmt['gateway']}"]
    return out


def _site_of(spec, sw):
    site = sw["uplink_to"]
    while site not in spec["routers"]:
        site = next(s for s in spec["switches"] if s["hostname"] == site)["uplink_to"]
    return site


def render_all(spec, plan):
    devs = {spec["routers"]["edge"]["hostname"]: render_edge(spec, plan),
            spec["routers"]["core-a"]["hostname"]: render_core_a(spec, plan),
            spec["routers"]["router-b"]["hostname"]: render_router_b(spec, plan)}
    for sw in spec["switches"]:
        devs[sw["hostname"]] = render_switch(spec, plan, sw)
    return {k: "\n".join(["enable", "configure terminal"] + v + ["end", "write memory"]) + "\n"
            for k, v in devs.items()}
