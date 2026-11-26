"""Read IOS config text back into a structure (only the commands this design uses)."""
import ipaddress
import re


def parse(text):
    dev = {"interfaces": {}, "vlans": set(), "acls": {}, "dhcp": {}, "routes": [], "ospf": None,
           "ip_routing": False, "nat_inside_list": None, "default_gw": None, "hostname": None}
    cur = None          # (kind, name)
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line in ("enable", "configure terminal", "end", "write memory"):
            continue
        top = not line.startswith(" ")
        s = line.strip()
        if top:
            cur = None
            if s.startswith("hostname "):
                dev["hostname"] = s.split()[1]
            elif s == "ip routing":
                dev["ip_routing"] = True
            elif s.startswith("vlan "):
                dev["vlans"].add(int(s.split()[1]))
            elif s.startswith("interface range "):
                m = re.match(r"interface range (\S+?)(\d+)/(\d+) - (\d+)", s)
                pre, slot, a, b = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
                names = [f"{pre}{slot}/{i}" for i in range(a, b + 1)]
                for n in names:
                    dev["interfaces"].setdefault(n, _iface(n))
                cur = ("range", names)
            elif s.startswith("interface "):
                n = s.split()[1]
                dev["interfaces"].setdefault(n, _iface(n))
                cur = ("if", [n])
            elif s.startswith("ip access-list "):
                kind, name = s.split()[2], s.split()[3]
                dev["acls"][name] = {"kind": kind, "rules": []}
                cur = ("acl", name)
            elif s.startswith("ip dhcp pool "):
                dev["dhcp"][s.split()[3]] = {}
                cur = ("dhcp", s.split()[3])
            elif s.startswith("ip dhcp excluded-address "):
                a, b = s.split()[3:5]
                dev.setdefault("excluded", []).append((ipaddress.ip_address(a), ipaddress.ip_address(b)))
            elif s.startswith("ip route "):
                _, _, net, mask, nh = s.split()
                dev["routes"].append((ipaddress.ip_network(f"{net}/{mask}"), ipaddress.ip_address(nh)))
            elif s.startswith("ip nat inside source list "):
                dev["nat_inside_list"] = s.split()[5]
                dev["nat_outside_if"] = s.split()[7]
            elif s.startswith("ip default-gateway "):
                dev["default_gw"] = ipaddress.ip_address(s.split()[2])
            elif s == "router ospf 1":
                dev["ospf"] = {"networks": [], "passive_default": False, "active": set(), "originate": False}
                cur = ("ospf", None)
            continue
        kind = cur[0] if cur else None
        if kind in ("if", "range"):
            for n in cur[1]:
                _iface_line(dev["interfaces"][n], s)
        elif kind == "acl":
            dev["acls"][cur[1]]["rules"].append(_acl_rule(dev["acls"][cur[1]]["kind"], s))
        elif kind == "dhcp":
            p = dev["dhcp"][cur[1]]
            w = s.split()
            if w[0] == "network":
                p["network"] = ipaddress.ip_network(f"{w[1]}/{w[2]}")
            elif w[0] == "default-router":
                p["gateway"] = ipaddress.ip_address(w[1])
            elif w[0] == "dns-server":
                p["dns"] = ipaddress.ip_address(w[1])
        elif kind == "ospf":
            w = s.split()
            if s == "passive-interface default":
                dev["ospf"]["passive_default"] = True
            elif w[:2] == ["no", "passive-interface"]:
                dev["ospf"]["active"].add(w[2])
            elif w[0] == "network":
                dev["ospf"]["networks"].append(ipaddress.ip_network(f"{w[1]}/{_mask_from_wild(w[2])}"))
            elif s == "default-information originate":
                dev["ospf"]["originate"] = True
    return dev


def _iface(name):
    return {"name": name, "ip": None, "mode": None, "access_vlan": None, "allowed": None, "native": None,
            "dot1q": None, "native_sub": False, "acl_in": None, "shutdown": False, "routed": False,
            "nat": None, "port_security": False}


def _iface_line(i, s):
    w = s.split()
    if w[:2] == ["ip", "address"] and len(w) == 4:
        i["ip"] = ipaddress.ip_interface(f"{w[2]}/{w[3]}")
    elif s == "switchport mode access":
        i["mode"] = "access"
    elif s == "switchport mode trunk":
        i["mode"] = "trunk"
    elif w[:3] == ["switchport", "access", "vlan"]:
        i["access_vlan"] = int(w[3])
    elif w[:4] == ["switchport", "trunk", "allowed", "vlan"]:
        i["allowed"] = {int(x) for x in w[4].split(",")}
    elif w[:4] == ["switchport", "trunk", "native", "vlan"]:
        i["native"] = int(w[4])
    elif w[:2] == ["encapsulation", "dot1Q"]:
        i["dot1q"] = int(w[2])
        i["native_sub"] = len(w) > 3 and w[3] == "native"
    elif w[:2] == ["ip", "access-group"] and w[3] == "in":
        i["acl_in"] = w[2]
    elif s == "shutdown":
        i["shutdown"] = True
    elif s == "no switchport":
        i["routed"] = True
    elif w[:2] == ["ip", "nat"]:
        i["nat"] = w[2]
    elif s == "switchport port-security":
        i["port_security"] = True


def _mask_from_wild(w):
    return str(ipaddress.ip_address(0xFFFFFFFF ^ int(ipaddress.ip_address(w))))


def _acl_rule(kind, s):
    """(action, protocol, destination network or None for any, reply-only flag)."""
    w = s.split()
    if kind == "standard":
        return (w[0], None, ipaddress.ip_network(f"{w[1]}/{_mask_from_wild(w[2])}"), False)
    # extended: action protocol src(any) dst [established | echo-reply]
    if w[3] == "any":
        dst, rest = None, w[4:]
    else:
        dst, rest = ipaddress.ip_network(f"{w[3]}/{_mask_from_wild(w[4])}"), w[5:]
    return (w[0], w[1], dst, bool(rest) and rest[0] in ("established", "echo-reply"))


def acl_permits(acl, src, dst, reply=False):
    """First match wins. Reply-only rules (established, echo-reply) match only return traffic."""
    for action, _, net, reply_only in acl["rules"]:
        if reply_only and not reply:
            continue
        if net is None or dst in net:
            return action == "permit"
    return False         # implicit deny
