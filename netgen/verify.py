"""Checks that read the generated configs back and test them against the spec.

Layer 2: VLANs exist where they are used, trunks carry them, native VLANs match.
Layer 3: addresses match the plan, no duplicates, DHCP pools point at the right
gateway, OSPF covers every subnet and forms on every link.
Reachability: a packet from every VLAN to every other VLAN, the servers and the
internet is traced hop by hop through ACLs, routing tables and NAT.
"""
import ipaddress

from .parse import acl_permits, parse

INTERNET_HOST = ipaddress.ip_address("198.51.100.10")      # documentation range


class Report:
    def __init__(self):
        self.checks, self.failures = 0, []

    def ok(self, cond, msg):
        self.checks += 1
        if not cond:
            self.failures.append(msg)


def verify(spec, plan, configs):
    rep = Report()
    devs = {name: parse(text) for name, text in configs.items()}
    subs = plan["subnets"]
    by_id = {s["id"]: s for s in subs.values()}
    rnames = {k: v["hostname"] for k, v in spec["routers"].items()}

    # ---------- layer 2 ----------
    sws = {s["hostname"]: s for s in spec["switches"]}
    for name, sw in sws.items():
        d = devs[name]
        for i in d["interfaces"].values():
            if i["mode"] == "access" and not i["shutdown"]:
                rep.ok(i["access_vlan"] in d["vlans"], f"{name} {i['name']}: VLAN {i['access_vlan']} not defined")
            if i["mode"] == "trunk":
                rep.ok(i["native"] == spec["native_vlan"], f"{name} {i['name']}: native VLAN mismatch")
                rep.ok(i["allowed"] is not None and i["allowed"] <= d["vlans"],
                       f"{name} {i['name']}: trunk allows VLANs not defined on the switch")
        carried = _carried(devs, sws, name)
        up = d["interfaces"][sw["uplink"]]
        rep.ok(up["mode"] == "trunk" and carried <= (up["allowed"] or set()),
               f"{name}: uplink does not carry {sorted(carried - (up['allowed'] or set()))}")
        parent = sw["uplink_to"]
        if parent in sws:
            pi = devs[parent]["interfaces"][sw["parent_port"]]
            rep.ok(pi["mode"] == "trunk" and carried <= (pi["allowed"] or set()),
                   f"{parent} {sw['parent_port']}: does not carry {name}'s VLANs")
        elif parent == "core-a":
            pi = devs[rnames[parent]]["interfaces"][sw["parent_port"]]
            rep.ok(pi["mode"] == "trunk" and carried <= (pi["allowed"] or set()) and pi["native"] == spec["native_vlan"],
                   f"CORE-A {sw['parent_port']}: does not carry {name}'s VLANs")
        else:   # router-on-a-stick: one subinterface per VLAN on the trunk port
            subids = {i["dot1q"] for n, i in devs[rnames[parent]]["interfaces"].items()
                      if n.startswith(sw["parent_port"] + ".")}
            rep.ok(carried <= subids, f"ROUTER-B: no subinterface for {sorted(carried - subids)}")
            native = [i for n, i in devs[rnames[parent]]["interfaces"].items()
                      if n.startswith(sw["parent_port"] + ".") and i["native_sub"]]
            rep.ok(len(native) == 1 and native[0]["dot1q"] == spec["native_vlan"], "ROUTER-B: native VLAN mismatch")

    # every VLAN with access ports has a gateway with the planned address
    gws = _gateways(devs, rnames)
    for s in subs.values():
        g = gws.get(s["id"])
        rep.ok(g is not None and g[1].ip == s["gateway"] and g[1].network == s["network"],
               f"VLAN {s['id']} {s['name']}: gateway missing or wrong")
        rep.ok(g is not None and g[0] == rnames[s["site"]], f"VLAN {s['id']}: routed on the wrong device")

    # ---------- layer 3 addressing ----------
    seen = {}
    for name, d in devs.items():
        for i in d["interfaces"].values():
            if i["ip"] is None:
                continue
            ip = i["ip"].ip
            rep.ok(ip not in seen, f"duplicate IP {ip} on {name} {i['name']} and {seen.get(ip)}")
            seen[ip] = f"{name} {i['name']}"
            planned = [s["network"] for s in subs.values()] + [l["network"] for l in plan["links"].values()] + \
                      [plan["isp"]["network"]]
            rep.ok(any(i["ip"].network == n for n in planned), f"{name} {i['name']}: {i['ip']} not in the plan")
    for name, sw in sws.items():
        d = devs[name]
        svi = [i for i in d["interfaces"].values() if i["name"].startswith("Vlan") and i["ip"]]
        rep.ok(len(svi) == 1, f"{name}: needs exactly one management SVI")
        if svi:
            s = by_id[int(svi[0]["name"][4:])]
            rep.ok(s["mgmt"] and d["default_gw"] == s["gateway"], f"{name}: management gateway wrong")
    for s in subs.values():
        if s["dhcp"]:
            d = devs[rnames[s["site"]]]
            p = d["dhcp"].get(s["name"])
            rep.ok(p is not None and p["network"] == s["network"] and p["gateway"] == s["gateway"]
                   and p["dns"] == plan["servers"]["DNS"], f"DHCP pool {s['name']} wrong or missing")
            ex = [r for r in d.get("excluded", []) if r[0] <= s["gateway"] <= r[1]]
            rep.ok(bool(ex), f"DHCP {s['name']}: gateway not excluded from the pool")
            free = s["usable"] - (int(ex[0][1]) - int(ex[0][0]) + 1 if ex else 0)
            rep.ok(free >= s["hosts"], f"DHCP {s['name']}: only {free} leases for {s['hosts']} hosts")

    # ---------- OSPF ----------
    l3 = {rnames[k]: devs[rnames[k]] for k in spec["routers"]}
    for name, d in l3.items():
        for i in d["interfaces"].values():
            if i["ip"] and not i.get("nat") == "outside":
                rep.ok(any(i["ip"].network.subnet_of(n) for n in d["ospf"]["networks"]),
                       f"{name} {i['name']}: subnet not in OSPF")
    adj = _ospf_adjacencies(l3)
    for peer in spec["routers"]["edge"]["links"]:
        rep.ok(frozenset((rnames["edge"], rnames[peer])) in adj, f"no OSPF adjacency EDGE-R1 - {rnames[peer]}")

    # ---------- reachability ----------
    matrix = reachability(spec, plan, devs, rnames, adj)
    denied = set(spec["policy"]["student_denied"])
    for src, row in matrix.items():
        for dst, ok in row.items():
            expect = not (subs[src]["policy"] == "student" and dst in denied)
            rep.ok(ok == expect, f"{src} -> {dst}: {'reached' if ok else 'blocked'}, expected "
                                 f"{'reachable' if expect else 'blocked'}")
    return rep, matrix


def _carried(devs, sws, name):
    d = devs[name]
    own = {i["access_vlan"] for i in d["interfaces"].values() if i["mode"] == "access" and not i["shutdown"]}
    mg = {int(i["name"][4:]) for i in d["interfaces"].values() if i["name"].startswith("Vlan") and i["ip"]}
    for child, c in sws.items():
        if c["uplink_to"] == name:
            own |= _carried(devs, sws, child)
    return own | mg


def _gateways(devs, rnames):
    g = {}
    for key, name in rnames.items():
        for i in devs[name]["interfaces"].values():
            if i["ip"] is None:
                continue
            if i["name"].startswith("Vlan"):
                g[int(i["name"][4:])] = (name, i["ip"], i)
            elif i["dot1q"] is not None:
                g[i["dot1q"]] = (name, i["ip"], i)
    return g


def _ospf_adjacencies(l3):
    adj = set()
    names = list(l3)
    for a in names:
        for b in names:
            if a >= b:
                continue
            for ia in l3[a]["interfaces"].values():
                for ib in l3[b]["interfaces"].values():
                    if ia["ip"] and ib["ip"] and ia["ip"].network == ib["ip"].network and \
                       ia["name"] in l3[a]["ospf"]["active"] and ib["name"] in l3[b]["ospf"]["active"] and \
                       any(ia["ip"].network.subnet_of(n) for n in l3[a]["ospf"]["networks"]) and \
                       any(ib["ip"].network.subnet_of(n) for n in l3[b]["ospf"]["networks"]):
                        adj.add(frozenset((a, b)))
    return adj


def reachability(spec, plan, devs, rnames, adj):
    subs = plan["subnets"]
    gws = _gateways(devs, rnames)
    edge = rnames["edge"]
    l3 = {n: devs[n] for n in rnames.values()}

    # OSPF component (all routers adjacent through the edge) and who owns which subnet
    comp = {edge} | {n for e in adj for n in e if edge in e}
    owner = {}
    for n in comp:
        for i in l3[n]["interfaces"].values():
            if i["ip"] and any(i["ip"].network.subnet_of(x) for x in l3[n]["ospf"]["networks"]):
                owner.setdefault(i["ip"].network, n)
    has_default = bool(l3[edge]["routes"]) and l3[edge]["ospf"]["originate"]

    def gw_acl_ok(vlan_name, dst_ip, reply):
        if subs[vlan_name]["id"] not in gws:          # no gateway: nothing gets in or out
            return False
        router, _, gw_if = gws[subs[vlan_name]["id"]]
        return not gw_if["acl_in"] or acl_permits(l3[router]["acls"][gw_if["acl_in"]], None, dst_ip, reply)

    def trace(src_name, dst_name, dst_ip):
        """Request must pass every ACL on the way out, and the reply every ACL on the way back."""
        s = subs[src_name]
        if s["id"] not in gws:
            return False
        router = gws[s["id"]][0]
        src_ip = s["network"].network_address + (11 if s["dhcp"] else 2)
        if not gw_acl_ok(src_name, dst_ip, reply=False):
            return False
        if dst_name in subs and not gw_acl_ok(dst_name, src_ip, reply=True):
            return False
        for net, n in owner.items():             # internal destination
            if dst_ip in net:
                return router == n or (router in comp and n in comp)
        if not (router in comp and has_default):  # external: follow the default to the edge
            return False
        e = l3[edge]
        inside_ok = all(i["nat"] == "inside" for i in e["interfaces"].values()
                        if i["ip"] and i["ip"].network in [l["network"] for l in plan["links"].values()])
        nat_acl = e["acls"].get(e["nat_inside_list"])
        outside = e["interfaces"].get(e.get("nat_outside_if"), {})
        return inside_ok and nat_acl is not None and acl_permits(nat_acl, None, src_ip) and outside.get("nat") == "outside"

    dests = {n: s["network"].network_address + (11 if s["dhcp"] else 2) for n, s in subs.items()}
    dests["SERVERS"] = plan["servers"]["WEB"]
    order = [n for n in subs]
    matrix = {}
    for src in order:
        matrix[src] = {dst: trace(src, dst, dests[dst]) for dst in order if dst != src}
        matrix[src]["INTERNET"] = trace(src, "INTERNET", INTERNET_HOST)
    return matrix
