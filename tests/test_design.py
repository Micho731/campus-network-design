"""Run with: python -m pytest -q   (from the repository root)

The first tests check the generated design. The mutation tests then break the
generated configs one way at a time, the way a typo would, and check that the
verifier catches each mistake, so a clean report actually means something.
"""
import ipaddress
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from netgen.plan import load, plan as make_plan, prefix_for   # noqa: E402
from netgen.render import render_all                          # noqa: E402
from netgen.verify import verify                              # noqa: E402

SPEC = load(ROOT / "campus.yaml")
PLAN = make_plan(SPEC)
CONFIGS = render_all(SPEC, PLAN)


def failures(configs):
    rep, _ = verify(SPEC, PLAN, configs)
    return rep.failures


def mutate(device, old, new, count=1):
    c = dict(CONFIGS)
    assert c[device].count(old) >= 1, f"{old!r} not in {device}"
    c[device] = c[device].replace(old, new, count)
    return c


# ---------- the design itself ----------

def test_design_passes_every_check():
    rep, matrix = verify(SPEC, PLAN, CONFIGS)
    assert rep.failures == []
    assert rep.checks > 300


def test_subnets_fit_and_do_not_overlap():
    nets = [s["network"] for s in PLAN["subnets"].values()] + [l["network"] for l in PLAN["links"].values()]
    for i, a in enumerate(nets):
        for b in nets[i + 1:]:
            assert not a.overlaps(b), f"{a} overlaps {b}"
    for s in PLAN["subnets"].values():
        assert s["usable"] - 1 >= s["hosts"] * (1 + SPEC["campus"]["growth_margin"])
        assert s["network"].prefixlen == prefix_for(s["hosts"], SPEC["campus"]["growth_margin"])


def test_policy_matrix():
    _, m = verify(SPEC, PLAN, CONFIGS)
    assert m["STUDENTS-A"]["ADMIN"] is False and m["WIFI"]["MGMT-B"] is False and m["LAB"]["ADMIN"] is False
    assert m["ADMIN"]["STUDENTS-B"] is True and m["STAFF-A"]["ADMIN"] is True
    assert all(row["INTERNET"] for row in m.values())
    assert all(row["SERVERS"] for name, row in m.items() if name != "SERVERS")


def test_no_real_secrets():
    for text in CONFIGS.values():
        assert re.findall(r"secret (\S+)", text) == ["CHANGE_ME", "CHANGE_ME"]


# ---------- mutations: each must be caught ----------

MUTATIONS = {
    "trunk missing a VLAN": (
        "ACC-A1", "switchport trunk allowed vlan 10,20,30,40,99", "switchport trunk allowed vlan 10,20,40,99",
        "uplink does not carry"),
    "native VLAN mismatch": (
        "ACC-B1", "switchport trunk native vlan 999", "switchport trunk native vlan 1", "native VLAN mismatch"),
    "wrong dot1Q tag on a subinterface": (
        "ROUTER-B", "encapsulation dot1Q 120", "encapsulation dot1Q 121", "no subinterface"),
    "student ACL not applied": (
        "CORE-A", "ip address 10.10.2.1 255.255.255.0\n ip access-group STUDENT-IN in",
        "ip address 10.10.2.1 255.255.255.0", "STUDENTS-A -> ADMIN: reached"),
    "replies to admin blocked": (
        "ROUTER-B", " permit tcp any 10.10.5.0 0.0.0.63 established\n permit icmp any 10.10.5.0 0.0.0.63 echo-reply\n",
        "", "ADMIN -> STUDENTS-B: blocked"),
    "duplicate management IP": (
        "ACC-A2", "ip address 10.10.5.147 255.255.255.240", "ip address 10.10.5.146 255.255.255.240",
        "duplicate IP 10.10.5.146"),
    "DHCP pool with wrong gateway": (
        "CORE-A", "default-router 10.10.4.1", "default-router 10.10.4.2", "DHCP pool STAFF-A"),
    "OSPF link left passive": (
        "CORE-A", " no passive-interface GigabitEthernet1/0/24\n", "", "no OSPF adjacency EDGE-R1 - CORE-A"),
    "subnet missing from OSPF": (
        "ROUTER-B", " network 10.10.5.64 0.0.0.63 area 0\n", "", "subnet not in OSPF"),
    "NAT outside not set": (
        "EDGE-R1", " ip nat outside\n", "", "-> INTERNET: blocked"),
    "access port in an undefined VLAN": (
        "ACC-B2", "switchport access vlan 130", "switchport access vlan 131", "VLAN 131 not defined"),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_is_caught(name):
    device, old, new, expected = MUTATIONS[name]
    f = failures(mutate(device, old, new))
    assert any(expected in x for x in f), f"{name}: not caught. Failures were: {f[:5]}"
