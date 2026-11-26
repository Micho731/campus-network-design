# Campus Network Design (Cisco IOS, design as code)

A two-building campus network described in one YAML file. A Python tool plans the addressing, writes the Cisco IOS configuration for all 9 devices, then reads the configurations back and verifies them: VLANs, trunks, addressing, DHCP, OSPF, ACLs, NAT, and a hop-by-hop reachability trace between every pair of networks.

**Built:** November 2026 · based on a Computer Networks course project

<p align="center">
  <img src="media/topology.png" width="95%" alt="Topology: edge router with NAT, multilayer switch for Block A, router-on-a-stick for Block B, six 2960 switches, servers">
</p>

## Results

| Metric | Result |
| --- | --- |
| Devices | 1 edge router, 1 multilayer switch, 1 router-on-a-stick, 6 access/distribution switches |
| Generated configuration | 793 lines of IOS across 9 devices, ready to paste |
| Address plan | 10 VLANs sized for today's hosts + 25 % growth (VLSM), using 2.2 % of 10.10.0.0/16 |
| Verification | 349 checks, 0 failed |
| Reachability | 100 source → destination pairs traced in both directions: 88 reachable, 12 blocked exactly where the policy says (students and Wi-Fi → admin and management) |
| Verifier tested against mistakes | 11 deliberate config errors (missing trunk VLAN, wrong dot1Q tag, passive OSPF link, duplicate IP, missing NAT…): all 11 caught |

<p align="center">
  <img src="media/reachability.png" width="80%" alt="Reachability matrix: green reachable, red blocked by ACL">
</p>

## How it works

```
campus.yaml ──► plan.py ──► render.py ──► configs/*.txt ──► parse.py ──► verify.py ──► report + figures
 (VLANs, hosts,   (VLSM,      (IOS text      (one file          (reads the     (L2, L3, DHCP,
  devices, ports,  /30 links)  per device)    per device)        configs back)  OSPF, ACL, NAT,
  policy)                                                                       reachability)
```

**Design.**
- **Block A:** a Catalyst 3650 multilayer switch routes six VLANs with SVIs: staff, students, admin, Wi-Fi, servers and management.
- **Block B:** an ISR 4331 does router-on-a-stick over one 802.1Q trunk, with one subinterface per VLAN: staff, students, lab and management.
- **Edge router:** links both blocks over /30 point-to-point links in OSPF area 0. It holds the static default route to the ISP, advertises it into OSPF, and translates the whole 10.10.0.0/16 block with NAT overload (PAT).
- **Access layer:** six Catalyst 2960s.
  - Access ports use PortFast, BPDU Guard and port security (2 sticky MACs; not on the access-point ports).
  - Trunks use an unused native VLAN (999) and carry only the VLANs needed below them.
  - Unused ports are shut down.
- **Services:** DHCP pools on the two gateways, with the first 10 addresses reserved in every pool; DNS and web servers on static addresses.
- **Security:**
  - An inbound ACL on the student, lab and Wi-Fi gateways blocks new traffic to the admin and management networks, but lets replies back (TCP established, ICMP echo-reply), so admin can still reach students.
  - SSH v2 only, limited to the admin and management networks; local users.
  - Passwords are placeholders (`CHANGE_ME`).

**Verification** works on the generated text, not on the design data, so it checks what would actually be pasted into the devices:

| Layer | Checks |
| --- | --- |
| Layer 2 | every access port's VLAN exists on its switch; every uplink and parent port carries all VLANs used below it; native VLANs match on both ends; router-on-a-stick has a subinterface for each VLAN |
| Layer 3 | every address is in the plan, no duplicates, every VLAN has the planned gateway on the right device, management SVIs and default gateways match |
| DHCP | each pool's network, gateway and DNS server match the plan; the gateway is excluded; enough leases for the required hosts |
| OSPF | every routed subnet is advertised; adjacencies form on both edge links (both ends non-passive and in the same subnet) |
| Reachability | for every VLAN pair and the internet, the request must pass the source gateway's ACL and routing, and the reply must pass the destination gateway's ACL; internet traffic must leave through NAT inside → outside |

## Addressing

The full plan is in [`ADDRESSING.md`](ADDRESSING.md), generated with the configs. Largest subnets are placed first so every subnet stays aligned:

| VLAN | Name | Subnet | Gateway | Hosts needed / usable |
| --- | --- | --- | --- | --- |
| 40 | WIFI | 10.10.0.0/23 | 10.10.0.1 | 250 / 510 |
| 20 | STUDENTS-A | 10.10.2.0/24 | 10.10.2.1 | 200 / 254 |
| 120 | STUDENTS-B | 10.10.3.0/24 | 10.10.3.1 | 200 / 254 |
| 10 | STAFF-A | 10.10.4.0/25 | 10.10.4.1 | 60 / 126 |
| 110 | STAFF-B | 10.10.4.128/25 | 10.10.4.129 | 60 / 126 |
| 30 | ADMIN | 10.10.5.0/26 | 10.10.5.1 | 40 / 62 |
| 130 | LAB | 10.10.5.64/26 | 10.10.5.65 | 40 / 62 |
| 50 | SERVERS | 10.10.5.128/28 | 10.10.5.129 | 10 / 14 |
| 99 | MGMT-A | 10.10.5.144/28 | 10.10.5.145 | 10 / 14 |
| 199 | MGMT-B | 10.10.5.160/28 | 10.10.5.161 | 10 / 14 |

## Engineering notes

- **Replies through a blocking ACL.** A plain "deny students → admin" on the student gateway also drops the replies to traffic admin starts, so admin could not even ping a student PC. The two-direction trace in the verifier caught this; the ACL now permits `established` TCP and `echo-reply` ICMP back to admin before the deny.
- **Two inter-VLAN routing styles on purpose.** Block A uses SVIs on a multilayer switch (routing in hardware, no single trunk bottleneck). Block B uses router-on-a-stick, which is cheaper but pushes all inter-VLAN traffic through one link. Both are verified the same way.
- **Unused native VLAN.** Native VLAN 999 carries no hosts, which closes the VLAN-hopping trick that relies on the default native VLAN 1.
- **Testing the tester.** A verifier that always says "pass" proves nothing, so the tests break the configs on purpose (11 kinds of mistakes) and require each one to be reported.

## Repository layout

```
campus.yaml          the whole design: VLANs, hosts, devices, ports, policy
netgen/
  plan.py            VLSM address plan and /30 links
  render.py          IOS configuration text per device
  parse.py           reads IOS text back
  verify.py          layer-2, layer-3, DHCP, OSPF, ACL, NAT and reachability checks
  figures.py         topology diagram and reachability matrix
  __main__.py        python -m netgen campus.yaml
configs/             generated device configurations (paste into the CLI)
ADDRESSING.md        generated address plan
tests/test_design.py design tests and 11 mutation tests
media/               generated figures
```

## Run it

Python 3.10+ with `pyyaml`, `matplotlib` and `pytest`; Graphviz `dot` for the topology image.

```
pip install pyyaml matplotlib pytest
python -m netgen campus.yaml     # writes configs/, ADDRESSING.md, media/, prints the check report
python -m pytest -q              # 15 tests
```

To change the network, edit `campus.yaml` (add a VLAN, change host counts, move ports) and run it again: the addressing, every config and the checks update together.

**Loading the configs:** each file in `configs/` starts with `enable` / `configure terminal` and ends with `write memory`, so it can be pasted into the device CLI (Cisco Packet Tracer or real IOS). Replace `CHANGE_ME` with real passwords first.

## Limitations and next steps

- The configs are checked by the verifier, not yet loaded onto Packet Tracer or real hardware. The verifier models what this design uses (VLANs, trunks, SVIs, subinterfaces, OSPF area 0, extended ACLs, PAT), not full IOS behaviour.
- One edge router and one link per building: no redundancy. Next: a second core with HSRP and EtherChannel uplinks.
- DHCP runs on the gateways; a central DHCP server with `ip helper-address` would scale better.
- Next: export to Packet Tracer and confirm the reachability matrix with real pings.

## Author

**Michel Salame** — [LinkedIn](https://www.linkedin.com/in/michel-salame)
