"""Topology diagram (Graphviz) and reachability matrix (matplotlib)."""
import os
import subprocess

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap


def draw_all(spec, plan, matrix, outdir):
    os.makedirs(outdir, exist_ok=True)
    topology(spec, plan, os.path.join(outdir, "topology.png"))
    reach(matrix, plan, os.path.join(outdir, "reachability.png"))


def topology(spec, plan, out):
    subs = plan["subnets"]
    r = spec["routers"]
    L = ['graph G {', ' graph [rankdir=TB, nodesep=0.35, ranksep=0.55, fontname="Helvetica", bgcolor=white, pad=0.3];',
         ' node [fontname="Helvetica", fontsize=11, style="rounded,filled", shape=box, color="#3b4a5a", penwidth=1.2];',
         ' edge [fontname="Helvetica", fontsize=9, color="#556677"];',
         f' ISP [label="ISP / Internet", shape=ellipse, fillcolor="#eeeeee"];',
         f' n_EDGE [label="{r["edge"]["hostname"]}\\n{r["edge"]["model"]}\\nNAT/PAT, OSPF, default route", fillcolor="#f6d7b0"];']
    def vl(site):
        return "\\n".join(f"VLAN {s['id']} {s['name']}  {s['network']}" for s in subs.values() if s["site"] == site)
    L.append(f' COREA [label="{r["core-a"]["hostname"]}\\n{r["core-a"]["model"]} (SVIs)\\n{vl("core-a")}", fillcolor="#cfe2f3"];')
    L.append(f' RB [label="{r["router-b"]["hostname"]}\\n{r["router-b"]["model"]} (router-on-a-stick)\\n{vl("router-b")}", fillcolor="#cfe2f3"];')
    isp = plan["isp"]
    L.append(f' ISP -- n_EDGE [label="{isp["network"]}"];')
    for peer, node in (("core-a", "COREA"), ("router-b", "RB")):
        L.append(f' n_EDGE -- {node} [label="{plan["links"][peer]["network"]}\\nOSPF area 0"];')
    names = {"core-a": "COREA", "router-b": "RB"}
    for sw in spec["switches"]:
        nid = sw["hostname"].replace("-", "_")
        vls = ", ".join(sw["ports"]) or "distribution"
        L.append(f' {nid} [label="{sw["hostname"]}\\n2960\\n{vls}", fillcolor="#d9ead3", fontsize=10];')
        parent = names.get(sw["uplink_to"], sw["uplink_to"].replace("-", "_"))
        L.append(f' {parent} -- {nid} [label="802.1Q trunk"];')
    for name, s in plan["servers"].items():
        L.append(f' {name} [label="{name} server\\n{s}", shape=box3d, fillcolor="#ffffff"];')
        L.append(f' ACC_A3 -- {name} [style=dashed];')
    L.append('}')
    dot = out.replace(".png", ".dot")
    with open(dot, "w") as f:
        f.write("\n".join(L))
    subprocess.run(["dot", "-Tpng", "-Gdpi=150", dot, "-o", out], check=True)
    os.remove(dot)


def reach(matrix, plan, out):
    srcs = list(matrix)
    dsts = srcs + ["INTERNET"]
    M = [[(1 if matrix[s][d] else 0) if d != s else 2 for d in dsts] for s in srcs]
    fig, ax = plt.subplots(figsize=(9.5, 6.2), dpi=150)
    ax.imshow(M, cmap=ListedColormap(["#e06666", "#93c47d", "#d9d9d9"]), vmin=0, vmax=2)
    ax.set_xticks(range(len(dsts)), dsts, rotation=45, ha="right")
    ax.set_yticks(range(len(srcs)), srcs)
    for i, row in enumerate(M):
        for j, v in enumerate(row):
            ax.text(j, i, {0: "blocked", 1: "", 2: ""}[v], ha="center", va="center", fontsize=7, color="white")
    ax.set_xlabel("Destination"); ax.set_ylabel("Source VLAN")
    ax.set_title("Traced reachability: green reaches, red blocked by ACL")
    ax.set_xticks([x - 0.5 for x in range(len(dsts) + 1)], minor=True)
    ax.set_yticks([y - 0.5 for y in range(len(srcs) + 1)], minor=True)
    ax.grid(which="minor", color="white", linewidth=1.5); ax.tick_params(which="minor", length=0)
    fig.tight_layout(); fig.savefig(out); plt.close(fig)
