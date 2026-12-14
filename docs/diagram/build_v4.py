"""Build docs/mcp-guard-aws-architecture-v4.svg (production reference architecture).

Reuses the AWS/vendor icons embedded in v3; other services are drawn as AWS-category tiles.
Solid arrows and green badges = exercised in this project. Dashed arrows and amber badges =
designed, not yet deployed. Grey = phase two.

    python docs/diagram/build_v4.py
"""

from __future__ import annotations

import re
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V3 = ROOT / "mcp-guard-aws-architecture-v3.svg"
OUT = ROOT / "mcp-guard-aws-architecture-v4.svg"

_hrefs = re.findall(r'<image [^>]*href="(data:image/png;base64,[^"]+)"', V3.read_text())
ICON = dict(zip(["person", "laptop", "langchain", "bedrock", "guardrails", "cloudwatch", "secrets", "atlas",
                 "kibana", "elasticsearch"], _hrefs))

# AWS architecture-icon category colours
C = {"ai": "#01A88D", "compute": "#ED7100", "db": "#C925D1", "net": "#8C4FFF", "sec": "#DD344C",
     "mgmt": "#E7157B", "integ": "#E7157B", "devtools": "#C925D1"}
STATUS = {"tested": ("#1E8E3E", "TESTED"), "designed": ("#B06000", "DESIGNED"), "phase2": ("#80868B", "PHASE 2")}

W, H = 1720, 1240
svg: list[str] = []


def t(x, y, s, size=13, weight="normal", fill="#16191F", anchor="middle", italic=False):
    st = ' font-style="italic"' if italic else ""
    svg.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
               f'text-anchor="{anchor}"{st}>{escape(s)}</text>')


def lines(x, y, rows, size=12, gap=15, **kw):
    for i, r in enumerate(rows):
        t(x, y + i * gap, r, size=size, **kw)


def group(x, y, w, h, label, color, dashed=False, fill="none", tag=None, label_color=None):
    da = ' stroke-dasharray="6 4"' if dashed else ""
    svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="{color}" stroke-width="1.6"{da}/>')
    if tag:
        svg.append(f'<rect x="{x}" y="{y}" width="{len(tag) * 8 + 14}" height="26" fill="{color}"/>')
        t(x + 7 + len(tag) * 4, y + 18, tag, size=13, weight="bold", fill="white")
        t(x + len(tag) * 8 + 24, y + 18, label, size=14, weight="bold", fill=label_color or color, anchor="start")
    else:
        t(x + 10, y + 20, label, size=14, weight="bold", fill=label_color or color, anchor="start")


def badge(x, y, status):
    col, txt = STATUS[status]
    w = len(txt) * 7 + 12
    svg.append(f'<rect x="{x - w / 2}" y="{y}" width="{w}" height="17" rx="8.5" fill="{col}"/>')
    t(x, y + 12.5, txt, size=10, weight="bold", fill="white")


def icon(name, x, y, size=56):
    svg.append(f'<image x="{x}" y="{y}" width="{size}" height="{size}" href="{ICON[name]}"/>')


def tile(x, y, cat, glyph, size=56):
    svg.append(f'<rect x="{x}" y="{y}" width="{size}" height="{size}" rx="6" fill="{C[cat]}"/>')
    t(x + size / 2, y + size / 2 + 7, glyph, size=20 if len(glyph) <= 2 else 14, weight="bold", fill="white")


def node(cx, y, title, sub, status, *, icon_name=None, cat=None, glyph=None, size=56):
    x = cx - size / 2
    if icon_name:
        icon(icon_name, x, y, size)
    else:
        tile(x, y, cat, glyph, size)
    t(cx, y + size + 18, title, size=13, weight="bold")
    lines(cx, y + size + 34, sub, size=11.5, fill="#414750")
    if status:
        badge(cx, y + size + 38 + 15 * len(sub) - 8, status)


def box(x, y, w, h, title, rows, status, color="#ED7100", fill="#FFF4E8"):
    svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{color}" stroke-width="1.6"/>')
    t(x + w / 2, y + 22, title, size=13, weight="bold")
    lines(x + w / 2, y + 40, rows, size=11.5, fill="#414750")
    if status:
        badge(x + w / 2, y + h - 24, status)


def arrow(pts, dashed=False, color="#232F3E", both=False, label=None, lx=None, ly=None, num=None):
    d = "M" + " L".join(f"{x},{y}" for x, y in pts)
    da = ' stroke-dasharray="7 5"' if dashed else ""
    ms = ' marker-start="url(#ah)"' if both else ""
    svg.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.7"{da}{ms} marker-end="url(#ah)"/>')
    if label:
        t(lx, ly, label, size=11.5, fill="#414750")
    if num is not None:
        nx, ny = (lx, ly - 22) if label else ((pts[0][0] + pts[-1][0]) / 2, (pts[0][1] + pts[-1][1]) / 2 - 10)
        step(nx, ny, num)


def pill(x, y, text="MCP"):
    w = len(text) * 7.2 + 14
    svg.append(f'<rect x="{x - w / 2}" y="{y - 10}" width="{w}" height="19" rx="9.5" fill="white" '
               f'stroke="#8C4FFF" stroke-width="1.5"/>')
    t(x, y + 4, text, size=11, weight="bold", fill="#6B2FD6")


def step(x, y, n):
    svg.append(f'<circle cx="{x}" cy="{y}" r="11" fill="#232F3E"/>')
    t(x, y + 4.5, str(n), size=12, weight="bold", fill="white")


def build() -> str:
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
               f'font-family="Amazon Ember, Arial, Helvetica, sans-serif">')
    svg.append('<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
               'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#232F3E"/></marker></defs>')
    svg.append(f'<rect width="{W}" height="{H}" fill="white"/>')

    # Title
    t(30, 34, "MCP Query Guard: AI agent → MCP → MongoDB Atlas, production reference architecture on AWS",
      size=22, weight="bold", anchor="start")
    t(30, 56, "Query-aware lineage guard for AI agents reading MongoDB Atlas through MCP. "
              "Plain Python on the hot path, no LLM. Fail closed.", size=13.5, fill="#414750", anchor="start")

    # ---------- actors (left) ----------
    node(105, 300, "Business user", ["asks questions"], None, icon_name="person")
    node(105, 560, "CI red-team pipeline", ["nightly, blocks release", "on any finding"], "tested", icon_name="laptop")
    box(20, 708, 170, 196, "Red-team suite", ["fuzz loop (UCB1, 8 arms)", "LLM attackers (Bedrock)",
                                              "differential oracle", "PII scorecard (580 texts)",
                                              "regressions replay", "LLM judge (LangSmith)"], "tested",
        color="#C925D1", fill="#FBEFFC")

    # ---------- AWS cloud / region ----------
    group(215, 78, 1170, 1030, "AWS Cloud", "#232F3E", tag="aws")
    group(235, 118, 1130, 975, "Region eu-north-1  (EU data residency; EU inference profiles)", "#147EBA",
          dashed=True)

    # Managed AI lane
    group(255, 152, 1090, 196, "Managed services (regional)", "#01A88D", fill="#F2FBF9")
    node(360, 186, "Amazon Bedrock", ["Claude (agent model)"], "tested", icon_name="bedrock")
    node(640, 186, "AgentCore Gateway", ["MCP endpoint (streamable HTTP)", "IAM/OAuth · per-session id"], "designed",
         cat="ai", glyph="GW")
    node(930, 186, "AgentCore Policy + Guardrails", ["PII masking on tool I/O", "Cedar temporal limits"],
         "designed", icon_name="guardrails")
    node(1210, 186, "Bedrock Guardrails API", ["ApplyGuardrail as the", "RESPONSE λ scanner plug-in"], "tested",
         icon_name="guardrails")

    # VPC
    group(255, 372, 1090, 438, "VPC · private subnets · no internet egress · VPC endpoints for AWS APIs", "#8C4FFF",
          fill="#FAF8FF")
    # agent
    svg.append('<rect x="283" y="420" width="170" height="150" rx="6" fill="white" stroke="#ED7100" stroke-width="1.6"/>')
    svg.append(f'<image x="302" y="438" width="132" height="30" href="{ICON["langchain"]}"/>')
    t(368, 492, "LangGraph agent", size=13, weight="bold")
    lines(368, 509, ["ECS Fargate task", "no DB credentials"], size=11.5, fill="#414750")
    badge(368, 542, "designed")

    # interceptors (queryguard core)
    group(505, 400, 300, 390, "queryguard core (Lambda interceptors)", "#ED7100", dashed=True, fill="#FFFBF5",
          label_color="#B05A00")
    box(525, 434, 260, 150, "REQUEST interceptor  λ", ["tool allowlist (4 of 13 tools)", "parse query, trace field lineage",
                                                      "deny sensitive filter/sort/group", "tokens → values, add limits"],
        "designed")
    box(525, 612, 260, 160, "RESPONSE interceptor  λ", ["rebuild plan from original request", "tokenise (AES-SIV, per session)",
                                                       "drop / scan by lineage", "suppress small groups, cap bytes"],
        "designed")

    # MCP server + endpoint
    box(860, 470, 210, 150, "MongoDB MCP server", ["official server · ECS Fargate", "--readOnly, read-only DB user",
                                                   "9 of 13 tools hidden by guard"], "tested")
    node(1240, 492, "PrivateLink endpoint", ["interface VPC endpoint", "to Atlas"], "designed", cat="net",
         glyph="PL")
    # probe monitor state
    node(965, 664, "Probe monitor state", ["DynamoDB, TTL per session", "SPRT / CUSUM scores"], "designed",
         cat="db", glyph="DDB")

    # Ops & security lane
    group(255, 832, 1090, 236, "Security & operations", "#DD344C", fill="#FFF7F8")
    node(345, 868, "Secrets Manager", ["token key + DB login", "KMS CMK, rotation"], "designed", icon_name="secrets")
    node(545, 868, "IAM", ["least-privilege roles", "per task / per Lambda"], "designed", cat="sec", glyph="IAM")
    node(745, 868, "CloudWatch", ["audit log: decisions +", "field names, never values"], "designed",
         icon_name="cloudwatch")
    node(945, 868, "EventBridge → SNS", ["probe alerts to on-call", "log / step-up / block"], "designed",
         cat="integ", glyph="EB")
    node(1145, 868, "X-Ray / OpenTelemetry", ["trace each tool call", "latency budget"], "designed", cat="mgmt",
         glyph="OT")

    # ---------- outside AWS (right) ----------
    group(1405, 118, 300, 470, "MongoDB Atlas (AWS eu-north-1)", "#00684A", fill="#F2FAF6")
    node(1555, 160, "Atlas cluster", ["dedicated M10+ for PrivateLink", "TLS 1.2+, IP access list",
                                     "read-only role + views"], "tested", icon_name="atlas")
    lines(1555, 330, ["Tested: free tier over TLS,", "MongoDB 8.0, 2,000-query", "fuzz run, 0 findings"],
          size=11.5, fill="#1E8E3E")
    lines(1555, 400, ["Not tested: PrivateLink", "(needs dedicated tier)"], size=11.5, fill="#B06000")
    t(1555, 470, "Defence in depth:", size=12, weight="bold")
    lines(1555, 487, ["Atlas views hide fields;", "the guard stops inference", "through filters and sorts"],
          size=11.5, fill="#414750")

    group(1405, 612, 300, 200, "Phase two", "#80868B", dashed=True)
    icon("kibana", 1440, 650, 48)
    icon("elasticsearch", 1520, 650, 48)
    lines(1600, 666, ["Elastic Agent", "Builder (ES|QL)"], size=12, anchor="start")
    lines(1555, 730, ["custom ES|QL tools only,", "tool-definition hashes checked"], size=11.5, fill="#414750")
    badge(1555, 770, "phase2")

    group(1405, 836, 300, 130, "LangSmith (SaaS)", "#16191F")
    lines(1555, 880, ["eval runs from the CI suite", "judge vs oracle agreement"], size=11.5, fill="#414750")
    badge(1555, 918, "tested")

    # ---------- flows ----------
    arrow([(150, 330), (283, 470)], both=True)
    step(205, 372, 1)
    arrow([(368, 420), (368, 310)], both=True)
    step(390, 365, 2)
    arrow([(453, 470), (488, 470), (488, 360), (600, 360), (600, 324)], dashed=True)
    step(488, 410, 3)
    pill(545, 360, "MCP tools/call")
    arrow([(640, 324), (640, 434)], dashed=True)
    pill(640, 341, "MCP")
    step(677, 341, 4)
    arrow([(785, 509), (860, 540)], dashed=True)
    step(822, 545, 5)
    pill(812, 498, "MCP")
    arrow([(1070, 545), (1212, 545)], dashed=True)
    arrow([(1268, 520), (1500, 300)], dashed=True, label="PrivateLink (TLS)", lx=1330, ly=455)
    arrow([(860, 600), (785, 645)], dashed=True)
    pill(860, 650, "MCP result")
    step(838, 612, 6)
    arrow([(655, 612), (655, 584)], dashed=True)  # plan rebuilt from the original request
    arrow([(700, 300), (900, 300)], dashed=True)
    step(800, 318, 7)
    arrow([(700, 772), (700, 815), (745, 815), (745, 866)], dashed=True)
    arrow([(785, 692), (935, 692)], dashed=True)
    step(722, 840, 8)
    arrow([(373, 890), (470, 890), (470, 822), (560, 822), (560, 772)], dashed=True)
    t(470, 818, "key (KMS)", size=11, fill="#414750")
    arrow([(150, 590), (205, 590), (205, 450), (283, 450)])
    svg.append('<text x="196" y="560" font-size="11" fill="#414750" text-anchor="middle" '
               'transform="rotate(-90 196 560)">attacks</text>')

    # Local deployment (tested) strip
    group(20, 1122, 1365, 100, "Alternative deployment (tested): local / non-AWS, same core", "#1E8E3E",
          fill="#F3FAF4")
    lines(700, 1170, ["agent ─MCP (stdio)─▶ queryguard MCP proxy (secrets from 0600 files, monitor in-process) "
                      "─MCP─▶ MongoDB MCP server --readOnly ─TLS─▶ MongoDB Atlas or local MongoDB"],
          size=13, fill="#16191F")
    lines(700, 1194, ["121 tests · 40 hand-written attacks · 12,000 fuzz queries · 160 LLM attacks · "
                      "0 findings after the one projection fix"], size=12, fill="#1E8E3E")

    # Legend + numbered steps (right bottom)
    group(1405, 990, 300, 232, "Legend", "#232F3E")
    svg.append('<path d="M1420 1028 L1470 1028" stroke="#232F3E" stroke-width="1.7" marker-end="url(#ah)"/>')
    t(1480, 1032, "exercised in this project", size=11.5, anchor="start")
    svg.append('<path d="M1420 1050 L1470 1050" stroke="#232F3E" stroke-width="1.7" stroke-dasharray="7 5" '
               'marker-end="url(#ah)"/>')
    t(1480, 1054, "designed, not yet deployed", size=11.5, anchor="start")
    pill(1445, 1070, "MCP")
    t(1480, 1074, "Model Context Protocol hop", size=11.5, anchor="start")
    steps = ["1 user asks   2 agent reasons with Claude", "3 tool call to gateway (IAM, session id)",
             "4 check query: allowlist, lineage, policy", "5 read-only query via MCP server → Atlas",
             "6 scrub results by lineage, tokenise", "7 Guardrails PII backstop on output",
             "8 audit, probe score, alert"]
    lines(1420, 1100, steps, size=11, gap=16, anchor="start", fill="#414750")

    svg.append("</svg>")
    return "".join(svg)


if __name__ == "__main__":
    OUT.write_text(build())
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB)")
