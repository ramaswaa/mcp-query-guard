"""Icons-only 16:9 version of the v4 architecture (for LinkedIn covers and slides).

    python docs/diagram/build_icons.py
"""
from __future__ import annotations
import sys
from html import escape
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from build_v4 import ICON, C  # reuse the embedded icons and AWS category colours

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "mcp-guard-aws-icons.svg"
W, H, S = 1920, 1080, 76
s: list[str] = []

def text(x, y, v, size=22, weight="700", fill="#16191F", anchor="middle"):
    s.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{escape(v)}</text>')

def group(x, y, w, h, label, color, dashed=False, fill="none", bottom=False):
    da = ' stroke-dasharray="10 6"' if dashed else ""
    s.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{color}" stroke-width="2.5"{da}/>')
    text(x + 16, y + h - 14 if bottom else y + 30, label, size=20, fill=color, anchor="start")

def node(cx, cy, name, *, icon=None, cat=None, glyph=None, wide=False, above=False):
    if wide:  # logo-style image (LangChain)
        s.append(f'<rect x="{cx-95}" y="{cy-S/2}" width="190" height="{S}" rx="8" fill="#1C3C3C"/>')
        s.append(f'<image x="{cx-85}" y="{cy-20}" width="170" height="40" href="{ICON[icon]}"/>')
    elif icon:
        s.append(f'<image x="{cx-S/2}" y="{cy-S/2}" width="{S}" height="{S}" href="{ICON[icon]}"/>')
    else:
        s.append(f'<rect x="{cx-S/2}" y="{cy-S/2}" width="{S}" height="{S}" rx="10" fill="{C[cat]}"/>')
        text(cx, cy + 11, glyph, size=30 if len(glyph) <= 2 else 22, fill="white")
    text(cx, cy - S / 2 - 14 if above else cy + S / 2 + 30, name)

def arrow(pts, dashed=False, both=False, color="#232F3E"):
    d = "M" + " L".join(f"{x} {y}" for x, y in pts)
    da = ' stroke-dasharray="10 7"' if dashed else ""
    ms = ' marker-start="url(#as)"' if both else ""
    s.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="3"{da}{ms} marker-end="url(#ae)"/>')

def pill(x, y, v="MCP"):
    w = len(v) * 13 + 22
    s.append(f'<rect x="{x-w/2}" y="{y-16}" width="{w}" height="30" rx="15" fill="white" stroke="#8C4FFF" stroke-width="2.5"/>')
    text(x, y + 7, v, size=18, fill="#6B2FD6")

s.append(f'<rect width="{W}" height="{H}" fill="white"/>')
s.append('<defs><marker id="ae" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto">'
         '<path d="M0 0L10 5L0 10z" fill="#232F3E"/></marker>'
         '<marker id="as" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="5" markerHeight="5" orient="auto">'
         '<path d="M10 0L0 5L10 10z" fill="#232F3E"/></marker></defs>')
text(60, 62, "MCP Query Guard on AWS: AI agent → MCP → MongoDB Atlas", size=34, anchor="start")

# containers
group(250, 85, 1330, 980, "AWS Cloud · eu-north-1", "#232F3E")
group(275, 125, 1280, 205, "", "#01A88D", fill="#F3FBF9")
text(1540, 316, "Managed services", size=20, fill="#01A88D", anchor="end")
group(275, 350, 1280, 400, "VPC (private subnets)", "#8C4FFF", fill="#F8F5FF", bottom=True)
group(640, 400, 250, 335, "", "#ED7100", dashed=True, fill="#FFF8F0")
text(876, 430, "Query Guard", size=20, fill="#ED7100", anchor="end")
group(275, 775, 1280, 270, "Security & operations", "#DD344C", fill="#FFF7F8", bottom=True)
group(1610, 350, 280, 400, "MongoDB Atlas", "#00684A", fill="#F2FAF5")

# managed services
node(420, 235, "Amazon Bedrock", icon="bedrock", above=True)
node(725, 235, "AgentCore Gateway", cat="ai", glyph="GW", above=True)
node(1030, 235, "AgentCore Policy", cat="ai", glyph="POL", above=True)
node(1335, 235, "Bedrock Guardrails", icon="guardrails", above=True)

# VPC
node(420, 555, "LangGraph agent", icon="langchain", wide=True)
node(725, 470, "Request λ", cat="compute", glyph="λ")
node(725, 630, "Response λ", cat="compute", glyph="λ")
node(1050, 555, "MongoDB MCP server", cat="compute", glyph="MCP")
node(1340, 555, "PrivateLink", cat="net", glyph="PL")
node(1750, 555, "Atlas cluster", icon="atlas")

# security & ops
for cx, name, kw in [(400, "Secrets Manager", dict(icon="secrets")), (590, "IAM", dict(cat="sec", glyph="IAM")),
                     (850, "CloudWatch", dict(icon="cloudwatch")), (1050, "DynamoDB", dict(cat="db", glyph="DDB")),
                     (1250, "EventBridge · SNS", dict(cat="integ", glyph="EB")), (1440, "X-Ray · OTel", dict(cat="mgmt", glyph="OT"))]:
    node(cx, 875, name, **kw)

# outside AWS
node(130, 555, "User", icon="person")
node(130, 875, "CI red team", icon="laptop")

# flows
arrow([(170, 555), (318, 555)], both=True)                          # user <-> agent
arrow([(420, 515), (420, 275)], both=True)                          # agent <-> Bedrock
arrow([(517, 540), (600, 540), (600, 235), (685, 235)]); pill(600, 400)   # agent -> gateway
arrow([(725, 275), (725, 430)]); pill(725, 340)                      # gateway -> request λ
arrow([(765, 470), (1008, 545)]); pill(885, 480)                     # request λ -> MCP server
arrow([(1090, 555), (1298, 555)])                                    # MCP server -> PL
arrow([(1380, 555), (1708, 555)])                                    # PL -> Atlas
arrow([(1010, 575), (767, 630)]); pill(848, 612, "MCP result")       # MCP server -> response λ
arrow([(765, 235), (990, 235)], dashed=True)                         # gateway -> policy
arrow([(1070, 235), (1295, 235)], dashed=True)                       # policy -> guardrails
arrow([(765, 650), (850, 650), (850, 833)], dashed=True)             # response λ -> CloudWatch
arrow([(890, 720), (1030, 833)], dashed=True)                        # guard -> DynamoDB
arrow([(400, 835), (400, 762), (680, 762), (680, 737)], dashed=True) # secrets -> guard
arrow([(170, 875), (230, 875), (230, 580), (318, 580)])              # CI -> agent

svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
       f'font-family="-apple-system, Helvetica, Arial, sans-serif">' + "".join(s) + "</svg>")
OUT.write_text(svg)
print("wrote", OUT)
