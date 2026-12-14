"""Simple, readable 16:9 cover for LinkedIn (the full diagram is too dense at cover size)."""
from pathlib import Path

W, H = 1920, 1080
s = []
def box(x, y, w, h, title, sub, fill, stroke, tc="#16191f"):
    s.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="18" fill="{fill}" stroke="{stroke}" stroke-width="4"/>')
    s.append(f'<text x="{x+w/2}" y="{y+h/2-8}" text-anchor="middle" font-size="34" font-weight="700" fill="{tc}">{title}</text>')
    for i, line in enumerate(sub):
        s.append(f'<text x="{x+w/2}" y="{y+h/2+34+i*30}" text-anchor="middle" font-size="24" fill="#414750">{line}</text>')
def arrow(x1, y1, x2, y2, color="#16191f", label=None, lx=None, ly=None, dash=False):
    d = ' stroke-dasharray="12 8"' if dash else ""
    s.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="5"{d} marker-end="url(#a)"/>')
    if label:
        s.append(f'<text x="{lx}" y="{ly}" text-anchor="middle" font-size="24" font-weight="700" fill="{color}">{label}</text>')

s.append('<rect width="100%" height="100%" fill="#ffffff"/>')
s.append('<text x="80" y="110" font-size="56" font-weight="800" fill="#16191f">Guard the query, not just the output</text>')
s.append('<text x="80" y="165" font-size="30" fill="#414750">AI agent → MCP → MongoDB Atlas on AWS, with Amazon Bedrock Guardrails</text>')

Y = 300; BH = 200
box(80,   Y, 300, BH, "AI agent", ["LangGraph", "Claude on Bedrock"], "#fff7ec", "#ed7100")
box(470,  Y, 300, BH, "AgentCore", ["Gateway", "(MCP endpoint)"], "#e9f7f3", "#01a88d")
box(860,  Y, 360, BH, "Query Guard", ["checks the query", "BEFORE it runs"], "#fdecef", "#dd344c", "#b0102b")
box(1310, Y, 260, BH, "MongoDB", ["MCP server", "read-only"], "#e9f7ee", "#00684a")
box(1640, Y, 220, BH, "Atlas", ["database"], "#e9f7ee", "#00684a")
arrow(380, Y+100, 462, Y+100, label="MCP", lx=421, ly=Y+85)
arrow(770, Y+100, 852, Y+100)
arrow(1220, Y+100, 1302, Y+100, label="MCP", lx=1261, ly=Y+85)
arrow(1570, Y+100, 1632, Y+100)

# rejected branch
arrow(1040, Y+BH, 1040, Y+BH+110, color="#b0102b", dash=True)
s.append(f'<text x="1040" y="{Y+BH+150}" text-anchor="middle" font-size="30" font-weight="700" fill="#b0102b">Leaks by its shape? Rejected. DB never called.</text>')
s.append(f'<text x="1040" y="{Y+BH+188}" text-anchor="middle" font-size="24" fill="#414750">sort by email · email starts with "a" · count by name</text>')

# output backstop
box(1440, Y+BH+90, 420, 150, "Bedrock Guardrails", ["masks PII in output"], "#e9f7f3", "#01a88d")

s.append(f'<text x="80" y="{H-70}" font-size="30" font-weight="700" fill="#1d8102">Tested: 40 attacks → 30 got past Guardrails alone, 0 past the guard · 12,000 fuzz queries · 160 LLM attacks</text>')
s.append(f'<text x="80" y="{H-28}" font-size="24" fill="#414750">Full architecture: github.com/ramaswaa/mcp-query-guard</text>')

svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
       f'font-family="-apple-system, Helvetica, Arial, sans-serif"><defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" '
       f'markerWidth="5" markerHeight="5" orient="auto"><path d="M0,0L10,5L0,10z" fill="context-stroke"/></marker></defs>'
       + "".join(s) + "</svg>")
out = Path(__file__).resolve().parents[1] / "mcp-guard-cover.svg"
out.write_text(svg)
print("wrote", out)
