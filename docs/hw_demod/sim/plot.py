#!/usr/bin/env python3
"""demod_sim.py が保存した CSV を SVG の波形図にする。  python3 plot.py in.csv out.svg t0_us t1_us col[:scale][,col...] ..."""
import sys
src, dst, t0, t1 = sys.argv[1], sys.argv[2], float(sys.argv[3]) * 1e-6, float(sys.argv[4]) * 1e-6
panels = [p.split(",") for p in sys.argv[5:]]
lines = open(src).read().split("\n"); head = lines[0].split(",")
rows = [[float(x) for x in l.split(",")] for l in lines[1:] if l]
rows = [r for r in rows if t0 <= r[0] <= t1]
W, H, M = 1400, 220, 50
cols = ["#1f77b4", "#d62728", "#2ca02c", "#9467bd", "#ff7f0e"]
out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H*len(panels)}" font-family="sans-serif" font-size="12">',
       f'<rect width="{W}" height="{H*len(panels)}" fill="white"/>']
for pi, names in enumerate(panels):
    series = [[r[head.index(n)] for r in rows] for n in names]
    lo = min(min(s) for s in series); hi = max(max(s) for s in series)
    if hi - lo < 1e-9: hi = lo + 1
    y0 = pi * H
    out.append(f'<rect x="{M}" y="{y0+10}" width="{W-M-10}" height="{H-30}" fill="none" stroke="#999"/>')
    out.append(f'<text x="2" y="{y0+20}">{hi:.3f}</text><text x="2" y="{y0+H-22}">{lo:.3f}</text>')
    for si, s in enumerate(series):
        pts = " ".join(f"{M+(r[0]-t0)/(t1-t0)*(W-M-10):.1f},{y0+10+(hi-v)/(hi-lo)*(H-30):.1f}" for r, v in zip(rows, s))
        out.append(f'<polyline fill="none" stroke="{cols[si%5]}" stroke-width="1.2" points="{pts}"/>')
        out.append(f'<text x="{M+10+si*160}" y="{y0+H-6}" fill="{cols[si%5]}">{names[si]}</text>')
out.append("</svg>")
open(dst, "w").write("\n".join(out))
