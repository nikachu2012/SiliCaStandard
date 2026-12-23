#!/usr/bin/env python3
"""SiliCa Standard: ハードウェア復調 (包絡線 → フィルタ → コンパレータ) の SPICE 検証。

  python3 demod_sim.py <variant> <emf> <depth>
     variant : new  = 提案回路 (2 段 LPF + AC 結合 + ヒステリシス付き外付けコンパレータ)
               dual = 提案回路。ただし検波部は今の基板のまま (C4 1n, R5 1k + R2 470 を残し ADC 復調も使える)
               orig = v0.0.2 の ENV/AVG 回路をそのまま COMP2 に入れた場合 (比較用)
     emf     : アンテナに誘起される起電力の振幅 [V] (電界の強さ。0.5 付近が動作下限)
     depth   : リーダの ASK 変調度 (0.10 = 10 %)
     [csv]   : 波形の保存先 (省略可)

KiCad 同梱の libngspice を使う (ng.py)。1 回の実行で 1 条件。結果は 1 行で標準出力へ。
"""
import sys, os, math, random, tempfile, bisect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ng

FC = 13.56e6
THB = 32 / FC                 # 半ビット
CC = os.environ.get("CC", "220p")         # AC 結合コンデンサ
HYS = float(os.environ.get("HYS", "20e-3"))  # コンパレータのヒステリシス (全幅) [V]
LEAD = 250e-6                 # 変調開始までの無変調時間
OFS = float(os.environ.get("OFS", "10e-3"))  # コンパレータの入力オフセット。-OFS / 0 / +OFS の 3 通りを同時に見る
OFFSETS = (-OFS, 0.0, OFS)
RF = os.environ.get("RF", "1k")            # ローパスの抵抗 (2 段とも)
CF = os.environ.get("CF", "150p")          # ローパスのコンデンサ (2 段とも)
RB = os.environ.get("RB", "47k")           # バイアス抵抗
TD = float(os.environ.get("TD", "50e-9"))   # コンパレータの遅延 [s]

def frame_halfbits():
    random.seed(1)
    data = [0] * 6 + [0xB2, 0x4D] + [random.randrange(256) for _ in range(4)]
    hb = []
    for byte in data:
        for i in range(7, -1, -1):
            b = (byte >> i) & 1
            hb += [1, 0] if b else [0, 1]          # 1 = 変調あり (振幅が下がる)
    return hb

def pwl(hb, edge=0.2e-6):
    pts = [(0, 0)]
    prev = 0
    for k, v in enumerate(hb + [0]):
        if v != prev:
            t = LEAD + k * THB
            pts += [(t, prev), (t + edge, v)]
            prev = v
    return " ".join(f"{t:.9g} {v}" for t, v in pts)

def netlist(variant, emf, depth, hb, tstop):
    L = 2.0e-6; C = 1 / ((2 * math.pi * FC) ** 2 * L)
    common = f"""silica hw demod
.model BAT54 D(IS=2.1e-7 N=1.02 RS=2.8 CJO=1p M=0.33 VJ=0.3 BV=30)
.model B5819 D(IS=3e-6 N=1.05 RS=0.1 CJO=110p BV=40)
.model DCL D(IS=1e-9 N=1 RS=20)
Vm m 0 PWL({pwl(hb)})
Bsrc e lb V={emf}*(1-{depth}*v(m))*sin(2*pi*{FC}*time)
L1 e ml {L}
Rl ml la 1.2
C1 la lb {C}
D1a la vcc BAT54
D1b 0 la BAT54
D2a lb envraw BAT54
D2b 0 lb BAT54
C6 vcc 0 10n
R6 vcc vsh 4.7
Bsh vsh 0 I=(v(vsh)>2.5)?(v(vsh)-2.5)/0.3:0
Cb vcc 0 10.5u
Iload vcc 0 3.5m
R4 envraw lmod 510
D3 lmod vcc B5819
R1 la osc 1k
Cpin osc 0 5p
Dp1 osc vcc DCL
Dp2 0 osc DCL
"""
    def comp(name, p, n, vos, hys, td=50e-9):
        # 出力 0 / 2.5 V、ヒステリシス ±hys/2、遅延 td の 1 次遅れ
        return (f"B{name} {name}x 0 V=1.25+1.25*tanh(4000*(v({p})-v({n})-({vos})+{hys/2}*(v({name})/1.25-1)))\n"
                f"R{name} {name}x {name} 1k\nC{name} {name} 0 {td/1e3}\n")
    if variant in ("new", "dual"):
        # dual: 今の ADC 用の分圧 (R5/R2, C4 1n) を残したまま、ENV_RAW から枝分かれさせる
        det = "C4 envraw 0 1n\nR5 envraw env 1k\nR2 env 0 470\n" if variant == "dual" else "C4 envraw 0 470p\nRdet envraw 0 2.2k\n"
        c = common + det + f"""Rf1 envraw f1 {RF}
Cf1 f1 0 {CF}
Rf2 f1 f2 {RF}
Cf2 f2 0 {CF}
Cc f2 inp {CC}
Rb inp ref {RB}
Rr1 vcc ref 100k
Rr2 ref 0 100k
Cr ref 0 100n
"""
        outs = []
        for i, vos in enumerate(OFFSETS):
            c += comp(f"o{i}", "inp", "ref", vos, HYS, TD); outs.append(f"v(o{i})")
        ic = ".ic v(vcc)=2.5 v(vsh)=2.5 v(envraw)=2.6 v(f1)=2.6 v(f2)=2.6 v(inp)=1.25 v(ref)=1.25\n"
        probes = ["v(inp)", "v(ref)"]
    else:
        c = common + """C4 envraw 0 1n
R5 envraw env 1k
R2 env 0 470
R3 env avg 100k
C5 avg 0 1n
"""
        outs = []
        for i, vos in enumerate(OFFSETS):      # COMP2: ヒステリシスなし、遅延 0.8 us
            c += comp(f"o{i}", "env", "avg", vos, 0.2e-3, 0.8e-6); outs.append(f"v(o{i})")
        ic = ".ic v(vcc)=2.5 v(vsh)=2.5 v(envraw)=2.6 v(env)=0.83 v(avg)=0.83\n"
        probes = ["v(env)", "v(avg)"]
    c += ic + f".tran 2n {tstop:.9g} {LEAD - 100e-6:.9g} 2n uic\n.end\n"
    return c, probes + outs + ["v(vcc)", "v(envraw)"]

def analyse(rows, col, hb, skip_hb=32):
    """コンパレータ出力を半ビットごとに 1 点だけ見るとき、誤りなく読める
    サンプル位置 (フレーム基準の遅れ) の幅を 1/fc 単位で返す。期待値は変調の反転。"""
    ts = [r[0] for r in rows]                   # 出力の時刻は等間隔ではないので探索する
    def at(t):
        i = bisect.bisect_left(ts, t)
        return rows[min(i, len(rows) - 1)][col] > 1.25
    good = []
    for d in range(0, 96):                      # 遅れ 0..3 半ビット [1/fc]
        for inv in (0, 1):
            ok = True
            for k in range(skip_hb, len(hb)):
                if at(LEAD + k * THB + d / FC) != bool(hb[k] ^ 1 ^ inv):
                    ok = False; break
            if ok: good.append((inv, d))
    best = 0
    for inv in (0, 1):
        ds = sorted(d for i, d in good if i == inv); run = 0; prev = None
        for d in ds:
            run = run + 1 if prev is not None and d == prev + 1 else 1
            prev = d; best = max(best, run)
    return best                                 # 32 が満点 (半ビットまるごと)

def main():
    variant, emf, depth = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
    hb = frame_halfbits()
    tstop = LEAD + (len(hb) + 4) * THB
    cir, vecs = netlist(variant, emf, depth, hb, tstop)
    out = os.path.join(tempfile.mkdtemp(prefix="silica_demod_"), "d.txt")
    ng.run(cir, vecs, out)
    rows = [[float(x) for x in l.split()] for l in open(out) if l.strip()]
    rows = [[r[0]] + r[1::2] for r in rows]     # time, v1, v2, ...
    if len(sys.argv) > 4:                       # 波形を CSV に保存 (plot.py で図にする)
        with open(sys.argv[4], "w") as f:
            f.write("t," + ",".join(vecs) + ",m\n")
            for r in rows[::10]:
                k = int((r[0] - LEAD) / THB)
                m = hb[k] if 0 <= k < len(hb) and r[0] >= LEAD else 0
                f.write(",".join(f"{x:.6g}" for x in r) + f",{m}\n")
    os.remove(out); os.remove(out + ".cir"); os.rmdir(os.path.dirname(out))
    n = len(OFFSETS)
    sig = [r[1] - r[2] for r in rows if r[0] > LEAD + 40 * THB]
    amp = (max(sig) - min(sig)) * 1e3
    pre = [r[1] - r[2] for r in rows if r[0] < LEAD - 2e-6]
    rip = (max(pre) - min(pre)) * 1e3
    eyes = [analyse(rows, 3 + i, hb) for i in range(n)]
    idle = [r for r in rows if r[0] < LEAD - 2e-6]            # 無変調区間での出力の反転回数 (誤トリガ)
    tog = [sum(1 for a, b in zip(idle, idle[1:]) if (a[3 + i] > 1.25) != (b[3 + i] > 1.25)) for i in range(n)]
    vcc = sum(r[3 + n] for r in rows) / len(rows)
    env = sum(r[4 + n] for r in rows if r[0] < LEAD) / max(1, sum(1 for r in rows if r[0] < LEAD))
    print(f"{variant:4s} Rf={RF} Cf={CF} Rb={RB} td={TD*1e9:.0f}ns Cc={CC} hys={HYS*1e3:.0f}mV emf={emf:4.2f} depth={depth*100:3.0f}%  VCC={vcc:.2f}V ENV_RAW={env:.2f}V  "
          f"comparator input: signal {amp:6.1f} mVpp, idle ripple {rip:5.1f} mVpp  "
          f"eye [1/fc of 32] at offset -{OFS*1e3:.0f}/0/+{OFS*1e3:.0f} mV: {eyes[0]:2d} / {eyes[1]:2d} / {eyes[2]:2d}  idle toggles {tog[0]}/{tog[1]}/{tog[2]}", flush=True)

if __name__ == "__main__":
    main()
