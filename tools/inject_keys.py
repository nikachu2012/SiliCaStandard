#!/usr/bin/env python3
"""keys.jsonl の DES / AES 鍵を EEPROM イメージ (6144 バイト) の「鍵が 0 のノード」に入れる。鍵の値は表示しない。

  python inject_keys.py keys.jsonl SRC.bin OUT.bin
  python inject_keys.py keys.jsonl SRC.bin OUT.bin --sim ./card_sim --check FE00:0000,4080,4081/4081,408C

- keys.jsonl は felica-rs の dump / sync_cards が使う形式 (tools/silica_fs.py の load_keys と同じ)。
    {"system_code":"0003","node":"FFFF","algo":"DES","version":"0003","idm":null,"key":"0123456789ABCDEF"}
  node FFFF がシステム鍵。idm が null の行は全カード共有、値がある行はその IDm のカード専用
  (同じノードなら専用を優先)。
- 使うのは、同じ System Code、同じノード、同じ鍵バージョンの行だけ。AES 鍵は、AES 鍵ブロックの
  あるシステム (silica_fs.py のレイアウトに akv= を書いたもの) の、AES 鍵Ver が FFFF でないノードにだけ入れる。
- すでに鍵が入っているノードは上書きしない (keys.jsonl と一致するかだけ報告する)。
- 鍵の欄以外は変えない。SRC も変えない (OUT に書く)。
- --check SC:エリア,…/サービス,… : card_sim (host_test/card_sim.c を cc -O1 でビルドしたもの) に OUT を
  載せ、keys.jsonl の鍵で計算するリーダ (pycryptodome。ファームとは独立の実装) で
  Authentication1 → Authentication2 を試す。サービス一覧にはエリアや FFFF も書ける。
  改札機の並びは silica_hist.py の履歴 (Authentication1 の行) から写す。何回でも指定できる。

レイアウト (silica_fs.py format) に key= が無いと鍵は全部 0 になる。そのイメージを書くと、リーダは
Authentication1 の応答を照合できず Authentication2 を送らない。書く前にこれで鍵を入れる。
ブロック構造は Core/Src/felica_poll_emu.c の「ブロック構造 (EEPROM)」。
"""
import argparse
import json
import os
import subprocess
import sys

B_MFG, B_INFO = 382, 383
ZERO = bytes(8)


def load_jsonl(path):
    rows = []
    for ln, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            r = json.loads(line)
            algo = str(r.get("algo", "")).upper()
            if algo not in ("DES", "AES"):
                continue
            k = bytes.fromhex(r["key"])
            if len(k) != (8 if algo == "DES" else 16):
                raise ValueError("DES 鍵は 8 バイト、AES 鍵は 16 バイト")
            rows.append(dict(algo=algo, sc=int(r["system_code"], 16), node=int(r["node"], 16),
                             ver=int(r.get("version") or "0", 16),
                             idm=(r.get("idm") or "").upper() or None, key=k))
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            sys.exit(f"{path}:{ln}: {e}")                           # 行の中身 (鍵) は出さない
    return rows


def lookup(rows, sc, node, ver, idm, algo="DES"):
    cand = [r for r in rows if r["algo"] == algo and r["sc"] == sc and r["node"] == node and r["ver"] == ver
            and r["idm"] in (None, idm)]
    cand.sort(key=lambda r: r["idm"] is None)                      # カード専用が先
    return cand[0]["key"] if cand else None


def le16(img, o):
    return img[o] | img[o + 1] << 8


def systems(img):
    """[(システム番号, System Code, 定義ブロック番号, [ノード定義ブロック番号…])]"""
    nsys, out, used = img[16 * B_INFO + 4], [], 1
    for s in range(nsys):
        d = B_MFG - used - 1
        nn = le16(img, 16 * d + 12)
        out.append((s, img[16 * d] << 8 | img[16 * d + 1], d, [d - 1 - i for i in range(nn)]))
        used += 2 + nn
    return out


def aes_regions(img):
    """{システム番号: (AES 鍵ブロックの先頭 (個別化鍵), ノード数)}。Core/Src/felica_poll_emu.c の aes_base と同じ"""
    inf = 16 * B_INFO
    nmg, naes = le16(img, inf + 6), le16(img, inf + 10)
    out, base = {}, B_MFG - nmg
    if not naes:
        return out
    for s, sc, d, nodes in systems(img):
        if img[16 * d + 14] & 1:
            out[s] = (base, len(nodes))
            base -= 2 + len(nodes) + (len(nodes) + 8) // 8
    return out


def sys_idm(img, s):
    """システム s の IDm (製造 ID の上位ニブルをシステム番号に)"""
    idm0 = bytes(img[16 * B_MFG:16 * B_MFG + 8])
    return bytes([(idm0[0] & 0x0F) | (s << 4)]) + idm0[1:]


def key_versions(img, d, nodes):
    v = {0xFFFF: le16(img, 16 * d + 2)}
    for b in nodes:
        v[le16(img, 16 * b)] = le16(img, 16 * b + 6)
    return v


def needs_key(code):
    """鍵を持つノードか (システム・エリアは常に、サービスは属性の下位ビットが 0 のとき)"""
    return code == 0xFFFF or (code & 0x3F) < 0x08 or not code & 1


def inject(rows, img):
    orig = bytes(img)
    allowed = set()                                                 # 鍵の欄 (バイト位置)
    for s, sc, d, nodes in systems(img):
        idm = sys_idm(img, s).hex().upper()
        added, same, differ, missing = [], [], [], []
        entries = [(0xFFFF, 16 * d + 2, 16 * d + 4)]                # システム: 鍵Ver [2:4], 鍵 [4:12]
        entries += [(le16(img, 16 * b), 16 * b + 6, 16 * b + 8) for b in nodes]
        for code, kvo, ko in entries:
            if not needs_key(code) or le16(img, kvo) == 0xFFFF:     # 鍵Ver FFFF = DES 鍵が無い (AES だけ)
                continue
            allowed.update(range(ko, ko + 8))
            have = bytes(img[ko:ko + 8])
            k = lookup(rows, sc, code, le16(img, kvo), idm)
            name = "%04X" % code
            if k is None:
                if have == ZERO:
                    missing.append(name)
            elif have == ZERO:
                img[ko:ko + 8] = k
                added.append(name)
            elif have == k:
                same.append(name)
            else:
                differ.append(name)
        print(f"{sc:04X} (IDm {idm}):")
        print(f"   入れた {len(added)}: {' '.join(added) or '-'}")
        print(f"   入っていて keys.jsonl と一致 {len(same)}: {' '.join(same) or '-'}")
        if differ:
            print(f"   入っていて keys.jsonl と違う (上書きしない) {len(differ)}: {' '.join(differ)}")
        print(f"   鍵が 0 のまま (keys.jsonl に無い) {len(missing)}: {' '.join(missing) or '-'}")
    regions = aes_regions(img)
    for s, sc, d, nodes in systems(img):
        if s not in regions:
            continue
        base, nn = regions[s]
        idm = sys_idm(img, s).hex().upper()
        added, same, differ, missing = [], [], [], []
        codes = [0xFFFF] + [le16(img, 16 * b) for b in nodes]
        for e, code in enumerate(codes):
            kv = le16(img, 16 * (base - 2 - nn - e // 8) + 2 * (e % 8))
            if kv == 0xFFFF or not needs_key(code):
                continue
            ko = 16 * (base - 1 - e)
            allowed.update(range(ko, ko + 16))
            have = bytes(img[ko:ko + 16])
            k = lookup(rows, sc, code, kv, idm, "AES")
            name = "%04X" % code
            if k is None:
                if have == bytes(16):
                    missing.append(name)
            elif have == bytes(16):
                img[ko:ko + 16] = k
                added.append(name)
            elif have == k:
                same.append(name)
            else:
                differ.append(name)
        print(f"{sc:04X} AES:")
        print(f"   入れた {len(added)}: {' '.join(added) or '-'}")
        print(f"   入っていて keys.jsonl と一致 {len(same)}: {' '.join(same) or '-'}")
        if differ:
            print(f"   入っていて keys.jsonl と違う (上書きしない) {len(differ)}: {' '.join(differ)}")
        print(f"   鍵が 0 のまま (keys.jsonl に無い / 鍵が 0) {len(missing)}: {' '.join(missing) or '-'}")
    bad = [i for i in range(len(img)) if img[i] != orig[i] and i not in allowed]
    assert not bad, f"鍵以外が変わった: {bad[:8]}"


def parse_check(s):
    """'FE00:0000,4080,4081/4081,408C' → (0xFE00, [エリア], [サービス])"""
    try:
        sc, rest = s.split(":")
        areas, svcs = rest.split("/")
        h = lambda t: [int(x, 16) for x in t.split(",") if x]
        return int(sc, 16), h(areas), h(svcs)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{s!r}: SC:エリア,…/サービス,… の形で書く (例 FE00:0000,4080/408C)")


def sim_check(exe, image, rows, checks):
    from Crypto.Cipher import DES
    E = lambda k, x: DES.new(k, DES.MODE_ECB).encrypt(x)
    D = lambda k, x: DES.new(k, DES.MODE_ECB).decrypt(x)
    E3 = lambda k1, k2, x: E(k1, D(k2, E(k1, x)))
    D3 = lambda k1, k2, x: D(k1, E(k2, D(k1, x)))
    p = subprocess.Popen([exe, image], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def xfer(frame):
        p.stdin.write(bytes([len(frame) + 1]).hex() + frame.hex() + "\n"); p.stdin.flush()
        r = p.stdout.readline().strip()
        return None if r == "-" else bytes.fromhex(r)[1:]

    img = open(image, "rb").read()
    ok = True
    for sc, areas, services in checks:
        label = "%04X エリア %s / サービス %s" % (sc, ",".join("%04X" % a for a in areas),
                                              ",".join("%04X" % s for s in services))
        found = [(s, d, nodes) for s, c, d, nodes in systems(img) if c == sc]
        if not found:
            print(f"{label}: そのシステムがイメージに無い ✗"); ok = False; continue
        sysno, d, nodes = found[0]
        idm = sys_idm(img, sysno)
        ver = key_versions(img, d, nodes)
        key = lambda n: lookup(rows, sc, n, ver.get(n, 0), idm.hex().upper())
        need = [0xFFFF] + areas + [s for s in services if needs_key(s)]
        lack = ["%04X" % n for n in need if key(n) is None]
        if lack:
            print(f"{label}: keys.jsonl に鍵が無い ({' '.join(lack)}) ので試さない"); ok = False; continue
        xfer(bytes([0x00, sc >> 8, sc & 255, 0x01, 0x00]))
        t = key(0xFFFF)
        for a in areas: t = E(key(a), t)
        gsk = t
        for s in services:
            if needs_key(s): t = E(key(s), t)
        L = bytes(x ^ y for x, y in zip(gsk, idm)); al = E(L, t); be = E(al, L)
        r1 = os.urandom(8)
        cmd = bytes([0x10]) + idm + bytes([len(areas)]) + b"".join(a.to_bytes(2, "little") for a in areas) \
            + bytes([len(services)]) + b"".join(s.to_bytes(2, "little") for s in services) + E3(al, L, r1)
        r = xfer(cmd)
        if r is None:
            print(f"{label}: Authentication1 に無応答 ✗"); ok = False; continue
        if r[9:17] != E3(L, be, r1):
            print(f"{label}: C1B が合わない (リーダは Authentication2 を送らない) ✗"); ok = False; continue
        r2 = D3(L, be, r[17:25])
        r = xfer(bytes([0x12]) + idm + E3(al, L, r2))
        if r and r[0] == 0x13:
            print(f"{label}: Authentication1 → C1B 一致 → Authentication2 応答あり = 相互認証 OK ✓")
        else:
            print(f"{label}: Authentication2 に無応答 ✗"); ok = False
    p.stdin.close(); p.wait()
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("keys", help="keys.jsonl")
    ap.add_argument("src", help="元のイメージ (変えない)")
    ap.add_argument("out", help="鍵を入れたイメージの書き出し先")
    ap.add_argument("--sim", help="card_sim の実行ファイル (--check に要る)")
    ap.add_argument("--check", type=parse_check, action="append", default=[],
                    help="SC:エリア,…/サービス,… の Authentication1 を card_sim で試す (何回でも)")
    a = ap.parse_args()
    if a.check and not a.sim:
        ap.error("--check には --sim が要る")

    rows = load_jsonl(a.keys)
    img = bytearray(open(a.src, "rb").read())
    if len(img) != 6144 or img[16 * B_INFO:16 * B_INFO + 4] != b"SiC2":
        sys.exit(f"{a.src}: 6144 バイトの SiC2 イメージでない")
    inject(rows, img)
    if os.path.abspath(a.out) == os.path.abspath(a.src):
        sys.exit("OUT が SRC と同じ。別のファイルに書く")
    open(a.out, "wb").write(img)
    print(f"→ {a.out}")
    if a.check and not sim_check(a.sim, a.out, rows, a.check):
        sys.exit(1)


if __name__ == "__main__":
    main()
