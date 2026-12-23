#!/usr/bin/env python3
"""リーダのダンプ (JSON) と、カード (card_sim + イメージ / 実機) の見え方を突き合わせる。
  verify_dump.py dump.json ./card_sim image.bin
  verify_dump.py dump.json --rf
鍵はすべて 0 として相互認証し、鍵付きサービスも暗号化 Read で確かめる。
--hist を付けると、最初に失敗した時点と終わりに、カードのコマンド履歴 (tools/silica_hist.py) を
表示する (カードが応答しなければ SWD で読む)。"""
import os, subprocess, sys, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
from Crypto.Cipher import DES

E = lambda k, x: DES.new(k, DES.MODE_ECB).encrypt(x)
D = lambda k, x: DES.new(k, DES.MODE_ECB).decrypt(x)
E3 = lambda k1, k2, x: E(k1, D(k2, E(k1, x)))
D3 = lambda k1, k2, x: D(k1, E(k2, D(k1, x)))
cbc_e = lambda k, x: DES.new(k, DES.MODE_CBC, bytes(8)).encrypt(x)
cbc_d = lambda k, x: DES.new(k, DES.MODE_CBC, bytes(8)).decrypt(x)
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
Z = bytes(8)

def mac(length, code, body):
    x = bytes([length, code]) + bytes(6)
    for i in range(0, len(body), 8):
        x = E(body[i:i + 8], x)
    return x

fails = checks = 0
HIST = "--hist" in sys.argv
hist_idm, hist_shown = None, False
def show_hist(when):
    import silica_hist
    print("==== %s" % when)
    silica_hist.report(card.xfer, hist_idm, out=sys.stdout)
def check(cond, what):
    global fails, checks, hist_shown
    checks += 1
    if not cond:
        fails += 1; print("FAIL:", what)
        if HIST and hist_idm and not hist_shown:
            hist_shown = True
            show_hist("最初の失敗の時点")

class Sim:
    def __init__(self, exe, image):
        self.p = subprocess.Popen([exe, image], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def xfer(self, frame, timeout=1.0):
        self.p.stdin.write(bytes([len(frame) + 1]).hex() + frame.hex() + "\n"); self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        return None if r == "-" else bytes.fromhex(r)[1:]
    def polling(self, sc):
        r = self.xfer(bytes([0x00, sc >> 8, sc & 255, 0x01, 0x00]))
        return r[1:9], r[9:17]

class RF:
    def __init__(self):
        import nfc
        self.clf = nfc.ContactlessFrontend("usb:054c")
    def polling(self, sc):
        from nfc.clf import RemoteTarget
        for _ in range(20):
            t = self.clf.sense(RemoteTarget("212F", sensf_req=bytes([0x00, sc >> 8, sc & 255, 0x01, 0x00])))
            if t: return bytes(t.sensf_res[1:9]), bytes(t.sensf_res[9:17])
        raise SystemExit("カードが見つからない (System Code %04X)" % sc)
    def xfer(self, frame, timeout=1.0):
        for _ in range(3):
            try:
                return bytes(self.clf.exchange(bytes([len(frame) + 1]) + frame, timeout))[1:]
            except Exception:
                pass
        return None

class Reader:                                    # 鍵はすべて 0
    def __init__(self, card, idm):
        self.c, self.idm = card, idm
    def auth(self, areas, services):
        t = Z
        for _ in areas: t = E(Z, t)
        gsk = t
        for _ in services: t = E(Z, t)
        L = xor(gsk, self.idm); al = E(L, t); be = E(al, L)
        self.r1 = os.urandom(8)
        cmd = bytes([0x10]) + self.idm + bytes([len(areas)]) + b"".join(a.to_bytes(2, "little") for a in areas) \
            + bytes([len(services)]) + b"".join(s.to_bytes(2, "little") for s in services) + E3(al, L, self.r1)
        r = self.c.xfer(cmd)
        if r is None or r[0] != 0x11 or r[9:17] != E3(L, be, self.r1): return "Authentication1"
        self.r2 = D3(L, be, r[17:25])
        r = self.c.xfer(bytes([0x12]) + self.idm + E3(al, L, self.r2))
        if r is None: return "Authentication2"
        pl = cbc_d(self.r2, r[1:])
        self.tn, self.idi, self.pmi = 0, pl[8:16], pl[16:24]
        return None
    def read(self, elems):
        self.tn += 1
        body = self.tn.to_bytes(2, "little") + self.r1[2:] + bytes([len(elems)]) + b"".join(bytes([0x80 | i, b]) for i, b in elems)
        if len(body) % 8: body += bytes([8 - len(body) % 8]) * (8 - len(body) % 8)
        r = self.c.xfer(bytes([0x14]) + cbc_e(self.r2, body + mac(2 + len(body) + 8, 0x14, body)))
        if r is None: return None
        pl = cbc_d(self.r2, r[1:])
        self.tn = int.from_bytes(pl[:2], "little")
        r = pl[8:-8]
        if r[0]: return (r[0], r[1])
        return [r[3 + 16 * i:19 + 16 * i] for i in range(r[2])]

def walk(sy):
    """ダンプの木 → [(code, end or None, des_kv, blocks or None, area_path)] (Search Service Code の順)"""
    out = []
    def kv(node, parent):
        v = (node.get("key_version") or node.get("system_key") or {}).get("des_key_version_hex")
        return int(v, 16) if v else parent
    def area(a, pkv, path):
        k = kv(a, pkv); c = int(a["area_code_hex"], 16)
        out.append((c, int(a["end_service_code_hex"], 16), k, None, path))
        for ch in a.get("children", []):
            if ch["kind"] == "area": area(ch["value"], k, path + [c])
            else:
                g = ch["value"]
                for s in g["services"]:
                    out.append((int(s["code_hex"], 16), None, kv(s, k), g.get("blocks"), path + [c]))
    skv = kv(sy, 0)
    for a in sy["areas"]: area(a, skv, [])
    return out

dump = json.load(open(sys.argv[1]))
card = RF() if "--rf" in sys.argv else Sim(sys.argv[2], sys.argv[3])
sysids = []
for si, sy in enumerate(dump["systems"]):
    sc = int(sy["system_code_hex"], 16)
    idm, pmm = card.polling(sc)
    hist_idm = idm
    print(f"--- System {sc:04X}  IDm {idm.hex().upper()}  PMm {pmm.hex().upper()}")
    check(idm.hex().upper() == sy["idm"].upper(), f"{sc:04X} IDm")
    check(pmm.hex().upper() == sy["pmm"].upper(), f"{sc:04X} PMm")
    r = card.xfer(bytes([0x0C]) + idm)
    sysids = [r[10 + 2 * i:12 + 2 * i].hex().upper() for i in range(r[9])]
    nodes = walk(sy)
    # Search Service Code
    got = []
    for i in range(400):
        r = card.xfer(bytes([0x0A]) + idm + i.to_bytes(2, "little"))
        c = int.from_bytes(r[9:11], "little")
        if c == 0xFFFF: break
        got.append((c, int.from_bytes(r[11:13], "little")) if (c & 0x3F) < 8 else (c, None))
    check(got == [(c, e) for c, e, *_ in nodes], f"{sc:04X} Search Service Code ({len(got)} ノード)")
    # Request Service (鍵バージョン)
    for c, e, k, blocks, path in nodes:
        r = card.xfer(bytes([0x02]) + idm + b"\x01" + c.to_bytes(2, "little"))
        check(r and int.from_bytes(r[10:12], "little") == k, f"{sc:04X} Request Service {c:04X} = {k:04X}")
    # ブロック
    rd = Reader(card, idm)
    nblk = 0
    for c, e, k, blocks, path in nodes:
        if e is not None: continue
        want = [bytes.fromhex(b) for b in (blocks or [])]
        if c & 1:                                # 鍵なし: Read Without Encryption
            got = []
            for b in range(len(want) + 1):
                r = card.xfer(bytes([0x06]) + idm + bytes([1, c & 255, c >> 8, 1, 0x80, b]))
                if r is None: check(False, f"{c:04X} ブロック {b}: 無応答"); break
                if r[9] == 0: got.append(r[12:28])
                else: check(b == len(want) and r[10] == 0xA8, f"{c:04X} ブロック {b} の Status {r[9]:02X} {r[10]:02X}"); break
        else:                                    # 鍵付き: 鍵 0 で相互認証して暗号化 Read
            err = rd.auth([0x0000], [c])
            check(err is None, f"{c:04X} 相互認証 ({err})")
            if err: continue
            if si == 0 and nblk == 0:
                check(rd.idi.hex().upper() == sy.get("idi", sy["idm"]).upper() and rd.pmi.hex().upper() == sy.get("pmi", sy["pmm"]).upper(),
                      f"IDi/PMi {rd.idi.hex()} {rd.pmi.hex()}")
            got = []
            for b in range(len(want) + 1):
                r = rd.read([(0, b)])
                if isinstance(r, list): got.append(r[0])
                else: check(b == len(want) and r == (0xFF, 0xA8), f"{c:04X} ブロック {b}: {r}"); break
        check(got == want, f"{sc:04X} サービス {c:04X} のブロック ({len(got)} / {len(want)})")
        nblk += len(got)
    print(f"    ノード {len(nodes)}  サービスごとのブロック読み出し 計 {nblk}")
check(sysids == [s["system_code_hex"][2:].upper() for s in dump["systems"]], f"Request System Code {sysids}")
print("%d checks, %d failed" % (checks, fails))
if HIST and hist_idm:
    show_hist("終わりの時点")
sys.exit(1 if fails else 0)
