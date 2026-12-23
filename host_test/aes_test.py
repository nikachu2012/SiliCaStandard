#!/usr/bin/env python3
"""AES の相互認証 (Authentication1/2 v2)・Read / Write v2・Request Service v2 とモードの振る舞いを、
カードどうしで突き合わせる。同じ試験を各ターゲットに流し、観測 (応答の有無、Status Flag、
復号した中身、モード…) を最初のターゲットと比べる。

  python3 aes_test.py --keys keys.jsonl sim:./card_sim:image.bin rf:usb:054c:06c3
  python3 aes_test.py --keys keys.jsonl rf:usb:054c:06c3 rf:usb:054c:06c1 sim:./card_sim:image.bin

ターゲット:
  sim:EXE:IMAGE     host_test/card_sim.c をビルドしたもの + EEPROM イメージ (書き込みはメモリの上だけ)
  rf:PATH           nfcpy のリーダ (例 usb:054c:06c3 = RC-S380/P)。磁界を出したまま Polling から始める
                    (SiliCa は磁界が電源なので、試験の途中で磁界を切らない)

想定するカード: AES 対応のサンプルカード (System 0018) と同じ構造・データ・鍵のもの。SiliCa には
  python3 ../tools/silica_fs.py format ../tools/example_aes_layout.txt --image IMAGE --keys keys.jsonl
で作ったイメージを書く (サンプルカードと同じ構造のレイアウト)。鍵は keys.jsonl の
System 0018 の AES 鍵 (共有の行) を使う。無いノードの鍵は 0 として計算する (どちらのカードでも
C1B が合わないことを確かめる)。鍵の値は表示しない。

カードのデータを変える試験 (Write v2) は、書いたあとで元に戻し、戻ったことを読んで確かめる
(サイクリックは古い記録から書き直して並びも戻す)。最後に全サービスを読んで、始めと同じかを見る。
暗号はファームとは独立の実装 (pycryptodome。felica-rs の secure/v2_aes.rs に従う)。
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

from Crypto.Cipher import AES
from Crypto.Hash import CMAC

SC = 0x0018
NODE_INIT = bytes.fromhex("01010000000000000000000000000080")
KENC_IN = bytes.fromhex("01030000000000000000000000000100")
KMAC_IN = bytes.fromhex("02030000000000000000000000000100")
E = lambda k, x: AES.new(k, AES.MODE_ECB).encrypt(x)
D = lambda k, x: AES.new(k, AES.MODE_ECB).decrypt(x)
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))


# ---------------------------------------------------------------- リーダの側の暗号

def keyfree(code):
    return code != 0xFFFF and (code & 0x3F) >= 0x08 and code & 1


def iv(flen, code, tn2, tid, c3c):
    return bytes([1, flen, code]) + tn2 + tid + c3c[1:4] + bytes(2)


def cmac8(kmac, ivb, payload):
    b0 = bytes([0x19]) + ivb[1:14] + len(payload).to_bytes(2, "big")
    c = CMAC.new(kmac, ciphermod=AES)
    c.update(b0 + payload)
    return c.digest()[:8]


def ofb(kenc, ivb, payload, mac):
    n = len(payload)
    al = (n + 15) // 16 * 16
    ks, s = b"", ivb
    while len(ks) < al + 8:
        s = E(kenc, s)
        ks += s
    return xor(payload, ks[:n]), xor(mac, ks[al:al + 8])


def enc_frame(code, tn, s, payload):
    tn2 = tn.to_bytes(2, "little")
    ivb = iv(4 + len(payload) + 8, code, tn2, s.tid, s.c3c)
    cp, cm = ofb(s.kenc, ivb, payload, cmac8(s.kmac, ivb, payload))
    return tn2 + cp + cm


def dec_frame(code, s, data):
    """data = LEN とコードを除いた応答 → (番号, 中身) / None (MAC 不一致)"""
    if len(data) < 10:
        return None
    tn2 = data[:2]
    ivb = iv(2 + len(data), code, tn2, s.tid, s.c3c)
    p, m = ofb(s.kenc, ivb, data[2:-8], data[-8:])
    if cmac8(s.kmac, ivb, p) != m:
        return None
    return int.from_bytes(tn2, "little"), p


def load_aes_keys(path):
    keys = {}
    for ln, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            r = json.loads(line)
            if int(r["system_code"], 16) == SC and str(r["algo"]).upper() == "AES" and not r.get("idm"):
                keys[int(r["node"], 16)] = bytes.fromhex(r["key"])
        except (ValueError, KeyError) as e:
            raise SystemExit(f"{path}:{ln}: {e}")              # 行の中身 (鍵) は出さない
    return keys


# ---------------------------------------------------------------- ターゲット

class Sim:
    def __init__(self, exe, image):
        self.name = "sim:" + os.path.basename(image)
        self.p = subprocess.Popen([exe, image], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def xfer(self, frame, timeout_ms=100):
        self.p.stdin.write((bytes([len(frame) + 1]) + frame).hex() + "\n")
        self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        return None if r == "-" else bytes.fromhex(r)[1:]

    def close(self):
        self.p.stdin.close()
        self.p.wait()


class RF:
    """clf.sense は使わない (Polling のたびに磁界を切るので SiliCa が起動し直す)。再送もしない
    (応答が無いことを確かめる試験があり、状態を変えるコマンドを 2 回送りたくないので)"""

    def __init__(self, path):
        import nfc
        self.name = "rf:" + path
        self.clf = nfc.ContactlessFrontend(path)
        cs = self.cs = self.clf.device.chipset
        cs.in_set_rf("212F")
        cs.in_set_protocol(cs.in_set_protocol_defaults)
        cs.switch_rf("on")
        time.sleep(0.1)

    def xfer(self, frame, timeout_ms=100):
        try:
            r = self.cs.in_comm_rf(bytearray([len(frame) + 1]) + frame, timeout_ms)
        except Exception:
            return None
        r = bytes(r)
        return r[1:] if r and r[0] == len(r) else None

    def close(self):
        self.clf.close()


def open_target(spec):
    kind, _, rest = spec.partition(":")
    if kind == "sim":
        exe, _, image = rest.partition(":")
        return Sim(exe, image)
    if kind == "rf":
        return RF(rest)
    raise SystemExit(f"ターゲット {spec!r}: sim:EXE:IMAGE か rf:PATH")


# ---------------------------------------------------------------- リーダ

class Sess:
    pass


class Reader:
    def __init__(self, card, keys):
        self.card, self.keys, self.idm = card, keys, None
        self.obs = {}                                    # 試験名 → 観測 (文字列)
        self.prefix = ""

    def x(self, f, timeout_ms=100):
        return self.card.xfer(bytes(f), timeout_ms)

    def o(self, name, value):
        key = self.prefix + name
        assert key not in self.obs, key
        self.obs[key] = value
        return value

    def key(self, n):
        return self.keys.get(n, bytes(16))

    # ---- 平文のコマンド
    def poll(self, rc=0):
        for _ in range(20):
            r = self.x([0x00, SC >> 8, SC & 255, rc, 0x00])
            if r and r[0] == 0x01:
                self.idm = r[1:9]
                return r
            time.sleep(0.02)
        return None

    def reset(self):
        """Mode0 に戻して Polling (実カードは Mode1/2 では Polling に答えない。磁界は切らない)"""
        if self.idm:
            self.x(bytes([0x3E]) + self.idm + b"\0\0")
        return self.poll()

    def mode(self):
        r = self.x(bytes([0x04]) + self.idm)
        return "none" if r is None else "mode%d" % r[9] if len(r) == 10 else r.hex()

    def plain(self, code, body, idm=None):
        r = self.x(bytes([code]) + (idm or self.idm) + bytes(body))
        if r is None:
            return "none"
        if r[1:9] != (idm or self.idm):
            return "idm? " + r.hex()
        return "%02X %s" % (r[0], r[9:].hex())

    # ---- 相互認証
    def auth1(self, nodes, chain=None, op=0, ik=bytes(16), c1a_len=16, extra=b"", idm=None, n=None):
        """→ (観測, Sess or None)"""
        idm = idm or self.idm
        chain = [c for c in nodes if not keyfree(c)] if chain is None else chain
        t = NODE_INIT
        for c in chain:
            t = E(self.key(c), t)
        h = xor(t, ik)
        ctx = lambda p: bytes(p) + bytes(4) + self.idm + b"\x01\x00"
        alpha, beta = E(h, ctx([1, 2])), E(h, ctx([2, 2]))
        r1 = os.urandom(16)
        cmd = bytes([0x40]) + idm + bytes([op, len(nodes) if n is None else n]) \
            + b"".join(c.to_bytes(2, "little") for c in nodes) + E(alpha, r1)[:c1a_len] + extra
        r = self.x(cmd)
        if r is None:
            return "none", None
        if len(r) != 45 or r[0] != 0x41 or r[1:9] != idm:
            return "bad %d %s" % (len(r), r[:10].hex()), None
        c1b, c2a, c3c = r[9:25], r[25:41], r[41:45]
        b3 = xor(beta, c3c + bytes(12))
        if E(b3, r1) != c1b:
            return "C1B mismatch", None
        s = Sess()
        s.alpha, s.r1, s.r2, s.c3c, s.tid = alpha, r1, D(b3, c2a), c3c, r1[2:8]
        s.kenc, s.kmac, s.tn = E(s.r2, KENC_IN), E(s.r2, KMAC_IN), 0
        return "ok", s

    def auth2(self, s, c2b=None, extra=b"", idm=None):
        c2b = E(s.alpha, s.r2) if c2b is None else c2b
        r = self.x(bytes([0x42]) + (idm or self.idm) + c2b + extra)
        if r is None:
            return "none"
        if r[0] != 0x43 or len(r) != 27:
            return "bad " + r.hex()
        d = dec_frame(0x43, s, r[1:])
        if d is None:
            return "MAC NG"
        s.tn = d[0]
        return "tn=%d %s" % (d[0], d[1].hex())

    def auth(self, nodes):
        """Authentication1 v2 + 2 v2。→ Sess (失敗なら観測を残して None)"""
        a, s = self.auth1(nodes)
        if s is None:
            return None
        r = self.auth2(s)
        return s if r.startswith("tn=0 ") else None

    # ---- 暗号化コマンド
    def sec(self, s, code, payload, tn=None, flip_mac=False, timeout_ms=300):
        tn = s.tn + 1 if tn is None else tn
        body = enc_frame(code, tn, s, bytes(payload))
        if flip_mac:
            body = body[:-1] + bytes([body[-1] ^ 1])
        r = self.x(bytes([code]) + body, timeout_ms)
        if r is None:
            return "none"
        if r[0] != code + 1:
            return "code " + r.hex()
        d = dec_frame(code + 1, s, r[1:])
        if d is None:
            return "MAC NG"
        s.tn = d[0]
        return "tn%+d %s" % (d[0] - tn, d[1].hex())

    def read(self, s, elems, extra=b"", n=None, **kw):
        return self.sec(s, 0x44, bytes([len(elems) if n is None else n]) + b"".join(elems) + extra, **kw)

    def write(self, s, elems, data, extra=b"", n=None, **kw):
        return self.sec(s, 0x46, bytes([len(elems) if n is None else n]) + b"".join(elems) + b"".join(data) + extra, **kw)

    def rblock(self, s, e):
        """1 ブロック読んで中身 (bytes)。読めなければ例外"""
        r = self.read(s, [e])
        if not r.startswith("tn+1 000001"):
            raise RuntimeError("読めない: " + r)
        return bytes.fromhex(r.split()[1])[3:19]


el = lambda order, b: bytes([0x80 | order, b])
el3 = lambda order, b: bytes([order, b & 0xFF, b >> 8])

# Authentication1 v2 で使うノードの並び (順番 = ブロックリストの「順番」)
NL = [0x0000, 0x1008, 0x100C, 0x1010, 0x1108, 0x110A, 0x110C, 0x1110, 0xFFFF, 0x1209]
O_AREA, O_1008, O_100C, O_1010, O_1108, O_110A, O_110C, O_1110, O_SYS, O_1209 = range(10)


# ---------------------------------------------------------------- 試験

def t_plain(r):
    r.prefix = "plain/"
    for rc in (0, 1, 2):
        p = r.poll(rc)
        r.o("polling rc%d" % rc, p.hex() if p else "none")
    r.o("request response", r.mode())
    codes = [0xFFFF, 0x0000, 0x1008, 0x1009, 0x100C, 0x1010, 0x1209, 0x2000, 0x2001, 0x2008, 0x1234]
    body = bytes([len(codes)]) + b"".join(c.to_bytes(2, "little") for c in codes)
    r.o("request service", r.plain(0x02, body))
    r.o("request service v2", r.plain(0x32, body))
    r.o("request service v2 n=0", r.plain(0x32, [0]))
    r.o("request service v2 n=33", r.plain(0x32, bytes([33]) + b"\x08\x10" * 33))
    r.o("request service v2 n=32", r.plain(0x32, bytes([32]) + b"\x08\x10" * 32))
    r.o("request service v2 short", r.plain(0x32, bytes([2]) + b"\x08\x10"))
    r.o("search service", " ".join(r.plain(0x0A, [i, 0]).split()[-1] for i in range(34)))
    r.o("request system code", r.plain(0x0C, b""))
    r.o("read w/o enc 1009", r.plain(0x06, bytes([1, 0x09, 0x10, 1, 0x80, 0])))
    r.o("DES authentication1", r.plain(0x10, bytes([1, 0, 0, 1, 0x08, 0x10]) + bytes(8)))


def t_auth1(r):
    r.prefix = "auth1/"
    cases = [
        ("[1008]", [0x1008], {}),
        ("[0000,1008]", [0x0000, 0x1008], {}),
        ("[1008,0000]", [0x1008, 0x0000], {}),
        ("[FFFF]", [0xFFFF], {}),
        ("[0000]", [0x0000], {}),
        ("[FFFF,0000,1008,100C]", [0xFFFF, 0x0000, 0x1008, 0x100C], {}),
        ("[1008,1008]", [0x1008, 0x1008], {}),
        ("[100A,1009]", [0x100A, 0x1009], {}),
        ("[1009]", [0x1009], {}),
        ("[1009,1008]", [0x1009, 0x1008], {}),
        ("[1008,1009,100B]", [0x1008, 0x1009, 0x100B], {}),
        ("[1008,1209,0000]", [0x1008, 0x1209, 0x0000], {}),
        ("[2000] (鍵不明)", [0x2000], {}),
        ("[2008] (鍵不明)", [0x2008], {}),
        ("16 nodes", [0x1008, 0x100A, 0x100C, 0x100E, 0x1010, 0x1012, 0x1014, 0x1016,
                      0x1108, 0x110A, 0x110C, 0x110E, 0x1110, 0x1112, 0x1114, 0x1116], {}),
        ("17 nodes", [0x1008] * 17, {}),
        ("unknown node 1234", [0x1008, 0x1234], {}),
        ("op=1", [0x1008], {"op": 1}),
        ("n=0", [], {}),
        ("C1A 15 bytes", [0x1008], {"c1a_len": 15}),
        ("extra bytes", [0x1008], {"extra": b"\x00\x11\x22"}),
        ("wrong individual key", [0x1008], {"ik": b"\x01" * 16}),
        ("other IDm", [0x1008], {"idm": "other"}),
        ("n larger than list", [0x1008], {"n": 2}),
    ]
    for name, nodes, kw in cases:
        r.reset()
        if kw.get("idm") == "other":
            kw = dict(kw, idm=r.idm[:7] + bytes([r.idm[7] ^ 0xFF]))
        a, s = r.auth1(nodes, **kw)
        if "鍵不明" in name:                              # 鍵を知らないノード: 応答があるかだけ見る
            a, s = ("response" if a != "none" else a), None
        r.o(name, a)
        r.o(name + " mode", r.mode())
        if s:
            r.o(name + " auth2", r.auth2(s))
            r.o(name + " mode2", r.mode())


def t_auth2(r):
    r.prefix = "auth2/"
    r.reset()
    s0 = Sess()
    s0.alpha, s0.r2, s0.tid, s0.c3c, s0.kenc, s0.kmac = bytes(16), bytes(16), bytes(6), bytes(4), bytes(16), bytes(16)
    r.o("without auth1", r.auth2(s0))
    a, s = r.auth1([0x1008])
    r.o("bad C2B", r.auth2(s, c2b=bytes(16)))
    r.o("bad C2B mode", r.mode())
    r.o("15 byte C2B", r.auth2(s, c2b=E(s.alpha, s.r2)[:15]))
    r.o("other IDm", r.auth2(s, idm=r.idm[:7] + bytes([r.idm[7] ^ 0xFF])))
    r.o("good C2B after bad", r.auth2(s))
    r.o("mode", r.mode())
    r.o("resend in mode2", r.auth2(s))
    r.o("resend with extra bytes", r.auth2(s, extra=b"\x01\x02"))
    r.o("read", r.read(s, [el(0, 0)]))
    r.o("resend after read", r.auth2(s))
    r.o("read after resend", r.read(s, [el(0, 0)]))
    r.reset()
    a, s = r.auth1([0x1008])
    r.o("extra bytes in mode1", r.auth2(s, extra=b"\x01"))
    # 失敗した Authentication1 は今の相互認証を壊さない
    r.o("failed auth1 (unknown node)", r.auth1([0x1234])[0])
    r.o("after failed auth1 mode", r.mode())
    r.o("after failed auth1 read", r.read(s, [el(0, 0)]))
    r.o("failed auth1 (only key-free)", r.auth1([0x1009])[0])
    r.o("after failed auth1 read 2", r.read(s, [el(0, 0)]))
    r.o("DES auth1 in mode2", r.plain(0x10, bytes([1, 0, 0, 1, 0x08, 0x10]) + bytes(8)))
    r.o("after DES auth1 read", r.read(s, [el(0, 0)]))
    r.o("DES auth2 in mode2", r.plain(0x12, bytes(8)))
    r.o("after DES auth2 read", r.read(s, [el(0, 0)]))
    # 新しい Authentication1 (鍵違いでも) は前の相互認証を終わらせる
    a2, s2 = r.auth1([0x1008], ik=b"\x01" * 16)
    r.o("auth1 wrong key while mode2", a2)
    r.o("auth1 wrong key while mode2 mode", r.mode())
    r.o("old session read", r.read(s, [el(0, 0)]))


def t_read(r):
    r.prefix = "read/"
    r.reset()
    s = r.auth(NL)
    r.o("auth", "ok" if s else "fail")
    if not s:
        return
    for name, e in [("1008/0", el(O_1008, 0)), ("1008/11", el(O_1008, 11)), ("100C/0", el(O_100C, 0)),
                    ("100C/9", el(O_100C, 9)), ("1010/0", el(O_1010, 0)), ("1108/7", el(O_1108, 7)),
                    ("110A/0", el(O_110A, 0)), ("110C/3", el(O_110C, 3)), ("1110/0", el(O_1110, 0)),
                    ("1209/7 key-free", el(O_1209, 7)), ("3-byte 1008/5", el3(O_1008, 5))]:
        r.o(name, r.read(s, [e]))
    r.o("15 blocks", r.read(s, [el(O_1008, i) for i in range(12)] + [el(O_1108, 0), el(O_1108, 1), el(O_1209, 0)]))
    r.o("16 blocks", r.read(s, [el(O_1008, i) for i in range(12)] + [el(O_1108, i) for i in range(4)]))
    r.o("n=0", r.read(s, []))
    r.o("n=16 truncated", r.read(s, [el(O_1008, 0)], n=16))
    r.o("area", r.read(s, [el(O_AREA, 0)]))
    r.o("system", r.read(s, [el(O_SYS, 0)]))
    r.o("order 10", r.read(s, [el(10, 0)]))
    r.o("order 15", r.read(s, [el(15, 0)]))
    r.o("access mode 1", r.read(s, [bytes([0x90 | O_1008, 0])]))
    r.o("access mode 3-byte", r.read(s, [bytes([0x30 | O_1008, 0, 0])]))
    r.o("block 12", r.read(s, [el(O_1008, 12)]))
    r.o("cyclic block 10", r.read(s, [el(O_100C, 10)]))
    r.o("3-byte block 0x100", r.read(s, [el3(O_1008, 0x100)]))
    r.o("2nd bad", r.read(s, [el(O_1008, 0), el(O_1008, 12)]))
    r.o("9th bad", r.read(s, [el(O_1008, i) for i in range(8)] + [el(O_AREA, 0)]))
    r.o("10th bad", r.read(s, [el(O_1008, i) for i in range(9)] + [el(10, 0)]))
    r.o("1st A8 then A6", r.read(s, [el(O_1008, 12), el(O_AREA, 0)]))
    r.o("A7 order", r.read(s, [bytes([0x90 | 12, 0]), el(O_1008, 12)]))
    r.o("truncated list", r.read(s, [el(O_1008, 0)], n=2))
    r.o("truncated 3-byte", r.read(s, [bytes([O_1008, 0])]))
    r.o("trailing bytes", r.read(s, [el(O_1008, 0)], extra=b"\x00\x00\x00"))
    r.o("after errors", r.read(s, [el(O_1008, 1)]))
    tn = s.tn
    r.o("same TN", r.read(s, [el(O_1008, 0)], tn=tn))
    r.o("lower TN", r.read(s, [el(O_1008, 0)], tn=tn - 1))
    r.o("TN jump +5", r.read(s, [el(O_1008, 0)], tn=tn + 5))
    r.o("bad MAC", r.read(s, [el(O_1008, 0)], flip_mac=True))
    r.o("after bad MAC", r.read(s, [el(O_1008, 0)]))
    r.o("DES read 0x14", "none" if r.x(bytes([0x14]) + bytes(24)) is None else "response")
    r.o("after DES read", r.read(s, [el(O_1008, 0)]))
    r.o("mode", r.mode())


def t_mode(r):
    r.prefix = "mode/"
    rwoe = bytes([1, 0x09, 0x10, 1, 0x80, 0])                      # 1009 (鍵なし) ブロック 0
    wwoe = bytes([1, 0x09, 0x12, 1, 0x80, 0])                      # 1209 (鍵なし) ブロック 0
    r.reset()
    r.o("mode0", r.mode())
    d = r.x(bytes([0x06]) + r.idm + wwoe)                          # 1209/0 の今の中身 (同じものを書く)
    if d is None or len(d) != 28 or d[9:11] != b"\0\0":
        r.o("1209/0", "読めない")
        return
    r.o("mode0 wwoe (1209/0 identical)", r.plain(0x08, wwoe + d[12:28]))
    a, s = r.auth1([0x1008])
    r.o("mode1", r.mode())
    r.o("mode1 read v2", r.read(s, [el(0, 0)]))
    r.o("mode1 rwoe", r.plain(0x06, rwoe))
    r.o("auth2", r.auth2(s))
    r.o("mode2", r.mode())
    r.o("mode2 rwoe", r.plain(0x06, rwoe))
    r.o("mode2 wwoe (1209/0 identical)", r.plain(0x08, wwoe + d[12:28]))
    r.o("mode2 request service", r.plain(0x02, bytes([1, 0x08, 0x10])))
    r.o("mode2 request service v2", r.plain(0x32, bytes([1, 0x08, 0x10])))
    r.o("mode2 search", r.plain(0x0A, [1, 0]))
    r.o("mode2 request system code", r.plain(0x0C, b""))
    r.o("mode2 still", r.mode())
    r.o("reset mode", r.plain(0x3E, [0, 0]))
    r.o("after reset mode", r.mode())
    r.o("read after reset", r.read(s, [el(0, 0)]))
    r.o("auth2 after reset", r.auth2(s))
    r.reset()
    a, s = r.auth1([0x1008])
    r.o("polling in mode1", "ok" if r.x([0x00, 0xFF, 0xFF, 0x00, 0x00]) else "none")
    r.o("after polling in mode1", r.mode())
    r.auth2(s)
    r.o("polling in mode2", "ok" if r.x([0x00, SC >> 8, SC & 255, 0x01, 0x00]) else "none")
    r.o("after polling in mode2", r.mode())
    r.o("read after polling", r.read(s, [el(0, 0)]))
    r.o("reset mode with extra", r.plain(0x3E, [0, 0, 0]))
    r.o("polling after reset", "ok" if r.x([0x00, SC >> 8, SC & 255, 0x00, 0x00]) else "none")
    r.o("read after reset 2", r.read(s, [el(0, 0)]))


def t_write(r):
    """データを変える試験。最後に必ず元に戻す"""
    r.prefix = "write/"
    r.reset()
    s = r.auth(NL)
    r.o("auth", "ok" if s else "fail")
    if not s:
        return
    o1108 = [r.rblock(s, el(O_1108, i)) for i in range(8)]
    o110c = [r.rblock(s, el(O_110C, i)) for i in range(4)]
    o1209 = [r.rblock(s, el(O_1209, i)) for i in range(8)]
    o1008 = [r.rblock(s, el(O_1008, i)) for i in range(12)]
    o1010 = r.rblock(s, el(O_1010, 0))
    new = bytes(range(0x50, 0x60))
    try:
        r.o("1108/0 new", r.write(s, [el(O_1108, 0)], [new]))
        r.o("1108/0 read new", r.read(s, [el(O_1108, 0)]))
        r.o("110A/0 sees new", r.read(s, [el(O_110A, 0)]))
        r.o("1108/0 restore", r.write(s, [el(O_1108, 0)], [o1108[0]]))
        r.o("1108/0 read restored", r.read(s, [el(O_1108, 0)]))
        r.o("RO 110A", r.write(s, [el(O_110A, 0)], [new]))
        r.o("block 8", r.write(s, [el(O_1108, 8)], [new]))
        r.o("cyclic block 1", r.write(s, [el(O_110C, 1)], [new]))
        r.o("access mode", r.write(s, [bytes([0x90 | O_1108, 0])], [new]))
        r.o("area", r.write(s, [el(O_AREA, 0)], [new]))
        r.o("system", r.write(s, [el(O_SYS, 0)], [new]))
        r.o("order 10", r.write(s, [el(10, 0)], [new]))
        r.o("n=0", r.write(s, [], []))
        r.o("n=16", r.write(s, [el(O_1108, 0)], [new], n=16))
        r.o("atomic (2nd RO)", r.write(s, [el(O_1108, 0), el(O_110A, 0)], [new, new]))
        r.o("atomic read", r.read(s, [el(O_1108, 0)]))
        r.o("atomic (2nd block 8)", r.write(s, [el(O_1108, 1), el(O_1108, 8)], [new, new]))
        r.o("atomic read 2", r.read(s, [el(O_1108, 1)]))
        r.o("data short", r.write(s, [el(O_1108, 0)], [new[:15]]))
        r.o("data short 2", r.write(s, [el(O_1108, 0), el(O_1108, 1)], [new, new[:8]]))
        r.o("after short read", r.read(s, [el(O_1108, 0), el(O_1108, 1)]))
        r.o("trailing bytes (identical)", r.write(s, [el(O_1108, 0)], [o1108[0]], extra=b"\x00\x00"))
        r.o("same block twice", r.write(s, [el(O_1108, 2), el(O_1108, 2)], [new, o1108[2]]))
        r.o("same block twice read", r.read(s, [el(O_1108, 2)]))
        r.o("purse 1010 identical", r.write(s, [el(O_1010, 0)], [o1010]))
        r.o("key-free 1209 identical", r.write(s, [el(O_1209, 0)], [o1209[0]]))
        r.o("13 blocks identical", r.write(s, [el(O_1008, i) for i in range(12)] + [el(O_1209, 1)], o1008 + [o1209[1]]))
        r.o("3-byte element identical", r.write(s, [el3(O_1108, 3)], [o1108[3]]))
        # サイクリック: 最新と同じなら何もしない / 違えばずれる → 古いほうから書き直して戻す
        r.o("cyclic identical", r.write(s, [el(O_110C, 0)], [o110c[0]]))
        r.o("cyclic after identical", r.read(s, [el(O_110C, i) for i in range(4)]))
        r.o("cyclic new", r.write(s, [el(O_110C, 0)], [new]))
        r.o("cyclic after new", r.read(s, [el(O_110C, i) for i in range(4)]))
        r.o("cyclic same new again", r.write(s, [el(O_110C, 0)], [new]))
        r.o("cyclic after same again", r.read(s, [el(O_110C, i) for i in range(4)]))
    finally:
        restore(r, s, o1108, o110c)


def restore(r, s, o1108, o110c):
    """1108 と 110C を元に戻す (サイクリックは古い記録から 4 個書き直す)"""
    for i in range(8):
        if r.rblock(s, el(O_1108, i)) != o1108[i]:
            r.write(s, [el(O_1108, i)], [o1108[i]])
    if [r.rblock(s, el(O_110C, i)) for i in range(4)] != o110c:
        for b in reversed(o110c):
            r.write(s, [el(O_110C, 0)], [b])
    ok = [r.rblock(s, el(O_1108, i)) for i in range(8)] == o1108 and \
         [r.rblock(s, el(O_110C, i)) for i in range(4)] == o110c
    r.o("restored", "ok" if ok else "NG")
    if not ok:
        print("!!!! %s: 1108 / 110C を元に戻せなかった" % r.card.name, file=sys.stderr)


def snapshot(r):
    """全サービスのデータのハッシュ (始めと終わりで比べる)。鍵なしは Read w/o Encryption、
    鍵付きは相互認証して Read v2 で"""
    r.reset()
    h = hashlib.sha256()
    for code, n in ((0x1209, 8), (0x2009, 12)):
        for i in range(n):
            h.update(r.plain(0x06, bytes([1, code & 255, code >> 8, 1, 0x80, i])).encode())
    nodes = [0x0000, 0x1008, 0x100C, 0x1010, 0x1108, 0x110C, 0x1110]
    s = r.auth(nodes)
    if not s:
        return "auth failed"
    for o, n in enumerate((0, 12, 10, 1, 8, 4, 1)):
        for i in range(n):
            h.update(r.rblock(s, el(o, i)))
    r.reset()
    return h.hexdigest()[:16]


TESTS = [t_plain, t_auth1, t_auth2, t_read, t_mode, t_write]


def run(card, keys):
    r = Reader(card, keys)
    if not r.poll():
        raise SystemExit(f"{card.name}: Polling に応答しない")
    before = snapshot(r)
    for t in TESTS:
        t(r)
    r.prefix = ""
    after = snapshot(r)
    r.o("data unchanged", "ok" if before == after else "CHANGED %s → %s" % (before, after))
    r.reset()                                            # Mode0 に戻しておく
    return r.obs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+", help="sim:EXE:IMAGE / rf:PATH (最初が基準)")
    ap.add_argument("--keys", required=True, help="keys.jsonl (System 0018 の AES 鍵)")
    ap.add_argument("--save", help="観測を JSON で保存")
    ap.add_argument("-v", action="store_true", help="一致した観測も表示")
    a = ap.parse_args()
    keys = load_aes_keys(a.keys)
    results = []
    for spec in a.targets:
        card = open_target(spec)
        try:
            t0 = time.time()
            obs = run(card, keys)
            print("%s: %d 観測 (%.1f s)" % (card.name, len(obs), time.time() - t0))
            results.append((card.name, obs))
        finally:
            card.close()
    if a.save:
        json.dump(results, open(a.save, "w"), ensure_ascii=False, indent=1)
    base_name, base = results[0]
    fails = 0
    for name, obs in results[1:]:
        diff = [k for k in base if obs.get(k) != base[k]] + [k for k in obs if k not in base]
        print("==== %s と %s: %d 中 %d 一致" % (base_name, name, len(base), len(base) - len(diff)))
        for k in diff:
            print("  違う %-40s %s: %s" % (k, base_name, base.get(k)))
            print("  %-45s %s: %s" % ("", name, obs.get(k)))
        if a.v:
            for k in base:
                if k not in diff:
                    print("  同じ %-40s %s" % (k, base[k]))
        fails += len(diff)
    for name, obs in results:
        bad = [k for k, v in obs.items() if k in ("write/restored", "data unchanged") and v != "ok"]
        for k in bad:
            print("!! %s: %s = %s" % (name, k, obs[k]))
            fails += 1
    print("OK" if not fails else "違い %d" % fails)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
