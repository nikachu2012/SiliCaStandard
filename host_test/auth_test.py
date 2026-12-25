#!/usr/bin/env python3
"""相互認証と暗号化 Read / Write の試験。リーダ側は pycryptodome で独立に実装し
(手順は nfcpy soltia48 版の tt3_sony.py と同じ)、card_sim (ファームのコマンド処理) と突き合わせる。
  cc -O1 -o card_sim card_sim.c
  python3 ../tools/silica_fs.py format ../tools/example_keys.txt --image keys.bin
  python3 auth_test.py ./card_sim keys.bin
実機に対しては  python3 auth_test.py --rf  (tools/example_keys.txt を発行した基板)。"""
import os, subprocess, sys
from Crypto.Cipher import DES

E = lambda k, x: DES.new(k, DES.MODE_ECB).encrypt(x)
D = lambda k, x: DES.new(k, DES.MODE_ECB).decrypt(x)
E3 = lambda k1, k2, x: E(k1, D(k2, E(k1, x)))
D3 = lambda k1, k2, x: D(k1, E(k2, D(k1, x)))
cbc_e = lambda k, x: DES.new(k, DES.MODE_CBC, bytes(8)).encrypt(x)
cbc_d = lambda k, x: DES.new(k, DES.MODE_CBC, bytes(8)).decrypt(x)
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
h = bytes.fromhex

def mac(length, code, body):
    x = bytes([length, code]) + bytes(6)
    for i in range(0, len(body), 8):
        x = E(body[i:i + 8], x)
    return x

fails = checks = 0
def check(cond, what):
    global fails, checks
    checks += 1
    if not cond:
        fails += 1; print("FAIL:", what)

# ---- 公開されている実例値 (nikachu.hatenablog.com/entry/2026/07/30/192350) で式を確かめる ----
r1, r2 = h("E712C75BB533C3A8"), h("AC847A08C193AE58")
pl = cbc_d(r2, h("1c8b9fe5a016f7a049798b0dc51182026a3ecc5fedefd79eae2f31be2194092a"))
check(pl.hex().upper() == "0000C75BB533C3A8010380652F5E06F5FFFFFFFFFFFFFFFF0506E9674608EFB9", "Auth2 応答の復号")
check(mac(0x22, 0x13, pl[:24]) == pl[24:], "Auth2 応答の MAC")
pl = cbc_d(h("31B527A76EC0EE60"), h("fd0709a46afca3cab0c500b8ffd35983ca92285f5a92ac2f3c497218806d89b54a1e8681d5d67cdbc96141fe8efc96fe"))
check(pl.hex().upper().startswith("0200F96844CAB2440C8100810181028103820083008400850086008601860286030707070707070"), "Read コマンドの復号")
check(mac(0x32, 0x14, pl[:-8]) == pl[-8:], "Read コマンドの MAC")

# ---- カード (card_sim / 実機) ----
class Sim:
    def __init__(self, exe, image):
        self.p = subprocess.Popen([exe, image], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def xfer(self, frame, timeout=1.0):
        self.p.stdin.write(bytes([len(frame) + 1]).hex() + frame.hex() + "\n"); self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        return None if r == "-" else bytes.fromhex(r)[1:]
    def polling(self, sc):
        return self.xfer(bytes([0x00, sc >> 8, sc & 255, 0x01, 0x00]))[1:9]

class RF:
    def __init__(self):
        import nfc
        self.clf = nfc.ContactlessFrontend("usb:054c")
    def polling(self, sc):
        from nfc.clf import RemoteTarget
        for _ in range(10):
            t = self.clf.sense(RemoteTarget("212F", sensf_req=bytes([0x00, sc >> 8, sc & 255, 0x01, 0x00])))
            if t: return bytes(t.sensf_res[1:9])
        raise SystemExit("カードが見つからない")
    def xfer(self, frame, timeout=1.0):
        try:
            return bytes(self.clf.exchange(bytes([len(frame) + 1]) + frame, timeout))[1:]
        except Exception:
            return None

SYS, A0, A1 = h("0102030405060708"), h("1111111111111111"), h("2222222222222222")
KEY = {0x1008: h("3131313131313131"), 0x100A: h("3232323232323232"), 0x1108: h("4141414141414141"),
       0x110A: h("4242424242424242"), 0x110C: h("5151515151515151"), 0x110E: h("5252525252525252"),
       0x2009: bytes(8), 0x200B: bytes(8)}
AREA = {0x0000: A0, 0x1000: A1}

class Reader:
    def __init__(self, card, idm):
        self.c, self.idm = card, idm
    def auth(self, areas, services, wrong_key=False, bad_2b=False):
        t = SYS
        for a in areas: t = E(AREA[a], t)
        gsk = t
        for s in services:
            if s == 0xFFFF: t = E(SYS, t)                  # システムも書ける (鍵付き)
            elif (s & 0x3F) < 0x08: t = E(AREA.get(s, bytes(8)), t)   # エリアも書ける (鍵付き)
            elif not s & 1: t = E(KEY.get(s, bytes(8)), t) # 鍵なしサービスは連鎖に入れない

        if wrong_key: t = xor(t, b"\x01" + bytes(7))
        L = xor(gsk, self.idm); al = E(L, t); be = E(al, L)
        self.r1 = os.urandom(8)
        cmd = bytes([0x10]) + self.idm + bytes([len(areas)]) + b"".join(a.to_bytes(2, "little") for a in areas) \
            + bytes([len(services)]) + b"".join(s.to_bytes(2, "little") for s in services) + E3(al, L, self.r1)
        r = self.c.xfer(cmd)
        if r is None: return "no response to Authentication1"
        if r[0] != 0x11 or r[1:9] != self.idm or len(r) != 25: return "bad Authentication1 response"
        if r[9:17] != E3(L, be, self.r1): return "card not authentic"
        self.r2 = D3(L, be, r[17:25])
        c2b = E3(al, L, self.r2)
        if bad_2b: c2b = xor(c2b, b"\x80" + bytes(7))
        r = self.c.xfer(bytes([0x12]) + self.idm + c2b)
        if r is None: return "no response to Authentication2"
        pl = cbc_d(self.r2, r[1:])
        if r[0] != 0x13 or len(r) != 33 or mac(len(r) + 1, 0x13, pl[:24]) != pl[24:]: return "bad Authentication2 response"
        if pl[:2] != b"\0\0" or pl[2:8] != self.r1[2:]: return "bad transaction id"
        self.tn, self.idi, self.pmi = 0, pl[8:16], pl[16:24]
        return None
    def secure(self, code, data, tn=None, tid=None, break_mac=False):
        self.tn = self.tn + 1 if tn is None else tn
        body = self.tn.to_bytes(2, "little") + (tid or self.r1[2:]) + data
        if len(body) % 8: body += bytes([8 - len(body) % 8]) * (8 - len(body) % 8)
        m = mac(2 + len(body) + 8, code, body)
        if break_mac: m = xor(m, b"\x01" + bytes(7))
        r = self.c.xfer(bytes([code]) + cbc_e(self.r2, body + m))
        if r is None: return None
        pl = cbc_d(self.r2, r[1:])
        check(r[0] == code + 1 and mac(len(r) + 1, code + 1, pl[:-8]) == pl[-8:], "応答の MAC (%02X)" % code)
        n = int.from_bytes(pl[:2], "little")
        check(n > self.tn and pl[2:8] == self.r1[2:], "応答の番号 / トランザクション ID")
        self.tn = n
        return pl[8:-8]
    def read(self, elems, **kw):
        r = self.secure(0x14, bytes([len(elems)]) + b"".join(bytes([0x80 | i, b]) for i, b in elems), **kw)
        if r is None or r[0]: return r if r is None else (r[0], r[1])
        return [r[3 + 16 * i:19 + 16 * i] for i in range(r[2])]
    def write(self, elems, blocks, **kw):
        r = self.secure(0x16, bytes([len(elems)]) + b"".join(bytes([0x80 | i, b]) for i, b in elems) + b"".join(blocks), **kw)
        return r if r is None else (r[0], r[1])

rf = "--rf" in sys.argv
card = RF() if rf else Sim(sys.argv[1], sys.argv[2])
idm = card.polling(0x8008)
rd = Reader(card, idm)
mode = lambda: card.xfer(bytes([0x04]) + idm)[9]
plain_read = lambda svc, blk: card.xfer(bytes([0x06]) + idm + bytes([1, svc & 255, svc >> 8, 1, 0x80, blk]))

check(mode() == 0, "Mode0")
check(plain_read(0x1008, 0)[9:11] == b"\x01\xa5", "鍵付きサービスは Without Encryption では読めない")
check(rd.auth([0x0000, 0x1000], [0x1008, 0x110A], wrong_key=True) == "card not authentic", "違う鍵では C1B が合わない")
check(rd.auth([0x0000, 0x1000], [0x1008], bad_2b=True) == "no response to Authentication2", "C2B が違えば無応答")
check(mode() == 0, "失敗後は Mode0")
check(rd.auth([0x0000, 0x1000], [0x9999]) == "no response to Authentication1", "無いサービス")

check(rd.auth([0x0000, 0x1000], [0x1008, 0x110A, 0x110C, 0x200B]) is None, "相互認証")
check(rd.idi == h("0A0B0C0D0E0F1011") and rd.pmi == b"\xff" * 8, "IDi / PMi")
check(mode() == 2, "Mode2")
b = rd.read([(0, 0), (0, 1), (1, 0), (3, 2)])
check(b and b[0] == bytes(range(16)) and b[1] == bytes(range(16, 32)), "暗号化 Read")
new = [os.urandom(16), os.urandom(16)]
check(rd.write([(0, 2), (0, 3)], new) == (0, 0), "暗号化 Write (2 ブロック)")
check(rd.read([(0, 2), (0, 3)]) == new, "書いたものが読める")
check(rd.write([(1, 0)], [new[0]]) == (0x01, 0xA5), "読み出し専用サービスへの Write")
check(rd.read([(0, 4)]) == (0x01, 0xA8), "範囲外のブロック")
check(rd.read([(4, 0)]) == (0x01, 0xA3), "認証していないサービス順")
for k in range(4):                                        # サイクリック: 最新がブロック 0
    v = bytes([k]) * 16
    check(rd.write([(2, 0)], [v]) == (0, 0) and rd.read([(2, 0)]) == [v], "サイクリック Write %d" % k)
check(rd.read([(2, 0), (2, 1), (2, 2)]) == [bytes([3]) * 16, bytes([2]) * 16, bytes([1]) * 16], "サイクリックの並び")
big = rd.read([(0, i % 4) for i in range(12)])
check(big and len(big) == 12 and big[2] == new[0], "暗号化 Read 12 ブロック")
tn = rd.tn
check(rd.read([(0, 0)], break_mac=True) is None, "MAC が違えば無応答"); rd.tn = tn
check(rd.read([(0, 0)], tn=tn) is None, "番号が進んでいなければ無応答"); rd.tn = tn
check(rd.read([(0, 0)], tid=bytes(6)) is None, "トランザクション ID が違えば無応答"); rd.tn = tn
check(rd.read([(0, 0)], tn=tn + 5) is not None, "番号は飛んでもよい")
check(card.xfer(bytes([0x3E]) + idm + b"\0\0")[9:11] == b"\0\0" and mode() == 0, "Reset Mode")
check(rd.read([(0, 0)]) is None, "Mode0 では暗号化 Read に答えない")
check(rd.auth([0x0000], [0x200B, 0x2009]) == "no response to Authentication1", "鍵なしサービスだけでは認証できない")
check(rd.auth([0x0000, 0x1000], [0x200B, 0x1008]) == "no response to Authentication1", "鍵なしが鍵付きより前なら無応答")
check(rd.auth([], [0x1008]) == "no response to Authentication1", "エリアが 0 個なら無応答")
check(rd.auth([0x0000, 0x1000], [0x1008, 0x200B]) is None, "鍵付き + 鍵なし (鍵なしは連鎖に入れない)")
b = rd.read([(0, 0), (1, 1)])
check(b and b[0] == bytes(range(16)), "鍵付き + 鍵なしの両方から暗号化 Read")
# サービス一覧にエリア / システム (改札機は エリア 0000,4080,4081 / サービス 4081,408C,… と送る)
check(rd.auth([0x0000, 0x1000], [0x1000]) is None, "サービス一覧がエリアだけ (USK = E[エリア鍵](GSK))")
check(rd.auth([0x0000, 0x1000], [0x1000, 0x1008, 0x200B]) is None, "サービス一覧にエリア + 鍵付き + 鍵なし")
b = rd.read([(1, 0), (2, 1)])
check(b and b[0] == bytes(range(16)), "エリアの後ろのサービスは暗号化 Read できる")
check(rd.read([(0, 0)]) == (0x01, 0xA4), "エリアの順番を指す暗号化 Read は A4h")
check(rd.write([(0, 0)], [b"\x5a" * 16]) == (0x01, 0xA4), "エリアの順番を指す暗号化 Write は A4h")
check(rd.read([(1, 0)]) == [bytes(range(16))], "A4h の Write で何も書き換わっていない")
check(rd.auth([0x0000, 0x1000], [0xFFFF, 0x1008]) is None, "サービス一覧にシステム (FFFFh)")
check(rd.read([(0, 0)]) == (0x01, 0xA4), "システムの順番を指す暗号化 Read は A4h")
check(rd.auth([0x0000, 0x1000], [0x200B, 0x1000]) == "no response to Authentication1", "鍵なしの後ろにエリアなら無応答")
check(rd.auth([0x0000, 0x1000], [0x1040]) == "no response to Authentication1", "無いエリア")

# ---- モード遷移とシステム切り替え ----
idm2 = bytes([idm[0] + 0x10]) + idm[1:]                   # システム 1 (8009)
mode2 = lambda: card.xfer(b"\x04" + idm2)[9]
reset = lambda: card.xfer(b"\x3e" + idm + b"\0\0")
codes = lambda values: bytes([len(values)]) + b"".join(v.to_bytes(2, "little") for v in values)
element = lambda block, order=0, access=0: bytes([0x80 | access << 4 | order, block])
status = lambda r: r and tuple(r[9:11])

def polling(system_code, request_code=0):
    return card.xfer(b"\x00" + system_code.to_bytes(2, "big") + bytes([request_code, 0]))
def auth1_des(target=idm, services=(0xFFFF,)):
    return card.xfer(b"\x10" + target + codes([0x0000]) + codes(services) + bytes(8))
def auth1_aes():
    return card.xfer(b"\x40" + idm + b"\0" + codes([0xFFFF]) + bytes(16))
def read_plain(services, elements, count=None):
    count = len(elements) if count is None else count
    return card.xfer(b"\x06" + idm + codes(services) + bytes([count]) + b"".join(elements))
def write_plain(services, elements, data):
    return card.xfer(b"\x08" + idm + codes(services) + bytes([len(elements)]) + b"".join(elements) + data)

def enter(state):
    reset()
    if state == "DES Mode1": ok = auth1_des() is not None
    if state == "DES Mode2": ok = rd.auth([0x0000, 0x1000], [0x1008]) is None
    if state == "AES Mode1": ok = auth1_aes() is not None
    check(ok, state)

for state, want in (("DES Mode1", 1), ("DES Mode2", 2), ("AES Mode1", 1)):
    for name, command in (
            ("Polling", lambda: polling(0x8008)),
            ("Polling (FFFFh)", lambda: polling(0xFFFF)),
            ("Read Without Encryption", lambda: read_plain([0x200B], [element(0)])),
            ("Write Without Encryption", lambda: write_plain([0x2009], [element(0)], bytes(16))),
            ("別の方式の Authentication1", auth1_des if state == "AES Mode1" else auth1_aes)):
        enter(state)
        check(command() is None and mode() == want, "%s: %s は無応答でモード維持" % (state, name))
    enter(state)
    r = polling(0x8009)
    check(r and r[1:9] == idm2 and mode() == 0, "%s: 別のシステム宛の Polling で Mode0" % state)
    enter(state)
    check(mode2() == 0 and mode() == 0, "%s: 別のシステムの IDm で Mode0" % state)
    enter(state)
    check(auth1_des(idm2, [0x3008]) is None and mode() == 0, "%s: 別のシステム宛なら無応答でも Mode0" % state)
    enter(state)
    check(auth1_des(idm2) is not None and mode2() == 1, "%s: 別のシステムの Authentication1" % state)

enter("DES Mode2")
polling(0x8008)
check(rd.read([(0, 0)]) == [bytes(range(16))], "Polling に答えなかったあとも相互認証は続く")
mode2()
check(rd.read([(0, 0)]) is None, "システム切り替えのあとは暗号化 Read に答えない")

enter("DES Mode2")
L = xor(E(A1, E(A0, SYS)), idm)
auth2 = b"\x12" + idm + E3(E(L, E(KEY[0x1008], xor(L, idm))), L, rd.r2)
check(card.xfer(auth2) is not None and mode() == 2, "Authentication2 の再送に答える")
check(rd.read([(0, 0)]) == [bytes(range(16))], "再送のあとも暗号化 Read は通る")
check(card.xfer(auth2) is None and mode() == 2, "暗号化 Read のあとの再送は無応答でモード維持")
reset()

# ---- エラー応答 ----
for name, r, want in (
        ("2 番目の順番号", read_plain([0x200B], [element(0), element(0, 1)]), (0x02, 0xA3)),
        ("3 番目のアクセスモード", read_plain([0x200B], [element(0), element(0), element(0, 0, 1)]), (0x04, 0xA7)),
        ("9 番目のブロック番号", read_plain([0x200B], [element(0)] * 8 + [element(3)]), (0x01, 0xA8)),
        ("2 番目の無いサービス", read_plain([0x200B, 0x3009], [element(0)]), (0x02, 0xA6)),
        ("読み出し専用への Write", write_plain([0x200B], [element(0)], bytes(16)), (0x01, 0xA5))):
    check(status(r) == want, "Status Flag: %s" % name)
check(read_plain([0x200B], [element(0)], 2) is None, "ブロックリストが途中で切れていれば無応答")

old = [plain_read(0x200B, i) for i in range(3)]
check(status(write_plain([0x2009], [element(0), element(3)], b"\x5a" * 32)) == (0x02, 0xA8), "2 番目が範囲外の Write")
check([plain_read(0x200B, i) for i in range(3)] == old, "エラーの Write では何も書き換わらない")
check(rd.auth([0x0000, 0x1000], [0x1008, 0x1108]) is None, "相互認証")
old = rd.read([(0, 0), (1, 0)])
check(rd.write([(0, 0), (1, 0), (0, 4)], [b"\x5a" * 16] * 3) == (0x04, 0xA8), "3 番目が範囲外の暗号化 Write")
check(rd.read([(0, 0), (1, 0)]) == old, "エラーの暗号化 Write では何も書き換わらない")
reset()

# ---- Polling の Request Code と Request Service ----
for request_code in (0x03, 0xFF):
    check(polling(0x8008, request_code) == polling(0x8008), "予約の Request Code %02Xh" % request_code)
check(card.xfer(b"\x02" + idm + codes([0xFFFF]))[10:12] == b"\x01\x00", "DES と AES の鍵があれば DES の鍵バージョン")
# 書き換えたブロックを元に戻す
if rd.auth([0x0000, 0x1000], [0x1008]) is None:
    rd.write([(0, 2), (0, 3)], [bytes(16), bytes(16)])
print("%d checks, %d failed" % (checks, fails))
sys.exit(1 if fails else 0)
