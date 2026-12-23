#!/usr/bin/env python3
"""tools/silica_fs.py write (EEPROM のフル書き換え) のホスト試験。card_sim (host_test/card_sim.c。
ファームのコマンド処理そのもの。コマンドのあいだに高速書き込みの片付けを最後まで進める) に対して:

  - いろいろなイメージどうしの書き換え: 保守アクセスで全部読んでイメージと 1 バイトずつ突き合わせ、
    Request System Code・Polling の IDm・起動し直しても作り直さないこと (fs_mount が通る) を確かめる
  - 途中で止まる (k 回目の Write の前で): そのままもう一度 write / そこで電源が切れて起動し直してから
    もう一度 write。どちらもイメージどおりになること。起動し直したカードが Polling に答えること
  - 対照: 印を使わずに番号順に書くだけだと、前のレイアウトの予備の場所に書いた中身が片付けで消えること
    (この試験がその失敗を見分けられることの確認)
  - mount_error (Python) とファームの fs_mount の判定が同じか: 構造の欄を壊したイメージで起動して、
    作り直したか (フォーマット情報が変わったか) と比べる

  cc -O1 -o card_sim card_sim.c && python3 write_test.py ./card_sim
"""
import os
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import silica_fs as fs                                   # noqa: E402

TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools")
SIZE = 16 * (fs.B_INFO + 1)
quiet = lambda *a, **k: None                             # noqa: E731


class Cut(Exception):
    pass


class Sim(fs.CardIO):
    """card_sim を 1 枚のカードとして使う。作る = 電源を入れる (イメージを読んで fs_boot)。
    cut = この回数の Write を送ったら、次の Write の前で止める (Cut)"""

    def __init__(self, exe, img, cut=None):
        f = tempfile.NamedTemporaryFile(suffix=".bin", delete=False)
        f.write(img)
        f.close()
        self.path, self.cut, self.writes = f.name, cut, 0
        self.p = subprocess.Popen([exe, f.name], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.idm = self.poll()

    def xfer(self, body):
        self.p.stdin.write((bytes([len(body) + 1]) + body).hex() + "\n")
        self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        return None if r == "-" else bytes.fromhex(r)[1:]   # LEN を除く

    def poll(self):
        """Polling (System Code FFFF) -> IDm。答えなければ None"""
        r = self.xfer(bytes([0x00, 0xFF, 0xFF, 0x00, 0x00]))
        return r[1:9] if r and r[0] == 0x01 else None

    def cmd(self, code, data, timeout, check_status=True):
        if code == 0x08:
            if self.cut is not None and self.writes >= self.cut:
                raise Cut()
            self.writes += 1
        r = self.xfer(bytes([code]) + self.idm + data)
        if r is None:
            raise IOError("応答なし")
        assert r[0] == code + 1 and r[1:9] == self.idm, r.hex()
        if not check_status:
            return r[9:]
        if r[9] != 0:
            raise IOError(f"Status Flag {r[9]:02X} {r[10]:02X}")
        return r[11:]

    def image(self):
        return b"".join(self.read_many(list(range(fs.B_INFO + 1))))

    def close(self):
        self.p.stdin.close()
        self.p.wait()
        os.unlink(self.path)


fails = checks = 0


def check(cond, what):
    global fails, checks
    checks += 1
    if not cond:
        fails += 1
        print("FAIL", what)


def build(text):
    ident, systems, opts = fs.parse_layout(text)
    blocks, _ = fs.build(ident or fs.DEFAULT_IDM + fs.DEFAULT_PMM, systems, None, opts["fast"])
    img = bytearray(SIZE)
    for n, d in blocks.items():
        img[16 * n:16 * n + 16] = d
    return bytes(img)


def blk(img, n):
    return img[16 * n:16 * n + 16]


def images(exe):
    rnd = random.Random(1)
    layout = open(os.path.join(TOOLS, "example_layout.txt"), encoding="utf-8").read()
    fast = open(os.path.join(TOOLS, "example_fast_layout.txt"), encoding="utf-8").read()
    aes = open(os.path.join(TOOLS, "example_aes_layout.txt"), encoding="utf-8").read()
    big = "idm 0123456789ABCDEF 00F10000008BFF00\nsystem 12FC\nservice 0009,000B 340\n" + \
        "".join(f"  data {rnd.randbytes(16).hex()}\n" for _ in range(340))
    out = {"layout": build(layout), "fast": build(fast), "aes": build(aes), "aes_fast": build(aes + "fastwrite\n"),
           "big": build(big)}

    # 使い込んだ高速書き込みのカード: 二重化ブロックを何度も書いて、予備と札が生きているもの
    # (システム 0 の 2009 / 300D と、システム 1 (IDm の上位ニブル + 1) の 0009)
    s = Sim(exe, out["fast"])
    sys1 = bytes([(s.idm[0] + 0x10) & 0xFF]) + s.idm[1:]
    for i in range(40):
        if i % 3 == 0:
            s.idm, keep = sys1, s.idm
            s.cmd(0x08, bytes([1, 0x09, 0x00, 1, 0x80, rnd.randrange(2)]) + rnd.randbytes(16), 1.0)
            s.idm = keep
        else:
            svc, num = rnd.choice([(0x2009, rnd.randrange(3)), (0x300D, 0)])
            s.cmd(0x08, bytes([1]) + svc.to_bytes(2, "little") + bytes([1, 0x80, num]) + rnd.randbytes(16), 1.0)
    out["used_fast"] = s.image()
    db = fs.db_info(blk(out["used_fast"], fs.B_INFO))
    tags = sum(1 for k in range(db["p"]) if fs.db_tag(lambda n: blk(out["used_fast"], n), db, k))
    check(tags > 0, "used_fast: 札のある予備ができていない")
    s.close()

    # 未フォーマット (全部 0): card_sim が起動時に初期状態 (SiliCa 互換) を作る
    s = Sim(exe, bytes(SIZE))
    out["default"] = s.image()
    s.close()
    for name, img in out.items():
        check(fs.mount_error(lambda n: blk(img, n)) is None, f"{name}: イメージの構造が正しくない")
    return out


def verify(exe, sim, dst, what):
    got = sim.image()
    bad = [n for n in range(fs.B_INFO + 1) if blk(got, n) != blk(dst, n)]
    check(not bad, f"{what}: 合わないブロック {bad[:8]}")
    check(sim.system_codes() == fs.system_codes(lambda n: blk(dst, n)), f"{what}: Request System Code")
    check(sim.poll() == blk(dst, fs.B_MFG)[:8], f"{what}: Polling の IDm")
    r = Sim(exe, got)                                    # 起動し直す: 作り直さない (fs_mount が通る)
    check(r.image() == got, f"{what}: 起動し直したら作り直した")
    r.close()


def test_pairs(exe, imgs):
    for sn, src in imgs.items():
        for dn, dst in imgs.items():
            s = Sim(exe, src)
            fs.write_image(s, dst, log=quiet)
            verify(exe, s, dst, f"{sn} → {dn}")
            if sn == dn:
                check(s.writes == 0, f"{sn} → {dn}: 同じなのに書いた")
            s.close()
    print(f"書き換え {len(imgs) ** 2} 通り")


def test_cuts(exe, imgs, pairs):
    n_all = 0
    for sn, dn in pairs:
        src, dst = imgs[sn], imgs[dn]
        s = Sim(exe, src)
        fs.write_image(s, dst, log=quiet)
        total = s.writes
        s.close()
        for k in range(total):
            n_all += 1
            s = Sim(exe, src, cut=k)
            try:
                fs.write_image(s, dst, log=quiet)
                check(False, f"{sn} → {dn} / {k}: 止まらなかった")
            except SystemExit as e:                      # write_image は止まると SystemExit (案内付き)
                check(isinstance(e.__context__, Cut), f"{sn} → {dn} / {k}: {e}")
            mid = s.image()
            # そのまま (電源は入ったまま) もう一度
            s.cut = None
            fs.write_image(s, dst, log=quiet)
            verify(exe, s, dst, f"{sn} → {dn} / {k} 回で止めて続き")
            s.close()
            # ここで電源が切れた: 起動し直す
            r = Sim(exe, mid)
            check(r.idm in (blk(src, fs.B_MFG)[:8], blk(dst, fs.B_MFG)[:8]),
                  f"{sn} → {dn} / {k}: 起動し直したカードの IDm {r.idm and r.idm.hex()}")
            fs.write_image(r, dst, log=quiet)
            verify(exe, r, dst, f"{sn} → {dn} / {k} 回で電源断")
            r.close()
    print(f"途中で止める {n_all} 通り (× 続き / 電源断)")


def naive_write(card, img):
    """対照: 印を使わず、B0-B382 を番号順に書いてから、最後にフォーマット情報を書く"""
    items = [(n, blk(img, n)) for n in range(fs.B_INFO)]
    card.write_many(items)
    card.write(fs.B_INFO, blk(img, fs.B_INFO))


def test_naive(exe, imgs):
    for sn in ("fast", "used_fast"):
        s = Sim(exe, imgs[sn])
        naive_write(s, imgs["big"])
        got = s.image()
        bad = [n for n in range(fs.B_INFO + 1) if blk(got, n) != blk(imgs["big"], n)]
        check(bad, f"対照 {sn} → big: 番号順に書くだけでも消えなかった (この試験では見分けられない)")
        print(f"対照 {sn} → big (印なし): 消えたブロック {len(bad)} 個 (B{bad[0]}-B{bad[-1]})" if bad else
              f"対照 {sn} → big: 消えなかった")
        s.close()


def test_mount(exe, imgs, n_per):
    rnd = random.Random(2)
    agree = ok_n = 0
    for name, img in imgs.items():
        inf = blk(img, fs.B_INFO)
        nmg, naes = fs.u16(inf, 6), fs.u16(inf, 10)
        region = [fs.B_INFO] + list(range(fs.B_MFG - nmg - naes + 1, fs.B_MFG))   # フォーマット情報・管理・AES 鍵
        for _ in range(n_per):
            m = bytearray(img)
            b = rnd.choice(region)
            if rnd.random() < 0.5:                       # 構造の欄 (16 bit) を ±1 / ±いくらか
                o = rnd.choice([4, 6, 8, 10, 12, 14] if b == fs.B_INFO else [0, 2, 4, 12, 14])
                v = (fs.u16(m, 16 * b + o) + rnd.choice([-1, 1, -2, 2, rnd.randrange(-40, 40)])) & 0xFFFF
                m[16 * b + o:16 * b + o + 2] = v.to_bytes(2, "little")
            else:
                m[16 * b + rnd.randrange(16)] = rnd.randrange(256)
            m = bytes(m)
            py = fs.mount_error(lambda n: blk(m, n)) is None
            s = Sim(exe, m)
            # 作り直すと管理ブロック (初期状態は B377-B382) とフォーマット情報を書く。通れば何も書かない
            # (高速書き込みの片付けは AES 鍵ブロックより下しか触らない)。初期状態のイメージを壊したものは
            # 作り直すとフォーマット情報が元と同じになるので、フォーマット情報だけでは見分けられない
            lo = min(region[1:] + [fs.B_MFG - 5])
            fw = s.image()[16 * lo:] == m[16 * lo:]
            s.close()
            check(py == fw, f"mount {name} B{b}: Python {py} / ファーム {fw}")
            agree += py == fw
            ok_n += fw
    print(f"構造の判定: {agree}/{len(imgs) * n_per} 一致 (ファームが通したもの {ok_n})")


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    exe = sys.argv[1]
    imgs = images(exe)
    test_pairs(exe, imgs)
    test_cuts(exe, imgs, [("used_fast", "big"), ("big", "aes_fast"), ("aes_fast", "used_fast"),
                          ("default", "fast"), ("layout", "used_fast")])
    test_naive(exe, imgs)
    test_mount(exe, imgs, 150)
    print(f"{checks} checks, {fails} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
