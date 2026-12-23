#!/usr/bin/env python3
"""SiliCa Standard のコマンド履歴を読んで表示する (どこで通信が止まったかを見る)。

  python silica_hist.py rf               RC-S380 で読む: 直近 36 件 (磁界は切らずに Polling → Read)
  python silica_hist.py rf --clear       読んだあとで消す
  python silica_hist.py rf --keep-field  終わっても磁界を切らない
  python silica_hist.py nv               RC-S380 で不揮発の記録 (フラッシュ, 最大 512 件) を全部読む
  python silica_hist.py nv --all         消去より前の記録も出す
  python silica_hist.py nv --swd         不揮発の記録を ST-Link で読む
  python silica_hist.py clear            消すだけ (不揮発の記録も)
  python silica_hist.py swd              ST-Link (SWD, HOTPLUG = 止めない) で RAM から読む。
                                         カードが応答しなくなったときはこちら。基板の電源は
                                         リーダの磁界なので、別に磁界を出しておくこと
                                         (例: tools/field_on.py 600 /tmp/field &)
  python silica_hist.py swd --elf build/SiliCa_Standard_fs.elf
                                         hist / rxstat の番地を ELF から取る (無ければ RAM を探す)
  python silica_hist.py file F           保存した履歴 (--save) を表示 (hist でも不揮発の記録でもよい)

  共通: --save FILE  読んだもの (hist 全体 / 不揮発の記録 32 KB) をファイルに保存

ファームの側は Core/Src/felica_poll_emu.c の「コマンド履歴」。履歴は RAM にあり、交信の切れ目
(10 ms 空いたとき) にフラッシュの bank 2 にも書き写す。電源が切れたあとの起動では、フラッシュ
から直近 36 件を RAM に戻して続きに「起動」を足す。だから本物の端末で止まったあとでも、
RC-S380 に載せて  silica_hist.py rf  (または全部なら nv) で読める。
ただし交信が切れ目なく続いていたあいだの分は、切れ目が来る前に電源が切れると残らない
(「起動」は起動したときにすぐ書くので、かざしたことは残る)。
  - 試験スクリプトの --hist (host_test/verify_dump.py, host_test/frs_bridge.py) が、
    磁界を切る前に読んで表示する
  - カードが応答しないときは、磁界が出ているうちに  silica_hist.py swd
RF ではサービス FFFFh・ブロック 1000h + k (RAM の hist) / 2000h + k (不揮発の記録) を
3 バイトの要素で読み、1000h への Write で消す。
他のスクリプトからは report(xfer, idm) (RF で読めなければ SWD) / read_rf / show を使える
(xfer は LEN を除いたフレームを送り、LEN を除いた応答か None を返す関数)。
"""
import argparse
import glob
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HIST_BLK, HIST_NVBLK = 0x1000, 0x2000
MAGIC = 0x73486953                      # "SiHs"
HDR1 = struct.Struct("<IIIHBBBBBBI8x")  # ver 1: magic seq now boots pending noise n esize ver rsv check
HDR2 = struct.Struct("<IIIHBBBBBBIIIHHHHIHBB")   # ver 2: … restored check gen nv_wseq nv_pos nv_err
#                                                   nv_busy nv_lost nv_next nv_sr nv_on fault
HDR2_KEYS = ("magic", "seq", "now", "boots", "pending", "noise", "n", "esize", "ver", "restored", "check",
             "gen", "nv_wseq", "nv_pos", "nv_err", "nv_busy", "nv_lost", "nv_next", "nv_sr", "nv_on", "fault")
ENT = struct.Struct("<BBBBIHBBHBBBB14s")
ENT_KEYS = ("kind", "result", "why", "rep", "t", "span", "noise", "prep", "rdt", "rlen", "rs0", "rs1", "sys", "cmd")
NVREC = struct.Struct("<IIII32sIHBBII")  # tag wseq gen seq ent now boots type rsv0 rsv1 sum
NV_TAG, NV_BASE, NV_SIZE = 0x6E486953, 0x08018000, 0x8000
NT_ENT, NT_CLEAR = 1, 2
HS_NVBUSY = 0x40
RAM_BASE, RAM_SIZE = 0x20000000, 20 * 1024
NV_SR = {0: "WRPERR", 1: "PGAERR", 2: "SIZERR", 3: "OPTVERR", 5: "RDERR", 7: "読み直したら違った",
         8: "NOTZEROERR", 9: "FWWERR"}

KIND_CMD, KIND_RXERR, KIND_BOOT = 1, 2, 3
RXERR = {1: "SYNC が見つからない", 2: "途中で切れた (Manchester)", 3: "LEN がおかしい",
         4: "取り出しが追いつかない (overrun)", 5: "CRC 不一致"}
WHY = {1: "未対応のコマンド", 2: "長さ・形式が合わない", 3: "IDm が違う", 4: "そのシステムが無い",
       5: "Authentication1: 知らないエリア / サービス", 6: "Authentication1: 鍵付きサービスが無い / 並び順",
       7: "Authentication2: Authentication1 が通っていない", 8: "Authentication2: C2B 不一致 (鍵が違う)",
       9: "暗号化コマンド: 相互認証していない", 10: "暗号化コマンド: MAC / トランザクション ID 不一致",
       11: "暗号化コマンド: 番号が増えていない", 12: "相互認証: 鍵の無いノード (鍵Ver FFFF)",
       13: "AES で認証中 (Mode1/2) なので答えない"}
SF2 = {0xA1: "サービス数", 0xA2: "ブロック数", 0xA3: "サービス順番号", 0xA4: "サービスタイプ (エリア / システムを指した)",
       0xA5: "アクセス権 (認証が要る / 読み出し専用)",
       0xA6: "そのサービスが無い", 0xA7: "ブロックリスト", 0xA8: "ブロック番号"}
RESET = ["FW", "OBL", "PIN", "POR", "SFT", "IWDG", "WWDG", "LPWR"]      # RCC_CSR bit24..31
NAMES = {0x00: "Polling", 0x02: "Request Service", 0x04: "Request Response", 0x06: "Read w/o Enc",
         0x08: "Write w/o Enc", 0x0A: "Search Service Code", 0x0C: "Request System Code",
         0x10: "Authentication1", 0x12: "Authentication2", 0x14: "Read (暗号)", 0x16: "Write (暗号)",
         0x32: "Request Service v2", 0x40: "Authentication1 v2", 0x42: "Authentication2 v2",
         0x44: "Read v2 (AES)", 0x46: "Write v2 (AES)", 0x3E: "Reset Mode", 0xF0: "Echo"}
SECURE = (0x14, 0x16, 0x44, 0x46)        # IDm の無い暗号化コマンド (sys の bit7 = 復号した中身を残した)


# ---------------------------------------------------------------- 解読

def hdr_size(ver):
    return 32 if ver == 1 else 48


def hist_size(head):
    """hist の先頭 (24 バイト以上) → hist 全体の大きさ"""
    return hdr_size(head[18]) + 32 + head[16] * 32


def ent_of(b, off=0):
    return dict(zip(ENT_KEYS, ENT.unpack_from(b, off)))


def parse(data):
    """hist 全体のバイト列 → (見出し dict, cur dict or None, [dict, ...] 古い順)"""
    if len(data) < 32:
        raise ValueError("短すぎる")
    magic, seq, now, boots, pending, noise, n, esize, ver, _rsv, check = HDR1.unpack_from(data)
    if magic != MAGIC or check != (~MAGIC & 0xFFFFFFFF) or esize != ENT.size or ver not in (1, 2):
        raise ValueError("履歴の見出しが正しくない (magic %08X ver %d)" % (magic, ver))
    hs = hdr_size(ver)
    if len(data) < hs + 32 + n * esize:
        raise ValueError("短すぎる (%d バイト, %d 件ぶん要る)" % (len(data), n))
    if ver == 2:
        hdr = dict(zip(HDR2_KEYS, HDR2.unpack_from(data)))
    else:
        hdr = dict(seq=seq, now=now, boots=boots, pending=pending, noise=noise, n=n, ver=1)
    cur = ent_of(data, hs) if pending else None
    count = min(seq, n)
    ents = []
    for i in range(seq - count, seq):
        e = ent_of(data, hs + 32 + (i % n) * esize)
        e["no"] = i
        ents.append(e)
    return hdr, cur, ents


def codes(b, i, n):
    """b[i..] から LE のコードを n 個 (足りなければ有るだけ)。→ (リスト, 次の位置, 切れたか)"""
    out = []
    for _ in range(n):
        if i + 2 > len(b):
            return out, i, True
        out.append(b[i] | b[i + 1] << 8)
        i += 2
    return out, i, False


def blocks(b, i, n):
    out = []
    for _ in range(n):
        if i + 2 > len(b):
            return out, i, True
        h = b[i]
        if h & 0x80:
            num, i = b[i + 1], i + 2
        else:
            if i + 3 > len(b):
                return out, i, True
            num, i = b[i + 1] | b[i + 2] << 8, i + 3
        o = h & 0x0F
        out.append(("%X" % num) if o == 0 else ("%d:%X" % (o, num)))
    return out, i, False


def describe_cmd(e):
    """コマンドの中身を 1 行で"""
    c = e["cmd"]
    ln, code = c[0], c[1]
    name = NAMES.get(code, "コマンド %02X" % code)
    s = ""
    cut = False
    has_idm = code not in (0x00, 0xF0) + SECURE
    n = ln - (10 if has_idm else 2)               # 履歴では IDm を飛ばしてある
    if code in SECURE and e["sys"] & 0x80:
        n = len(c) - 2                            # 復号した中身 (番号, ブロック数, リスト…)
    p = c[2:2 + max(0, min(n, len(c) - 2))]
    try:
        if code == 0x00 and len(p) >= 4:
            s = "SC %02X%02X RC %d TSN %d" % (p[0], p[1], p[2], p[3])
        elif code in (0x06, 0x08) and p:
            sv, i, cut = codes(p, 1, p[0])
            s = "サービス " + ",".join("%04X" % x for x in sv)
            if not cut and i < len(p):
                bl, i, cut = blocks(p, i + 1, p[i])
                s += "  ブロック " + ",".join(bl)
        elif code in (0x02, 0x32) and p:
            sv, i, cut = codes(p, 1, p[0])
            s = "ノード " + ",".join("%04X" % x for x in sv)
        elif code == 0x40 and len(p) >= 2:
            sv, i, cut = codes(p, 2, p[1])
            s = "ノード " + ",".join("%04X" % x for x in sv)
        elif code == 0x0A and len(p) >= 2:
            s = "番号 %d" % (p[0] | p[1] << 8)
        elif code == 0x10 and p:
            ar, i, cut = codes(p, 1, p[0])
            s = "エリア " + ",".join("%04X" % x for x in ar)
            if not cut and i < len(p):
                sv, i, cut = codes(p, i + 1, p[i])
                s += "  サービス " + ",".join("%04X" % x for x in sv)
        elif code in SECURE:
            if e["sys"] & 0x80 and len(p) >= 3:
                bl, i, cut = blocks(p, 3, p[2])
                s = "番号 %d  ブロック %s" % (p[0] | p[1] << 8, ",".join(bl))
            else:
                s = "(暗号文)"
        elif code == 0x3E and p:
            s = ""
        elif code == 0xF0:
            s = "LEN %d" % ln
        elif code not in NAMES:
            s = "LEN %d  %s" % (ln, p.hex().upper())
    except IndexError:
        cut = True
    if cut:
        s += " …"
    if has_idm and e["kind"] == KIND_CMD:
        name += " [sys%d]" % (e["sys"] & 0x0F)
    elif code in SECURE and e["sys"] & 0x80:
        name += " [sys%d]" % (e["sys"] & 0x0F)
    return (name + "  " + s).rstrip()


def describe_result(e):
    k, r = e["kind"], e["result"]
    code = e["cmd"][1]
    if r == 0:
        return "処理中" if not e["rlen"] else "応答を送っている途中"
    if r == 2:
        return "無応答: " + WHY.get(e["why"], "理由 %d" % e["why"])
    s = "応答"
    if code == 0x00:
        s += " (sys%d)" % (e["sys"] & 0x0F)
    elif code in (0x06, 0x08, 0x3E) + SECURE:
        if e["rs0"] or e["rs1"]:
            s += " エラー %02X/%02X (%s)" % (e["rs0"], e["rs1"], SF2.get(e["rs1"], "?"))
        else:
            s += " 00/00"
    elif code == 0x04:
        s += " Mode%d" % e["rs0"]
    elif code == 0x32 and (e["rs0"] or e["rs1"]):
        s += " エラー %02X/%02X (%s)" % (e["rs0"], e["rs1"], SF2.get(e["rs1"], "?"))
    elif code == 0x0A:
        v = e["rs0"] | e["rs1"] << 8
        s += " %04X" % v + (" (終わり)" if v == 0xFFFF else "")
    elif code == 0x0C:
        s += " %d システム" % e["rs0"]
    return s


def timing(e):
    """応答の時間 (フレーム末尾から)。まとめた項目では最大"""
    mx = "最大 " if e["rep"] > 1 else ""
    prep = "≥25.5" if e["prep"] == 255 else "%.1f" % (e["prep"] / 10.0)
    if e["result"] == 1:
        s = "%s末尾から応答まで %.1f ms (処理 %s ms)" % (mx, e["rdt"] / 10.0, prep)
        if e["cmd"][1] == 0x00:                         # Polling: 2.417 ms + 1.208 ms × スロット
            slot = round((e["rdt"] / 10.0 - 2.417) / 1.208)
            s += "  スロット %d" % max(slot, 0)
        return s
    return "%s末尾から処理終了まで %s ms" % (mx, prep)


def is_hist_read(e):
    c = e["cmd"]
    return c[1] in (0x06, 0x08) and c[2] == 1 and c[3] == 0xFF and c[4] == 0xFF and c[6] & 0x80 == 0 \
        and HIST_BLK <= (c[7] | c[8] << 8) < HIST_BLK + 0x100


def fmt_t(t):
    return "%9.4f" % (t / 10000.0)


def entry_line(e, prev_t):
    """1 件を 1 行に。prev_t: 前の件の時刻 (None なら差を出さない)"""
    t = e["t"]
    dt = "" if prev_t is None or e["kind"] in (0, KIND_BOOT) else "%+9.1fms" % ((t - prev_t) / 10.0)
    rep = "×%d" % e["rep"] if e["rep"] > 1 else ""
    line = "  %4d %s %11s %6s  " % (e["no"], fmt_t(t) if e["kind"] else " " * 9, dt, rep)
    extra = []
    if e["kind"] == 0:
        line += "(記録なし: フラッシュに書く前に電源が切れた件)"
    elif e["kind"] == KIND_BOOT:
        flags = [RESET[i] for i in range(8) if e["why"] >> i & 1]
        line += "==== 起動 #%d  リセット要因 %s" % (e["rs0"] | e["rs1"] << 8, " ".join(flags) or "-")
        if e["result"] == 1:
            line += "  (HardFault で止まったのでリセットした)"
        elif e["why"] & 0x20:
            line += "  (IWDG: 約 1 s 待ち受けに戻らなかったのでリセットした)"
    else:
        line, extra = entry_body(e, line, extra)
    if e["kind"] and e["rep"] > 1:
        extra.append("最後まで %.3f s" % (e["span"] / 1000.0))
    if e["kind"] and e["noise"]:
        extra.append("直前の誤検出 %d" % e["noise"])
    return line + ("   [" + ", ".join(extra) + "]" if extra else "")


COLS = "    No    時刻[s]   +前から    回数  内容   (時刻は起動から。コマンドはフレーム末尾、受信失敗は検出した時刻)\n"


def show(data, out=sys.stdout, mark_from=None):
    """履歴を表示する。mark_from: この番号以降に「ここから読み出し」の区切りを入れる"""
    hdr, cur, ents = parse(data)
    w = out.write
    w("コマンド履歴: %d 件 (保存は直近 %d 件)  起動 %d 回目  時計 %.4f s  最後の記録より後の誤検出 %d\n"
      % (hdr["seq"], hdr["n"], hdr["boots"], hdr["now"] / 10000.0, hdr["noise"]))
    if hdr.get("ver") == 2:
        if hdr["nv_on"]:
            s = "不揮発の記録: 書いた件 %d まで (次の記録 #%d @%d)" % (hdr["nv_next"], hdr["nv_wseq"], hdr["nv_pos"])
            if hdr["nv_next"] < hdr["seq"]:
                s += "  まだ書いていない %d 件" % (hdr["seq"] - hdr["nv_next"])
        else:
            s = "不揮発の記録: 使っていない (書き込みの失敗が続いた / プログラムが bank 2 にかかっている)"
        if hdr["nv_err"]:
            s += "  書き込みの失敗 %d 回 (最後: %s)" % (hdr["nv_err"], " ".join(
                v for b, v in NV_SR.items() if hdr["nv_sr"] >> b & 1) or "?")
        if hdr["nv_lost"]:
            s += "  書く前に押し出された %d 件" % hdr["nv_lost"]
        if hdr["nv_busy"]:
            s += "  書き込み中に受けたコマンド %d" % hdr["nv_busy"]
        w(s + "\n")
        if hdr["restored"]:
            w("  (この起動で、電源が切れる前の %d 件をフラッシュから戻した)\n" % hdr["restored"])
    if hdr["seq"] > hdr["n"]:
        w("  (古い %d 件は上書き済み。不揮発の記録には残っているかもしれない: nv で読む)\n" % (hdr["seq"] - hdr["n"]))
    w(COLS)
    prev_t = None
    for e in ents:
        if mark_from is not None and e["no"] == mark_from:
            w("  ---- ここから下はこの読み出しのための通信 ----\n")
        w(entry_line(e, prev_t) + "\n")
        prev_t = e["t"] if e["kind"] else None
    if cur is not None and not is_hist_read(cur):            # 履歴を読んでいるコマンド自身は出さない
        w("  処理中 %s %s  → %s\n" % (fmt_t(cur["t"]), describe_cmd(cur), describe_result(cur)))
    return hdr, cur, ents


def entry_body(e, line, extra):
    """コマンド / 受信失敗の 1 行の中身"""
    if e["kind"] == KIND_RXERR:
        line += "受信失敗: " + RXERR.get(e["result"], "?%d" % e["result"])
        if e["result"] == 3:
            line += " (LEN %d)" % e["why"]
        if e["result"] == 5:
            line += "  " + describe_cmd(e)
        extra.append("変調の深さ %d LSB" % e["rdt"])
        if e["prep"]:
            extra.append("のこぎり波 %d LSB" % e["prep"])
    elif e["kind"] == KIND_CMD:
        line += describe_cmd(e) + "  → " + describe_result(e)
        if e["result"] in (1, 2):
            extra.append(timing(e))
        if e["sys"] & HS_NVBUSY:
            extra.append("フラッシュに書いている最中に受けた")
    else:
        line += "(壊れた項目 %s)" % bytes(e["cmd"]).hex()
    return line, extra


# ---------------------------------------------------------------- 不揮発の記録

def nv_sum(b):
    c = 0x811C9DC5
    for (w,) in struct.iter_unpack("<I", bytes(b[:60])):
        c = ((c ^ w) * 0x01000193) & 0xFFFFFFFF
    return c


def nv_parse(img):
    """不揮発の記録 (NV_SIZE バイト) → [記録 dict, ...] (tag が合うもの。valid = 検査値が合う)"""
    recs = []
    for i in range(len(img) // 64):
        b = img[64 * i:64 * i + 64]
        tag, wseq, gen, seq, e, now, boots, typ, _r0, _r1, s = NVREC.unpack(b)
        if tag != NV_TAG:
            continue
        recs.append(dict(pos=i, wseq=wseq, gen=gen, seq=seq, e=ent_of(e), now=now, boots=boots,
                         type=typ, valid=(s == nv_sum(b))))
    return recs


def nv_show(img, out=sys.stdout, all_gen=False):
    """不揮発の記録を、世代 (消去) ごとに件の順で表示する"""
    w = out.write
    recs = nv_parse(img)
    good = sorted((r for r in recs if r["valid"]), key=lambda r: r["wseq"])
    torn = len(recs) - len(good)
    if not good:
        w("不揮発の記録: 無い%s\n" % (" (書きかけ %d 件)" % torn if torn else ""))
        return
    head = good[-1]
    w("不揮発の記録: %d 件 (書きかけ・壊れ %d)  最新 #%d @%d  起動 %d 回目まで  (入るのは 512 件まで)\n"
      % (len(good), torn, head["wseq"], head["pos"], head["boots"]))
    # 世代 = 消去の印で区切った範囲 (印はその世代の最初の記録)。新しい方から
    gens, cur = [], []
    for r in reversed(good):
        if cur and r["gen"] != cur[-1]["gen"]:
            gens.append(cur)
            cur = []
        cur.append(r)
        if r["type"] == NT_CLEAR:
            gens.append(cur)
            cur = []
    if cur:
        gens.append(cur)
    for gi, g in enumerate(gens):
        if gi > 0 and not all_gen:
            w("(これより前に、消去より前の記録が %d 件ある: --all で出す)\n" % sum(len(x) for x in gens[gi:]))
            break
        latest = {}
        for r in g:                                      # 新しい順: 最初に見たものが最新の版
            if r["type"] == NT_ENT and r["seq"] not in latest:
                latest[r["seq"]] = r
        clear = [r for r in g if r["type"] == NT_CLEAR]
        title = "世代 %d" % g[0]["gen"]
        if clear:
            title += " (起動 #%d のときに消去)" % clear[0]["boots"]
        if gi == 0:
            title += " = いまの履歴"
        w("---- %s: %d 件 ----\n" % (title, len(latest)))
        if not latest:
            continue
        w(COLS)
        prev_t, prev_no = None, None
        for no in sorted(latest):
            e = dict(latest[no]["e"])
            e["no"] = no
            if prev_no is not None and no != prev_no + 1:
                w("  %4d-%d  (記録なし: フラッシュに書く前に電源が切れた / 押し出された %d 件)\n"
                  % (prev_no + 1, no - 1, no - prev_no - 1))
                prev_t = None
            w(entry_line(e, prev_t) + "\n")
            prev_t = e["t"] if e["kind"] else None
            prev_no = no


# ---------------------------------------------------------------- RF

def read_rf(xfer, idm):
    """xfer(frame) → 応答 (LEN を除く) or None。idm = システム 0 の IDm。hist 全体を返す"""
    def rd(first, n):
        cmd = bytes([0x06]) + idm + bytes([1, 0xFF, 0xFF, n])
        for k in range(n):
            cmd += bytes([0x00, (first + k) & 0xFF, (first + k) >> 8])
        r = xfer(cmd)
        if r is None:
            raise IOError("履歴の Read に応答が無い (ブロック %04X)" % first)
        if r[9] != 0:
            raise IOError("履歴の Read がエラー %02X/%02X (古いファームでは履歴が無い)" % (r[9], r[10]))
        return r[12:12 + 16 * r[11]]
    head = rd(HIST_BLK, 4)                       # 見出し + cur の一部
    total = hist_size(head) // 16
    data = bytearray(head)
    k = 4
    while k < total:
        m = min(12, total - k)
        data += rd(HIST_BLK + k, m)
        k += m
    return bytes(data)


def read_nv_rf(xfer, idm, progress=None):
    """不揮発の記録 (NV_SIZE バイト) を RF で読む"""
    data = bytearray()
    total = NV_SIZE // 16
    k = 0
    while k < total:
        m = min(12, total - k)
        cmd = bytes([0x06]) + idm + bytes([1, 0xFF, 0xFF, m])
        for j in range(m):
            b = HIST_NVBLK + k + j
            cmd += bytes([0x00, b & 0xFF, b >> 8])
        r = xfer(cmd)
        if r is None:
            raise IOError("不揮発の記録の Read に応答が無い (ブロック %04X)" % (HIST_NVBLK + k))
        if r[9] != 0:
            raise IOError("不揮発の記録の Read がエラー %02X/%02X (古いファームには無い)" % (r[9], r[10]))
        data += r[12:12 + 16 * r[11]]
        k += m
        if progress:
            progress(k, total)
    return bytes(data)


def clear_rf(xfer, idm):
    r = xfer(bytes([0x08]) + idm + bytes([1, 0xFF, 0xFF, 1, 0x00, HIST_BLK & 0xFF, HIST_BLK >> 8]) + bytes(16))
    if r is None or r[9] != 0:
        raise IOError("履歴を消せない")


class RF:
    """RC-S380。clf.sense は Polling のたびに磁界を切る (= カードがリセットされる) ので使わない"""

    def __init__(self):
        import nfc
        self.clf = nfc.ContactlessFrontend("usb:054c")
        cs = self.cs = self.clf.device.chipset
        cs.in_set_rf("212F")
        cs.in_set_protocol(cs.in_set_protocol_defaults)
        cs.switch_rf("on")

    def xfer(self, frame, timeout_ms=100):
        for _ in range(3):
            try:
                r = self.cs.in_comm_rf(bytearray([len(frame) + 1]) + frame, timeout_ms)
                if r and r[0] == len(r):
                    return bytes(r[1:])
            except Exception:
                pass
        return None

    def polling(self):
        for _ in range(50):
            r = self.xfer(bytes.fromhex("00FFFF0000"), 10)
            if r and r[0] == 0x01 and len(r) >= 17:
                return r[1:9]
            time.sleep(0.02)
        raise SystemExit("カードが Polling に応答しない。応答しないときは swd で読む")

    def close(self):
        self.clf.close()


# ---------------------------------------------------------------- SWD

def find_cli():
    c = shutil.which("STM32_Programmer_CLI")
    if c:
        return c
    for pat in ("/Applications/STMicroelectronics/STM32Cube/STM32CubeProgrammer/STM32CubeProgrammer.app/Contents/Resources/bin/STM32_Programmer_CLI",
                "/Applications/STM32CubeIDE.app/Contents/Eclipse/plugins/*cubeprogrammer*/tools/bin/STM32_Programmer_CLI"):
        for c in sorted(glob.glob(pat)):
            if os.access(c, os.X_OK):
                return c
    raise SystemExit("STM32_Programmer_CLI が見つからない")


def swd_read(addr, size, freq):
    cli = find_cli()
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "m.bin")
        r = subprocess.run([cli, "-c", "port=SWD", "mode=HOTPLUG", "freq=%d" % freq, "-u", "0x%08X" % addr, "0x%X" % size, out],
                           capture_output=True, text=True)
        if r.returncode != 0 or not os.path.exists(out):
            msg = "\n".join(x for x in (r.stdout + r.stderr).splitlines() if "rror" in x)
            raise SystemExit("SWD で読めない (基板に磁界は当たっているか / ST-Link はつながっているか)\n" + msg)
        return open(out, "rb").read()


def elf_symbols(elf, names):
    tc = glob.glob("/Applications/STM32CubeIDE.app/Contents/Eclipse/plugins/*gnu-tools-for-stm32*/tools/bin/arm-none-eabi-nm")
    nm = shutil.which("arm-none-eabi-nm") or (sorted(tc)[-1] if tc else None)
    if not nm:
        return {}
    out = subprocess.run([nm, "-S", elf], capture_output=True, text=True).stdout
    syms = {}
    for line in out.splitlines():
        w = line.split()
        if len(w) == 4 and w[3] in names:
            syms[w[3]] = (int(w[0], 16), int(w[1], 16))
    return syms


def find_magic(ram):
    key = struct.pack("<I", MAGIC)
    i = ram.find(key)
    while i >= 0:
        if i % 4 == 0 and len(ram) >= i + 24 and struct.unpack_from("<I", ram, i + 20)[0] == (~MAGIC & 0xFFFFFFFF):
            return i
        i = ram.find(key, i + 1)
    return -1


RXSTAT = ("triggers", "no_phase", "no_sync", "bad_manch", "bad_crc", "not_polling", "reads", "responses", "late")


def swd_dump(elf=None, addr=None, freq=1000):
    """SWD で hist を読む → (番地, hist 全体, rxstat の番地 or None)"""
    rx = None
    if addr is None and elf:
        syms = elf_symbols(elf, ("hist", "rxstat"))
        if "hist" in syms:
            addr = syms["hist"][0]
        rx = syms.get("rxstat")
    if addr is not None:
        head = swd_read(addr, 32, freq)
        if struct.unpack_from("<I", head)[0] != MAGIC:
            print("0x%08X に履歴が無い。RAM を探す" % addr)
            addr = None
    if addr is None:
        ram = swd_read(RAM_BASE, RAM_SIZE, freq)
        i = find_magic(ram)
        if i < 0:
            raise SystemExit("RAM に履歴が無い (履歴の無いファームか、電源が切れて消えた)")
        addr = RAM_BASE + i
        return addr, ram[i:i + hist_size(ram[i:i + 24])], rx
    return addr, swd_read(addr, hist_size(head), freq), rx


def swd_alive(addr, now, freq=1000, out=sys.stdout):
    """時計 (hist.now) が進んでいるか = 待ち受けのループが回っているか"""
    time.sleep(0.3)
    now2 = struct.unpack_from("<I", swd_read(addr, 16, freq), 8)[0]
    if now2 != now:
        out.write("ファームは動いている (時計 %.4f → %.4f s)\n" % (now / 1e4, now2 / 1e4))
    else:
        out.write("ファームの時計が進んでいない (止まっている / 処理中のまま)\n")


def cmd_swd(a):
    addr, data, rx = swd_dump(a.elf, a.addr, a.freq)
    print("hist @ 0x%08X" % addr)
    if a.save:
        open(a.save, "wb").write(data)
    hdr, cur, ents = show(data)
    swd_alive(addr, hdr["now"], a.freq)
    if rx:
        v = struct.unpack_from("<9I", swd_read(rx[0], 36, a.freq))
        print("rxstat: " + "  ".join("%s %d" % kv for kv in zip(RXSTAT, v)))


def report(xfer, idm, out=sys.stderr, swd=True, save=None):
    """試験スクリプトから: カードの履歴を表示する (磁界を切る前に呼ぶ)。
    RF で読めなければ (カードが応答しない) SWD で読む。読めた hist 全体を返す (読めなければ None)"""
    out.write("---- カードのコマンド履歴 ----\n")
    data = addr = None
    try:
        data = read_rf(xfer, idm)
    except Exception as e:
        out.write("RF では読めない (%s)\n" % e)
        if swd:
            try:
                addr, data, _ = swd_dump()
                out.write("SWD で読んだ (hist @ 0x%08X)\n" % addr)
            except BaseException as e:
                out.write("SWD でも読めない: %s\n" % e)
    if data is None:
        return None
    if save:
        open(save, "wb").write(data)
    hdr, _, _ = show(data, out=out)
    if addr is not None:
        swd_alive(addr, hdr["now"], out=out)
    out.flush()
    return data


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["rf", "nv", "swd", "file", "clear"])
    ap.add_argument("path", nargs="?", help="file: 履歴のファイル")
    ap.add_argument("--clear", action="store_true", help="rf: 読んだあとで消す")
    ap.add_argument("--keep-field", action="store_true", help="rf / nv / clear: 終わっても磁界を切らない")
    ap.add_argument("--all", action="store_true", help="nv: 消去より前の記録も出す")
    ap.add_argument("--swd", action="store_true", help="nv: ST-Link で読む")
    ap.add_argument("--save", help="読んだ履歴 (hist 全体) を保存")
    ap.add_argument("--elf", help="swd: hist / rxstat の番地を取る ELF")
    ap.add_argument("--addr", type=lambda s: int(s, 0), help="swd: hist の番地")
    ap.add_argument("--freq", type=int, default=1000, help="swd: SWD の周波数 [kHz] (既定 1000)")
    a = ap.parse_args()

    if a.command == "file":
        if not a.path:
            ap.error("file には履歴のファイルが要る")
        data = open(a.path, "rb").read()
        if len(data) >= 4 and struct.unpack_from("<I", data)[0] == MAGIC:
            show(data)
        else:
            nv_show(data, all_gen=a.all)
        return 0
    if a.command == "swd":
        cmd_swd(a)
        return 0
    if a.command == "nv" and a.swd:
        img = swd_read(NV_BASE, NV_SIZE, a.freq)
        if a.save:
            open(a.save, "wb").write(img)
        nv_show(img, all_gen=a.all)
        return 0

    rf = RF()
    try:
        idm = rf.polling()
        if a.command == "clear":
            clear_rf(rf.xfer, idm)
            print("消した")
            return 0
        if a.command == "nv":
            tty = sys.stderr.isatty()
            img = read_nv_rf(rf.xfer, idm, (lambda k, n: sys.stderr.write("\r読んでいる %d/%d" % (k, n))) if tty else None)
            if tty:
                sys.stderr.write("\n")
            if a.save:
                open(a.save, "wb").write(img)
            nv_show(img, all_gen=a.all)
            return 0
        data = read_rf(rf.xfer, idm)
        if a.save:
            open(a.save, "wb").write(data)
        # 磁界を入れたときの起動と、この読み出しの Polling は区切って見せる
        hdr, cur, ents = parse(data)
        mark = None
        for e in reversed(ents[-3:]):
            if e["kind"] == KIND_BOOT:
                mark = e["no"]
                break
        show(data, mark_from=mark)
        if a.clear:
            clear_rf(rf.xfer, idm)
            print("消した")
    finally:
        if not a.keep_field:
            rf.close()                            # 磁界を切る (カードの電源も履歴も消える)
    return 0


if __name__ == "__main__":
    sys.exit(main())
