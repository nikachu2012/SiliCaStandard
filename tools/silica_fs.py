#!/usr/bin/env python3
"""SiliCa Standard のブロック構造 (EEPROM) を読む / 発行する。

  python silica_fs.py dump                 カードの管理ブロックを読んで木を表示
  python silica_fs.py format layout.txt    layout.txt のとおりに発行 (ユーザーブロックは 0 で初期化)
  python silica_fs.py format layout.txt --image out.bin
                                           カードには書かず、6144 バイトのイメージを作る
  python silica_fs.py dump --image out.bin イメージを表示
  python silica_fs.py import dump.json layout.txt
                                           リーダのダンプ (JSON, systems[] に複数システム可) を
                                           レイアウトファイルに変換 (そのあと format で発行)。
                                           IDm は既定の値 012E112233445566 にする (PMm は元のカードの
                                           まま。元の IDm は idm の行の from= に残す)
  python silica_fs.py import dump.json layout.txt --keep-idm
                                           元のカードの IDm をそのまま使う
  python silica_fs.py import dump.json layout.txt --keys keys.jsonl
                                           ダンプに載っていない DES / AES 鍵を keys.jsonl から補う
  python silica_fs.py format layout.txt --image out.bin --keys keys.jsonl
                                           レイアウトに key= / aes= の無いノードの鍵を keys.jsonl から
                                           入れて発行する (鍵はレイアウトにも画面にも出ない)
  python silica_fs.py write image.bin      EEPROM 全体をイメージ (6144 バイト) のとおりに書き換える。
                                           書く前の中身は eeprom_backup_<日時>.bin に保存する
  python silica_fs.py write image.bin --backup before.bin
                                           書く前の中身の保存先を指定する

レイアウトファイル (# 以降はコメント。書いた順 = Search Service Code の順):

  idm 012E112233445566 00F10000008BFF00   # 省略するとカードの今の値 (PMm は省略可)
                                          # from=<IDm> を付けると keys.jsonl のカード専用の鍵を
                                          # その IDm で探す (import が元のカードの IDm を書く)
  system 12FC
  area 1000-1FFF
  service 1008,100A 4      # オーバーラップサービス 2 個がユーザーブロック 4 個を共有
  service 1108,110A 2
  service 2008,200A 3
  service 300D,300F 5      # サイクリック (最新位置用にユーザーブロックを 1 個余分に使う)

system / area / service の行末に kv=0003 と書くと鍵バージョン (省略は 0000)、
key=0123456789ABCDEF と書くと DES 鍵 (8 バイト。省略は 0)。オーバーラップサービスに別々の鍵や
鍵バージョンを付けるときは key=鍵1,鍵2 / kv=0001,0000 とコードと同じ順に並べる。system の行には
idi=… pmi=… で発行 ID ブロックの中身も書ける (省略は IDm / PMm と同じ)。
AES (Authentication1 v2 など) を使うときは akv=… (AES の鍵バージョン) と aes=<32 桁> (AES 鍵) を
同じように書く。system の行の ik=<32 桁> は個別化鍵 (省略は 0)。1 つのシステムのどこかに akv= /
aes= があると (--keys で AES 鍵が見つかっても) そのシステムに AES 鍵ブロックを作り、書いていない
ノードは AES 鍵無し (鍵Ver FFFF) になる。kv=FFFF は DES 鍵無し (AES だけのカード。
Authentication1 (DES) に無応答)。鍵なしサービスは AES の鍵Ver 0000 が普通 (サンプルカードがそう)。
service の次の行から "data <32 桁の 16 進>" を並べると、そのサービスのブロック 0, 1, … の
中身になる (足りないぶんは 0。サイクリックは最初の data が最新)。
サイクリックとランダム / パースを 1 行に混ぜると (例: 090A,090C,090F)、ランダム / パースのほうは
サイクリックのデータを物理順に指す (発行した直後はサイクリックと同じ並び。サイクリックへ
書き足すとずれる)。

fastwrite の行を書くと高速書き込み: 書き込めるサービス (ランダム / サイクリックの読み書き、パースの
直接アクセス。オーバーラップでどれかが書ければその組) のブロックをユーザーブロックの最後にまとめ、
EEPROM の後半 (B192 から上) に予備 (書き込めるブロックの数 + 16、最大 128) と札を置く。書くたびに
消しておいた予備へ移すので、1 ブロックの書き込みが約 26 ms から約 16 ms になり、途中で電源が切れても
前の中身が残る。予備は 1 個につき 1.25 ブロック使う。書き込めるブロックは 127 個まで。
このイメージは高速書き込みに対応したファームでないと正しく読めない (書いたブロックは予備に移る)。

write (フル書き換え) はイメージ (format --image、inject_keys.py の出力、前に保存したもの、SWD で
読んだもの) を RF でそのまま書く (SWD は要らない)。イメージがファームの起動時の判定 (fs_mount) を
通らなければ書かない。先にカードの中身を全部読んで保存し、フォーマット情報を「書き換え中」の印
(SiC2、システム数 0) にしてから、変わったブロックだけを 12 個ずつ書いて全部読み返し、最後に
フォーマット情報を書く。全部変わっても最大で約 10 秒 (1 語 6.6 ms × 1532 語。実機で 383 ブロック
7.9 秒、読み出しは全体で 0.6 秒)。途中で止まったら同じコマンドを
もう一度実行する (カードは印のまま。電源が切れていれば、次の起動で IDm・PMm だけ残した初期状態に
作り直されている)。鍵は画面に出さない。

ブロックの割り付けは Core/Src/felica_poll_emu.c の「ブロック構造 (EEPROM)」を参照。
カードへのアクセスはサービスコード FFFFh・ブロック番号 8000h + n (EEPROM のブロック n)。
"""
import argparse
import sys
import time

BLOCKS = 383            # B0..B382 (データ EEPROM 6 KB 全体)
B_MFG = 382
B_INFO = 383
MAGIC = b"SiC2"
SYSTEM_MAX = 16
DEFAULT_IDM = bytes.fromhex("012E112233445566")
DEFAULT_PMM = bytes.fromhex("00F10000008BFF00")


def is_area(code):
    return (code & 0x3F) < 0x08


def is_cyclic(code):
    return (code & 0x3C) == 0x0C


def le16(v):
    return bytes([v & 0xFF, v >> 8])


# ---------------------------------------------------------------- レイアウト

def parse_layout(text):
    """-> (id16 or None, [ (system_code, opt, [node, ...]) ], {"fast": bool, "keyidm": 8 バイト or None})
    node = ("area", code, end, opt) / ("service", [codes], nblocks, opt, [data, ...])
    opt = {"kv": [int, ...] or None, "key": [8 バイト, ...] or None,
           "akv": [int, ...] or None, "aes": [16 バイト, ...] or None, "idi": bytes, "pmi": bytes, "ik": bytes}
    (リストはサービスならコードの数だけ、システム / エリアなら 1 個。None = 書いていない)
    keyidm = idm の行の from= (keys.jsonl でカード専用の鍵を探す IDm)"""
    ident, systems, opts = None, [], {"fast": False, "keyidm": None}
    for ln, line in enumerate(text.splitlines(), 1):
        w = line.split("#")[0].split()
        if not w:
            continue
        kv = {"kv": None, "key": None, "akv": None, "aes": None}
        try:
            while "=" in w[-1]:
                name, val = w.pop().split("=", 1)
                if name in ("kv", "akv"):
                    kv[name] = [int(x, 16) for x in val.split(",")]
                    if any(not 0 <= x <= 0xFFFF for x in kv[name]):
                        raise ValueError(name + " は 4 桁")
                elif name in ("key", "aes"):
                    kv[name] = [bytes.fromhex(x) for x in val.split(",")]
                    if any(len(x) != (8 if name == "key" else 16) for x in kv[name]):
                        raise ValueError("key は 8 バイト、aes は 16 バイト")
                elif name in ("idi", "pmi", "ik"):
                    kv[name] = bytes.fromhex(val)
                    if len(kv[name]) != (16 if name == "ik" else 8):
                        raise ValueError("idi / pmi は 8 バイト、ik は 16 バイト")
                elif name == "from":
                    kv[name] = bytes.fromhex(val)
                    if len(kv[name]) != 8:
                        raise ValueError("from は IDm (8 バイト)")
                else:
                    raise ValueError("不明な指定 " + name)
            if w[0] in ("system", "area") and any(kv[f] and len(kv[f]) > 1 for f in ("kv", "key", "akv", "aes")):
                raise ValueError("kv / key / akv / aes を複数書けるのは service だけ")
            if w[0] != "system" and any(f in kv for f in ("idi", "pmi", "ik")):
                raise ValueError("idi / pmi / ik は system の行に")
            if w[0] != "idm" and "from" in kv:
                raise ValueError("from は idm の行に")
            if w[0] == "fastwrite":
                if len(w) != 1:
                    raise ValueError("fastwrite の行には何も付けない")
                opts["fast"] = True
            elif w[0] == "idm":
                idm = bytes.fromhex(w[1])
                pmm = bytes.fromhex(w[2]) if len(w) > 2 else DEFAULT_PMM
                if len(idm) != 8 or len(pmm) != 8:
                    raise ValueError("IDm / PMm は 8 バイト")
                ident = idm + pmm
                opts["keyidm"] = kv.get("from")
            elif w[0] == "system":
                systems.append((int(w[1], 16), kv, []))
            elif w[0] == "area":
                a, b = (int(x, 16) for x in w[1].split("-"))
                if not is_area(a) or b < a:
                    raise ValueError("エリアコードの属性は 00h-07h、終端は開始以上")
                systems[-1][2].append(("area", a, b, kv))
            elif w[0] == "service":
                codes = [int(x, 16) for x in w[1].split(",")]
                if any(is_area(c) for c in codes):
                    raise ValueError("サービスコードの属性は 08h 以上")
                for f in ("kv", "key", "akv", "aes"):
                    if kv[f] is None:
                        continue
                    if len(kv[f]) == 1:
                        kv[f] = kv[f] * len(codes)
                    if len(kv[f]) != len(codes):
                        raise ValueError(f"{f} の数がサービスコードの数と合わない")
                systems[-1][2].append(("service", codes, int(w[2], 0), kv, []))
            elif w[0] == "data":
                node = systems[-1][2][-1]
                d = bytes.fromhex(w[1])
                if node[0] != "service" or len(d) != 16 or len(node[4]) >= node[2]:
                    raise ValueError("data は service の直後に、16 バイトずつ、ブロック数まで")
                node[4].append(d)
            else:
                raise ValueError("不明な行")
        except (IndexError, ValueError) as e:
            raise SystemExit(f"{ln} 行目: {line.strip()!r}: {e}")
    if not 1 <= len(systems) <= SYSTEM_MAX:
        raise SystemExit(f"system は 1〜{SYSTEM_MAX} 個")
    return ident, systems, opts


DB_BANK2 = 192          # EEPROM の後半 (0x08080C00-)。予備と札はここから上に置く
DB_MAX, DB_SLOTS_MAX, DB_SPARE = 127, 128, 16


def writable(code):
    """書き込めるサービスか (Core/Src/felica_poll_emu.c の svc_readonly の逆)"""
    a = code & 0x3F
    if a & 0x38 == 0x10:                                # パース: 直接アクセスだけ
        return a & 0x3E == 0x10
    return not a & 0x02


def db_need(p):
    """予備 p 個に要るブロック数 (予備 + 札)"""
    return p + (p + 3) // 4


def db_info(inf):
    """フォーマット情報 -> 高速書き込み {"lo", "w", "p", "base", "need"} か None (ファームの fs_mount と同じ判定)"""
    nmg, nuser, naes, w, p = (int.from_bytes(inf[o:o + 2], "little") for o in (6, 8, 10, 12, 14))
    top = B_MFG - nmg - naes                            # AES 鍵ブロックのすぐ下
    if not w or w > nuser or w > DB_MAX or not w < p <= DB_SLOTS_MAX or top + 1 < nuser + db_need(p):
        return None
    return {"lo": nuser - w, "w": w, "p": p, "base": top + 1 - db_need(p), "need": db_need(p)}


def db_tag(read, db, s):
    """予備 s の札 -> (i, q) か None (ファームの db_tag と同じ)"""
    t = read(db["base"] + db["p"] + s // 4)
    m = int.from_bytes(t[4 * (s % 4):4 * (s % 4) + 4], "little")
    v = m & 0xFFFFFF
    if m >> 24 != 24 - bin(v).count("1") or not v >> 8 or v & 0xFF >= db["w"]:
        return None
    return v & 0xFF, v >> 8


def resolve(read, inf, n):
    """ユーザーブロック n の今の中身 (二重化ブロックなら札がいちばん新しい予備。ファームの ud_blk と同じ)"""
    db = db_info(inf)
    if db is None or not db["lo"] <= n < db["lo"] + db["w"]:
        return read(n)
    best = None
    for s in range(db["p"]):
        t = db_tag(read, db, s)
        if t and t[0] == n - db["lo"] and (best is None or (t[1] - best[1]) & 0xFFFF < 0x8000):
            best = (s, t[1])
    return read(db["base"] + best[0]) if best else read(n)


def aes_blocks(n):
    """ノード数 n のシステムの AES 鍵ブロック数 (個別化鍵 + システム + ノード + 鍵バージョン表)"""
    return 2 + n + (n + 8) // 8


def u16(b, o):
    return b[o] | b[o + 1] << 8


def mount_error(read):
    """ファームの fs_mount と同じ判定。構造が正しければ None、壊れていれば理由
    (壊れた構造のカードは、起動時に IDm・PMm だけ残して初期状態に作り直す)"""
    inf = read(B_INFO)
    if inf[:4] != MAGIC:
        return "フォーマット情報が SiC2 でない"
    nsys, nmg, nuser, naes = inf[4], u16(inf, 6), u16(inf, 8), u16(inf, 10)
    if not 1 <= nsys <= SYSTEM_MAX:
        return f"システム数 {nsys}"
    if nmg + naes + nuser > BLOCKS:
        return f"管理 {nmg} + AES 鍵 {naes} + ユーザー {nuser} ブロック > {BLOCKS}"
    used, aes = 1, 0                                    # 製造 ID ブロック
    for s in range(nsys):
        if used + 3 > nmg:
            return f"システム {s}: 管理ブロックが足りない"
        d = read(B_MFG - used - 1)                      # システム定義ブロック
        nn = u16(d, 12)
        if nn < 1 or used + 2 + nn > nmg:
            return f"システム {s}: ノード数 {nn}"
        for i in range(nn):
            nd = read(B_MFG - used - 2 - i)
            code = u16(nd, 0)
            if i == 0 and code != 0x0000:
                return f"システム {s}: 最初のノードがエリア 0000h でない"
            if not is_area(code) and u16(nd, 2) + u16(nd, 4) + is_cyclic(code) > nuser:
                return f"システム {s}: サービス {code:04X}h のブロックがユーザーブロック ({nuser} 個) からはみ出す"
        used += 2 + nn
        if naes and d[14] & 1:
            aes += aes_blocks(nn)
    if used != nmg:
        return f"管理ブロック数 {nmg} がシステムの合計 {used} と合わない"
    if aes != naes:
        return f"AES 鍵ブロック数 {naes} がシステムの合計 {aes} と合わない"
    return None


def system_codes(read):
    """構造にあるシステムの System Code (2 バイト BE) の並び (Request System Code の応答と同じ順)"""
    out, used = [], 1
    for _ in range(read(B_INFO)[4]):
        d = read(B_MFG - used - 1)
        out.append(bytes(d[:2]))
        used += 2 + u16(d, 12)
    return out


def build(ident, systems, keys=None, fast=False, keyidm=None):
    """-> {ブロック番号: 16 バイト} (管理ブロック + AES 鍵ブロック + フォーマット情報 + data のある
    ユーザーブロック), ユーザーブロック数。
    keys = load_keys(path, None) の戻り値: レイアウトに key= / aes= の無いノードの鍵をそこから取る
    fast = 高速書き込み (書き込めるサービスのブロックを B192 から上に集めて二重化する)
    keyidm = keys.jsonl でカード専用の鍵を探す IDm (レイアウトの from=。None なら ident の IDm)"""
    out, blk = {B_MFG: ident}, B_MFG - 1
    aes_sys = []                                        # (ik, [(akv, aes 鍵) システム, ノード…])

    # ユーザーブロックの割り付け: サービスの組 (1 行) ごとに書いた順。高速書き込みのときは
    # 書き込める組を最後にまとめる (二重化ブロック = ユーザーブロックの最後の ndb 個)
    grp = []                                            # ((システム, ノード), ブロック数, 書き込めるか)
    for si, (_, _, nodes) in enumerate(systems):
        for ni, node in enumerate(nodes):
            if node[0] == "service":
                cyc = any(is_cyclic(c) for c in node[1])
                grp.append(((si, ni), node[2] + cyc, fast and any(writable(c) for c in node[1])))
    ro = sum(n for _, n, w in grp if not w)
    ndb = sum(n for _, n, w in grp if w)
    first_of, nxt = {}, [0, ro]
    for key, n, w in grp:
        first_of[key] = nxt[w]
        nxt[w] += n
    nuser = ro + ndb

    def pick(algo, sc, idm, code, given, kv_given, i=0):
        """-> (鍵, 鍵Ver)。given / kv_given = レイアウトの指定 (リスト or None)"""
        size = 8 if algo == "DES" else 16
        key = given[i] if given else None
        kv = kv_given[i] if kv_given else None
        if key is None and keys:
            hit = keys.get((algo, sc, idm, code)) or keys.get((algo, sc, None, code))
            if hit and (kv is None or hit[0] is None or hit[0] == kv):
                key = hit[1]
                kv = hit[0] if kv is None else kv
        if algo == "DES":
            return key or bytes(size), 0 if kv is None else kv
        return key or bytes(size), (0 if key else 0xFFFF) if kv is None else kv

    for si, (syscode, sysopt, nodes) in enumerate(systems):
        sys_blocks = 0
        idm = bytearray((keyidm or ident)[:8])           # 鍵を探す IDm
        idm[0] = (idm[0] + (si << 4)) & 0xFF
        idm = bytes(idm).hex().upper()
        defs = []                                       # (code, bytes2-3, nblocks, kv, key, akv, aes)
        groups = []                                     # (codes, 使うユーザーブロック数)
        for ni, node in enumerate(nodes):
            if node[0] == "area":
                o = node[3]
                key, kv = pick("DES", syscode, idm, node[1], o["key"], o["kv"])
                aes, akv = pick("AES", syscode, idm, node[1], o["aes"], o["akv"])
                defs.append([node[1], le16(node[2]), 0, kv, key, akv, aes])
            else:
                _, codes, n, opt, data = node
                cyc = any(is_cyclic(c) for c in codes)  # 先頭 = 最新位置 (0)、データはその次から
                first = first_of[(si, ni)]
                for i, c in enumerate(codes):
                    key, kv = pick("DES", syscode, idm, c, opt["key"], opt["kv"], i)
                    aes, akv = pick("AES", syscode, idm, c, opt["aes"], opt["akv"], i)
                    defs.append([c, le16(first + (cyc and not is_cyclic(c))), n, kv, key, akv, aes])
                groups.append((codes, n + cyc))
                for i, d in enumerate(data):
                    out[first + cyc + i] = d
                sys_blocks += n + cyc
        # エリアのブロック数 = 範囲内のサービスに割り当てたユーザーブロックの合計 (共有は 1 回)
        for d in defs:
            if is_area(d[0]):
                lo, hi = d[0], int.from_bytes(d[1], "little")
                d[2] = sum(size for codes, size in groups if any(lo <= c <= hi for c in codes))
        if defs and defs[0][0] == 0x0000:               # エリア 0000h を明示した場合 (鍵バージョン用)
            defs[0][1], defs[0][2] = le16(0xFFFE), sys_blocks
        else:
            key, kv = pick("DES", syscode, idm, 0x0000, None, None)
            aes, akv = pick("AES", syscode, idm, 0x0000, None, None)
            defs.insert(0, [0x0000, le16(0xFFFE), sys_blocks, kv, key, akv, aes])

        skey, skv = pick("DES", syscode, idm, 0xFFFF, sysopt["key"], sysopt["kv"])
        saes, sakv = pick("AES", syscode, idm, 0xFFFF, sysopt["aes"], sysopt["akv"])
        # AES 鍵ブロックを作るのは、どこかに AES の指定があるか、keys.jsonl に AES 鍵があったとき
        has_aes = sakv != 0xFFFF or any(d[5] != 0xFFFF for d in defs) or "ik" in sysopt
        if has_aes:
            aes_sys.append((sysopt.get("ik", bytes(16)), [(sakv, saes)] + [(d[5], d[6]) for d in defs]))

        idi = bytearray(ident)
        idi[0] = (idi[0] + (si << 4)) & 0xFF            # システム n の IDm は上位ニブル + n
        out[blk] = sysopt.get("idi", bytes(idi[:8])) + sysopt.get("pmi", bytes(idi[8:]))   # 発行 ID
        out[blk - 1] = syscode.to_bytes(2, "big") + le16(skv) + skey + le16(len(defs)) + bytes([1 if has_aes else 0, 0])
        blk -= 2
        for code, w, n, kv, key, _, _ in defs:
            out[blk] = le16(code) + w + le16(n) + le16(kv) + key
            blk -= 1
    nmg = B_MFG - blk
    naes = 0
    for ik, ents in aes_sys:                            # AES 鍵ブロック: 管理ブロックのすぐ下から
        out[blk] = ik
        for e, (_, k) in enumerate(ents):
            out[blk - 1 - e] = k
        tb = blk - 1 - len(ents)
        kvs = [kv for kv, _ in ents]
        kvs += [0xFFFF] * (-len(kvs) % 8)
        for j in range(0, len(kvs), 8):
            out[tb - j // 8] = b"".join(le16(v) for v in kvs[j:j + 8])
        assert aes_blocks(len(ents) - 1) == 1 + len(ents) + len(kvs) // 8
        blk -= aes_blocks(len(ents) - 1)
        naes += aes_blocks(len(ents) - 1)
    if nmg + naes + nuser > BLOCKS:
        raise SystemExit(f"ブロックが足りない (管理 {nmg} + AES 鍵 {naes} + ユーザー {nuser} > {BLOCKS})")
    npool = 0
    if ndb:                                             # 予備: AES 鍵ブロックのすぐ下から下へ、B192 より上に
        top = B_MFG - nmg - naes
        room = top + 1 - max(nuser, DB_BANK2)
        npool = min(ndb + DB_SPARE, DB_SLOTS_MAX)
        while npool > ndb + 1 and db_need(npool) > room:
            npool -= 1
        if ndb > DB_MAX or db_need(npool) > room:
            raise SystemExit(f"高速書き込みの予備が入らない (書き込めるブロック {ndb} 個 (上限 {DB_MAX}) に "
                             f"予備 {ndb + 1} 個以上 = {db_need(ndb + 1)} ブロックが要るが、B{DB_BANK2} から上に "
                             f"空きが {max(room, 0)} ブロック)。fastwrite を外すか、書き込めるブロックを減らす")
    out[B_INFO] = MAGIC + bytes([len(systems), 0]) + le16(nmg) + le16(nuser) + le16(naes) + le16(ndb) + le16(npool)
    return out, nuser


# ---------------------------------------------------------------- 鍵ファイル (keys.jsonl)

def load_keys(path, algo="DES"):
    """keys.jsonl (felica-rs の dump / sync_cards が使う形式。1 行 1 JSON) を読む。
      {"system_code":"0003","node":"FFFF","algo":"DES","version":"0003","idm":null,"key":"0123456789ABCDEF"}
    node は 0xFFFF がシステム鍵、ほかはエリア / サービスコード。idm が null の行は全カード共有、
    値がある行はその IDm のカード専用 (同じノードなら専用が共有より優先)。# 行と空行は飛ばす。
    algo = "DES" / "AES": {(system_code, idm or None, node): 16 進の鍵} (その種類の鍵だけ)
    algo = None:          {(種類, system_code, idm or None, node): (鍵Ver or None, 鍵 bytes)} (両方。build 用)
    エラーの表示に行の中身 (鍵) は出さない。"""
    import json
    keys = {}
    for ln, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            r = json.loads(line)
            a = str(r.get("algo", "")).upper()
            if a not in ("DES", "AES") or (algo and a != algo):
                continue
            k = bytes.fromhex(r["key"])
            if len(k) != (8 if a == "DES" else 16):
                raise ValueError("DES 鍵は 8 バイト、AES 鍵は 16 バイト")
            sc = int(r["system_code"], 16)
            node = int(r["node"], 16)
            idm = r.get("idm")
            idm = idm.upper() if idm else None
            if algo:
                keys[(sc, idm, node)] = k.hex().upper()
            else:
                ver = r.get("version")
                keys[(a, sc, idm, node)] = (int(ver, 16) if ver else None, k)
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            raise SystemExit(f"{path}:{ln}: {e}")
    return keys


# ---------------------------------------------------------------- ダンプ (JSON) の取り込み

def json_to_layout(dump, keys=None, akeys=None, keep_idm=False):
    """リーダのダンプ (systems[].areas[].children[] の木) → レイアウトファイルの文字列。
    鍵付きで読めなかったサービス (blocks が null) は 0 ブロック。
    鍵バージョンが取れていないノード (null) は親のものを引き継ぐ (仮定)。
    AES の鍵バージョン (aes_key_version_hex) があれば akv= として書く (そのシステムは AES 鍵ブロックを持つ)。
    keys / akeys (load_keys の戻り値, DES / AES) を渡すと各ノードの鍵を key= / aes= として補う
    (見つからないノードは書かない)。
    IDm は既定の値 (DEFAULT_IDM) にして、元のカードの IDm は idm の行の from= に残す (カード専用の鍵は
    その IDm で探す)。PMm は元のカードのまま。keep_idm なら元のカードの IDm をそのまま使う。"""
    out = ["# ダンプから変換。blocks が無いサービスは 0 ブロック、鍵バージョンが無いノードは親と同じと仮定。"]
    if keys is not None or akeys is not None:
        out[0] += " 鍵は keys.jsonl から補った (載っていないノードは省略 = 0)。"

    def kv_of(node, parent):
        v = (node.get("key_version") or node.get("system_key") or {}).get("des_key_version_hex")
        return int(v, 16) if v else parent

    def akv_of(node):
        v = (node.get("key_version") or node.get("system_key") or {}).get("aes_key_version_hex")
        return int(v, 16) if v else None

    def key_of(sc, idm, node, ks=None):
        """keys.jsonl の鍵 (カード専用を優先、無ければ共有)。無ければ None。"""
        ks = keys if ks is None else ks
        if not ks:
            return None
        return ks.get((sc, idm, node)) or ks.get((sc, None, node))

    def keyopt(sc, idm, node, akv):
        k = key_of(sc, idm, node)
        s = f" key={k}" if k else ""
        if akv is not None:
            s += f" akv={akv:04X}"
            k = key_of(sc, idm, node, akeys)
            if k:
                s += f" aes={k}"
        return s

    def multi(name, vals, zero):
        """サービスのコードごとの値 → " name=…" (全部同じなら 1 個)。1 個でもあれば全コードぶん"""
        if not any(v is not None for v in vals):
            return ""
        vals = [zero if v is None else v for v in vals]
        vals = vals[:1] if len(set(vals)) == 1 else vals
        return f" {name}=" + ",".join(vals)

    def group(g, kv, sc, idm, ind):
        svcs = g["services"]
        kvs = [kv_of(x, kv) for x in svcs]
        blocks = g.get("blocks") or []
        codes = ",".join(x["code_hex"][2:].upper() for x in svcs)
        kvs = kvs[:1] if len(set(kvs)) == 1 else kvs
        line = f"{ind}service {codes} {len(blocks)} kv={','.join(f'{k:04X}' for k in kvs)}"
        nodes = [int(x["code_hex"], 16) for x in svcs]
        line += multi("key", [key_of(sc, idm, n) for n in nodes], "0" * 16)   # 無いものは 0
        akvs = [akv_of(x) for x in svcs]
        line += multi("akv", [None if v is None else f"{v:04X}" for v in akvs], "FFFF")
        if any(v is not None for v in akvs):
            line += multi("aes", [key_of(sc, idm, n, akeys) for n in nodes], "0" * 32)
        out.append(line)
        out.extend(f"{ind}data {b.upper()}" for b in blocks)

    def area(a, parent_kv, sc, idm, ind):
        kv = kv_of(a, parent_kv)
        node = int(a["area_code_hex"], 16)
        out.append(f"{ind}area {a['area_code_hex'][2:].upper()}-{a['end_service_code_hex'][2:].upper()} "
                   f"kv={kv:04X}{keyopt(sc, idm, node, akv_of(a))}")
        for c in a.get("children", []):
            if c["kind"] == "area":
                area(c["value"], kv, sc, idm, ind + "  ")
            else:
                group(c["value"], kv, sc, idm, ind + "  ")

    systems = dump["systems"]
    src, pmm = systems[0]["idm"].upper(), systems[0]["pmm"].upper()
    if keep_idm:
        out.append(f"idm {src} {pmm}")
    else:
        out.append(f"idm {DEFAULT_IDM.hex().upper()} {pmm} from={src}   # IDm は既定の値 (元のカードの IDm は from=)")
    for si, sy in enumerate(systems):
        skv = kv_of(sy, 0)
        sc = int(sy["system_code_hex"], 16)
        idm = sy["idm"].upper()
        out.append("")
        ids = "".join(f" {k}={sy[k].upper()}" for k in ("idi", "pmi") if sy.get(k))
        out.append(f"system {sy['system_code_hex'][2:].upper()} kv={skv:04X}{keyopt(sc, idm, 0xFFFF, akv_of(sy))}{ids}")
        want = (int(systems[0]["idm"][:2], 16) + (si << 4)) & 0xFF
        if int(sy["idm"][:2], 16) != want or sy["idm"][2:].upper() != systems[0]["idm"][2:].upper():
            out.append(f"# 注意: このシステムの IDm {sy['idm']} は、システム 0 の IDm の上位ニブル + {si} になっていない")
        for g in sy.get("system_services") or []:
            group(g, skv, sc, idm, "")
        for a in sy.get("areas", []):
            area(a, skv, sc, idm, "")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- 表示

HIDE_KEYS = False                                       # --hide-keys: 鍵の値を出さない


def keystr(k, name="鍵"):
    if not any(k):
        return ""
    return f"  {name} (設定済み)" if HIDE_KEYS else f"  {name} {bytes(k).hex().upper()}"


def aes_regions(read, inf):
    """-> {システム番号: (先頭ブロック (個別化鍵), ノード数)}  (AES 鍵ブロックのあるシステムだけ)"""
    nsys, nmg, naes = inf[4], inf[6] | inf[7] << 8, inf[10] | inf[11] << 8
    out, blk, base = {}, B_MFG - 1, B_MFG - nmg
    for s in range(nsys):
        d = read(blk - 1)
        nn = d[12] | d[13] << 8
        if naes and d[14] & 1:
            out[s] = (base, nn)
            base -= aes_blocks(nn)
        blk -= 2 + nn
    return out


def show(read):
    """read(n) -> EEPROM のブロック n (16 バイト)"""
    inf = read(B_INFO)
    if inf[:4] != MAGIC:
        print("フォーマットされていない:", inf.hex())
        return
    nsys, nmg, nuser, naes = inf[4], inf[6] | inf[7] << 8, inf[8] | inf[9] << 8, inf[10] | inf[11] << 8
    db = db_info(inf)
    print(f"システム {nsys} 個 / 管理ブロック {nmg} / AES 鍵ブロック {naes} / ユーザーブロック {nuser} / "
          f"空き {BLOCKS - nmg - naes - nuser - (db['need'] if db else 0)}")
    if db:
        used = sum(1 for s in range(db["p"]) if db_tag(read, db, s))
        print(f"高速書き込み: 二重化 B{db['lo']}-B{nuser - 1} ({db['w']} 個)  予備 B{db['base']}-B{db['base'] + db['p'] - 1} "
              f"({db['p']} 個、札のあるもの {used})  札 B{db['base'] + db['p']}-B{db['base'] + db['need'] - 1}")
    regions = aes_regions(read, inf)
    m = read(B_MFG)
    print(f"B{B_MFG:<3} 製造ID        IDm {m[:8].hex().upper()}  PMm {m[8:].hex().upper()}")
    blk = B_MFG - 1
    for s in range(nsys):
        i = read(blk)
        print(f"B{blk:<3} 発行ID        IDi {i[:8].hex().upper()}  PMi {i[8:].hex().upper()}")
        d = read(blk - 1)
        nn = d[12] | d[13] << 8
        ab = None
        if s in regions:
            base = regions[s][0]
            ab = (lambda e, base=base, nn=nn: (read(base - 1 - e), (lambda t: t[0] | t[1] << 8)(
                read(base - 2 - nn - e // 8)[2 * (e % 8):2 * (e % 8) + 2])))

        def aesstr(e):
            if ab is None:
                return ""
            k, v = ab(e)
            return "  AES鍵Ver ----" if v == 0xFFFF else f"  AES鍵Ver {v:04X}{keystr(k, 'AES鍵')}"
        print(f"B{blk - 1:<3} システム定義  システムコード {d[:2].hex().upper()}  鍵Ver {d[2] | d[3] << 8:04X}"
              f"{keystr(d[4:12])}  ノード {nn}{aesstr(0)}")
        if ab is not None:
            base = regions[s][0]
            print(f"      AES 鍵ブロック B{base - aes_blocks(nn) + 1}-B{base}{keystr(read(base), '個別化鍵')}")
        blk -= 2
        depth = []                                      # 開いているエリアの終端
        for k in range(nn):
            n = read(blk)
            code, cnt, kv = n[0] | n[1] << 8, n[4] | n[5] << 8, n[6] | n[7] << 8
            while depth and code > depth[-1]:
                depth.pop()
            pad = "  " * (len(depth) + 1)
            if is_area(code):
                end = n[2] | n[3] << 8
                print(f"B{blk:<3} {pad}エリア {code:04X}h-{end:04X}h  ブロック {cnt}  鍵Ver {kv:04X}{keystr(n[8:])}{aesstr(1 + k)}")
                depth.append(end)
            else:
                first = n[2] | n[3] << 8
                if is_cyclic(code):
                    p = resolve(read, inf, first)
                    rng, cyc = (f"B{first + 1}-B{first + cnt}" if cnt else "なし"), f"  最新位置 B{first} = {p[0] | p[1] << 8}"
                else:
                    rng, cyc = (f"B{first}-B{first + cnt - 1}" if cnt else "なし"), ""
                print(f"B{blk:<3} {pad}サービス {code:04X}h  ブロック {cnt} ({rng}){cyc}  鍵Ver {kv:04X}{keystr(n[8:])}{aesstr(1 + k)}")
            blk -= 1


# ---------------------------------------------------------------- カード

def elem(n):
    """ブロックリストの要素 (3 バイト): サービス FFFFh のブロック 8000h + n = EEPROM のブロック n"""
    return bytes([0x00, n & 0xFF, 0x80 | (n >> 8)])


class CardIO:
    """保守アクセス (サービス FFFFh・ブロック 8000h + n) で EEPROM を読み書きする。
    下の cmd(コード, IDm より後ろ, 秒, check_status) と idm は Card (nfcpy) か試験用のシミュレータ
    (host_test/write_test.py) が持つ。cmd の戻り値は nfcpy の send_cmd_recv_rsp と同じ
    (check_status なら Status Flag より後ろ、そうでなければ IDm より後ろ)"""
    CHUNK = 12                  # 1 回の Read / Write のブロック数 (ファームの BLOCK_MAX。Write は LEN 242)

    def read_many(self, ns):
        out = []
        for i in range(0, len(ns), self.CHUNK):
            part = ns[i:i + self.CHUNK]
            r = self.cmd(0x06, bytes([1, 0xFF, 0xFF, len(part)]) + b"".join(map(elem, part)), 1.0)
            if len(r) != 1 + 16 * len(part):
                raise IOError(f"Read の応答が {len(r)} バイト")
            out += [bytes(r[1 + 16 * k:17 + 16 * k]) for k in range(len(part))]
        return out

    def write_many(self, items):
        """items = [(ブロック番号, 16 バイト)]。12 個ずつ (1 回で最大 48 語 × 6.6 ms = 約 0.32 s)"""
        for i in range(0, len(items), self.CHUNK):
            part = items[i:i + self.CHUNK]
            self.cmd(0x08, bytes([1, 0xFF, 0xFF, len(part)]) + b"".join(elem(n) for n, _ in part)
                     + b"".join(d for _, d in part), 1.0)
            for n, d in part:
                if n == B_MFG:                          # カードは次のコマンドからこの IDm を名乗る
                    self.idm = d[:8]

    def read(self, n):
        return self.read_many([n])[0]

    def write(self, n, data):
        self.write_many([(n, data)])

    def system_codes(self):
        """Request System Code。構造を読めていない (未フォーマット) カードは答えない"""
        r = self.cmd(0x0C, b"", 0.5, check_status=False)
        return [bytes(r[1 + 2 * i:3 + 2 * i]) for i in range(r[0])]


class Card(CardIO):
    def __init__(self):
        import nfc
        self.clf = nfc.ContactlessFrontend("usb")
        print("Waiting for a FeliCa...")
        self.tag = self.clf.connect(rdwr={"targets": ["212F"], "on-connect": lambda tag: False})
        if self.tag is None:
            raise SystemExit("No tag found")
        print("Tag found:", self.tag)

    def cmd(self, code, data, timeout, check_status=True):
        return bytes(self.tag.send_cmd_recv_rsp(code, data, timeout, check_status=check_status))

    @property
    def idm(self):
        return bytes(self.tag.idm)

    @idm.setter
    def idm(self, v):
        self.tag.idm = bytearray(v)

    def close(self):
        self.clf.close()


def write_image(card, img, backup=None, log=print):
    """カードの EEPROM 全体を img (6144 バイト) にする (フル書き換え)。backup = 書く前の中身の保存先。
      1. 今の中身を全部読む (backup に保存)。同じなら何もしない
      2. フォーマット情報を「書き換え中」の印 (SiC2、システム数 0) にする。カードは構造を外し
         (fs_mount が通らない)、最後まで読み直さない: 書いている途中の構造を読まず、高速書き込みの
         片付け (db_step) も止まるので、前のレイアウトの予備の場所に書いた新しい中身を消されない
      3. 変わったブロックを 12 個ずつ、番号の順に書く (製造 ID ブロック = IDm が最後)。全部読み返す
      4. フォーマット情報を、高速書き込みの欄 (語 3) を 0 にして書き、そのあと語 3 を書く (高速書き込みが
         有効になるのは最後の 1 語。それより前の語の途中で電源が切れても、片付けはどこも消さない)。
         カードが構造を読めたことを Request System Code で確かめる
    途中で止まったら、同じイメージでもう一度呼べばよい (どの段階からでも最初からやり直せる)"""
    blk = lambda n: bytes(img[16 * n:16 * n + 16])
    t0 = time.time()
    cur = card.read_many(list(range(B_INFO + 1)))
    if backup:
        with open(backup, "wb") as f:
            f.write(b"".join(cur))
        log(f"書く前の中身を {backup} に保存した")
    todo = [n for n in range(B_INFO) if cur[n] != blk(n)]
    if not todo and cur[B_INFO] == blk(B_INFO):
        log("カードの中身はイメージと同じ (書かなかった)")
        return
    if cur[B_MFG][:8] != blk(B_MFG)[:8]:
        log(f"IDm {cur[B_MFG][:8].hex().upper()} → {blk(B_MFG)[:8].hex().upper()}")
    changed = len(todo)
    try:
        mark = MAGIC + bytes(12)
        if cur[B_INFO] != mark:
            card.write(B_INFO, mark)
        for _ in range(2):                              # 読み返しが合わなければもう 1 回だけ書き直す
            for i in range(0, len(todo), CardIO.CHUNK):
                card.write_many([(n, blk(n)) for n in todo[i:i + CardIO.CHUNK]])
                log(f"\r書き込み {min(i + CardIO.CHUNK, len(todo))}/{len(todo)} ブロック", end="", flush=True)
            if todo:
                log("")
            got = card.read_many(list(range(B_INFO)))
            todo = [n for n in range(B_INFO) if got[n] != blk(n)]
            if not todo:
                break
            log(f"読み返しが {len(todo)} ブロック合わない: " + " ".join(f"B{n}" for n in todo[:16]))
        else:
            raise IOError("書き直しても読み返しが合わない")
        inf = blk(B_INFO)
        card.write(B_INFO, inf[:12] + bytes(4))
        if inf[12:] != bytes(4):
            card.write(B_INFO, inf)
        if card.read(B_INFO) != inf:
            raise IOError("フォーマット情報の読み返しが合わない")
        try:
            sc = card.system_codes()
        except Exception:
            sc = None
        if sc != system_codes(blk):
            raise IOError("カードが新しい構造を読めていない (Request System Code: "
                          + ("応答なし" if sc is None else " ".join(c.hex().upper() for c in sc)) + ")")
    except (Exception, KeyboardInterrupt) as e:
        back = f"。元に戻すなら write {backup}" if backup else ""
        raise SystemExit(f"\n書き換えの途中で止まった: {e!r}\n"
                         "カードはブロック構造を外したまま (このまま電源が切れると、次の起動で IDm・PMm だけ残して"
                         f"初期状態に作り直す)。同じコマンドをもう一度実行すると書き直す{back}")
    log(f"書き換えた: {changed} ブロック + フォーマット情報、読み返し済み ({time.time() - t0:.1f} s)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["dump", "format", "import", "write"])
    ap.add_argument("layout", nargs="?", help="レイアウトファイル (import ではダンプの JSON、write ではイメージ)")
    ap.add_argument("output", nargs="?", help="import: 書き出すレイアウトファイル")
    ap.add_argument("--keys", help="import / format: keys.jsonl から DES / AES 鍵を補う (felica-rs の dump が使う形式)")
    ap.add_argument("--hide-keys", action="store_true", help="表示で鍵の値を出さない (設定済みかだけ)")
    ap.add_argument("--image", help="カードの代わりに 6144 バイトのイメージファイルを使う")
    ap.add_argument("--keep", action="store_true", help="format: ユーザーブロックを 0 で初期化しない")
    ap.add_argument("--backup", help="write: 書く前のカードの中身の保存先 (省略は eeprom_backup_<日時>.bin)")
    ap.add_argument("--keep-idm", action="store_true",
                    help="import: 元のカードの IDm をそのまま使う (省略は既定の IDm。PMm はどちらも元のカードのまま)")
    a = ap.parse_args()
    global HIDE_KEYS
    # keys.jsonl の鍵や、イメージに入れた鍵は出さない
    HIDE_KEYS = a.hide_keys or (a.command == "format" and bool(a.keys)) or a.command == "write"

    if a.command == "write":
        if not a.layout:
            ap.error("write には書くイメージが要る")
        if a.image:
            ap.error("write はカードに書く (--image は使わない)")
        img = open(a.layout, "rb").read()
        if len(img) != 16 * (BLOCKS + 1):
            raise SystemExit(f"{a.layout}: {len(img)} バイト ({16 * (BLOCKS + 1)} バイトのイメージでない)")
        err = mount_error(lambda n: img[16 * n:16 * n + 16])
        if err:
            raise SystemExit(f"{a.layout}: ブロック構造が正しくない ({err})。"
                             "書くとカードは起動時に初期状態に作り直してしまうので書かない")
        card = Card()
        try:
            write_image(card, img, a.backup or time.strftime("eeprom_backup_%Y%m%d_%H%M%S.bin"))
            got = card.read_many(list(range(B_INFO + 1)))
            show(lambda n: got[n])
        finally:
            card.close()
        return 0

    if a.command == "dump":
        if a.image:
            img = open(a.image, "rb").read()
            show(lambda n: img[16 * n:16 * n + 16])
        else:
            card = Card()
            try:
                show(card.read)
            finally:
                card.close()
        return 0

    if a.command == "import":
        if not a.layout or not a.output:
            ap.error("import には ダンプの JSON と 出力先 が要る")
        import json
        keys = load_keys(a.keys) if a.keys else None
        akeys = load_keys(a.keys, "AES") if a.keys else None
        text = json_to_layout(json.load(open(a.layout, encoding="utf-8")), keys, akeys, a.keep_idm)
        parse_layout(text)                              # 書式の確認 (高速書き込みにするなら fastwrite の行を足す)
        open(a.output, "w", encoding="utf-8").write(text)
        print(text, end="")
        return 0

    if not a.layout:
        ap.error("format にはレイアウトファイルが要る")
    ident, systems, opts = parse_layout(open(a.layout, encoding="utf-8").read())
    keys = load_keys(a.keys, None) if a.keys else None
    if a.image:
        blocks, nuser = build(ident or DEFAULT_IDM + DEFAULT_PMM, systems, keys, opts["fast"], opts["keyidm"])
        img = bytearray(16 * (BLOCKS + 1))
        for n, d in blocks.items():
            img[16 * n:16 * n + 16] = d
        open(a.image, "wb").write(img)
        show(lambda n: bytes(img[16 * n:16 * n + 16]))
        return 0

    card = Card()
    try:
        blocks, nuser = build(ident or card.read(B_MFG), systems, keys, opts["fast"], opts["keyidm"])
        old = card.read(B_INFO)
        if a.keep and old[:4] == MAGIC and db_info(old):
            # 今のカードが高速書き込みなら、予備に移っているブロックをもとの場所へ戻しておく
            od = db_info(old)
            for n in range(od["lo"], od["lo"] + od["w"]):
                cur = resolve(card.read, old, n)
                if cur != card.read(n):
                    card.write(n, cur)
        if not a.keep:
            for n in range(nuser):
                if n not in blocks:
                    card.write(n, bytes(16))
        db = db_info(blocks[B_INFO])
        if db:                                          # 札と予備は必ず 0 に (札が残っていると予備が選ばれる)。
            for n in reversed(range(db["base"], db["base"] + db["need"])):   # 札が先 (予備を消した時点で札が無いように)
                card.write(n, bytes(16))
        # 管理ブロックを上から、フォーマット情報を最後に。途中で電源が切れて構造が壊れても、
        # 次の起動でカードが初期状態に作り直す (IDm・PMm は残る)。
        for n in sorted((k for k in blocks if k != B_INFO), reverse=True):   # data → 管理ブロック
            card.write(n, blocks[n])
        card.write(B_INFO, blocks[B_INFO])
        show(card.read)
    finally:
        card.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
