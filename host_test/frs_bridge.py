#!/usr/bin/env python3
"""felica-rs の remote ドライバ (TCP, JSON 1 行ずつ) をカードにつなぐ中継。
felica-rs をリーダ側の独立した実装として使い、カードの応答を確かめる。

  frs_bridge.py --sim ./card_sim image.bin [--port 7878]   ホスト上のファーム (card_sim)
  frs_bridge.py --rf [--min-timeout 100] [--port 7878]     RC-S380 越しの実機
  cargo run --example dump -- --keys keys.jsonl --json --remote 127.0.0.1:7878

--rf では felica-rs が PMm から計算した待ち時間を --min-timeout (ms) まで延ばす
(暗号の正しさを応答時間と切り分けるため)。要求された待ち時間と、延ばす前に間に合ったかの
目安を標準エラーに記録する。
--hist を付けると、felica-rs が切断するたびにカードのコマンド履歴 (tools/silica_hist.py) を
標準エラーに出す (磁界はこの中継が出したままなので、felica-rs が止まった所が残っている。
カードが応答しなければ SWD で読む)。"""
import json, os, socket, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))


class Sim:
    def __init__(self, exe, image):
        self.p = subprocess.Popen([exe, image], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def raw(self, frame):                       # frame: LEN から
        self.p.stdin.write(frame.hex() + "\n"); self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        return None if r == "-" else bytes.fromhex(r)

    def poll(self, sc, rc, ts):
        return self.raw(bytes([6, 0, sc >> 8, sc & 255, rc, ts]))

    def transceive(self, frame, timeout_ms):
        return self.raw(frame)


class RF:
    def __init__(self, min_timeout):
        import nfc
        self.clf = nfc.ContactlessFrontend("usb:054c")
        self.min_timeout = min_timeout

    def poll(self, sc, rc, ts):
        from nfc.clf import RemoteTarget
        for _ in range(5):
            t = self.clf.sense(RemoteTarget("212F", sensf_req=bytes([0, sc >> 8, sc & 255, rc, ts])))
            if t:
                return bytes([len(t.sensf_res) + 1]) + bytes(t.sensf_res)
        return None

    def transceive(self, frame, timeout_ms):
        t = max(timeout_ms or 0, self.min_timeout) / 1000.0
        t0 = time.perf_counter()
        try:
            r = bytes(self.clf.exchange(frame, t))
        except Exception:
            r = None
        dt = (time.perf_counter() - t0) * 1000
        log(f"  cmd {frame[1]:02X} PMm 待ち {timeout_ms} ms / 往復 {dt:.1f} ms (USB 込み) {'無応答' if r is None else ''}")
        return r


def log(s):
    print(s, file=sys.stderr, flush=True)


last_idm = None                                 # 最後に Polling で見えた IDm (履歴の読み出しに使う)


def quiet_xfer(card):
    """履歴の読み出し用 (ログを出さない)。LEN を除いたフレーム → LEN を除いた応答 or None"""
    if isinstance(card, Sim):
        return lambda f: (lambda r: r[1:] if r else None)(card.raw(bytes([len(f) + 1]) + f))

    def x(f):
        try:
            return bytes(card.clf.exchange(bytes([len(f) + 1]) + f, 0.1))[1:]
        except Exception:
            return None
    return x


def handle(card, req):
    global last_idm
    if req["type"] == "detect_type_f":
        if req["bitrate"] != "212F":
            return {"status": "error", "message": "no target (212F only)"}
        r = card.poll(req["system_code"], req["request_code"], req["time_slots"])
        log(f"Polling {req['system_code']:04X} rc={req['request_code']} -> {r.hex().upper() if r else '無応答'}")
        if not r or len(r) < 18 or r[1] != 0x01:
            return {"status": "error", "message": "no target"}
        last_idm = r[2:10]
        out = {"status": "success", "idm": r[2:10].hex().upper(), "pmm": r[10:18].hex().upper()}
        if len(r) > 18:
            out["rd"] = r[18:].hex().upper()
        return out
    if req["type"] == "transceive":
        r = card.transceive(bytes.fromhex(req["data"]), req.get("timeout_ms"))
        if r is None:
            return {"status": "error", "message": "timeout (no response)"}
        return {"status": "success", "response": r.hex().upper()}
    return {"status": "error", "message": "unknown request"}


def main():
    a = sys.argv[1:]
    port = int(a[a.index("--port") + 1]) if "--port" in a else 7878
    if "--sim" in a:
        i = a.index("--sim"); card = Sim(a[i + 1], a[i + 2])
    else:
        mt = int(a[a.index("--min-timeout") + 1]) if "--min-timeout" in a else 100
        card = RF(mt)
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(1)
    log(f"listening on 127.0.0.1:{port}")
    while True:
        conn, _ = srv.accept()
        f = conn.makefile("rw")
        for line in f:
            if line.strip():
                f.write(json.dumps(handle(card, json.loads(line))) + "\n"); f.flush()
        conn.close()
        log("client closed")
        if "--hist" in a and last_idm:
            import silica_hist
            silica_hist.report(quiet_xfer(card), last_idm)


if __name__ == "__main__":
    main()
