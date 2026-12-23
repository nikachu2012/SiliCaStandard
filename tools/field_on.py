#!/usr/bin/env python3
"""RC-S380 の磁界を出し続ける (基板の電源)。field_on.py <秒> [ファイル]: ファイルが消えるか時間切れで止める。"""
import os, sys, time
import nfc

secs = float(sys.argv[1])
flag = sys.argv[2] if len(sys.argv) > 2 else None
clf = nfc.ContactlessFrontend("usb:054c")
cs = clf.device.chipset
cs.in_set_rf("212F")
cs.in_set_protocol(cs.in_set_protocol_defaults)
cs.switch_rf("on")
print("field on", flush=True)
end = time.time() + secs
try:
    while time.time() < end and (flag is None or os.path.exists(flag)):
        try:
            cs.in_comm_rf(bytearray.fromhex("0600FFFF0100"), 10)    # Polling (応答は見ない)
        except Exception:
            pass
        time.sleep(0.2)
finally:
    clf.close()
    print("field off", flush=True)
