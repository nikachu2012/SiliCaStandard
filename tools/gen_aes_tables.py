#!/usr/bin/env python3
"""Core/Inc/aes_tables.h (AES の S-box・逆 S-box・T 表) を作る。

  python3 tools/gen_aes_tables.py > Core/Inc/aes_tables.h
  python3 tools/gen_aes_tables.py --check     この表で組んだ AES-128 を pycryptodome と突き合わせる

S-box は GF(2^8) (x^8+x^4+x^3+x+1) の逆元にアフィン変換をかけて作る (FIPS 197 5.1.1)。
T 表は 4 バイトを 1 語 (リトルエンディアン、行 0 が下位バイト) にした列:
  AES_TE[x] = {2·S[x], S[x], S[x], 3·S[x]}
行 r のバイトの寄与は、これを 8r ビット左に回したもの (ファームの aes_encrypt)。"""
import sys


def xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = xtime(a), b >> 1
    return r


def inv(a):
    if a == 0:
        return 0
    r = 1
    for _ in range(254):                     # a^254 = a^-1
        r = mul(r, a)
    return r


def sbox():
    s = []
    for x in range(256):
        b = inv(x)
        y = b
        for i in range(1, 5):
            y ^= ((b << i) | (b >> (8 - i))) & 0xFF
        s.append(y ^ 0x63)
    return s


S = sbox()
SI = [0] * 256
for i, v in enumerate(S):
    SI[v] = i
TE = [mul(v, 2) | v << 8 | v << 16 | mul(v, 3) << 24 for v in S]
assert S[0x00] == 0x63 and S[0x53] == 0xED and SI[0x63] == 0x00


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF if n else x


def expand(key):
    w = [int.from_bytes(key[4 * i:4 * i + 4], "little") for i in range(4)]
    rc = 1
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t = rotl(t, 24)                  # RotWord (行 0 ← 行 1)
            t = S[t & 255] | S[t >> 8 & 255] << 8 | S[t >> 16 & 255] << 16 | S[t >> 24] << 24
            t ^= rc
            rc = xtime(rc)
        w.append(w[i - 4] ^ t)
    return w


def encrypt(key, blk):
    w = expand(key)
    c = [int.from_bytes(blk[4 * j:4 * j + 4], "little") ^ w[j] for j in range(4)]
    for r in range(1, 10):
        c = [TE[c[j] & 255] ^ rotl(TE[c[(j + 1) % 4] >> 8 & 255], 8) ^ rotl(TE[c[(j + 2) % 4] >> 16 & 255], 16)
             ^ rotl(TE[c[(j + 3) % 4] >> 24], 24) ^ w[4 * r + j] for j in range(4)]
    c = [(S[c[j] & 255] | S[c[(j + 1) % 4] >> 8 & 255] << 8 | S[c[(j + 2) % 4] >> 16 & 255] << 16
          | S[c[(j + 3) % 4] >> 24] << 24) ^ w[40 + j] for j in range(4)]
    return b"".join(x.to_bytes(4, "little") for x in c)


def table(name, ctype, vals, per, fmt):
    out = ["static const %s %s[%d] = {" % (ctype, name, len(vals))]
    for i in range(0, len(vals), per):
        out.append("    " + ", ".join(fmt % v for v in vals[i:i + per]) + ("," if i + per < len(vals) else ""))
    out.append("};")
    return "\n".join(out)


def main():
    if "--check" in sys.argv:
        import os
        from Crypto.Cipher import AES
        for _ in range(200):
            k, p = os.urandom(16), os.urandom(16)
            assert encrypt(k, p) == AES.new(k, AES.MODE_ECB).encrypt(p)
        print("OK (200 ブロック, pycryptodome と一致)")
        return
    print("/* tools/gen_aes_tables.py が生成。手で直さない。 (FIPS 197) */")
    print("/* AES_TE[x] = {2·S[x], S[x], S[x], 3·S[x]} をリトルエンディアンの 1 語に (行 0 が下位バイト)。 */")
    print(table("AES_SBOX", "uint8_t", S, 16, "0x%02X"))
    print()
    print(table("AES_INV_SBOX", "uint8_t", SI, 16, "0x%02X"))
    print()
    print(table("AES_TE", "uint32_t", TE, 8, "0x%08Xu"))


if __name__ == "__main__":
    main()
