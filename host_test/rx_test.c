/*
 * 受信 (半ビットの取り出し → 復調) の試験。
 *   cc -O2 -o rx_test host_test/rx_test.c && ./rx_test
 *
 * ADC のサンプル列を合成し (14 fc ごと、半ビット 32 fc、位相はランダム)、DMA の代わりに
 * ランダムな量ずつリングへ書き込みながら、実機と同じ手順 (rx_x_begin → rx_x_feed を
 * 繰り返す → rx_decode) で受信する。確かめること:
 *   - LEN 2..254 のフレームが正しく復調できる (リング RXN を何周しても)
 *   - フレーム末尾の時刻 (end_idx / end_off) が合成した値と一致する
 *   - hb_off が取り出しで使った採用サンプルの位置と一致する
 *   - 取り出しが一周遅れかけたら、壊れたデータを返さず中断する (-7)
 */
#define HOST_TEST
#include <stdio.h>
#include <stdlib.h>
#include "../Core/Src/felica_poll_emu.c"

static uint32_t rng = 12345;
static uint32_t rnd(uint32_t n) { rng = rng * 1103515245u + 12345u; return (rng >> 8) % n; }

#define HI      1500
#define DEPTH   57
#define PRE_LEN 700u                        /* フレーム前の無変調サンプル数 */

static uint16_t smp[40000];                 /* 合成したサンプル列 (添字 = 絶対サンプル番号、時刻 14 fc × 番号) */
static uint32_t nsmp;

/* フレーム (LEN..データ) を合成する。ph: プリアンブル先頭の境界の位置 (0..31 fc)。戻り値: 末尾の時刻 [fc] */
static uint32_t synth(const uint8_t *p, unsigned len, uint32_t ph, int inv)
{
    uint8_t f[300];
    unsigned nb = 0;
    for (int i = 0; i < 6; i++) f[nb++] = 0x00;
    f[nb++] = 0xB2; f[nb++] = 0x4D;
    for (unsigned i = 0; i < len; i++) f[nb++] = p[i];
    const uint16_t crc = felica_crc(p, (int)len);
    f[nb++] = (uint8_t)(crc >> 8); f[nb++] = (uint8_t)crc;

    const uint32_t t0 = 14u * PRE_LEN + ph;
    const uint32_t t_end = t0 + 32u * 16u * nb;
    nsmp = (t_end + 32u * 1500u) / 14u;             /* 後ろに無変調を 1500 半ビット (ADC は止まらない) */
    for (uint32_t s = 0; s < nsmp; s++) {
        const uint32_t t = 14u * s;
        int lvl = 1;                                /* 1 = 無変調 */
        if (t >= t0 && t < t_end) {
            const uint32_t h = (t - t0) / 32u, byte = h / 16u, bit = 15u - h % 16u;
            const uint32_t enc = ((uint32_t)MT[f[byte] >> 4] << 8) | MT[f[byte] & 15u];
            lvl = (int)((enc >> bit) & 1u) ^ inv;
        }
        smp[s] = (uint16_t)((lvl ? HI : HI - DEPTH) + (int)rnd(9) - 4);
    }
    return t_end;
}

/* 実機の受信ループと同じ手順。絶対サンプル s はリング位置 (ring0 + s) & RXM に書く。
 * speed: 取り出しの速さ (ADC に対する倍率 ×100)。rx_x_feed が c サンプル読むあいだに
 *        ADC は c × 100 / speed サンプル書く */
static int hb_bad;
static int receive(uint32_t ring0, uint32_t ph, uint32_t speed, uint32_t *t_end_fw)
{
    uint32_t trig_abs = PRE_LEN;
    while (smp[trig_abs] > HI - DEPTH / 2) trig_abs++;      /* 最初の立ち下がり */
    uint32_t wr = 0;                                        /* 書き込んだサンプル数 */
    memset(rxring, 0xFF, sizeof rxring);
    const uint32_t first = trig_abs + EST_SAMPLES + 2u + rnd(600);  /* 取り出し開始時の遅れ */
    for (; wr < first; wr++) rxring[(ring0 + wr) & RXM] = smp[wr];

    const uint32_t trig = (ring0 + trig_abs) & RXM;
    /* ファームはリング位置 p のサンプルを時刻 14p (mod 32) とみなす */
    rx_x_begin(trig, (int)((14u * ring0 + 14u * PRE_LEN + ph) & 31u));
    xs_J = 0;
    xs_live = 1;
    for (;;) {
        const uint32_t g = xs_g;
        if (rx_x_feed((ring0 + wr) & RXM, DEPTH / 3)) break;
        const uint32_t c = (xs_g - g) & RXM;                   /* この呼び出しで読んだサンプル数 */
        for (uint32_t k = c * 100u / speed + 1u + rnd(8); k && wr < nsmp; k--, wr++) rxring[(ring0 + wr) & RXM] = smp[wr];
        if (wr >= nsmp && c == 0) return -100;               /* 終端が見つからない */
    }
    uint32_t end_idx = 0, end_off = 0;
    const int nb = rx_decode(trig, (ring0 + wr) & RXM, 0, &end_idx, &end_off);
    const uint32_t p0_abs = trig_abs - ((trig - xs_p0) & RXM);
    if (nb > 0) *t_end_fw = 14u * (p0_abs + end_idx) + end_off;
    /* hb_off(n) の位置のサンプルが hbx[n] と同じか (取り出し位置と計算位置の一致) */
    if (nb > 0)
        for (uint32_t n = 0; n < xs_n; n++)
            if (hbx[n] != smp[p0_abs + hb_off(n)]) { hb_bad++; break; }
    return nb;
}

int main(void)
{
    int fail = 0, total = 0;
    uint8_t p[256];

    /* 1. いろいろな長さ・位相・リング位置・遅れで正しく受信できる */
    for (int it = 0; it < 3000; it++) {
        const unsigned len = (it < 253) ? 2u + (unsigned)it : 2u + rnd(253);
        p[0] = (uint8_t)len;
        for (unsigned i = 1; i < len; i++) p[i] = (uint8_t)rnd(256);
        const uint32_t ph = rnd(32), ring0 = rnd(RXN);
        const int inv = (int)rnd(2);
        const uint32_t t_end = synth(p, len, ph, inv);
        uint32_t t_fw = 0;
        const int nb = receive(ring0, ph, 110u + rnd(200), &t_fw);   /* ADC より速い */
        total++;
        const int ok = nb == (int)len + 2 && memcmp(rxbuf, p, len) == 0 && frame_ok(rxbuf, nb) && t_fw == t_end;
        if (!ok) {
            if (fail < 10) printf("NG len %u ph %u ring0 %u inv %d: nb %d t_end %u fw %u\n", len, ph, ring0, inv, nb, t_end, t_fw);
            fail++;
        }
    }
    printf("復調: %d フレーム, %d NG, hb_off 不一致 %d\n", total, fail, hb_bad);

    /* 2. 取り出しが ADC より遅いと遅れが積み上がる。一周遅れる前に中断 (-7) するか、
     *    間に合えば正しく復調する。上書きされたデータで復調しない */
    int over_ok = 0, over_n = 0, n_abort = 0;
    for (int it = 0; it < 200; it++) {
        const unsigned len = 200u + rnd(55);
        p[0] = (uint8_t)len;
        for (unsigned i = 1; i < len; i++) p[i] = (uint8_t)rnd(256);
        const uint32_t ph = rnd(32);
        synth(p, len, ph, 0);
        uint32_t t_fw;
        const uint32_t ov0 = rxstat.overrun;
        const int nb = receive(rnd(RXN), ph, 70u + rnd(25), &t_fw);   /* ADC の 0.7〜0.95 倍 */
        over_n++;
        if (nb == -7 && rxstat.overrun == ov0 + 1u) { over_ok++; n_abort++; }
        else if (nb == (int)len + 2 && memcmp(rxbuf, p, len) == 0 && rxstat.overrun == ov0) over_ok++;
        else if (over_n - over_ok <= 5) printf("遅れ過ぎ: nb %d (len %u)\n", nb, len);
    }
    printf("遅れ過ぎ: %d 回中 %d 回 中断、%d 回 正常、%d 回 それ以外\n", over_n, n_abort, over_ok - n_abort, over_n - over_ok);

    const int bad = fail + hb_bad + (over_n - over_ok);
    printf("%s\n", bad ? "FAIL" : "OK");
    return bad != 0;
}
