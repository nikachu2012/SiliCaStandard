/* コマンド履歴 (felica_poll_emu.c「コマンド履歴」) のホスト試験。
 *   cc -Wall -O1 -fsanitize=address,undefined -o hist_test host_test/hist_test.c && ./hist_test [hist.bin]
 * メインループと同じ順に hist_cmd_begin / app_process / hist_cmd_result / hist_cmd_end を呼ぶ。
 * 引数を付けると、最後の履歴 (hist 全体) と不揮発の記録をファイルに書く (tools/silica_hist.py file の試験用):
 *   ./hist_test hist.bin nv.bin */
#ifndef HOST_TEST
#define HOST_TEST
#endif
#include <stdio.h>
#include <stdlib.h>
#include "../Core/Src/felica_poll_emu.c"

static int fails, checks;
static const uint8_t Z8[8];
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* 符号化した応答 (Manchester) を元のバイト列 (txraw と同じ並び: [8..] = LEN から) に戻したもの。
 * txraw は符号化でその場で潰れるので、試験はこちらを見る */
static uint8_t rsp[MAX_TX_RAW];
static void decode_resp(const uint8_t *enc, int ne)
{
    for (int i = 0; i < ne / 2 && i < (int)sizeof rsp; i++) {
        int hi = 0, lo = 0;
        for (int k = 0; k < 16; k++) { if (MT[k] == enc[2 * i]) hi = k; if (MT[k] == enc[2 * i + 1]) lo = k; }
        rsp[i] = (uint8_t)(hi << 4 | lo);
    }
}

/* 1 コマンド (LEN から, CRC なし)。戻り値 = 応答の LEN (0 = 無応答)。応答は rsp[8..]
 * 時間 [0.1 ms]: 検出 T、フレーム末尾 T+2、処理完了 T+4、応答の開始 T+2+24 (規定の 2.4 ms) */
static int run(const uint8_t *cmd)
{
    const uint8_t *enc;
    const uint32_t T = host_time;
    memcpy(rxbuf, cmd, cmd[0]);
    hist_cmd_begin(rxbuf, T);
    int ne = app_process(rxbuf, &enc);
    if (ne > 0) decode_resp(enc, ne);
    hist_cmd_result(rxbuf, ne, T + 4u);
    if (ne > 0) host_time = T + 2u + 24u + (256u * (uint32_t)ne + 678u) / 1356u;   /* 送り終えた時刻 */
    hist_cmd_end(ne, 1356u * 2u);
    host_time = T + 50u;
    return ne > 0 ? ne / 2 - 10 : 0;
}

static uint8_t f[MAX_RX];
static int fl;
static void hdr(uint8_t code, int with_idm)
{
    fl = 0; f[fl++] = 0; f[fl++] = code;
    if (with_idm) { memcpy(&f[fl], idm, 8); fl += 8; }
}
static void put(const void *p, int n) { memcpy(&f[fl], p, (size_t)n); fl += n; }
static void put1(uint8_t b) { f[fl++] = b; }
static int go(void) { f[0] = (uint8_t)fl; return run(f); }

static const hist_ent *last(void) { return &hist.ent[(hist.seq - 1u) % HIST_N]; }

/* Read Without Encryption, サービス FFFF, 3 バイト要素 */
static int read_ffff(unsigned first, unsigned n)
{
    hdr(0x06, 1); put1(1); put1(0xFF); put1(0xFF); put1((uint8_t)n);
    for (unsigned i = 0; i < n; i++) { put1(0x00); put1((uint8_t)(first + i)); put1((uint8_t)((first + i) >> 8)); }
    return go();
}

/* ---------------------------------------------------- 不揮発の記録 --- */

/* 待ち受けのまま dt [0.1 ms] 経つ (wait_frame と同じく 1 ms ごとに nv_poll) */
static void idle(uint32_t dt)
{
    for (uint32_t i = 0; i < dt; i += 10u) { host_time += 10u; hist_time(); nv_poll(); }
}

/* 電源が切れた (RAM が消えた) → 起動 */
static void power_cycle(void)
{
    memset(&hist, 0x5A, sizeof hist);
    host_time = 3;
    hist_boot();
}

/* 一番新しい記録 */
static const nv_rec *nv_head(void) { return NV_REC((hist.nv_pos + NV_RECS - 1u) % NV_RECS); }

static int nv_count_valid(void)
{
    int n = 0;
    for (uint32_t i = 0; i < NV_RECS; i++) n += nv_valid(NV_REC(i));
    return n;
}

static int ent_eq(const hist_ent *a, const hist_ent *b) { return memcmp(a, b, sizeof *a) == 0; }

static const uint8_t poll1[] = { 6, 0x00, 0xFF, 0xFF, 0x01, 0x00 };

static int read_blk(unsigned b)   /* サービス 0009 のブロック b (2 バイト要素) */
{
    hdr(0x06, 1); put1(1); put1(0x09); put1(0x00); put1(1); put1(0x80); put1((uint8_t)b);
    return go();
}

static void nv_tests(void)
{
    hist_ent snap[HIST_N];

    /* --- 空の不揮発メモリから起動。交信中は書かない --- */
    memset(nv_mem, 0, sizeof nv_mem);
    nv_sim_progs = nv_sim_erases = 0;
    power_cycle();
    CHECK(hist.seq == 1u && hist.boots == 1u && hist.gen == 0u && hist.nv_on && hist.restored == 0u);
    CHECK(hist.nv_next == 1u && nv_sim_progs == 1u && NV_REC(0)->e.kind == HK_BOOT);   /* 「起動」はすぐ書く */
    host_time = 1000; hist_act = 0;
    CHECK(run(poll1) == 20);
    CHECK(read_blk(0) == 29);
    CHECK(read_blk(1) == 29);
    CHECK(run(poll1) == 20);                              /* 前の Polling とはまとめない (Read を挟んだ) */
    CHECK(nv_sim_progs == 1u && hist.seq == 5u);
    hist_time(); nv_poll();                               /* 交信から 5 ms: まだ書かない */
    CHECK(nv_sim_progs == 1u && nv_op == 0u);

    /* --- 途切れたら 1 件ずつ書く (1 ページ目は空なので消さない) --- */
    idle(200);
    CHECK(nv_sim_progs == 5u && nv_sim_erases == 0u && hist.nv_next == 5u && hist.nv_pos == 5u && hist.nv_wseq == 6u);
    for (uint32_t i = 0; i < 5u; i++) {
        const nv_rec *r = NV_REC(i);
        CHECK(nv_valid(r) && r->type == NT_ENT && r->seq == i && r->wseq == i + 1u && r->gen == 0u && r->boots == 1u);
        CHECK(ent_eq(&r->e, &hist.ent[i]));
    }
    CHECK(hist.nv_err == 0u && hist.nv_lost == 0u);

    /* --- まとめて変わった件は NV_REWRITE ごとに書き直す --- */
    host_time = 20000;
    CHECK(run(poll1) == 20 && hist.seq == 5u && hist.ent[4].rep == 2u);
    idle(200);
    CHECK(nv_sim_progs == 6u && NV_REC(5)->seq == 4u && NV_REC(5)->e.rep == 2u);   /* 前の書き直しから 0.5 s 以上 */
    CHECK(run(poll1) == 20 && hist.ent[4].rep == 3u);
    idle(1000);                                           /* 0.1 s: まだ書き直さない */
    CHECK(nv_sim_progs == 6u && nv_dirty_get(4));
    idle(5000);
    CHECK(nv_sim_progs == 7u && NV_REC(6)->e.rep == 3u && !nv_dirty_get(4));
    memcpy(snap, hist.ent, sizeof snap);

    /* --- 電源が切れた: 書いた分が戻る (同じ件は新しい版) --- */
    power_cycle();
    CHECK(hist.restored == 5u && hist.seq == 6u && hist.boots == 2u && hist.gen == 0u && hist.nv_next == 6u);
    for (uint32_t i = 0; i < 5u; i++) CHECK(ent_eq(&hist.ent[i], &snap[i]));
    CHECK(hist.ent[4].rep == 3u && last()->kind == HK_BOOT && last()->rs0 == 2u && last()->why == 0u);
    CHECK(hist.nv_pos == 8u && hist.nv_wseq == 9u);
    host_time = 100;
    CHECK(run(poll1) == 20 && hist.seq == 7u);           /* 起動のあとの Polling は前の起動の分とまとめない */

    /* --- まだ書いていない件 (交信が続いていた分) は残らない --- */
    for (int i = 0; i < 3; i++) CHECK(read_blk((unsigned)i) == 29);
    power_cycle();
    CHECK(hist.seq == 7u && hist.restored == 6u && hist.boots == 3u && last()->kind == HK_BOOT);
    CHECK(hist.ent[5].kind == HK_BOOT && hist.ent[5].rs0 == 2u);          /* 交信中の 4 件 (Polling, Read ×3) は無い */
    CHECK(hist.nv_next == hist.seq && nv_head()->seq == hist.seq - 1u && nv_head()->e.kind == HK_BOOT);

    /* --- RAM が残ったままのリセット (BOR など): 書いていない件はリセット後に書く --- */
    host_time = 300;
    for (int i = 0; i < 3; i++) CHECK(read_blk((unsigned)i) == 29);
    const uint32_t s0 = hist.seq;
    hist_boot();                                          /* 残っていた 3 件と「起動」をすぐ書く */
    CHECK(hist.seq == s0 + 1u && hist.restored == 0u && hist.nv_next == hist.seq);
    memcpy(snap, hist.ent, sizeof snap);
    power_cycle();
    for (uint32_t i = 0; i < hist.seq - 1u; i++) CHECK(ent_eq(&hist.ent[i % HIST_N], &snap[i % HIST_N]));

    /* --- HardFault で止まった → 次の「起動」に印 --- */
    hist.fault = 1;
    hist_boot();
    CHECK(last()->kind == HK_BOOT && last()->result == 1u && hist.fault == 0u);

    /* --- 書き込み中に来たコマンドには印 (まとめても残る) --- */
    host_time = 1000;
    CHECK(run(poll1) == 20);
    idle(150);
    nv_op = 2; nv_sim_busy = 1;                           /* 書いている途中のふり */
    hist_act = host_time;
    CHECK(run(poll1) == 20 && (last()->sys & HS_NVBUSY) && hist.nv_busy == 1u && last()->rep == 2u);
    nv_sim_busy = 0; nv_op = 0;

    /* --- RF で不揮発の記録を読む: 中身そのまま、記録しない --- */
    {
        const uint32_t sq = hist.seq;
        CHECK(read_ffff(HIST_NVBLK, 4) == 13 + 64);
        CHECK(memcmp(&rsp[8 + 13], nv_mem, 64) == 0);
        CHECK(read_ffff(HIST_NVBLK + NV_SIZE / 16u - 1u, 1) == 29);
        CHECK(hist.seq == sq);
        CHECK(read_ffff(HIST_NVBLK + NV_SIZE / 16u, 1) == 12 && hist.seq == sq + 1u);   /* 範囲外 */
    }

    /* --- 一周する: 古いページを消して使う。戻るのは最新の HIST_N 件 --- */
    for (unsigned i = 0; i < 700u; i++) {
        CHECK(read_blk(i % 12u) == 29);
        idle(110);
    }
    CHECK(nv_sim_erases > 0u && nv_count_valid() >= (int)NV_RECS - 2 && hist.nv_next == hist.seq && hist.nv_lost == 0u);
    memcpy(snap, hist.ent, sizeof snap);
    {
        const uint32_t sq = hist.seq;
        power_cycle();
        CHECK(hist.seq == sq + 1u && hist.restored == HIST_N);
        for (uint32_t s = sq - HIST_N + 1u; s < sq; s++) CHECK(ent_eq(&hist.ent[s % HIST_N], &snap[s % HIST_N]));
    }

    /* --- 書きかけ (電源断) の記録は無視して、その前までを戻す --- */
    idle(200);
    {
        const uint32_t sq = hist.seq, pos = hist.nv_pos;
        memcpy(snap, hist.ent, sizeof snap);
        for (int i = 0; i < 2; i++) { CHECK(read_blk(3) == 29); idle(110); }   /* 2 件 (同じものはまとまるので 1 件 + 書き直し) */
        CHECK(hist.nv_pos == (pos + 1u) % NV_RECS || hist.nv_pos == (pos + 2u) % NV_RECS);
        uint8_t *torn = nv_mem + 64u * ((hist.nv_pos + NV_RECS - 1u) % NV_RECS);
        torn[40] ^= 0x10;                                 /* 最後の記録が書きかけ */
        power_cycle();
        CHECK(hist.seq == sq + 1u && hist.ent[sq % HIST_N].kind == HK_BOOT);   /* 書きかけの件は無い */
        CHECK(nv_valid(nv_head()) && nv_head()->e.kind == HK_BOOT);
        idle(300);                                        /* 書きかけの場所は飛ばして続ける */
        CHECK(hist.nv_err == 0u && hist.nv_next == hist.seq);
        const uint32_t sq2 = hist.seq;
        power_cycle();
        CHECK(hist.seq == sq2 + 1u);
    }

    /* --- 書きかけがページの前半 / 後半のどちらにあっても、飛ばして続けられる --- */
    for (unsigned par = 0; par < 2u; par++) {
        idle(6000);                                       /* 書き直しを済ませておく (最後の記録 = Read 7 にする) */
        for (unsigned k = 0; (hist.nv_pos & 1u) != par && k < 8u; k++) { CHECK(read_blk(5u + (k & 1u)) == 29); idle(150); }
        CHECK((hist.nv_pos & 1u) == par);
        CHECK(read_blk(7) == 29);
        idle(150);
        const uint32_t sq = hist.seq;
        nv_mem[64u * ((hist.nv_pos + NV_RECS - 1u) % NV_RECS) + 20u] &= 0x0Fu;   /* 書きかけ (ビットが足りない) */
        power_cycle();
        CHECK(hist.seq == sq && last()->kind == HK_BOOT);                         /* 書きかけの件 (Read 7) は無い */
        CHECK(hist.ent[(sq - 2u) % HIST_N].kind != 0u && hist.ent[(sq - 2u) % HIST_N].cmd[7] != 7u);
        for (int i = 0; i < 3; i++) { CHECK(read_blk((unsigned)i) == 29); idle(150); }
        const uint32_t sq2 = hist.seq;
        memcpy(snap, hist.ent, sizeof snap);
        power_cycle();
        CHECK(hist.seq == sq2 + 1u && hist.nv_err == 0u);
        for (uint32_t s = sq2 - 4u; s < sq2; s++) CHECK(ent_eq(&hist.ent[s % HIST_N], &snap[s % HIST_N]));
    }

    /* --- RF で消す: 印をすぐ書く。電源が切れても消えたまま (起動回数は残る) --- */
    {
        const uint16_t b = hist.boots;
        const uint32_t g = hist.gen, w0 = hist.nv_wseq;
        hdr(0x08, 1); put1(1); put1(0xFF); put1(0xFF); put1(1); put1(0x00); put1((uint8_t)HIST_BLK); put1((uint8_t)(HIST_BLK >> 8)); put(Z8, 8); put(Z8, 8);
        CHECK(go() == 12 && rsp[8 + 10] == 0);
        CHECK(hist.seq == 0u && hist.gen == g + 1u && hist.nv_wseq == w0 + 1u && nv_head()->type == NT_CLEAR && nv_head()->gen == g + 1u);
        power_cycle();
        CHECK(hist.seq == 1u && hist.gen == g + 1u && hist.boots == b + 1u && hist.restored == 0u);
        host_time = 1000;
        CHECK(run(poll1) == 20);
        idle(200);
        power_cycle();
        CHECK(hist.seq == 3u && hist.restored == 2u && hist.ent[1].kind == HK_CMD && hist.gen == g + 1u);
    }

    /* --- 消去の印が書けなかった → RAM が残ったリセットのあとで書く --- */
    {
        const uint32_t g = hist.gen;
        hist_act = host_time;
        nv_sim_failn = 3; nv_sim_failerr = 0x100u;       /* 書き込みが失敗する (WRPERR) */
        hist_clear(1);
        nv_clear_now();
        CHECK(hist.nv_err >= 1u && nv_marker == 1u && hist.nv_sr == 0x1u);
        host_time = 1000;
        CHECK(run(poll1) == 20);
        nv_sim_failn = 1;
        hist_boot();                                      /* RAM は残っている。1 回失敗してから書く */
        CHECK(nv_marker == 0u && hist.nv_next == hist.seq);
        power_cycle();
        CHECK(hist.gen == g + 1u && hist.restored == 2u && hist.ent[0].kind == HK_CMD && hist.ent[1].kind == HK_BOOT);
    }

    /* --- 書く前に押し出された件は数える --- */
    host_time = 1000;
    hist_act = host_time;
    {
        const uint32_t n0 = hist.nv_next;
        for (unsigned i = 0; i < HIST_N + 10u; i++) CHECK(read_blk(i % 12u) == 29);
        const uint32_t sq = hist.seq;
        idle(1000);
        CHECK(hist.nv_lost == sq - HIST_N - n0 && hist.nv_next == hist.seq);
    }

    /* --- 書けない (エラーが続く) → この起動の間はあきらめる --- */
    {
        const uint16_t e0 = hist.nv_err;
        CHECK(read_blk(1) == 29);
        nv_sim_failn = 1000; nv_sim_failerr = 0x200u;    /* PGAERR が続く */
        idle(1000);
        CHECK(hist.nv_on == 0u && hist.nv_err == e0 + NV_FAIL_MAX && hist.nv_sr == 0x2u);
        nv_sim_failn = 0;
        const unsigned p0 = nv_sim_progs;
        idle(500);
        CHECK(nv_sim_progs == p0);
        power_cycle();                                    /* 次の起動ではまた使う */
        CHECK(hist.nv_on == 1u);
    }

    /* --- プログラムが bank 2 にかかっている → 使わない (戻さない・書かない) --- */
    nv_sim_noregion = 1;
    power_cycle();
    CHECK(hist.nv_on == 0u && hist.seq == 1u && hist.restored == 0u);
    {
        const unsigned p0 = nv_sim_progs, e0 = nv_sim_erases;
        CHECK(run(poll1) == 20);
        idle(500);
        CHECK(nv_sim_progs == p0 && nv_sim_erases == e0);
    }
    nv_sim_noregion = 0;
    power_cycle();
    CHECK(hist.nv_on == 1u && hist.restored > 0u);
}

int main(int argc, char **argv)
{
    memset(fs_mem, 0xFF, sizeof fs_mem);                 /* 未フォーマット → 初期値で発行 */
    fs_boot();
    prebuild_responses();

    /* --- 起動 (RAM は壊れている前提) --- */
    memset(&hist, 0xA5, sizeof hist);
    hist_boot();
    CHECK(hist.magic == HIST_MAGIC && hist.seq == 1u && hist.boots == 1u && !hist.pending);
    CHECK(last()->kind == HK_BOOT && last()->rs0 == 1u);
    CHECK(sizeof hist == HIST_HDR + 32u * (HIST_N + 1u) && HIST_BLOCKS == sizeof hist / 16u);
    CHECK(hist.nv_on == 1u && hist.nv_wseq == 2u && hist.nv_pos == 1u && hist.nv_next == 1u && hist.restored == 0u);

    /* --- Polling ×3 はまとまる。誤検出の数も足される --- */
    host_time = 100;
    hist.noise = 2;
    static const uint8_t poll[] = { 6, 0x00, 0xFF, 0xFF, 0x01, 0x00 };
    CHECK(run(poll) == 20);
    hist.noise = 3;
    CHECK(run(poll) == 20);
    CHECK(run(poll) == 20);
    CHECK(hist.seq == 2u);
    CHECK(last()->kind == HK_CMD && last()->result == HR_RESP && last()->rep == 3u && last()->rlen == 20u);
    CHECK(last()->t == 102u && last()->span == 10u && last()->noise == 5u && last()->prep == 2u && last()->rdt == 24u);
    CHECK(last()->cmd[0] == 6 && last()->cmd[1] == 0x00 && last()->cmd[2] == 0xFF && last()->cmd[4] == 0x01);

    /* --- System Code を替えながらの Polling も、末尾の Polling の中でまとまる --- */
    static const uint8_t poll_12fc[] = { 6, 0x00, 0x12, 0xFC, 0x01, 0x00 };
    static const uint8_t poll_12ff[] = { 6, 0x00, 0x12, 0xFF, 0x00, 0x03 };
    for (int i = 0; i < 5; i++) { CHECK(run(poll_12fc) == 20); CHECK(run(poll_12ff) == 18); CHECK(run(poll) == 20); }
    CHECK(hist.seq == 4u);
    CHECK(hist.ent[1].rep == 8u && hist.ent[2].rep == 5u && hist.ent[3].rep == 5u);
    CHECK(hist.ent[2].cmd[3] == 0xFC && hist.ent[3].cmd[3] == 0xFF && hist.ent[3].cmd[5] == 3);
    hdr(0x0C, 1);                                         /* Polling 以外が挟まると、その前とはまとめない */
    CHECK(go() == 13);
    CHECK(run(poll) == 20 && hist.seq == 6u && last()->rep == 1u);
    hist.noise = 0;

    /* --- 無応答の理由 --- */
    static const uint8_t poll_bad_sc[] = { 6, 0x00, 0x12, 0x34, 0x00, 0x00 };
    CHECK(run(poll_bad_sc) == 0);
    CHECK(last()->result == HR_NORESP && last()->why == NR_SYSTEM && hist.seq == 7u);
    CHECK(last()->prep == 2u && last()->rdt == 2u);              /* 無応答: rdt = 処理を終えるまで */

    hdr(0x06, 1); f[2] ^= 0x01; put1(1); put1(0xFF); put1(0xFF); put1(1); put1(0x80); put1(0);
    CHECK(go() == 0);
    CHECK(last()->why == NR_IDM);

    hdr(0x20, 1);
    CHECK(go() == 0 && last()->why == NR_CMD);
    hdr(0x07, 1);
    CHECK(go() == 0 && last()->why == NR_CMD);
    hdr(0x04, 1); put1(0);                                /* Request Response に余分なバイト */
    CHECK(go() == 0 && last()->why == NR_FORMAT);

    hdr(0x12, 1); put(Z8, 8);                             /* Authentication1 なしの Authentication2 */
    CHECK(go() == 0 && last()->why == NR_NOAUTH1);

    hdr(0x10, 1); put1(1); put1(0x00); put1(0x00); put1(1); put1(0x08); put1(0x10); put(Z8, 8);   /* 無いサービス 1008 */
    CHECK(go() == 0 && last()->why == NR_NODE);
    hdr(0x10, 1); put1(1); put1(0x00); put1(0x00); put1(1); put1(0x0B); put1(0x00); put(Z8, 8);   /* 鍵なし (000B) だけ */
    CHECK(go() == 0 && last()->why == NR_KEYLIST);

    hdr(0x14, 0); put(Z8, 8); put(Z8, 8); put(Z8, 8);      /* 認証なしの暗号化 Read */
    CHECK(go() == 0 && last()->why == NR_NOAUTH);
    CHECK(last()->sys == 0u);                             /* 復号していない */

    /* --- 応答あり: Status Flag と中身 --- */
    hdr(0x06, 1); put1(1); put1(0x09); put1(0x00); put1(1); put1(0x80); put1(0x03);
    CHECK(go() == 29);
    CHECK(last()->rdt == 24u);
    CHECK(last()->result == HR_RESP && last()->rs0 == 0x00 && last()->rs1 == 0x00 && last()->sys == 0u);
    CHECK(last()->cmd[0] == 16 && last()->cmd[1] == 0x06 && last()->cmd[2] == 1 && last()->cmd[3] == 0x09 &&
          last()->cmd[6] == 0x80 && last()->cmd[7] == 0x03 && last()->cmd[8] == 0);
    hdr(0x06, 1); put1(1); put1(0x09); put1(0x00); put1(1); put1(0x80); put1(0x40);   /* ブロック番号外 */
    CHECK(go() == 12);
    CHECK(last()->rs0 == 0x01 && last()->rs1 == SF2_BLOCK_NUMBER);
    hdr(0x06, 1); put1(1); put1(0x0B); put1(0x00); put1(1); put1(0x80); put1(0x03);   /* 2 回目は別のサービス */
    CHECK(go() == 29 && last()->cmd[3] == 0x0B);

    /* --- 受信の失敗 --- */
    rxstat.last_D = 77; rxstat.last_J = 300;
    hist.noise = 1;
    hist_rxerr(HE_NOSYNC, host_time);
    hist_rxerr(HE_NOSYNC, host_time + 30u);
    CHECK(last()->kind == HK_RXERR && last()->result == HE_NOSYNC && last()->rep == 2u && last()->noise == 1u);
    CHECK(last()->rdt == 77u && last()->prep == 255u && last()->span == 3u);
    static const uint8_t crcbad[] = { 16, 0x06, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0x09, 0x00, 1, 0x80, 0x00 };
    memcpy(rxbuf, crcbad, sizeof crcbad);
    hist_rxerr(HE_CRC, host_time);
    CHECK(last()->result == HE_CRC && last()->cmd[1] == 0x06 && last()->cmd[2] == 1 && last()->cmd[3] == 0x09);
    rxbuf[0] = 0xFF;
    hist_rxerr(HE_BADLEN, host_time);
    CHECK(last()->result == HE_BADLEN && last()->why == 0xFF);

    /* --- RF での読み出し: 中身はそのまま、読み出し自身は記録しない --- */
    uint8_t snap[sizeof hist];
    const uint32_t seq0 = hist.seq;
    hist.noise = 4;
    memcpy(snap, &hist, sizeof hist);
    for (unsigned k = 0; k < HIST_BLOCKS; k += 12u) {
        const unsigned n = (HIST_BLOCKS - k < 12u) ? HIST_BLOCKS - k : 12u;
        CHECK(read_ffff(HIST_BLK + k, n) == 13 + 16 * (int)n);
        const uint8_t *d = &rsp[8];
        CHECK(d[10] == 0 && d[11] == 0 && d[12] == n);
        for (unsigned i = 0; i < n; i++) {
            const unsigned off = 16u * (k + i);
            if (off == 0u) {                              /* 見出し: now と pending は動く */
                CHECK(memcmp(&d[13 + 16 * i], &snap[off], 8) == 0);
                CHECK(memcmp(&d[13 + 16 * i + 12], &snap[off + 12], 2) == 0);
            } else if (off < HIST_HDR) {
                CHECK(memcmp(&d[13 + 16 * i], &snap[off], 16) == 0);
            } else if (off < HIST_HDR + 32u) {
                /* cur = 読み出しのコマンド自身 */
            } else CHECK(memcmp(&d[13 + 16 * i], &snap[off], 16) == 0);
        }
    }
    CHECK(hist.seq == seq0 && hist.noise == 4u && !hist.pending);
    CHECK(read_ffff(HIST_BLK + HIST_BLOCKS, 1) == 12 && rsp[8 + 11] == SF2_BLOCK_NUMBER);   /* 範囲外は記録される */
    CHECK(hist.seq == seq0 + 1u && last()->rs1 == SF2_BLOCK_NUMBER);

    /* --- 処理中に止まった → 次の起動で cur がリングに入る --- */
    hdr(0x0C, 1); f[0] = (uint8_t)fl;
    memcpy(rxbuf, f, (size_t)fl);
    hist_cmd_begin(rxbuf, host_time);
    hist_boot();
    CHECK(hist.boots == 2u && !hist.pending);
    CHECK(hist.ent[(hist.seq - 2u) % HIST_N].kind == HK_CMD && hist.ent[(hist.seq - 2u) % HIST_N].result == HR_PENDING &&
          hist.ent[(hist.seq - 2u) % HIST_N].cmd[1] == 0x0C);
    CHECK(last()->kind == HK_BOOT && last()->rs0 == 2u);

    /* --- 一周: 最後の HIST_N 件が残る --- */
    for (unsigned i = 0; i < 50u; i++) {
        hdr(0x06, 1); put1(1); put1(0xFF); put1(0xFF); put1(1); put1(0x80); put1((uint8_t)(i % 12u));
        CHECK(go() == 29);
    }
    CHECK(last()->cmd[7] == 49u % 12u && hist.ent[hist.seq % HIST_N].cmd[7] == (50u - HIST_N) % 12u);

    /* 最後に履歴をファイルへ (silica_hist.py の試験用) */
    if (argc > 1) {
        FILE *o = fopen(argv[1], "wb");
        fwrite(&hist, 1, sizeof hist, o);
        fclose(o);
    }

    /* --- 消去: 起動回数は残す。消すコマンド自身も記録しない --- */
    hdr(0x08, 1); put1(1); put1(0xFF); put1(0xFF); put1(1); put1(0x00); put1((uint8_t)HIST_BLK); put1((uint8_t)(HIST_BLK >> 8)); put(Z8, 8); put(Z8, 8);
    CHECK(go() == 12 && rsp[8 + 10] == 0);
    CHECK(hist.seq == 0u && hist.boots == 2u && hist.magic == HIST_MAGIC);
    CHECK(run(poll) == 20 && hist.seq == 1u);

    /* --- 見出しが壊れていたら不揮発の記録から (ここでは消去の印だけ: 消したあとの Polling は書いていない) --- */
    hist.check ^= 1u;
    hist_boot();
    CHECK(hist.seq == 1u && last()->kind == HK_BOOT && hist.boots == 3u && hist.gen == 1u && hist.restored == 0u);

    nv_tests();
    if (argc > 2) {
        FILE *o = fopen(argv[2], "wb");
        fwrite(nv_mem, 1, sizeof nv_mem, o);
        fclose(o);
    }

    printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
