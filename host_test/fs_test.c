/* ブロック構造 (EEPROM) とコマンド処理のホスト試験。
 *   cc -Wall -O1 -fsanitize=address,undefined -o fs_test fs_test.c && ./fs_test [image.bin [fast.bin]]
 * image.bin: tools/silica_fs.py format --image で作ったイメージ (tools/example_layout.txt のもの)
 * fast.bin : 同じく tools/example_fast_layout.txt (高速書き込み = 二重化ブロック) のもの */
#ifndef HOST_TEST
#define HOST_TEST
#endif
#include <stdio.h>
#include <stdlib.h>
#include "../Core/Src/felica_poll_emu.c"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static uint8_t rsp[256];                 /* 応答 (LEN から) */
static int     rlen;                     /* 0 = 無応答 */

/* コマンド (コード + IDm 以降の中身) を送り、応答を rsp に復号する */
static int xfer_raw(const uint8_t *body, int n)
{
    uint8_t p[80];
    const uint8_t *enc;
    p[0] = (uint8_t)(n + 1);
    memcpy(p + 1, body, (size_t)n);
    int ne = app_process(p, &enc);
    rlen = 0;
    if (ne <= 0) return 0;
    uint8_t raw[256];
    for (int i = 0; i < ne / 2; i++) {
        int hi = -1, lo = -1;
        for (int k = 0; k < 16; k++) { if (MT[k] == enc[2 * i]) hi = k; if (MT[k] == enc[2 * i + 1]) lo = k; }
        CHECK(hi >= 0 && lo >= 0);
        raw[i] = (uint8_t)(hi << 4 | lo);
    }
    CHECK(raw[6] == 0xB2 && raw[7] == 0x4D);
    rlen = raw[8];
    memcpy(rsp, raw + 8, (size_t)rlen + 2);
    CHECK(frame_ok(rsp, rlen + 2));
    return rlen;
}

static uint8_t sysnib;                   /* 相手にするシステム番号 (送る IDm の上位ニブルに足す) */

static int xfer(int cmd, const uint8_t *data, int n)
{
    uint8_t b[80];
    b[0] = (uint8_t)cmd;
    memcpy(b + 1, idm, 8);
    b[1] = (uint8_t)(b[1] + (sysnib << 4));
    memcpy(b + 9, data, (size_t)n);
    return xfer_raw(b, n + 9);
}

/* 1 ブロック読む。戻り値 = Status Flag 2 (0 = 成功, -1 = 無応答)。num >= 0x100 は 3 バイト要素 */
static int rd(unsigned svc, unsigned num, uint8_t *out)
{
    uint8_t c[8] = { 1, (uint8_t)svc, (uint8_t)(svc >> 8), 1, 0x80, (uint8_t)num, (uint8_t)(num >> 8) };
    int n = 6;
    if (num > 0xFF) { c[4] = 0x00; n = 7; }
    if (!xfer(0x06, c, n)) return -1;
    if (rsp[10] == 0 && out) { CHECK(rlen == 29 && rsp[12] == 1); memcpy(out, rsp + 13, 16); }
    return rsp[10] ? rsp[11] : 0;
}

static int wr(unsigned svc, unsigned num, const uint8_t *data)
{
    uint8_t c[24] = { 1, (uint8_t)svc, (uint8_t)(svc >> 8), 1, 0x80, (uint8_t)num, (uint8_t)(num >> 8) };
    int n = 6;
    if (num > 0xFF) { c[4] = 0x00; n = 7; }
    memcpy(c + n, data, 16);
    if (!xfer(0x08, c, n + 16)) return -1;
    return rsp[10] ? rsp[11] : 0;
}

/* Search Service Code。戻り値: コード (エリアは *end に終端)、無ければ 0xFFFF */
static unsigned search(unsigned idx, int *end)
{
    uint8_t c[2] = { (uint8_t)idx, (uint8_t)(idx >> 8) };
    CHECK(xfer(0x0A, c, 2));
    *end = (rlen == 14) ? (rsp[12] | rsp[13] << 8) : -1;
    return rsp[10] | (unsigned)rsp[11] << 8;
}

static unsigned keyver(unsigned code)
{
    uint8_t c[3] = { 1, (uint8_t)code, (uint8_t)(code >> 8) };
    CHECK(xfer(0x02, c, 3) == 13);
    return rsp[11] | (unsigned)rsp[12] << 8;
}

static void fill(uint8_t *d, unsigned seed) { for (int i = 0; i < 16; i++) d[i] = (uint8_t)(seed * 31u + (unsigned)i * 7u + 1u); }

static void boot(void) { fs_boot(); prebuild_responses(); sysnib = 0; }

/* ---- 1. 未フォーマット → 初期状態 ---- */
static void test_default(void)
{
    uint8_t a[16], b[16];
    int end;
    memset(fs_mem, 0, sizeof fs_mem);
    boot();
    CHECK(fs_nsys == 1 && fs_nuser == 12 && fs_nmg == 6);
    CHECK(memcmp(fs_mem[FS_B_INFO], "SiC2", 4) == 0);
    CHECK(memcmp(fs_mem[FS_B_MFG], DEF_IDM, 8) == 0 && memcmp(fs_mem[FS_B_MFG] + 8, DEF_PMM, 8) == 0);

    const uint8_t poll[] = { 0x00, 0x12, 0xFC, 0x01, 0x00 };
    CHECK(xfer_raw(poll, 5) == 20 && rsp[1] == 0x01 && memcmp(rsp + 2, DEF_IDM, 8) == 0 && rsp[18] == 0x12 && rsp[19] == 0xFC);
    const uint8_t poll2[] = { 0x00, 0x00, 0x03, 0x00, 0x00 };
    CHECK(xfer_raw(poll2, 5) == 0);
    const uint8_t pollw[] = { 0x00, 0xFF, 0xFF, 0x00, 0x00 };
    CHECK(xfer_raw(pollw, 5) == 18);

    CHECK(xfer(0x0C, 0, 0) == 13 && rsp[10] == 1 && rsp[11] == 0x12 && rsp[12] == 0xFC);
    CHECK(search(0, &end) == 0x0000 && end == 0xFFFE);
    CHECK(search(1, &end) == 0x0009 && end == -1);
    CHECK(search(2, &end) == 0x000B);
    CHECK(search(3, &end) == 0xFFFF);
    CHECK(keyver(0x0009) == 0 && keyver(0x0000) == 0 && keyver(0xFFFF) == 0 && keyver(0x1234) == 0xFFFF);

    CHECK(rd(0x000B, 0, a) == 0 && a[0] == 0x10 && a[4] == 11 && a[10] == 1);
    CHECK(rd(0x000B, 1, a) == 0 && a[0] == 0xD1 && a[3] == 'U');
    fill(b, 1);
    CHECK(wr(0x000B, 5, b) == SF2_ACCESS);               /* 読み出し専用 */
    CHECK(wr(0x0009, 5, b) == 0);
    CHECK(rd(0x000B, 5, a) == 0 && memcmp(a, b, 16) == 0);   /* オーバーラップ */
    CHECK(rd(0x0009, 12, a) == SF2_BLOCK_NUMBER);
    CHECK(rd(0x100B, 0, a) == SF2_NO_SUCH_NODE);
    CHECK(rd(0x0000, 0, a) == SF2_NO_SUCH_NODE);         /* エリアは読めない */
    CHECK(rd(0xFFFF, 5, a) == 0 && memcmp(a, b, 16) == 0);
    CHECK(rd(0xFFFF, 12, a) == SF2_BLOCK_NUMBER);

    /* 管理ブロックをそのまま読む */
    CHECK(rd(0xFFFF, 0x8000 + FS_B_MFG, a) == 0 && memcmp(a, DEF_IDM, 8) == 0);
    CHECK(rd(0xFFFF, 0x8000 + FS_B_MFG - 2, a) == 0 && a[0] == 0x12 && a[1] == 0xFC && a[12] == 3);     /* システム定義 */
    CHECK(rd(0xFFFF, 0x8000 + FS_B_MFG - 3, a) == 0 && a[0] == 0 && a[2] == 0xFE && a[3] == 0xFF && a[4] == 12);
    CHECK(rd(0xFFFF, 0x8000 + FS_B_MFG - 4, a) == 0 && a[0] == 0x09 && a[2] == 0 && a[4] == 12);
    CHECK(rd(0xFFFF, 0x8000 + FS_B_INFO + 1, a) == SF2_BLOCK_NUMBER);

    /* 12 ブロックまとめて読む / サービス 2 個を混ぜる */
    uint8_t c[40] = { 2, 0x0B, 0x00, 0x09, 0x00, 12 };
    for (int i = 0; i < 12; i++) { c[6 + 2 * i] = (uint8_t)(0x80 | (i & 1)); c[7 + 2 * i] = (uint8_t)i; }
    CHECK(xfer(0x06, c, 30) == 13 + 192 && rsp[10] == 0 && memcmp(rsp + 13 + 16 * 5, b, 16) == 0);
    c[6] = 0x82;                                         /* リスト順 2 は無い */
    CHECK(xfer(0x06, c, 30) == 12 && rsp[11] == SF2_LIST_ORDER);
    c[6] = 0x90;                                         /* アクセスモード */
    CHECK(xfer(0x06, c, 30) == 12 && rsp[11] == SF2_BLOCK_LIST);

    /* 違う IDm には答えない */
    idm[7] ^= 1; CHECK(rd(0x000B, 0, a) != -1); idm[7] ^= 1;      /* (xfer は idm を使うので一致する) */
    uint8_t bad[16] = { 0x06, 9, 9, 9, 9, 9, 9, 9, 9, 1, 0x0B, 0, 1, 0x80, 0 };
    CHECK(xfer_raw(bad, 15) == 0);
}

/* ---- 2. SiliCa の check.py と同じことをする ---- */
static void test_silica(void)
{
    uint8_t d[16], r[16];
    srand(1);
    for (int round = 0; round < 300; round++) {
        static const uint8_t list[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x83, 0x84, 0x85 };
        for (unsigned k = 0; k < sizeof list; k++) {
            const unsigned b = list[k];
            for (int i = 0; i < 16; i++) d[i] = (uint8_t)rand();
            if (b >= 0x84) for (int i = 0; i < 8; i += 2) if (!(d[i] | d[i + 1])) d[i] = 1;   /* 0000 は終端 */
            CHECK(wr(0xFFFF, b, d) == 0);
            CHECK(rd(0xFFFF, b, r) == 0);
            CHECK(memcmp(r, d, b < 0x84 ? 16 : 8) == 0);
            CHECK(fs_nsys == 4 || b != 0x85);
            CHECK(fs_nsys >= 1 && fs_nuser == 12);
        }
        /* 2 番目以降のシステムも同じノードとブロックを見る */
        uint8_t s0[16], s1[16];
        CHECK(rd(0xFFFF, 0x84, s0) == 0);
        sysnib = 2;
        CHECK(rd(0xFFFF, 0x84, s1) == 0 && memcmp(s0, s1, 16) == 0);
        CHECK(rd(0xFFFF, 3, s1) == 0);
        sysnib = 0;
        CHECK(rd(0xFFFF, 3, s0) == 0 && memcmp(s0, s1, 16) == 0);
        if (round % 50 == 0) { uint8_t keep[8]; memcpy(keep, idm, 8); boot(); CHECK(fs_nsys == 4 && memcmp(keep, idm, 8) == 0); }
    }
    /* write.py sys 8000 C000 / ser 100B 200B 300B / idm */
    uint8_t sy[16] = { 0x80, 0x00, 0xC0, 0x00 }, sv[16] = { 0x0B, 0x10, 0x0B, 0x20, 0x0B, 0x30 };
    uint8_t id[16] = { 0x01, 0x2E, 1, 2, 3, 4, 5, 6, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    int end;
    CHECK(wr(0xFFFF, 0x83, id) == 0 && memcmp(idm, id, 8) == 0);
    CHECK(wr(0xFFFF, 0x85, sy) == 0 && wr(0xFFFF, 0x84, sv) == 0);
    CHECK(fs_nsys == 2 && fs_nmg == 1 + 2 * (3 + 3));
    CHECK(xfer(0x0C, 0, 0) == 15 && rsp[10] == 2 && rsp[11] == 0x80 && rsp[13] == 0xC0);
    const uint8_t poll[] = { 0x00, 0xC0, 0x00, 0x01, 0x00 };
    CHECK(xfer_raw(poll, 5) == 20 && rsp[2] == 0x11 && rsp[18] == 0xC0);
    sysnib = 1;
    CHECK(search(2, &end) == 0x200B && search(4, &end) == 0xFFFF);
    CHECK(rd(0x300B, 3, d) == 0 && wr(0x300B, 3, d) == SF2_ACCESS);
    sysnib = 2;
    CHECK(rd(0x300B, 3, d) == -1);                       /* システム 2 は無い */
    sysnib = 15;
    CHECK(rd(0x300B, 3, d) == -1);
    sysnib = 0;
}

/* ---- 3. 旧形式 ("SiC1") からの引き継ぎ ---- */
static void test_migrate(void)
{
    uint8_t *o = fs_mem[FS_B_OLD], r[16];
    int end;
    for (unsigned i = 0; i < sizeof fs_mem; i++) ((uint8_t *)fs_mem)[i] = (uint8_t)(i * 13u);
    memset(fs_mem[FS_B_INFO], 0, 16);
    memcpy(o, "SiC1", 4);
    const uint8_t id[16] = { 0x01, 0x2E, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0, 0xF1, 0, 0, 0, 0x8B, 0xFF, 0 };
    const uint8_t sy[8] = { 0x12, 0xFC, 0x88, 0xB4 }, sv[8] = { 0x09, 0x00, 0x0B, 0x00, 0x4B, 0x49 };
    memcpy(o + 4, id, 16); memcpy(o + 20, sy, 8); memcpy(o + 28, sv, 8);
    for (int i = 0; i < 12 * 16; i++) o[36 + i] = (uint8_t)(200 - i);
    boot();
    CHECK(fs_nsys == 2 && fs_nuser == 12 && memcmp(idm, id, 8) == 0);
    CHECK(memcmp(fs_mem[FS_B_MFG], id, 16) == 0);
    CHECK(search(3, &end) == 0x494B);
    for (unsigned b = 0; b < 12; b++) { CHECK(rd(0x000B, b, r) == 0 && r[0] == (uint8_t)(200 - 16 * b) && r[15] == (uint8_t)(200 - 16 * b - 15)); }
    /* 2 回目の起動では何も書かない */
    uint8_t snap[sizeof fs_mem];
    memcpy(snap, fs_mem, sizeof fs_mem);
    boot();
    CHECK(memcmp(snap, fs_mem, sizeof fs_mem) == 0);

    /* 構造だけ壊れた場合: 製造 ID は残して初期状態に */
    fs_mem[FS_B_INFO][7] = 0x7F;
    boot();
    CHECK(fs_nsys == 1 && fs_nmg == 6 && memcmp(idm, id, 8) == 0 && search(1, &end) == 0x0009);
}

/* ---- 4. silica_fs.py が作ったイメージ (tools/example_layout.txt) ---- */
static void test_image(const char *path)
{
    FILE *f = fopen(path, "rb");
    uint8_t a[16], b[16];
    int end;
    if (!f || fread(fs_mem, 1, sizeof fs_mem, f) != sizeof fs_mem) { printf("FAIL: cannot read %s\n", path); fails++; return; }
    fclose(f);
    uint8_t snap[sizeof fs_mem];
    memcpy(snap, fs_mem, sizeof fs_mem);
    boot();
    CHECK(memcmp(snap, fs_mem, sizeof fs_mem) == 0);     /* そのまま通る (作り直さない) */
    CHECK(fs_nsys == 2 && fs_nuser == 4 + 2 + 3 + (1 + 5) + 2);

    static const struct { unsigned code; int end; } want[] = {
        { 0x0000, 0xFFFE }, { 0x1000, 0x1FFF }, { 0x1008, -1 }, { 0x100A, -1 }, { 0x1108, -1 }, { 0x110A, -1 },
        { 0x2009, -1 }, { 0x200B, -1 }, { 0x300D, -1 }, { 0x300F, -1 }, { 0xFFFF, -1 } };
    for (unsigned i = 0; i < sizeof want / sizeof want[0]; i++) { CHECK(search(i, &end) == want[i].code && end == want[i].end); }

    /* 鍵付きサービスは Without Encryption では読めない */
    CHECK(rd(0x1008, 0, a) == SF2_ACCESS && wr(0x100A, 0, a) == SF2_ACCESS);
    /* サービスごとに別のユーザーブロック */
    fill(b, 7);
    CHECK(wr(0x2009, 0, b) == 0 && wr(0x2009, 2, b) == 0 && wr(0x2009, 3, b) == SF2_BLOCK_NUMBER);
    CHECK(rd(0x200B, 0, a) == 0 && memcmp(a, b, 16) == 0);
    CHECK(memcmp(fs_mem[6], b, 16) == 0 && memcmp(fs_mem[8], b, 16) == 0);       /* 4 + 2 の次から 3 個 */
    CHECK(rd(0xFFFF, 6, a) == 0 && memcmp(a, b, 16) == 0);

    /* サイクリック (5 ブロック): ブロック 0 が最新。読み出し専用側からも同じ順に見える */
    for (unsigned k = 1; k <= 7; k++) { fill(b, 100 + k); CHECK(wr(0x300D, 0, b) == 0); }
    for (unsigned i = 0; i < 5; i++) {
        fill(b, 107 - i);
        CHECK(rd(0x300D, i, a) == 0 && memcmp(a, b, 16) == 0);
        CHECK(rd(0x300F, i, a) == 0 && memcmp(a, b, 16) == 0);
    }
    CHECK(wr(0x300F, 0, b) == SF2_ACCESS);
    boot();                                              /* 最新位置は電源を切っても残る */
    fill(b, 107);
    CHECK(rd(0x300F, 0, a) == 0 && memcmp(a, b, 16) == 0);

    /* システム 1 */
    const uint8_t poll[] = { 0x00, 0xFE, 0x00, 0x01, 0x00 };
    CHECK(xfer_raw(poll, 5) == 20 && (rsp[2] >> 4) == 1);
    sysnib = 1;
    CHECK(search(1, &end) == 0x0009 && search(2, &end) == 0xFFFF);
    fill(b, 9);
    CHECK(wr(0x0009, 1, b) == 0 && memcmp(fs_mem[16], b, 16) == 0);
    CHECK(rd(0x2009, 0, a) == SF2_NO_SUCH_NODE);         /* システム 0 のサービスは見えない */
    sysnib = 0;
    CHECK(rd(0x0009, 0, a) == SF2_NO_SUCH_NODE);

    /* 管理ブロックをそのまま書いて発行し直す: 途中で構造が壊れても保守アクセスは生きている */
    memset(a, 0, 16);
    CHECK(wr(0xFFFF, 0x8000 + FS_B_INFO, a) == 0 && fs_nsys == 0);
    CHECK(rd(0x2009, 0, a) == SF2_NO_SUCH_NODE && rd(0xFFFF, 0x8000 + FS_B_MFG, a) == 0);
    const uint8_t pollw[] = { 0x00, 0xFF, 0xFF, 0x01, 0x00 };
    CHECK(xfer_raw(pollw, 5) == 20 && rsp[18] == 0xFF);
    CHECK(wr(0xFFFF, 0x8000 + FS_B_INFO, snap + 16 * FS_B_INFO) == 0 && fs_nsys == 2);
    CHECK(rd(0x200B, 0, a) == 0);
}

/* ---- 6. 高速書き込み (二重化ブロックと予備) ---- */
static void clean(void) { while (db_left && !ee_dead) db_step(); }   /* 待ち受け中の片付けを最後まで (電源が切れたら止まる) */
static void power_on(void) { ee_budget = -1; ee_dead = 0; boot(); }

/* ユーザーブロック全部の今の中身 (ud_blk) */
static void logical(uint8_t (*out)[16]) { for (unsigned b = 0; b < fs_nuser; b++) memcpy(out[b], ud_blk(b), 16); }

static int same_except(uint8_t (*a)[16], uint8_t (*b)[16], unsigned skip)
{
    for (unsigned i = 0; i < fs_nuser; i++)
        if (i != skip && memcmp(a[i], b[i], 16) != 0) return 0;
    return 1;
}

/* 片付けが済んでいる: 今の中身でない予備は札も中身も 0。札のある予備の数を返す */
static unsigned pool_clean_ok(void)
{
    unsigned live = 0;
    for (unsigned s = 0; s < db_p; s++) {
        const uint32_t v = db_tag(s);
        if (v && db_map[v & 0xFFu] == s) { live++; continue; }
        CHECK(fs_word(DB_TAGBLK(s), s & 3u) == 0);
        for (unsigned w = 0; w < 4; w++) CHECK(fs_word(DB_SLOT(s), w) == 0);
    }
    return live;
}

static void put_tag(unsigned s, uint32_t m) { memcpy(fs_mem[DB_TAGBLK(s)] + 4u * (s & 3u), &m, 4); }

/* 電源断: 2009h のブロック 1 (B7) を y に書く途中 (k 語目) で切れても、読めるのは前の中身か y だけ */
static void cut_write(const uint8_t *prep, unsigned seeds)
{
    static uint8_t before[FS_BLOCKS + 1u][16], after[FS_BLOCKS + 1u][16];
    uint8_t a[16], y[16], z[16];
    fill(y, 12); fill(z, 13);
    memcpy(fs_mem, prep, sizeof fs_mem); boot();
    logical(before);
    unsigned w0 = ee_writes;
    CHECK(wr(0x2009, 1, y) == 0);
    const unsigned n = ee_writes - w0;
    CHECK(n >= 5u && n <= 6u);
    for (unsigned seed = 1; seed <= seeds; seed++)
        for (unsigned k = 0; k < n; k++) {
            memcpy(fs_mem, prep, sizeof fs_mem); boot();
            ee_rng = seed * 2654435761u + k; ee_budget = (int)k; ee_dead = 0;
            (void)wr(0x2009, 1, y);
            CHECK(ee_dead);
            power_on();
            logical(after);
            CHECK(same_except(before, after, 7));
            CHECK(memcmp(after[7], before[7], 16) == 0 || memcmp(after[7], y, 16) == 0);
            clean();                                         /* 片付けてもう一度書ける */
            (void)pool_clean_ok();
            CHECK(wr(0x2009, 1, z) == 0 && rd(0x2009, 1, a) == 0 && memcmp(a, z, 16) == 0);
            logical(after);
            CHECK(same_except(before, after, 7));
        }
}

static void test_fast(const char *path)
{
    static uint8_t base[sizeof fs_mem], prep[sizeof fs_mem];
    static uint8_t before[FS_BLOCKS + 1u][16], after[FS_BLOCKS + 1u][16];
    uint8_t a[16], x[16], y[16], z[16];
    FILE *f = fopen(path, "rb");
    if (!f || fread(fs_mem, 1, sizeof fs_mem, f) != sizeof fs_mem) { printf("FAIL: cannot read %s\n", path); fails++; return; }
    fclose(f);
    memcpy(base, fs_mem, sizeof fs_mem);
    boot();
    CHECK(memcmp(base, fs_mem, sizeof fs_mem) == 0);
    CHECK(fs_nsys == 2 && fs_nuser == 17 && db_lo == 0 && db_w == 17 && db_p == 33 && db_base == 324 && db_left == 33);
    clean();
    CHECK(memcmp(base, fs_mem, sizeof fs_mem) == 0);       /* 片付けるものは無い */

    /* ランダム 2009h (B6-B8): 書くたびに消しておいた予備へ移り、札で選ぶ。もとの場所は書かない */
    fill(x, 1); fill(y, 2); fill(z, 3);
    CHECK(wr(0x2009, 1, x) == 0 && rd(0x200B, 1, a) == 0 && memcmp(a, x, 16) == 0);
    CHECK(db_map[7] == 0 && memcmp(fs_mem[DB_SLOT(0)], x, 16) == 0 && db_tag(0) == (7u | 1u << 8));
    CHECK(memcmp(fs_mem[7], base + 16 * 7, 16) == 0);
    unsigned w0 = ee_writes;
    CHECK(wr(0x2009, 1, x) == 0 && ee_writes == w0);        /* 同じ中身は書かない */
    CHECK(wr(0x2009, 1, y) == 0 && rd(0x2009, 1, a) == 0 && memcmp(a, y, 16) == 0);
    CHECK(db_map[7] == 1 && db_tag(1) == (7u | 2u << 8) && db_tag(0) == (7u | 1u << 8));
    clean();                                                 /* 古い予備の札と中身が消える */
    CHECK(db_tag(0) == 0 && pool_clean_ok() == 1);
    w0 = ee_writes;
    CHECK(wr(0x2009, 1, z) == 0 && ee_writes - w0 == 5);    /* 消した予備へ 4 語 + 札 */
    CHECK(rd(0x200B, 1, a) == 0 && memcmp(a, z, 16) == 0);
    boot();                                                  /* 電源を切っても今の中身のまま */
    CHECK(rd(0x200B, 1, a) == 0 && memcmp(a, z, 16) == 0 && rd(0x2009, 0, a) == 0);

    /* 番号の一周 (FFFFh の次は 1)。片付ける前に起動しても新しいほうを選ぶ */
    memcpy(fs_mem, base, sizeof fs_mem);
    memcpy(fs_mem[DB_SLOT(5)], x, 16); put_tag(5, db_tag_make(7, 0xFFFF));
    boot();
    CHECK(db_map[7] == 5 && rd(0x2009, 1, a) == 0 && memcmp(a, x, 16) == 0);
    CHECK(wr(0x2009, 1, y) == 0 && db_tag(db_map[7]) == (7u | 1u << 8));
    boot();
    CHECK(rd(0x2009, 1, a) == 0 && memcmp(a, y, 16) == 0);
    CHECK(wr(0x2009, 1, z) == 0 && db_tag(db_map[7]) == (7u | 2u << 8) && rd(0x2009, 1, a) == 0 && memcmp(a, z, 16) == 0);
    clean();
    CHECK(pool_clean_ok() == 1);

    /* 片付けないまま書き続ける (札が 0 の予備 → 使われていない札を消して使う) */
    memcpy(fs_mem, base, sizeof fs_mem); boot();
    for (unsigned k = 0; k < 100; k++) {
        const unsigned blk = k % 3;
        fill(a, 500 + k);
        CHECK(wr(0x2009, blk, a) == 0);
        if (k % 7 == 0) { fill(a, 900 + k); CHECK(wr(0x300D, 0, a) == 0); }
        if (k % 25 == 24) boot();
        for (unsigned bb = 0; bb < 3 && bb <= k; bb++) {
            const unsigned last = k - ((k - bb) % 3);
            fill(x, 500 + last);
            CHECK(rd(0x200B, bb, a) == 0 && memcmp(a, x, 16) == 0);
        }
    }
    clean();
    CHECK(pool_clean_ok() == 3 + 1 + 5);                     /* 2009h の 3 ブロック + 300Dh の最新位置と記録 5 (15 件書いて一周した) */

    /* サイクリック 300Dh (5 件) は今までどおり */
    memcpy(fs_mem, base, sizeof fs_mem); boot();
    for (unsigned k = 1; k <= 7; k++) { fill(a, 100 + k); CHECK(wr(0x300D, 0, a) == 0); if (k & 1) clean(); }
    for (unsigned i = 0; i < 5; i++) { fill(x, 107 - i); CHECK(rd(0x300F, i, a) == 0 && memcmp(a, x, 16) == 0); }
    boot();
    fill(x, 107);
    CHECK(rd(0x300D, 0, a) == 0 && memcmp(a, x, 16) == 0);
    sysnib = 1;                                              /* システム 1 のサービスも二重化ブロック */
    fill(x, 9);
    CHECK(wr(0x0009, 1, x) == 0 && rd(0x0009, 1, a) == 0 && memcmp(a, x, 16) == 0 && db_map[16] != 0xFF);
    sysnib = 0;

    /* 電源断: 書き込みの途中。予備が消してある / 札が 0 で中身が残っている / 使われていない札しか無い */
    memcpy(fs_mem, base, sizeof fs_mem); boot();
    fill(x, 11);
    CHECK(wr(0x2009, 1, x) == 0);
    clean();
    memcpy(prep, fs_mem, sizeof fs_mem);
    cut_write(prep, 60);
    memcpy(fs_mem, base, sizeof fs_mem); boot();
    for (unsigned k = 0; k < db_p; k++) { fill(x, 600 + k); CHECK(wr(0x2009, 1, x) == 0); }   /* 予備が全部札付きに */
    for (unsigned t = 0; t < db_p; t++) CHECK(fs_word(DB_TAGBLK(t), t & 3u) != 0);
    memcpy(prep, fs_mem, sizeof fs_mem);
    cut_write(prep, 60);                                     /* 古い札を消してから書く */
    memcpy(fs_mem, prep, sizeof fs_mem); boot();
    for (unsigned t = 0; t < db_p; t++) if (t != db_map[7]) put_tag(t, 0);
    memcpy(prep, fs_mem, sizeof fs_mem);
    cut_write(prep, 60);                                     /* 札が 0 で中身の残った予備へ */

    /* 電源断: 片付けの途中 (k 回目の消去) で切れても中身は変わらない。
     * wrap = 1: 番号が一周するところ (消しかけの札は、数えた 0 の数が合わないので札にならない。
     * 合っているかを見ないと、1 の欠けた札が別のブロックや新しい番号に化ける) */
    for (int wrap = 0; wrap < 2; wrap++) {
        memcpy(fs_mem, base, sizeof fs_mem);
        if (wrap) { memcpy(fs_mem[DB_SLOT(20)], fs_mem[7], 16); put_tag(20, db_tag_make(7, 0xFFFD)); }
        boot();
        for (unsigned k = 0; k < 6; k++) { fill(x, 700 + k); CHECK(wr(0x2009, 1, x) == 0); CHECK(wr(0x2009, 2, x) == 0); }
        memcpy(prep, fs_mem, sizeof fs_mem);
        logical(before);
        w0 = ee_writes; clean();
        const unsigned ne = ee_writes - w0;
        CHECK(ne >= 40u);
        for (unsigned seed = 1; seed <= 30; seed++)
            for (unsigned k = 0; k < ne; k++) {
                memcpy(fs_mem, prep, sizeof fs_mem); boot();
                ee_rng = seed * 40503u + k * 7u; ee_budget = (int)k; ee_dead = 0;
                clean();
                power_on();
                logical(after);
                CHECK(same_except(before, after, 0xFFFF));
                clean();
                CHECK(pool_clean_ok() == 2);
            }
    }

    /* 電源断: サイクリックの途中。見えるのは前の並び、新しい並び、または (二重化しないときと同じく)
     * いちばん古い記録の場所に新しい記録が入って最新位置は前のまま、のどれか */
    for (int st = 0; st < 2; st++) {
        memcpy(fs_mem, base, sizeof fs_mem); boot();
        for (unsigned k = 1; k <= 6; k++) { fill(a, 200 + k); CHECK(wr(0x300D, 0, a) == 0); if (st == 0) clean(); }
        memcpy(prep, fs_mem, sizeof fs_mem);
        uint8_t old[5][16], nw[16];
        for (unsigned i = 0; i < 5; i++) CHECK(rd(0x300D, i, old[i]) == 0);
        fill(nw, 300);
        w0 = ee_writes;
        CHECK(wr(0x300D, 0, nw) == 0);
        const unsigned n = ee_writes - w0;
        CHECK(n >= 7u && n <= 9u);
        for (unsigned seed = 1; seed <= 60; seed++)
            for (unsigned k = 0; k < n; k++) {
                memcpy(fs_mem, prep, sizeof fs_mem); boot();
                ee_rng = seed * 69069u + 1u; ee_budget = (int)k; ee_dead = 0;
                (void)wr(0x300D, 0, nw);
                power_on();
                uint8_t r[5][16];
                for (unsigned i = 0; i < 5; i++) CHECK(rd(0x300D, i, r[i]) == 0);
                int as_old = 1, as_new = memcmp(r[0], nw, 16) == 0, as_mid = memcmp(r[4], nw, 16) == 0;
                for (unsigned i = 0; i < 5; i++) as_old &= memcmp(r[i], old[i], 16) == 0;
                for (unsigned i = 1; i < 5; i++) as_new &= memcmp(r[i], old[i - 1], 16) == 0;
                for (unsigned i = 0; i < 4; i++) as_mid &= memcmp(r[i], old[i], 16) == 0;
                CHECK(as_old || as_new || as_mid);
            }
    }

    /* 収まらない値は使わない (構造は壊れていない扱い: 作り直さない) */
    static const struct { unsigned w, p; } bad[] = { { 17, 17 }, { 17, 129 }, { 18, 33 }, { 128, 129 } };
    for (unsigned t = 0; t < sizeof bad / sizeof bad[0]; t++) {
        memcpy(fs_mem, base, sizeof fs_mem);
        fs_mem[FS_B_INFO][12] = (uint8_t)bad[t].w; fs_mem[FS_B_INFO][13] = (uint8_t)(bad[t].w >> 8);
        fs_mem[FS_B_INFO][14] = (uint8_t)bad[t].p; fs_mem[FS_B_INFO][15] = (uint8_t)(bad[t].p >> 8);
        memcpy(prep, fs_mem, sizeof fs_mem);
        boot();
        CHECK(fs_nsys == 2 && db_w == 0 && memcmp(prep, fs_mem, sizeof fs_mem) == 0);
        fill(x, 40 + t);
        CHECK(wr(0x2009, 0, x) == 0 && memcmp(fs_mem[6], x, 16) == 0);   /* もとの場所へ直接 */
    }
}

/* ---- 5. 16 システム (それぞれ別のサービスとブロック) ---- */
static void test_many(void)
{
    uint8_t b[16], a[16];
    unsigned blk = FS_B_MFG;
    int end;
    memset(fs_mem, 0, sizeof fs_mem);
    memcpy(fs_mem[blk], DEF_IDM, 8); memcpy(fs_mem[blk] + 8, DEF_PMM, 8); blk--;
    for (unsigned s = 0; s < 16; s++) {
        const unsigned code = 0x0009u + (s << 6);
        memcpy(fs_mem[blk], fs_mem[FS_B_MFG], 16); fs_mem[blk][0] = (uint8_t)(fs_mem[blk][0] + (s << 4)); blk--;
        fs_mem[blk][0] = 0x80; fs_mem[blk][1] = (uint8_t)s; fs_mem[blk][2] = (uint8_t)(s + 1); fs_mem[blk][12] = 2; blk--;
        fs_mem[blk][2] = 0xFE; fs_mem[blk][3] = 0xFF; fs_mem[blk][4] = 1; blk--;
        fs_mem[blk][0] = (uint8_t)code; fs_mem[blk][1] = (uint8_t)(code >> 8); fs_mem[blk][2] = (uint8_t)s; fs_mem[blk][4] = 1; blk--;
    }
    memcpy(fs_mem[FS_B_INFO], "SiC2", 4);
    fs_mem[FS_B_INFO][4] = 16; fs_mem[FS_B_INFO][6] = (uint8_t)(FS_B_MFG - blk); fs_mem[FS_B_INFO][8] = 16;
    boot();
    CHECK(fs_nsys == 16 && fs_nmg == 65);
    CHECK(xfer(0x0C, 0, 0) == 11 + 32 && rsp[10] == 16 && rsp[11] == 0x80 && rsp[12] == 0 && rsp[41] == 0x80 && rsp[42] == 15);
    for (unsigned s = 0; s < 16; s++) {
        const unsigned code = 0x0009u + (s << 6);
        const uint8_t poll[] = { 0x00, 0x80, (uint8_t)s, 0x01, 0x00 };
        CHECK(xfer_raw(poll, 5) == 20 && rsp[2] == (uint8_t)(DEF_IDM[0] + (s << 4)) && rsp[18] == 0x80 && rsp[19] == s);
        sysnib = (uint8_t)s;
        CHECK(search(0, &end) == 0 && search(1, &end) == code && search(2, &end) == 0xFFFF);
        CHECK(keyver(0xFFFF) == s + 1);
        fill(b, 50 + s);
        CHECK(wr(code, 0, b) == 0 && memcmp(fs_mem[s], b, 16) == 0);
        CHECK(rd(code, 0, a) == 0 && memcmp(a, b, 16) == 0);
        CHECK(rd(0x0009u + (((s + 1) & 15) << 6), 0, a) == SF2_NO_SUCH_NODE);     /* 隣のシステムのサービス */
    }
    sysnib = 0;
}

int main(int argc, char **argv)
{
    test_default();
    test_silica();
    test_migrate();
    if (argc > 1) test_image(argv[1]);
    test_many();
    if (argc > 2) test_fast(argv[2]);
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
