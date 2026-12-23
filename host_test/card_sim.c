/* ホスト上のカードシミュレータ: EEPROM イメージを読み込み、標準入力から来るコマンド
 * (16 進, LEN からデータ末尾まで。CRC なし) をファームのコマンド処理に通して、応答を
 * 同じ形式で標準出力に返す。無応答は "-"。
 *   cc -O1 -o card_sim card_sim.c && ./card_sim image.bin */
#ifndef HOST_TEST
#define HOST_TEST
#endif
#include <stdio.h>
#include <stdlib.h>
#include "../Core/Src/felica_poll_emu.c"

int main(int argc, char **argv)
{
    char line[1024];
    FILE *f = argc > 1 ? fopen(argv[1], "rb") : 0;
    if (!f || fread(fs_mem, 1, sizeof fs_mem, f) != sizeof fs_mem) { fprintf(stderr, "usage: card_sim image.bin (6144 bytes)\n"); return 2; }
    fclose(f);
    fs_boot();
    prebuild_responses();
    hist_boot();                                         /* コマンド履歴も実機と同じに残す (時刻は 1 コマンド 1 ms) */
    while (fgets(line, sizeof line, stdin)) {
        uint8_t p[MAX_RX + 2] = { 0 };
        unsigned n = 0, v;
        for (const char *c = line; n < MAX_RX && sscanf(c, "%2x", &v) == 1; c += 2) p[n++] = (uint8_t)v;
        const uint8_t *enc;
        int ne = 0;
        if (n >= 2 && p[0] == n && n <= MAX_RX - 2) {
            hist_cmd_begin(p, host_time);
            ne = app_process(p, &enc);
            hist_cmd_result(p, ne, host_time + 3u);
            host_time += 5u;                             /* 応答を送り終えた時刻 */
            hist_cmd_end(ne, 0);
        }
        host_time += 10u;
        while (db_left) db_step();                       /* 待ち受け中の片付け (高速書き込み) */
        if (ne <= 0) { puts("-"); fflush(stdout); continue; }
        for (int i = 8; i < ne / 2 - 2; i++) {               /* プリアンブル・SYNC・CRC を除く */
            unsigned hi = 0, lo = 0;
            for (unsigned k = 0; k < 16; k++) { if (MT[k] == enc[2 * i]) hi = k; if (MT[k] == enc[2 * i + 1]) lo = k; }
            printf("%02X", hi << 4 | lo);
        }
        putchar('\n'); fflush(stdout);
    }
    return 0;
}
