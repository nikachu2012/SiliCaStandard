/* ============================================================================
 *  FeliCa (NFC-F / 212 kbps) カードエミュレータ (SiliCa 互換)
 *
 *  MCU   : STM32L071CBT6
 *  CLK   : HSE bypass = 13.56 MHz (アンテナ LA --R1 1k--> PH0/OSC_IN)
 *          SYSCLK = HSE (13.56 MHz)。CPU_MUL = 2 なら PLL で 27.12 MHz。搬送波そのものなので
 *          全タイミングが搬送波に同期する (fc 単位で数えられる)
 *
 *  RX    : ENV(PA3) を ADC で搬送波同期サンプリング (14 fc 周期 = 968.6 ksps)
 *          → DMA でリングバッファ → フレーム終端後にソフトで Manchester 復調
 *
 *          当初は ENV/AVG → COMP2 → TIM21 入力キャプチャだったが、実機
 *          (SiliCa Standard TEST v0.0.2 + RC-S380) で測ると、リーダの ASK は
 *          ENV に約 3% (約 30 mV / ADC で約 48 LSB) しか現れず (VCC のシャント
 *          レギュレータがアンテナ電圧を固定するため)、コンパレータでは
 *          取り出せなかった。ADC を搬送波に同期させて回すと搬送波リップルが
 *          位相固定で消え、変調だけがきれいに見える。
 *
 *          注意: この基板は VCC-GND に 10 uF が無いと、VCC がのこぎり状に発振
 *          して (TL431 + デカップリング容量) ENV に変調より大きく乗る。13.56 MHz
 *          動作 (消費電流が少ない) ほど起きやすい。10 uF を付ければ止まる。
 *          既定は CPU_MUL = 1 (PLL なし, 13.56 MHz)。Polling 応答までの余裕は
 *          約 0.5 ms (CPU_MUL = 2 では約 1.7 ms)。
 *
 *  TX    : TIM2_CH1(PA0) = SCK,  GPIO PA1 = NSS   (基板上で PA5/PA4 へ配線)
 *          SPI1 スレーブの MISO(PA6) = LMOD で負荷変調
 *          非選択時 MISO は Hi-Z になるので受信中はアンテナを汚さない
 *
 *  割り込みは使わない。ADC→DMA だけハードウェアに任せ、あとはポーリング。
 *  main.c (CubeMX 生成) の COMP2 初期化は残っているが、使っていない。
 *
 *  アプリ層は SiliCa (github.com/19AJ137/SiliCa, ATtiny1616 版) の移植:
 *  Polling / Request Service / Request Response / Read・Write Without
 *  Encryption / Search Service Code / Request System Code / Echo(F0)。
 *  加えて DES の相互認証と暗号化 Read / Write (「暗号」の節。自分で決めた鍵での試験用)、
 *  AES の相互認証 (Authentication1/2 v2) と Read / Write v2、Request Service v2 (「AES」の節)、
 *  Reset Mode。
 *  カードの中身はデータ EEPROM に、FeliCa と同じ 16 バイトのブロック構造で持つ
 *  (製造 ID / 発行 ID / システム定義 / エリア定義 / サービス定義 / ユーザーブロック。
 *   「ブロック構造 (EEPROM)」の節を参照)。
 *  直近のコマンド・受信の失敗・起動は RAM に履歴として残し、交信の切れ目にフラッシュ
 *  (bank 2) にも書き写す (電源が切れても残る)。RF (サービス FFFFh) か SWD で読める
 *  (「コマンド履歴」の節、tools/silica_hist.py)。
 *
 *  実機確認: RC-S380 (nfcpy)。Polling は規定スロット (2.417 ms) で応答。
 *            SiliCa の check.py / write.py / read.py、NDEF の読み書きが通る。
 *            ブロック構造: host_test/fs_test.c と、実機での Search Service Code / Read (40 ノード)。
 *            受信: LEN 254 までのフレーム (host_test/rx_test.c)。実機で Request Service 32 ノード
 *            (LEN 75)、暗号化 Write 12 ブロック (LEN 242)。暗号は felica-rs (soltia48) と突き合わせ済み。
 *            AES: AES 対応のサンプルカード (System 0018) と同じ試験を流して見比べた (host_test/aes_test.py)。
 * ==========================================================================*/

#ifndef HOST_TEST
#include "stm32l0xx.h"
#endif
#include <string.h>
#include <stdint.h>

/* ---------------------------------------------------------------- 設定 --- */

/*
 * 以下は EEPROM が未フォーマットのときに作る初期状態 (SiliCa と同じ構成):
 *   システム 1 個、エリア 0000h の下にサービス 2 個 (読み書き / 読み出し専用の
 *   オーバーラップ)、ユーザーブロック 12 個。
 * SiliCa の write.py / read.py / check.py がそのまま使える (サービスコード FFFFh)。
 * IDm に ASCII "RANDOMID" を書いておくと、電源が入るたびに IDm を乱数にする。
 */
#define SYSTEM_MAX      16           /* システム数の上限 (IDm の上位ニブルで選ぶので 16) */
#define SILICA_SYSTEMS  4            /* SiliCa 互換の簡易発行で作れるシステム数 */
#define SERVICE_MAX     4            /* SiliCa 互換の簡易発行で作れるノード数 */
#define USER_BLOCKS     12           /* 同、ユーザーブロック数 */
#define BLOCK_MAX       12           /* 1 回の Read / Write で扱えるブロック数 */

/* System Code。0x12FC = NFC Forum Type 3 Tag */
#define DEF_SYSTEM_CODE 0x12FCu
/* Service Code。Type 3 Tag は 0x000B (読み) と 0x0009 (書き) を使う */
#define DEF_SERVICE_RO  0x000Bu
#define DEF_SERVICE_RW  0x0009u

/* IDm 先頭 2 バイトは製造者コード、PMm 先頭 2 バイトは IC コード。 */
static const uint8_t DEF_IDM[8] = { 0x01, 0x2E, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
static const uint8_t DEF_PMM[8] = { 0x00, 0xF1, 0x00, 0x00, 0x00, 0x8B, 0xFF, 0x00 };
/* PMm[5] は Read、PMm[6] は Write の最大応答時間パラメータ。
 * 0x8B → Read 1 ブロックで約 29 ms。0xFF → Write 1 ブロックで約 310 ms
 * (EEPROM 書き込みは 16 バイトで最大 約 13 ms かかる)。 */

/* Type 3 Tag として読ませる NDEF の初期値 (URI レコード 1 個)。
 * System Code 12FC を名乗ると、スマホは検出後すぐ Read (Check) で NDEF を
 * 読みに来る。これに答えないとタイムアウトしてタグを捨てられてしまう。
 * NDEF_URI_PREFIX: 0x04 = "https://", 0x03 = "http://", 0x00 = なし
 * ブロック 0 = 属性情報、ブロック 1.. = NDEF。書き込み可 (RWFlag = 1) にして
 * あるので、スマホの NFC 書き込みアプリからも書き換えられる。 */
#define NDEF_URI_PREFIX 0x04
#define NDEF_URI        "example.com/"
#define T3T_NBR         4            /* 属性情報で申告する 1 回の Read のブロック数 */

/* 送信 Manchester 極性。 0 = 「1」を (低→高) で送る / 1 = 反転
 * 実機 (RC-S380) で 0 が正しいことを確認済み。 */
#define TX_MANCHESTER_INVERT   0

/* 応答遅延の微調整用オフセット(fc カウント、正で遅くなる) */
#define RESP_TRIM_CNT          0

/* CPU クロック倍率。1 = 搬送波そのまま (13.56 MHz)、2 = PLL で 2fc (27.12 MHz)。
 * 既定は 1 (消費電流が少なく、弱い電界でも動きやすい)。Polling 応答までの余裕は
 * 約 0.5 ms。2 にすると余裕は約 1.7 ms に増える。
 * どちらも VCC-GND の 10 uF が前提 (ファイル先頭の注意を参照)。 */
#ifndef CPU_MUL
#define CPU_MUL         1u
#endif

/* ------------------------------------------------------------ タイミング --- */

#define HB              32u          /* 半ビット = fc/128 = 32 カウント     */
#define SMP             14u          /* ADC 1 サンプル = 14 fc (1.5 + 12.5) */

/* Polling 応答時刻 = コマンド末尾 + 512*64/fc = 32768 カウント (2.4166 ms)
 * スロット間隔     = 256*64/fc = 16384 カウント (1.2083 ms)               */
#define RESP_DELAY_CNT  32768u
#define SLOT_CNT        16384u
/* サンプルが DMA でバッファに載るまでの遅れ (変換 14 fc + α) */
#define RX_LATENCY_CNT  18u

/* -------------------------------------------------------------- バッファ --- */

#define MAX_RX          256          /* LEN 254 まで + CRC 2 (暗号化 Write 12 ブロック = LEN 242) */
#define MAX_TX_RAW      265          /* preamble6 + sync2 + LEN..CRC (LEN 255 まで。Read v2 15 ブロック = LEN 255) */
#define MAX_TX_ENC      (MAX_TX_RAW * 2)

#ifndef RXN
#define RXN             2048u        /* ADC リングバッファ長 (2 のべき)       */
#endif
#define RXM             (RXN - 1u)

/* 大きな作業バッファは起動時のゼロ初期化を省く (リンカスクリプトの .noinit)。
 * リセット直後は 2.1 MHz で走るので、ゼロ埋めだけで数 ms かかってしまう。 */
#ifndef HOST_TEST
#define NOINIT __attribute__((section(".noinit")))
#else
#define NOINIT
#endif

static uint16_t rxring[RXN] NOINIT;
static uint8_t  rxbuf[MAX_RX];
/* Polling 応答は System Code と RC (Request Code) ごとに先に作っておく:
 * [システム番号][0]=なし [1]=SC [2]=通信性能 */
#define POLL_ENC        64           /* (8 + 20 + 2) × 2 = 60 */
static uint8_t  txpoll[SYSTEM_MAX][3][POLL_ENC] NOINIT;
static uint8_t  txpoll_len[SYSTEM_MAX][3];
static uint8_t  txdyn[MAX_TX_ENC] NOINIT;       /* それ以外の応答 (その場で作る) */
/* 応答は txraw (符号化する前のバイト列) に組み、finish_tx で Manchester に符号化する。
 * RAM を節約するため txraw は txdyn の先頭と同じ場所: 符号化は後ろから行うので、その場で
 * 2 倍に広げても読む前のバイトを潰さない (encode_tx)。符号化したあとの txraw は読めない。 */
#define txraw           txdyn

/* SWD から覗ける受信統計 (デバッグ用。動作には関係しない) */
volatile struct {
    uint32_t triggers;      /* フレーム検出回数                         */
    uint32_t no_phase;      /* 位相が取れず中断 (ノイズ等の誤検出)      */
    uint32_t no_sync;       /* SYNC が見つからない                      */
    uint32_t bad_manch;     /* Manchester 違反 / 長さ異常               */
    uint32_t bad_crc;       /* CRC 不一致                               */
    uint32_t not_polling;   /* 未対応コマンド / System Code・IDm 不一致 */
    uint32_t reads;         /* Read に応答した回数                      */
    uint32_t responses;     /* 応答を送った回数                         */
    uint32_t late;          /* 処理が間に合わず次スロットに回した回数   */
    uint16_t last_T;        /* 無変調レベルの底 [LSB]                   */
    uint16_t last_ph;       /* 半ビット位相 [fc]                        */
    uint16_t last_D;        /* 変調の深さ [LSB]                         */
    uint16_t last_J;        /* のこぎり波の跳ね上がり量 [LSB] (0 = 発振なし) */
    uint16_t last_margin;   /* 復調完了から応答開始までの余裕 [4 fc]    */
    uint16_t last_decode;   /* 復調にかかった時間 [4 fc]                */
    uint32_t overrun;       /* 取り出しが ADC に追い越されかけて中断    */
    uint16_t max_lag;       /* 取り出しの遅れの最大 [サンプル] (RXN 未満であること) */
} rxstat;

/* ---------------------------------------------------- Manchester テーブル --- */
/* 1 ニブル(4bit) → 8 半ビット = 1 バイト。 bit"1"→01, bit"0"→10 */
static const uint8_t MT[16] = {
    0xAA, 0xA9, 0xA6, 0xA5, 0x9A, 0x99, 0x96, 0x95,
    0x6A, 0x69, 0x66, 0x65, 0x5A, 0x59, 0x56, 0x55
};

/* SYNC 0xB24D を上表で展開した 32 半ビット (0x65,0xA6,0x9A,0x59) */
#define SYNC_HB   0x65A69A59u

/* ============================================================ 初期化 ==== */
#ifndef HOST_TEST

/* DMA が次に書き込むリング位置 */
#define WR_IDX()   ((RXN - DMA1_Channel1->CNDTR) & RXM)
/* 現在時刻 [fc]。TIM21 は 4 fc/カウントなので 18bit (19.3 ms) で一周する */
#define TIME_MASK  0x3FFFFu
#define NOW_FC()   ((uint32_t)TIM21->CNT << 2)

#if CPU_MUL == 2u
static void clock_x2(void)
{
    /* SYSCLK = HSE × 4 / 2 = 27.12 MHz。16 MHz を超えるので Flash は 1 ウェイト */
    FLASH->ACR |= FLASH_ACR_LATENCY | FLASH_ACR_PRFTEN;
    while (!(FLASH->ACR & FLASH_ACR_LATENCY)) { }

    RCC->CFGR = (RCC->CFGR & ~(RCC_CFGR_PLLSRC | RCC_CFGR_PLLMUL | RCC_CFGR_PLLDIV))
              | RCC_CFGR_PLLSRC_HSE | RCC_CFGR_PLLMUL4 | RCC_CFGR_PLLDIV2;
    RCC->CR  |= RCC_CR_PLLON;
    while (!(RCC->CR & RCC_CR_PLLRDY)) { }
    RCC->CFGR = (RCC->CFGR & ~RCC_CFGR_SW) | RCC_CFGR_SW_PLL;
    while ((RCC->CFGR & RCC_CFGR_SWS) != RCC_CFGR_SWS_PLL) { }
}
#endif

static void tim21_init(void)
{
    /* 応答遅延計測用のフリーラン 16bit タイマ。
     * 1 カウント = 4/fc = 295ns、周回 19.3ms
     * (復調に数 ms かかっても応答スロットを数えられる長さ) */
    RCC->APB2ENR |= RCC_APB2ENR_TIM21EN;

    TIM21->PSC   = 4u * CPU_MUL - 1u;
    TIM21->ARR   = 0xFFFF;
    TIM21->EGR   = TIM_EGR_UG;
    TIM21->CR1  |= TIM_CR1_CEN;
}

static void adc_init(void)
{
    /* ADC クロック = fc。連続変換なので 1 サンプル = 正確に 14 fc。
     * サンプリング位相が搬送波に固定されるので、包絡線のリップルは見えない。
     * 結果は DMA1 ch1 (リクエスト 0 = ADC) でリングバッファへ。 */
    RCC->APB2ENR |= RCC_APB2ENR_ADCEN;
    RCC->AHBENR  |= RCC_AHBENR_DMA1EN;

#if CPU_MUL == 2u
    ADC1->CFGR2 = ADC_CFGR2_CKMODE_0;               /* 01: PCLK/2 = fc */
#else
    ADC1->CFGR2 = ADC_CFGR2_CKMODE;                 /* 11: PCLK/1 = fc */
#endif
    ADC1->CR   |= ADC_CR_ADCAL;
    while (ADC1->CR & ADC_CR_ADCAL) { }
    ADC1->ISR   = ADC_ISR_ADRDY;
    ADC1->CR   |= ADC_CR_ADEN;
    while (!(ADC1->ISR & ADC_ISR_ADRDY)) { }

    ADC1->CHSELR = ADC_CHSELR_CHSEL3;               /* PA3 = ENV */
    ADC1->SMPR   = 0;                               /* 1.5 サイクル */

    DMA1_CSELR->CSELR    = 0;
    DMA1_Channel1->CPAR  = (uint32_t)&ADC1->DR;
    DMA1_Channel1->CMAR  = (uint32_t)rxring;
    DMA1_Channel1->CNDTR = RXN;
    DMA1_Channel1->CCR   = DMA_CCR_MINC | DMA_CCR_PSIZE_0 | DMA_CCR_MSIZE_0
                         | DMA_CCR_CIRC | DMA_CCR_EN;

    ADC1->CFGR1 = ADC_CFGR1_CONT | ADC_CFGR1_DMAEN | ADC_CFGR1_DMACFG;
    ADC1->CR   |= ADC_CR_ADSTART;
}

static void tim2_init(void)
{
    /* SPI の SCK を生成。PWM mode 2 にしておくと CNT=0 で出力 L になり、
     * 停止中のアイドルレベルが CPOL=0 と一致する。 */
    RCC->APB1ENR |= RCC_APB1ENR_TIM2EN;

    TIM2->PSC   = 0;
    TIM2->ARR   = HB * CPU_MUL - 1u;      /* 32 fc 周期 = 423.75kHz       */
    TIM2->CCR1  = HB * CPU_MUL / 2u;                 /* 立ち上がりは周期の中央        */
    TIM2->CCMR1 = (7u << TIM_CCMR1_OC1M_Pos) | TIM_CCMR1_OC1PE; /* PWM mode2 */
    TIM2->CCER  = TIM_CCER_CC1E;
    TIM2->EGR   = TIM_EGR_UG;
    TIM2->CNT   = 0;                      /* → SCK = L */
    /* CEN は送信時のみ立てる */
}

static void spi1_init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_SPI1EN;

    /* スレーブ / CPOL=0 / CPHA=0 / MSB first / 8bit / ハードウェア NSS
     * CPHA=0 なので NSS が L になった瞬間に MSB が MISO に出る。 */
    SPI1->CR1 = 0;
    SPI1->CR2 = 0;
    SPI1->CR1 |= SPI_CR1_SPE;
}
#endif /* !HOST_TEST */

/* ============================================================== CRC ==== */
/* FeliCa CRC-16 : poly 0x1021 / init 0x0000 / 非反転 / 出力そのまま
 * (CRC-16/XMODEM)。LEN バイトから データ末尾まで。送信は上位バイト先。 */
static uint16_t felica_crc(const uint8_t *p, int n)
{
    uint16_t crc = 0x0000;
    for (int i = 0; i < n; i++) {
        crc ^= (uint16_t)p[i] << 8;
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u)
                                  : (uint16_t)(crc << 1);
    }
    return crc;
}

/* ========================================================== 受信 ======= */
/*
 * ADC リングバッファに取り込んだ 1 フレームぶんの ENV を復調する。
 *
 * 1 サンプル = 14 fc、半ビット = 32 fc なので 1 半ビットに 2.29 サンプル入る。
 * リーダとカードは同じ搬送波で動くので、プリアンブルの立ち下がりエッジで
 * 半ビット位相を一度決めれば、フレーム末尾までクロック再生は不要。
 *
 * 各半ビットから「境界から 14〜27 fc 後」のサンプルを 1 個だけ取る
 * (必ず 1 個ある。エッジのなまりが抜けたあとの値)。
 *
 * 無変調レベルは一定ではない (フレーム中にゆっくり動くうえ、VCC が発振して
 * いるとのこぎり波が乗る) ので、固定しきい値は使わず、隣り合う半ビットの差で
 * 判定する。のこぎり波の跳ね上がりは仮説に入れて吸収する (rx_decode 参照)。
 */

#define TRIG_TH         18u          /* 無変調の底よりこれだけ低ければ変調 [LSB] */
#define PRE_SAMPLES     24u          /* トリガより前から半ビット列を作る         */
#define EST_SAMPLES     64u          /* 位相推定に使う長さ                       */
#define EDGE_TH         30u          /* 立ち下がりエッジとみなす落差 [LSB]       */
#define ACT_TH          16u          /* 2 サンプル差がこれ以上なら変調中 [LSB]   */
#define END_GAP         16u          /* 変調がこれだけ見えなければフレーム終端   */
/* 半ビット列の長さ。最長のフレーム (プリアンブル 6 + SYNC 2 + LEN..データ 254 + CRC 2
 * = 264 バイト = 4224 半ビット) に、トリガ前の分と終端検出の分とプリアンブルが長い
 * リーダの分の余裕を足す。リングバッファ (RXN) より長いフレームも受けられる
 * (受信しながら取り出すので、リングは取り出しの遅れぶんだけあればよい)。 */
#define MAX_HB          4352u

static uint16_t hbx[MAX_HB] NOINIT;      /* 半ビットごとのサンプル値     */

/* プリアンブルの立ち下がりエッジから半ビット位相 (0..31) を求める。失敗は負 */
static int rx_phase(uint32_t from, uint32_t n, uint32_t eth)
{
    int32_t  acc = 0;
    int      cnt = 0;
    uint32_t r0 = 0;

    for (uint32_t k = from; n--; k++) {
        uint32_t a = rxring[(k - 2u) & RXM], b = rxring[(k - 1u) & RXM],
                 c = rxring[k & RXM];
        uint32_t t;

        if (b >= c + eth)
            t = SMP * (k & RXM) - 7u;                    /* 1 サンプルで落ちた */
        else if (a >= c + eth && a >= b + 8u && b >= c + 8u)
            t = SMP * ((k - 1u) & RXM);                  /* 2 サンプルかけて   */
        else
            continue;

        t &= 31u;
        if (cnt == 0) r0 = t;
        acc += (int32_t)((t - r0 + 16u) & 31u) - 16;
        if (++cnt >= 12) break;
    }
    if (cnt < 6) return -1;
    /* 平均 (四捨五入)。cnt は高々 12 */
    int32_t mean = (acc >= 0) ? (acc + cnt / 2) / cnt : -((-acc + cnt / 2) / cnt);
    return (int)((r0 + (uint32_t)mean) & 31u);
}

static int32_t iabs(int32_t v) { return v < 0 ? -v : v; }

/* trig から始まるフレームの半ビット位相を求める (失敗は負)。
 * エッジとみなす落差は変調の深さの半分 (下限 EDGE_TH)。深い変調 (スマホ) では
 * VCC の発振による揺れをエッジと数えないようにする。 */
static uint32_t rx_depth;                /* rx_phase_at が測ったフレーム先頭の振れ幅 [LSB] */

static int rx_phase_at(uint32_t trig, uint32_t T)
{
    /* 深さはフレーム先頭 48 サンプルの最大−最小で測る (T は古いことがある) */
    uint32_t lo = 0xFFFFu, hi = 0;
    for (uint32_t i = 0; i < 48u; i++) {
        uint32_t v = rxring[(trig + i) & RXM];
        if (v < lo) lo = v;
        if (v > hi) hi = v;
    }
    rx_depth = hi - lo;
    uint32_t eth = (hi - lo) / 2u;
    if (eth < EDGE_TH) eth = EDGE_TH;
    (void)T;
    return rx_phase(trig - 4u, 4u + EST_SAMPLES, eth);
}

/*
 * VCC のシャントレギュレータが発振していると (電界が強い位置で起きる)、無変調
 * レベルが「ゆっくり下がって一気に跳ね上がる」のこぎり波になる。その跳ね上がり量を
 * フレーム直前の無変調区間から見積もる。発振していなければ 0。
 * (跳ね上がりは 1〜2 サンプルで起き、行き過ぎてから 2 サンプルほどで落ち着く。
 *  半ビットの採用サンプルから見える量は行き過ぎ込みの 3/4 程度)
 */
#ifndef HOST_TEST
__attribute__((optimize("O3")))
#endif
static int32_t rx_jump(uint32_t trig)
{
    int32_t best = 0;
    for (uint32_t i = 0; i < 120u; i++) {
        uint32_t k = trig - 130u + i;
        int32_t r = (int32_t)rxring[k & RXM] - (int32_t)rxring[(k - 2u) & RXM];
        if (r > best) best = r;
    }
    return best >= 20 ? (best * 3) / 4 : 0;
}

/*
 * 1 ビット (半ビット k, k+1) を判定する。戻り値 1 = 後半が高い ("L→H")。
 *   d1 = hbx[k] - hbx[k-1],  d2 = hbx[k+1] - hbx[k]
 * を「ビット値 × 跳ね上がりの位置 (なし / k の前 / k と k+1 の間)」の 6 仮説と比べ、
 * いちばん近いものを採る。sp は直前の半ビットのレベル (1 = H)。
 * Manchester なので d2 は必ず ±D 動き、どの仮説どうしも D 以上離れている。
 */
static inline __attribute__((always_inline)) uint32_t rx_bit(uint32_t k, uint32_t sp, int32_t D, int32_t J)
{
    const int32_t d1 = (int32_t)hbx[k] - (int32_t)hbx[k - 1u];
    const int32_t d2 = (int32_t)hbx[k + 1u] - (int32_t)hbx[k];
    int32_t  best = 0x7FFFFFFF;
    uint32_t rbest = 0;

    for (uint32_t r = 0; r < 2u; r++) {                    /* r = 1: k が L, k+1 が H */
        const int32_t b1 = ((int32_t)(1u - r) - (int32_t)sp) * D;
        const int32_t b2 = r ? D : -D;
        int32_t e = iabs(d1 - b1) + iabs(d2 - b2);
        if (J) {
            int32_t e2 = iabs(d1 - b1 - J) + iabs(d2 - b2);
            if (e2 < e) e = e2;
            e2 = iabs(d1 - b1) + iabs(d2 - b2 - J);
            if (e2 < e) e = e2;
        }
        if (e < best) { best = e; rbest = r; }
    }
    return rbest;
}

/*
 * trig : 変調を見つけたリング位置 / stop : ここまで有効 / T : 無変調レベルの底
 * 戻り値: 受信バイト数 (LEN..CRC)。失敗は負。
 * *end_idx / *end_off : フレーム末尾 = サンプル (xs_p0 + end_idx) の時刻 + end_off [fc]
 *                       (end_idx は xs_p0 からのサンプル数。RXN を超えることがある)
 */
/*
 * サンプル列 → 半ビット列 の取り出しは、フレームを受信している最中に進めておく
 * (受信が終わってから始めると、13.56 MHz 動作では復調が応答期限に間に合わない)。
 * ついでにフレーム終端も半ビット列の上で見つける: Manchester なので変調中は
 * 2 半ビット以内に必ず反転がある。
 *
 * 14 fc × 16 サンプル = 7 半ビットなので、リング位置 16 の倍数から始まる 16 サンプル
 * (「組」) の中の決まった 7 か所が採用サンプルになる。取り出しは組ごとにまとめて行う
 * (13.56 MHz 動作では 1 半ビット = 32 サイクルしかない。1 個ずつ間隔を数えていた
 *  以前の方法は実時間の 0.6 倍しか進まず、長いフレームではリングを一周されて
 *  まだ読んでいないサンプルが上書きされていた)。
 * 終端: 組の中に変化が 1 つも無い組が END_GROUPS 続いたら (14〜20 半ビット)。
 */
#define END_GROUPS   2u                  /* 無変化の組がこれだけ続けば終端             */
#define FEED_GROUPS  16u                 /* 1 回の rx_x_feed で処理する組の上限 (遅れの監視間隔) */
static uint8_t  xs_tab[16];              /* リング位置 mod 16 → 半ビット内オフセット (bit5: 採用) */
static uint8_t  xs_step[7];              /* 採用サンプルから次の採用サンプルまでの間隔 (16 サンプルで 7 個) */
static uint8_t  xs_pos[7];               /* 組の中の採用位置 (昇順) */
static uint32_t xs_n, xs_g, xs_prev, xs_quiet, xs_seen, xs_live;
static uint32_t xs_p0, xs_j0, xs_over;   /* 半ビット 0 のリング位置と xs_step の位置 / 追い越されかけた */
static int32_t  xs_J;

/* 隣の半ビットとの差の絶対値が act 以上か (act 以上 = 変調中) */
#define XS_ACTIVE(v, prev, a1, w)   ((uint32_t)((v) - (prev) + (a1)) >= (w))

static void rx_x_begin(uint32_t trig, int ph)
{
    /* 半ビット内オフセットはリング位置 mod 16 で決まる。 bit0-4: オフセット  bit5: 採用 (14..27)。
     * 採用されるのは 16 サンプル中ちょうど 7 個 (半ビットごとに 1 個)。 */
    uint32_t m = 0;
    for (uint32_t p = 0; p < 16u; p++) {
        uint32_t off = (SMP * p + 32u - (uint32_t)ph) & 31u;
        uint32_t ok  = ((off - 14u) <= 13u);
        xs_tab[p] = (uint8_t)(off | (ok ? 0x20u : 0u));
        if (ok && m < 7u) xs_pos[m++] = (uint8_t)p;
    }
    for (uint32_t j = 0; j < 7u; j++) xs_step[j] = (uint8_t)((xs_pos[(j + 1u) % 7u] - xs_pos[j]) & 15u);

    /* trig - PRE_SAMPLES 以降の最初の採用サンプルが半ビット 0。
     * その組の残り (trig より前なので書き込み済み) はここで取り出し、以降は組単位で進める */
    const uint32_t s0 = (trig - PRE_SAMPLES) & RXM, g = s0 & ~15u;
    uint32_t j = 0;
    while (j < 7u && xs_pos[j] < (s0 & 15u)) j++;
    xs_j0 = j % 7u;
    xs_p0 = (j < 7u) ? g + xs_pos[j] : ((g + 16u) & RXM) + xs_pos[0];
    xs_n = 0; xs_quiet = 0; xs_seen = 0; xs_over = 0;
    xs_prev = rxring[xs_p0];
    for (; j < 7u; j++) hbx[xs_n++] = rxring[g + xs_pos[j]];       /* 変化はまだ見ない (フレームの前) */
    if (xs_n) xs_prev = hbx[xs_n - 1u];
    xs_g = (g + 16u) & RXM;
}

/* stop の手前まで (1 回に FEED_GROUPS 組まで) 取り出す。終端を見つけた (または長すぎる) ら 1 */
#ifndef HOST_TEST
__attribute__((optimize("O3")))
#endif
static int rx_x_feed(uint32_t stop, int32_t act)
{
    uint32_t g = xs_g, n = xs_n, prev = xs_prev, quiet = xs_quiet, seen = xs_seen;
    const uint32_t d = (stop - g) & RXM;     /* 組 g の先頭から書き込み済みのサンプル数 */
    if (xs_live) {
        /* 受信中: 取り出しが ADC に一周遅れると、読む前に上書きされる。
         * この呼び出しで読む分 (最大 16×FEED_GROUPS サンプル) を読み終えるまで余裕があること */
        if (d > rxstat.max_lag) rxstat.max_lag = (uint16_t)d;
        if (d > RXN - 16u * FEED_GROUPS - 128u) { xs_over = 1; return 1; }
    }
    uint32_t cnt = d >> 4;                   /* 書き込み済みの組の数 */
    if (cnt > FEED_GROUPS) cnt = FEED_GROUPS;
    const uint32_t a1 = (uint32_t)act - 1u, w = 2u * (uint32_t)act - 1u;
    const uint8_t p0 = xs_pos[0], p1 = xs_pos[1], p2 = xs_pos[2], p3 = xs_pos[3],
                  p4 = xs_pos[4], p5 = xs_pos[5], p6 = xs_pos[6];
    int end = 0;
    while (cnt--) {
        if (n > MAX_HB - 7u) { end = 1; break; }
        const uint16_t *s = &rxring[g];
        uint16_t *h = &hbx[n];
        uint32_t v, act_any = 0;
        v = s[p0]; h[0] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        v = s[p1]; h[1] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        v = s[p2]; h[2] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        v = s[p3]; h[3] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        v = s[p4]; h[4] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        v = s[p5]; h[5] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        v = s[p6]; h[6] = (uint16_t)v; act_any |= XS_ACTIVE(v, prev, a1, w); prev = v;
        n += 7u;
        g = (g + 16u) & RXM;
        if (act_any) { seen = 1; quiet = 0; }
        else if (seen && ++quiet >= END_GROUPS) { end = 1; break; }
    }
    xs_g = g; xs_n = n; xs_prev = prev; xs_quiet = quiet; xs_seen = seen;
    return end;
}

/* 半ビット n の採用サンプルの位置 = 半ビット 0 の採用サンプル (xs_p0) から何サンプル後か。
 * 採用サンプルは 16 サンプルに 7 個の決まった並びなので番号から計算できる
 * (フレームがリングを一周していても求まる)。 */
static uint32_t hb_off(uint32_t n)
{
    uint32_t off = 16u * (n / 7u), j = xs_j0;
    for (uint32_t m = n % 7u; m; m--) {
        off += xs_step[j];
        if (++j == 7u) j = 0;
    }
    return off;
}

#ifndef HOST_TEST
__attribute__((optimize("O3")))
#endif
static int rx_decode(uint32_t trig, uint32_t stop, uint32_t T, uint32_t *end_idx, uint32_t *end_off)
{
    if (!xs_live) {
        /* 受信中に取り出していない場合 (ホスト試験): ここで全部やる。
         * トリガがフレームより少し早かった場合に備えて、位相が取れるところまで
         * 開始位置を後ろへずらしながら探す */
        int ph;
        for (;;) {
            ph = rx_phase_at(trig, T);
            if (ph >= 0) break;
            if (((stop - trig) & RXM) < 2u * EST_SAMPLES + 48u) { rxstat.no_phase++; return -2; }
            trig = (trig + 48u) & RXM;
        }
        rxstat.last_ph = (uint16_t)ph;
        rx_x_begin(trig, ph);
        for (;;) {                                      /* 進まなくなるまで */
            const uint32_t g = xs_g;
            if (rx_x_feed(stop, 0x7FFFFFFF) || xs_g == g) break;
        }
        xs_J = rx_jump(trig);
    }
    xs_live = 0;
    if (xs_over) { rxstat.overrun++; return -7; }
    const uint8_t *const tab = xs_tab;
    const uint32_t n = xs_n;

    if (n < 64u) { rxstat.no_sync++; return -5; }

    /* --- 変調の深さ D: プリアンブルは半ビットごとに必ず反転するので、
     *     先頭付近の半ビット差の絶対値の中央値を取る --- */
    int32_t D;
    uint32_t k0 = 1;
    {
        while (k0 + 16u < n && iabs((int32_t)hbx[k0] - (int32_t)hbx[k0 - 1u]) < 20) k0++;
        int32_t a[15];
        for (uint32_t i = 0; i < 15u; i++) a[i] = iabs((int32_t)hbx[k0 + i] - (int32_t)hbx[k0 + i - 1u]);
        for (uint32_t i = 0; i < 8u; i++)                     /* 小さい方から 8 個目まで選択ソート */
            for (uint32_t j = i + 1u; j < 15u; j++)
                if (a[j] < a[i]) { int32_t t = a[i]; a[i] = a[j]; a[j] = t; }
        D = a[7];
    }
    if (D < 16) { rxstat.no_sync++; return -5; }

    /* --- のこぎり波の跳ね上がり量 J: フレーム直前の無変調区間の最大の立ち上がり --- */
    const int32_t J = xs_J;                 /* 受信開始時に測ってある */
    rxstat.last_D = (uint16_t)D; rxstat.last_J = (uint16_t)J;

    /* --- SYNC 探索: 2 通りのビット区切りそれぞれで復号し、プリアンブル 1 バイト +
     *     SYNC の 24 ビットを探す (両極性)。フレーム前は無変調 = H。 --- */
    uint32_t reg[2] = { 0, 0 }, cnt[2] = { 0, 0 }, spq[2] = { 1, 1 }, k, sp = 0;
    int      inv = 0, synced = 0;

    /* プリアンブルは 96 半ビットあるので、先頭の 48 半ビットは見なくてよい */
    for (k = k0 + 48u; k < n; k++) {
        const uint32_t q = k & 1u;
        const uint32_t r = rx_bit(k - 1u, spq[q], D, J);
        spq[q] = r;
        reg[q] = (reg[q] << 1) | r;
        if (++cnt[q] >= 24u) {
            const uint32_t w = reg[q] & 0xFFFFFFu;
            if (w == 0x00B24Du) { inv = 0; synced = 1; }
            if (w == 0xFF4DB2u) { inv = 1; synced = 1; }
            if (synced) { sp = r; k++; break; }
        }
    }
    if (!synced) { rxstat.no_sync++; return -5; }

    /* --- データ --- */
    int nb = 0, need = MAX_RX;
    while (nb < need) {
        uint32_t cur = 0;
        if (k + 16u > n) { rxstat.bad_manch++; return -6; }        /* 途中で切れた */
        for (int b = 0; b < 8; b++, k += 2u) {
            sp  = rx_bit(k, sp, D, J);
            cur = (cur << 1) | (sp ^ (uint32_t)inv);               /* FeliCa は MSB first */
        }
        rxbuf[nb++] = (uint8_t)cur;
        if (nb == 1) {
            if (rxbuf[0] < 2 || rxbuf[0] > MAX_RX - 2) { rxstat.bad_manch++; return -4; }
            need = rxbuf[0] + 2;                                   /* + CRC 2 バイト */
        }
    }
    *end_idx = hb_off(k - 1u);                                     /* xs_p0 から (リングを越えてよい) */
    *end_off = 32u - (tab[(xs_p0 + *end_idx) & 15u] & 31u);
    return nb;
}

static int frame_ok(const uint8_t *p, int n)
{
    if (n < 4 || n != p[0] + 2) return 0;
    uint16_t crc = felica_crc(p, p[0]);
    uint16_t got = (uint16_t)((p[p[0]] << 8) | p[p[0] + 1]);
    return (uint16_t)(crc ^ got) <= 1u;     /* 最終ビットの 1 ビット誤りは許す (SiliCa と同じ) */
}

/* ========================================================== 送信 ======= */

/* ================================================= ブロック構造 (EEPROM) ==== */
/*
 * データ EEPROM を FeliCa Standard と同じ「16 バイトのブロック」に区切り、
 * FeliCa の階層 (システム → エリア → サービス → ブロック) をそのままブロックで表す。
 * (実カードの内部レイアウトは公開されていないので、並びとバイト割り付けは独自。
 *  定義ブロックの項目は発行パッケージ (Register Area / Service) の並びに合わせた)
 *
 *   B0 ………… ユーザーブロック   (下から上へ割り当て。サービスが参照する)
 *        …      未割り当て
 *        ▲      AES 鍵ブロック     (AES を使うシステムのぶんだけ。管理ブロックのすぐ下)
 *        ▲      管理ブロック       (上から下へ割り当て)
 *   B382        製造 ID ブロック
 *   (B383)      フォーマット情報   (FeliCa のブロックではない。EEPROM 最後の 16 バイト)
 * データ EEPROM 6 KB 全体 (384 × 16 バイト) を使う。
 *
 * 上から順に:
 *   B382   製造 ID ブロック (識別)     IDm[8] PMm[8]
 *   システムごとに (システム 0 から順に下へ続く):
 *     発行 ID ブロック (識別)          IDi[8] PMi[8]
 *     システム定義ブロック (管理)      SystemCode[2 BE] 鍵Ver[2 LE] システム鍵[8]
 *                                      ノード数[2 LE] AES[1] 予約[1]
 *     エリア 0000h 定義ブロック (管理) ┐ ノード定義ブロックが「ノード数」個。
 *     エリア/サービス定義ブロック …    ┘ 並び順 = Search Service Code の順 (木の行きがけ順)
 *
 *   エリア定義ブロック     AreaCode[2 LE]    EndServiceCode[2 LE] ブロック数[2 LE] 鍵Ver[2 LE] 鍵[8]
 *   サービス定義ブロック   ServiceCode[2 LE] 先頭ブロック[2 LE]   ブロック数[2 LE] 鍵Ver[2 LE] 鍵[8]
 *     ここの鍵・鍵Ver は DES のもの。鍵Ver FFFFh は「DES 鍵が無い」(AES だけのカード。
 *     Authentication1 (DES) にそのノードを書くと無応答)。
 *     コード下位 6 ビット (属性) が 000xxx ならエリア、それ以外はサービス。
 *     先頭ブロック = そのサービスのブロック 0 にあたるユーザーブロック番号。
 *     同じ「先頭ブロック・ブロック数」を持つサービスどうしがオーバーラップサービス
 *     (例: 1008h と 100Ah、0009h と 000Bh)。
 *     サイクリックサービスは「先頭ブロック」に最新位置 [2 LE] を置き、データは
 *     その次から「ブロック数」個 (ユーザーブロックを 1 個余分に使う)。
 *     読むときは最後に書いたブロックがブロック 0。
 *
 *   フォーマット情報       "SiC2" システム数[1] 予約[1] 管理ブロック数[2 LE] ユーザーブロック数[2 LE]
 *                          AES 鍵ブロック数[2 LE] 二重化ブロック数[2 LE] 予備ブロック数[2 LE]
 *
 * 高速書き込み (二重化ブロック数 W と予備ブロック数 P が 0 でなければ。詳しくは ud_write):
 * ユーザーブロックの最後の W 個 [nuser - W, nuser) (silica_fs.py は書き込めるサービスのブロックを
 * ここに集める) は、書くたびに予備 P 個のどれか (消しておいたもの) へ移る。予備は AES 鍵ブロックの
 * すぐ下に、予備 P 個 → その札 (1 語ずつ、(P + 3) / 4 ブロック) の順に上へ並べる (EEPROM の後半)。
 * この 2 つの欄は以前は予約 (0) だったので、前のイメージは高速書き込みなしとしてそのまま使える。
 *
 * AES 鍵ブロック (「AES」の節で使う): システム定義ブロックの AES の bit0 が 1 のシステムだけ、
 * システム番号の順に、管理ブロックのすぐ下から下へ続ける。1 システムぶん (ノード数 n):
 *     個別化鍵[16]                     AES の相互認証で縮退鍵に XOR する鍵 (サンプルカードは 0)
 *     システムの AES 鍵[16]
 *     ノード 0 .. n-1 の AES 鍵[16]    ノード定義ブロックと同じ順
 *     AES 鍵バージョン表               (n + 1 + 7) / 8 ブロック。2 バイト (LE) × 8 個ずつ、
 *                                      システム, ノード 0, ノード 1, … の順
 *   AES 鍵Ver FFFFh は「AES 鍵が無い」。AES 鍵ブロックの無いシステムは全ノードがそれ。
 *   1 ノードぶんの鍵 (DES 鍵 8 + 鍵Ver 2 + AES 鍵 16 + 鍵Ver 2) は定義ブロック 2 個に収まらない
 *   (コード・先頭ブロック・ブロック数と合わせて 34 バイト) ので、AES の鍵バージョンは表に分けた。
 *   AES 鍵ブロック数の欄は以前は予約 (0) だったので、AES より前に作ったイメージは
 *   「AES 無し (DES だけ)」としてそのまま使える (逆に、このイメージを前のファームに書いても
 *   AES 鍵ブロックを無視して DES だけで動く)。
 *
 * 鍵は相互認証 (Authentication1/2 と v2) で使う (「暗号」「AES」の節)。
 *
 * EEPROM は直接読む (メモリマップ)。RAM に持つのはシステムごとの
 * 「システム定義ブロックの位置とノード数」だけ。
 */
#define FS_BASE         0x08080000u      /* データ EEPROM (0x08080000-0x080817FF, 6 KB) 全体 */
#define FS_BLOCKS       383u             /* B0..B382 */
#define FS_B_MFG        382u             /* 製造 ID ブロック */
#define FS_B_INFO       383u             /* フォーマット情報 */
#define FS_B_OLD        320u             /* 旧形式 ("SiC1", 0x08081400) の位置 */
static const uint8_t FS_MAGIC[4]  = { 'S', 'i', 'C', '2' };
static const uint8_t OLD_MAGIC[4] = { 'S', 'i', 'C', '1' };

#define IS_AREA(code)   (((code) & 0x3Fu) < 0x08u)
#define IS_CYCLIC(code) (((code) & 0x3Cu) == 0x0Cu)
#define LE16(p)         ((unsigned)(p)[0] | ((unsigned)(p)[1] << 8))

static struct { uint16_t def, nnode; uint8_t sc[2]; } fs_sys[SYSTEM_MAX];
        /* システム定義ブロックの番号 / ノード数 / System Code (Polling 用の写し: 履歴をフラッシュに
         * 書いている間は EEPROM の後半を読むと待たされるので、Polling は EEPROM を読まない) */
static uint8_t  fs_nsys;                                    /* 0 = 未フォーマット (構造が壊れている) */
static uint16_t fs_nmg, fs_nuser;

static uint8_t idm[8];                   /* いま名乗っている IDm (RANDOMID のときは乱数) */
static uint8_t lasterr[32];              /* 最後に応答できなかったコマンド */

static const uint8_t RANDOM_ID_MARKER[8] = { 'R', 'A', 'N', 'D', 'O', 'M', 'I', 'D' };

#ifndef HOST_TEST
#define fs_blk(b)   ((const uint8_t *)(FS_BASE + 16u * (uint32_t)(b)))

static void nv_sync(void);

/* データ EEPROM へ 1 語書く (変化があるときだけ。消去 + 書き込みで約 3 ms、CPU は止まる) */
static void nv_write_word(uint32_t addr, uint32_t v)
{
    if (*(volatile uint32_t *)addr == v) return;
    nv_sync();                           /* 履歴のフラッシュ書き込みが終わるのを待つ */
    if (FLASH->PECR & FLASH_PECR_PELOCK) { FLASH->PEKEYR = 0x89ABCDEFu; FLASH->PEKEYR = 0x02030405u; }
    *(volatile uint32_t *)addr = v;
    while (FLASH->SR & FLASH_SR_BSY) { }
}

/* ブロック b の語 w (0..3) を書く */
static void fs_write_word(unsigned b, unsigned w, uint32_t v) { nv_write_word(FS_BASE + 16u * b + 4u * w, v); }

static void fs_write(unsigned b, const uint8_t *src)
{
    uint32_t w[4];
    memcpy(w, src, 16);
    for (unsigned i = 0; i < 4u; i++) fs_write_word(b, i, w[i]);
}

/* IDm を乱数にする (SiliCa の "RANDOMID")。乱数源は ADC が拾った ENV の雑音と、
 * 起動から搬送波で数えた時刻。 */
static void random_idm(void)
{
    uint16_t x = (uint16_t)TIM21->CNT;
    for (uint32_t i = 0; i < 8u; i++) {
        x ^= felica_crc((const uint8_t *)&rxring[16u * i], 32);
        x  = (uint16_t)(x * 0x6255u + 0x3619u + TIM21->CNT);
        idm[i] = (uint8_t)(x ^ (x >> 8));
    }
    idm[0] &= 0x0F;                      /* 上位ニブルはシステム番号 (0) */
}
#else
static uint8_t fs_mem[FS_BLOCKS + 1u][16];
#define fs_blk(b)   ((const uint8_t *)fs_mem[b])
/* 試験用の電源断: ee_budget 語 (変化のあった語) 書いたら次の語の途中で電源が切れる (-1 = 切れない)。
 * 書きかけの語は実機と同じく「消去の途中 = もとの 1 の一部」か「書き込みの途中 = 書く 1 の一部」 */
static int      ee_budget = -1, ee_dead;
static unsigned ee_writes;
static uint32_t ee_rng = 1u;
static void fs_write_word(unsigned b, unsigned w, uint32_t v)
{
    uint32_t o;
    memcpy(&o, fs_mem[b] + 4u * w, 4);
    if (o == v || ee_dead) return;
    ee_writes++;
    if (ee_budget >= 0 && ee_budget-- == 0) {
        ee_rng = ee_rng * 1103515245u + 12345u;
        const uint32_t m = ee_rng ^ (ee_rng << 13) ^ (ee_rng >> 7);
        v = (o && (!v || (m & 0x80000000u))) ? (o & m) : (v & (m * 0x9E3779B9u));
        ee_dead = 1;
    }
    memcpy(fs_mem[b] + 4u * w, &v, 4);
}
static void fs_write(unsigned b, const uint8_t *src)
{
    uint32_t w[4];
    memcpy(w, src, 16);
    for (unsigned i = 0; i < 4u; i++) fs_write_word(b, i, w[i]);
}
#endif

/* システム si の i 番目のノード定義ブロックの番号 (0 番目 = エリア 0000h) */
static unsigned fs_node_blk(unsigned si, unsigned i) { return fs_sys[si].def - 1u - i; }

/* ノードコードから定義ブロックを探す。無ければ NULL */
static const uint8_t *fs_find(unsigned si, unsigned code)
{
    if (si >= fs_nsys) return 0;
    for (unsigned i = 0; i < fs_sys[si].nnode; i++) {
        const uint8_t *nd = fs_blk(fs_node_blk(si, i));
        if (LE16(nd) == code) return nd;
    }
    return 0;
}

/* システム定義ブロックの「AES」: AES 鍵ブロックがある。フォーマット情報の AES 鍵ブロック数が
 * 0 なら (AES より前のイメージ) どのシステムにも無いものとする (予約のバイトが何であっても
 * 構造を壊れていると見なさない: 壊れていると見なすと fs_boot が作り直してしまう) */
static uint8_t fs_aes;
#define SYS_AES(def)    (fs_aes && (fs_blk(def)[14] & 0x01u))
/* ノード数 n のシステムの AES 鍵ブロック数 (個別化鍵 + システム + ノード + 鍵バージョン表) */
#define AES_BLOCKS(n)   (2u + (n) + ((n) + 8u) / 8u)

/* 高速書き込み (ud_write): 二重化する先頭のユーザーブロックと個数 W (0 = しない)、予備の数 P と
 * 先頭のブロック、待ち受け中の片付け (db_step) で次に見る予備とあと何個見るか、次に空きを探し始める
 * 予備 (書く場所を順に回して、同じ予備ばかり書き換えないように) */
#define DB_MAX          127u                 /* W の上限 (db_map の大きさ) */
#define DB_SLOTS_MAX    128u                 /* P の上限 */
static uint16_t db_lo, db_w, db_p, db_base, db_pos, db_left, db_next;
static uint8_t  db_map[DB_MAX];              /* 二重化ブロック i の今の中身がある予備 (0xFF = もとの場所) */
static void db_build(void);

/* 管理ブロックをたどって構造を確かめ、システムの位置を覚える。壊れていれば 0 */
static int fs_mount(void)
{
    const uint8_t *inf = fs_blk(FS_B_INFO);
    const unsigned nsys = inf[4], nmg = LE16(inf + 6), nuser = LE16(inf + 8), naes = LE16(inf + 10);
    const unsigned ndb = LE16(inf + 12), np = LE16(inf + 14);
    unsigned used = 1, aes = 0;                      /* 製造 ID ブロック */

    fs_nsys = fs_nmg = fs_nuser = 0;
    db_lo = db_w = db_p = db_base = db_pos = db_left = db_next = 0;
    fs_aes = naes != 0u;
    if (memcmp(inf, FS_MAGIC, 4) != 0) return 0;
    if (nsys < 1u || nsys > SYSTEM_MAX || nmg + naes + nuser > FS_BLOCKS) return 0;

    for (unsigned s = 0; s < nsys; s++) {
        if (used + 3u > nmg) return 0;               /* 発行 ID + システム定義 + エリア 0 */
        const unsigned def = FS_B_MFG - used - 1u;
        const unsigned nn  = LE16(fs_blk(def) + 12);
        if (nn < 1u || used + 2u + nn > nmg) return 0;
        for (unsigned i = 0; i < nn; i++) {
            const uint8_t *nd = fs_blk(def - 1u - i);
            const unsigned code = LE16(nd);
            if (i == 0 && code != 0x0000u) return 0;
            if (!IS_AREA(code) && LE16(nd + 2) + LE16(nd + 4) + (IS_CYCLIC(code) ? 1u : 0u) > nuser) return 0;
        }
        fs_sys[s].def = (uint16_t)def; fs_sys[s].nnode = (uint16_t)nn;
        memcpy(fs_sys[s].sc, fs_blk(def), 2);
        used += 2u + nn;
        if (SYS_AES(def)) aes += AES_BLOCKS(nn);
    }
    if (used != nmg || aes != naes) return 0;
    fs_nsys = (uint8_t)nsys; fs_nmg = (uint16_t)nmg; fs_nuser = (uint16_t)nuser;
    /* 高速書き込み: 収まらない値なら使わない (構造が壊れているとは見なさない: 作り直されてしまうので)。
     * 予備は二重化ブロックより多いこと (今の中身が全部予備にあっても空きが 1 つは残る) */
    const unsigned need = np + (np + 3u) / 4u, top = FS_B_MFG - nmg - naes;      /* top = AES 鍵ブロックのすぐ下 */
    if (ndb && ndb <= nuser && ndb <= DB_MAX && np > ndb && np <= DB_SLOTS_MAX && top + 1u >= nuser + need) {
        db_w = (uint16_t)ndb; db_lo = (uint16_t)(nuser - ndb);
        db_p = (uint16_t)np; db_base = (uint16_t)(top + 1u - need);
        db_build();
        db_left = db_p;                              /* 前に電源が切れて片付いていないものを片付ける */
    }
    return 1;
}

/* システム si の AES 鍵ブロックの先頭 (個別化鍵) の番号。AES 鍵ブロックが無ければ 0 */
static unsigned aes_base(unsigned si)
{
    unsigned b = FS_B_MFG - fs_nmg;
    if (si >= fs_nsys || !SYS_AES(fs_sys[si].def)) return 0;
    for (unsigned s = 0; s < si; s++)
        if (SYS_AES(fs_sys[s].def)) b -= AES_BLOCKS(fs_sys[s].nnode);
    return b;
}

/* AES 鍵ブロックでの番号 e (0 = システム, 1 + i = ノード i) の鍵と鍵バージョン */
static const uint8_t *aes_key(unsigned base, unsigned e) { return fs_blk(base - 1u - e); }
static unsigned aes_kv(unsigned si, unsigned base, unsigned e)
{
    if (!base) return 0xFFFFu;
    return LE16(fs_blk(base - 2u - fs_sys[si].nnode - e / 8u) + 2u * (e % 8u));
}

/* ノードコード (FFFFh = システム) → AES 鍵ブロックでの番号 e。無ければ -1 */
static int aes_entry(unsigned si, unsigned code)
{
    if (si >= fs_nsys) return -1;
    if (code == 0xFFFFu) return 0;
    for (unsigned i = 0; i < fs_sys[si].nnode; i++)
        if (LE16(fs_blk(fs_node_blk(si, i))) == code) return (int)(1u + i);
    return -1;
}

/* ---- 高速書き込み (二重化ブロック) ----
 * データ EEPROM の 1 語の書き換えは「消去 3.3 ms + 書き込み 3.3 ms」。消去済み (0) の語なら
 * 書き込みだけ (3.3 ms)、0 を書くのは消去だけ (3.3 ms)。同じ値を書き直しても 6.6 ms かかる
 * (実機で測った)。そこで書き込めるブロック (二重化ブロック) は、書くたびに消しておいた予備へ移す:
 *   札: 予備ごとに 1 語。下位 24 bit = 二重化ブロックの番号 i (8 bit) | 書いた順の番号 q (16 bit、
 *       1..FFFFh で一周)、bit 24-28 = その 24 bit の中の 0 の数、bit 29-31 = 0。この形でないもの
 *       (0、書きかけ、消しかけ) は札が無いのと同じ。データ EEPROM は消すと 0、書くと 1 が立つので、
 *       書きかけ・消しかけの語は「立てる 1 の一部」「もとの 1 の一部」になる。1 が欠けると 0 の数は
 *       増え、数えた欄は減るか同じなので、必ず合わなくなる。
 *   今の中身: 同じ i の札のうち q がいちばん新しい予備 (16 bit の差で比べる)。札が無ければ
 *       もとの場所。起動時に札を全部読んで db_map を作る。
 *   書く: 札も中身も 0 の予備 (無ければ札が 0 の予備、それも無ければ使われていない札を消して)
 *       に 4 語を書き、最後に札を書く (q = 今の q + 1)。札を書き終えたところで切り替わるので、途中で
 *       電源が切れても読めるのは前の中身。予備は二重化ブロックより多いので、空きは必ずある。
 *   片付け: 待ち受け中に、使われなくなった予備 (札が古い・壊れている) の札を消し、次に札が 0 の予備の
 *       中身を消しておく (db_step)。済んでいれば次の書き込みは 4 語 + 札 = 約 16 ms (片付いていない
 *       予備に書くと、残っている語は消去込みで従来と同じく約 6.6 ms ずつ)。
 *   予備と札は EEPROM の後半 (bank 2) に置く: 後半を書き換えている間も前半 (bank 1) のプログラムは
 *       止まらないので、待ち受け中に消しても受信を取りこぼさない (前半にあれば片付けはしない)。
 * サイクリックは最新位置のブロックも二重化ブロックなので、1 件書くと 2 ブロックぶん (中身 4 語 +
 * 札、最新位置 1 語 + 札)。2 ブロックをまとめて切り替えるわけではないので、その間で電源が切れた
 * ときの見え方は二重化しないときと同じ (いちばん古い記録の場所に新しい記録が入り、最新位置は前のまま)。
 */
#define DB_IN(b)        ((unsigned)(b) - db_lo < db_w)
#define DB_SLOT(s)      (db_base + (s))                                 /* 予備 s */
#define DB_TAGBLK(s)    (db_base + db_p + ((s) >> 2))                   /* その札のブロック (語 = s & 3) */
#define DB_BANK2        192u                 /* ここから上が EEPROM の後半 (0x08080C00-) */

static uint32_t fs_word(unsigned b, unsigned w) { uint32_t v; memcpy(&v, fs_blk(b) + 4u * w, 4); return v; }

static uint32_t db_tag_make(unsigned i, unsigned q)
{
    const uint32_t v = (uint32_t)i | ((uint32_t)q << 8);
    return v | ((24u - (unsigned)__builtin_popcount(v)) << 24);
}

/* 予備 s の札: 正しければ i | q << 8 (0 でない)、無い・壊れていれば 0 */
static uint32_t db_tag(unsigned s)
{
    const uint32_t m = fs_word(DB_TAGBLK(s), s & 3u), v = m & 0xFFFFFFu;
    if ((m >> 24) != 24u - (unsigned)__builtin_popcount(v) || !(v >> 8) || (v & 0xFFu) >= db_w) return 0;
    return v;
}

/* 札を全部読んで、二重化ブロックごとに今の予備を決める */
static void db_build(void)
{
    memset(db_map, 0xFF, sizeof db_map);
    for (unsigned s = 0; s < db_p; s++) {
        const uint32_t v = db_tag(s);
        if (!v) continue;
        const unsigned i = v & 0xFFu, c = db_map[i];
        if (c == 0xFFu || (((v >> 8) - (db_tag(c) >> 8)) & 0xFFFFu) < 0x8000u) db_map[i] = (uint8_t)s;
    }
}

/* ユーザーブロック b の今の中身 */
static const uint8_t *ud_blk(unsigned b)
{
    if (DB_IN(b)) { const unsigned c = db_map[b - db_lo]; if (c != 0xFFu) return fs_blk(DB_SLOT(c)); }
    return fs_blk(b);
}

/* 書く予備を選ぶ: 札も中身も 0 → 札が 0 → 使われていない札 (消してから)。db_next から順に探す */
static unsigned db_take(void)
{
    for (unsigned pass = 0; pass < 3u; pass++)
        for (unsigned k = 0, s = db_next; k < db_p; k++, s = (s + 1u == db_p) ? 0u : s + 1u) {
            if (pass < 2u) {
                if (fs_word(DB_TAGBLK(s), s & 3u)) continue;
                if (pass == 0u && (fs_word(DB_SLOT(s), 0) | fs_word(DB_SLOT(s), 1) |
                                   fs_word(DB_SLOT(s), 2) | fs_word(DB_SLOT(s), 3))) continue;
            } else {
                const uint32_t v = db_tag(s);
                if (v && db_map[v & 0xFFu] == s) continue;           /* 今の中身 */
                fs_write_word(DB_TAGBLK(s), s & 3u, 0);
            }
            db_next = (uint16_t)(s + 1u == db_p ? 0u : s + 1u);
            return s;
        }
    return 0;                                                /* 来ない (予備は二重化ブロックより多い) */
}

/* ユーザーブロック b を書く (二重化ブロックなら予備へ書いてから札で切り替える) */
static void ud_write(unsigned b, const uint8_t *src)
{
    if (!DB_IN(b)) { fs_write(b, src); return; }
    const unsigned i = b - db_lo, c = db_map[i];
    if (memcmp(c != 0xFFu ? fs_blk(DB_SLOT(c)) : fs_blk(b), src, 16) == 0) return;   /* 同じ中身 */
    uint8_t d[16];
    memcpy(d, src, 16);
    const unsigned q = c != 0xFFu ? (unsigned)(db_tag(c) >> 8) : 0u, nq = (q + 1u) & 0xFFFFu;
    const unsigned s = db_take();
    fs_write(DB_SLOT(s), d);
    fs_write_word(DB_TAGBLK(s), s & 3u, db_tag_make(i, nq ? nq : 1u));
    db_map[i] = (uint8_t)s;
    db_left = db_p;                                          /* 待ち受け中に片付ける */
}

static void fs_put_node(unsigned b, unsigned code, unsigned w2, unsigned nblk)
{
    uint8_t d[16] = { (uint8_t)code, (uint8_t)(code >> 8), (uint8_t)w2, (uint8_t)(w2 >> 8),
                      (uint8_t)nblk, (uint8_t)(nblk >> 8) };
    fs_write(b, d);
}

/*
 * 1 次フォーマット相当 + SiliCa 互換の簡易発行。
 *   id  : IDm[8] PMm[8]
 *   sys : System Code (BE) ×SILICA_SYSTEMS、0000 で終端 (最低 1 個は作る)
 *   svc : ノードコード (LE) ×SERVICE_MAX、0000 で終端
 * どのシステムにも同じノードを作り、サービスはすべてユーザーブロック 0..nuser-1 を
 * 共有するオーバーラップサービスにする (SiliCa と同じ見え方。システムをまたいで
 * ブロックを共有するのは実カードには無い)。サイクリックサービスはブロック 0 を
 * 最新位置に使うので nuser-1 ブロック。
 * ユーザーブロックの中身には触らない。フォーマット情報を最後に書く。
 */
static void fs_format(const uint8_t *id_, const uint8_t *sys_, const uint8_t *svc_, unsigned nuser)
{
    uint8_t id[16], sys[2 * SILICA_SYSTEMS], svc[2 * SERVICE_MAX], b[16];
    unsigned nsys = 1, nsvc = 0, blk = FS_B_MFG;

    memcpy(id, id_, 16); memcpy(sys, sys_, sizeof sys); memcpy(svc, svc_, sizeof svc);   /* 書き換える前に写す */
    while (nsys < SILICA_SYSTEMS && (sys[2u * nsys] | sys[2u * nsys + 1u])) nsys++;
    while (nsvc < SERVICE_MAX && (svc[2u * nsvc] | svc[2u * nsvc + 1u])) nsvc++;

    fs_write(blk--, id);                                     /* 製造 ID */
    for (unsigned s = 0; s < nsys; s++) {
        memcpy(b, id, 16);                                   /* 発行 ID */
        b[0] = (uint8_t)(b[0] + (s << 4));                   /* 上位ニブル + システム番号 */
        fs_write(blk--, b);
        memset(b, 0, 16);                                    /* システム定義 */
        b[0] = sys[2u * s]; b[1] = sys[2u * s + 1u];
        b[12] = (uint8_t)(1u + nsvc);
        fs_write(blk--, b);
        fs_put_node(blk--, 0x0000u, 0xFFFEu, nuser);         /* エリア 0000h */
        for (unsigned i = 0; i < nsvc; i++) {
            const unsigned code = LE16(&svc[2u * i]);
            if (IS_AREA(code)) fs_put_node(blk--, code, code | 0x3Fu, 0);
            else               fs_put_node(blk--, code, 0 /* 先頭ブロック 0 */, IS_CYCLIC(code) ? nuser - 1u : nuser);
        }
    }
    memset(b, 0, 16);
    memcpy(b, FS_MAGIC, 4);
    b[4] = (uint8_t)nsys;
    b[6] = (uint8_t)(FS_B_MFG - blk); b[7] = (uint8_t)((FS_B_MFG - blk) >> 8);
    b[8] = (uint8_t)nuser;            b[9] = (uint8_t)(nuser >> 8);
    fs_write(FS_B_INFO, b);
    fs_mount();
}

/* SiliCa 互換ブロック 0x85 / 0x84 の中身: System Code 一覧 / システム si のノードコード一覧 */
static void fs_get_sys(uint8_t *out)
{
    memset(out, 0, 16);
    for (unsigned s = 0; s < fs_nsys && s < 8u; s++) memcpy(&out[2u * s], fs_blk(fs_sys[s].def), 2);
}

static void fs_get_svc(unsigned si, uint8_t *out)
{
    memset(out, 0, 16);
    if (si >= fs_nsys) return;
    for (unsigned i = 1; i < fs_sys[si].nnode && i <= SERVICE_MAX; i++)
        memcpy(&out[2u * (i - 1u)], fs_blk(fs_node_blk(si, i)), 2);
}

/* 初期値の NDEF (URI レコード 1 個) を a = 属性情報ブロック、n = 続くブロック に作る */
static void ndef_defaults(uint8_t *a, uint8_t *n)
{
    static const char uri[] = NDEF_URI;
    const unsigned ulen = sizeof(uri) - 1u, nlen = 5u + ulen;

    n[0] = 0xD1;                         /* MB|ME|SR, TNF = Well-Known */
    n[1] = 0x01;                         /* type length */
    n[2] = (uint8_t)(1u + ulen);         /* payload length */
    n[3] = 'U';
    n[4] = NDEF_URI_PREFIX;
    memcpy(&n[5], uri, ulen);

    /* Type 3 Tag 属性情報ブロック */
    a[0]  = 0x10;                        /* マッピングバージョン 1.0 */
    a[1]  = T3T_NBR;                     /* Nbr */
    a[2]  = 1;                           /* Nbw */
    a[4]  = USER_BLOCKS - 1;             /* Nmaxb */
    a[9]  = 0x00;                        /* WriteF */
    a[10] = 0x01;                        /* RWFlag: 読み書き可 */
    a[13] = (uint8_t)nlen;               /* Ln (3 バイト BE) */
    unsigned sum = 0;
    for (int i = 0; i < 14; i++) sum += a[i];
    a[14] = (uint8_t)(sum >> 8);
    a[15] = (uint8_t)sum;
}
typedef char ndef_fits[(sizeof(NDEF_URI) - 1 + 5 <= (USER_BLOCKS - 1) * 16) ? 1 : -1];

/*
 * 起動時: 構造が正しければそのまま使う。そうでなければフォーマットする (約 0.2 s)。
 *   旧形式 ("SiC1") が残っていれば IDm・PMm・System Code・Service Code・12 ブロックを引き継ぐ
 *   "SiC2" なのに構造が壊れている (発行の途中で電源が切れた等) なら 製造 ID だけ残す
 *   どちらでもなければ初期値
 */
static void fs_boot(void)
{
    if (!fs_mount()) {
        const uint8_t *o = fs_blk(FS_B_OLD);
        uint8_t id[16], sys[2 * SILICA_SYSTEMS] = { 0 }, svc[2 * SERVICE_MAX] = { 0 };

        memcpy(id, DEF_IDM, 8); memcpy(id + 8, DEF_PMM, 8);
        sys[0] = (uint8_t)(DEF_SYSTEM_CODE >> 8); sys[1] = (uint8_t)DEF_SYSTEM_CODE;
        svc[0] = (uint8_t)DEF_SERVICE_RW;         svc[1] = (uint8_t)(DEF_SERVICE_RW >> 8);
        svc[2] = (uint8_t)DEF_SERVICE_RO;         svc[3] = (uint8_t)(DEF_SERVICE_RO >> 8);

        if (memcmp(fs_blk(FS_B_INFO), FS_MAGIC, 4) == 0) {
            memcpy(id, fs_blk(FS_B_MFG), 16);
        } else if (memcmp(o, OLD_MAGIC, 4) == 0) {
            /* 旧形式: magic[4] IDm[8] PMm[8] sys[8] svc[8] blk[12][16]。
             * 新しい管理ブロック・ユーザーブロック 0..11 とは重ならない位置にある。 */
            memcpy(id, o + 4, 16); memcpy(sys, o + 20, 8); memcpy(svc, o + 28, 8);
            for (unsigned i = 0; i < USER_BLOCKS; i++) fs_write(i, o + 36u + 16u * i);
        } else {
            uint8_t u[16 * USER_BLOCKS];
            memset(u, 0, sizeof u);
            ndef_defaults(u, u + 16);
            for (unsigned i = 0; i < USER_BLOCKS; i++) fs_write(i, u + 16u * i);
        }
        fs_format(id, sys, svc, USER_BLOCKS);
    }
    memcpy(idm, fs_blk(FS_B_MFG), 8);
}

/* ---------------------------------------------------- 応答の組み立て --- */

/* txraw[0..nraw) を enc へ。enc が txraw と同じ場所でもよいように後ろから
 * (バイト i の符号は 2i, 2i+1 に入り、まだ読んでいない txraw[0..i) には届かない) */
static int encode_tx(uint8_t *enc, int nraw)
{
    for (int i = nraw - 1; i >= 0; i--) {
        uint8_t hi = MT[txraw[i] >> 4];
        uint8_t lo = MT[txraw[i] & 0x0F];
#if TX_MANCHESTER_INVERT
        hi = (uint8_t)~hi;
        lo = (uint8_t)~lo;
#endif
        enc[i * 2]     = hi;
        enc[i * 2 + 1] = lo;
    }
    return nraw * 2;
}

/* 最後に符号化した応答の 11, 12 バイト目 (Status Flag 1/2 など。コマンド履歴に残す)。
 * 符号化すると txraw は読めなくなるので、その前に写しておく */
static uint8_t tx_sf[2];

/* txraw[8..] に組んだ応答 (len バイト) に LEN・CRC・プリアンブルを付けて符号化する */
static int finish_tx(uint8_t *enc, int len)
{
    uint8_t *d = &txraw[8];              /* [0..5]=preamble [6..7]=sync */
    tx_sf[0] = d[10]; tx_sf[1] = d[11];
    d[0] = (uint8_t)len;
    uint16_t crc = felica_crc(d, len);
    d[len]     = (uint8_t)(crc >> 8);
    d[len + 1] = (uint8_t)crc;
    txraw[0] = txraw[1] = txraw[2] = txraw[3] = txraw[4] = txraw[5] = 0x00;
    txraw[6] = 0xB2;
    txraw[7] = 0x4D;
    return encode_tx(enc, 8 + len + 2);
}

/* ============================================================== 暗号 ==== */
/*
 * DES による相互認証と暗号化通信 (Authentication1/2, Read, Write)。
 * 鍵は定義ブロックに置いたもの (システム鍵 / エリア鍵 / サービス鍵、各 8 バイト) を使う。
 * 自分で決めた鍵での試験用。乱数は簡易なもの (random8) で、耐タンパ性も無い。
 *
 *   縮退鍵     T = システム鍵。Authentication1 のエリア順に T = E[エリア鍵](T) → GSK
 *              続けてサービス順に T = E[サービス鍵](T) → USK
 *              鍵なしサービス (コードの最下位ビット 1) は鍵を連鎖に入れない。
 *              並びは鍵付きが先、鍵なしがあと。エリアが 0 個・鍵付きサービスが 0 個・
 *              並びが逆なら無応答 (felica-rs のエミュレータと同じ規則)
 *   L = GSK ^ IDm,  α = E[L](USK),  β = E[α](L)
 *   3DES(K1,K2; x) = E[K1](D[K2](E[K1](x)))
 *   C1A = 3DES(α,L; R1)   リーダ → カード。カードは復号して R1 を得る
 *   C1B = 3DES(L,β; R1)   カード → リーダ
 *   C2A = 3DES(L,β; R2)   カード → リーダ (R2 はカードの乱数)
 *   C2B = 3DES(α,L; R2)   リーダ → カード。カードが照合する
 *   以後 R2 がトランザクション鍵、R1 の後ろ 6 バイトがトランザクション ID。
 *
 *   暗号化フレーム  [LEN][コード][DES-CBC(鍵 R2, IV 0) で暗号化した本体]   (IDm は付かない)
 *   本体 = 番号[2 LE] トランザクションID[6] 中身 パディング(8 の倍数まで) MAC[8]
 *   MAC  = X0 = [LEN][コード] 00×6 から始め、本体の 8 バイトごとに X = E[そのブロック](X)
 *          (ブロックを「鍵」に使う)。最後の X。
 *   番号は、受けたコマンドの番号が前より大きいことを確かめ、応答は +1 して返す。
 *
 * 仕様の出どころ: soltia48 の非公式マニュアルと nfcpy (soltia48 版) のリーダ側実装、
 * https://nikachu.hatenablog.com/entry/2026/07/30/192350 の実例値。
 * 未対応: 鍵変更、発行コマンド (Register …)、パースの演算。AES は下の「AES のコマンド」。
 */
#include "../Inc/des_sp.h"

typedef struct { uint8_t k[16][8]; } des_ks;

#define DES_BIT(p, n)   (((p)[((n) - 1u) >> 3] >> (7u - (((n) - 1u) & 7u))) & 1u)

#ifndef HOST_TEST
__attribute__((optimize("O3")))
#endif
static void des_setkey(des_ks *ks, const uint8_t *key)
{
    uint32_t c = 0, d = 0;
    for (unsigned i = 0; i < 28u; i++) {
        c = (c << 1) | DES_BIT(key, DES_PC1[i]);
        d = (d << 1) | DES_BIT(key, DES_PC1[28u + i]);
    }
    for (unsigned r = 0; r < 16u; r++) {
        const unsigned sh = DES_SHIFTS[r];
        c = ((c << sh) | (c >> (28u - sh))) & 0x0FFFFFFFu;
        d = ((d << sh) | (d >> (28u - sh))) & 0x0FFFFFFFu;
        const uint8_t *pc = DES_PC2;
        for (unsigned j = 0; j < 8u; j++) {
            uint32_t v = 0;
            for (unsigned b = 0; b < 6u; b++, pc++)
                v = (v << 1) | ((((*pc & 0x80u) ? d : c) >> (*pc & 0x7Fu)) & 1u);
            ks->k[r][j] = (uint8_t)v;
        }
    }
}

/* in → out (重なっていてよい)。dec = 1 で復号 */
#ifndef HOST_TEST
__attribute__((optimize("O3")))
#endif
static void des_crypt(const des_ks *ks, const uint8_t *in, uint8_t *out, int dec)
{
    uint32_t l = 0, r = 0;
    for (unsigned i = 0; i < 32u; i++) {
        l = (l << 1) | DES_BIT(in, DES_IP[i]);
        r = (r << 1) | DES_BIT(in, DES_IP[32u + i]);
    }
    for (unsigned n = 0; n < 16u; n++) {
        const uint8_t *k = ks->k[dec ? 15u - n : n];
        const uint32_t u = (r >> 1) | (r << 31);
        uint32_t f = DES_SP[0][(u >> 26) ^ k[0]];
        for (unsigned i = 1; i < 8u; i++)
            f |= DES_SP[i][(((u << (4u * i)) | (u >> (32u - 4u * i))) >> 26) ^ k[i]];
        const uint32_t t = r;
        r = l ^ f;
        l = t;
    }
    const uint8_t pre[8] = { (uint8_t)(r >> 24), (uint8_t)(r >> 16), (uint8_t)(r >> 8), (uint8_t)r,
                             (uint8_t)(l >> 24), (uint8_t)(l >> 16), (uint8_t)(l >> 8), (uint8_t)l };
    uint8_t o[8] = { 0 };
    for (unsigned i = 0; i < 64u; i++)
        o[i >> 3] |= (uint8_t)(DES_BIT(pre, DES_FP[i]) << (7u - (i & 7u)));
    memcpy(out, o, 8);
}

/* x = E[key](x) */
static void des_enc1(const uint8_t *key, uint8_t *x)
{
    des_ks ks;
    des_setkey(&ks, key);
    des_crypt(&ks, x, x, 0);
}

/* 2 鍵 3DES: x = E[k1](D[k2](E[k1](x)))、dec = 1 でその逆 */
static void des3(const des_ks *k1, const des_ks *k2, uint8_t *x, int dec)
{
    des_crypt(k1, x, x, dec);
    des_crypt(k2, x, x, !dec);
    des_crypt(k1, x, x, dec);
}

/* DES-CBC (IV = 0)、その場で。n は 8 の倍数 */
static void des_cbc(const des_ks *ks, uint8_t *p, unsigned n, int dec)
{
    uint8_t iv[8] = { 0 }, c[8];
    for (unsigned i = 0; i < n; i += 8u, p += 8) {
        if (dec) {
            memcpy(c, p, 8);
            des_crypt(ks, p, p, 1);
            for (unsigned j = 0; j < 8u; j++) p[j] ^= iv[j];
            memcpy(iv, c, 8);
        } else {
            for (unsigned j = 0; j < 8u; j++) p[j] ^= iv[j];
            des_crypt(ks, p, p, 0);
            memcpy(iv, p, 8);
        }
    }
}

/* 暗号化フレームの MAC。body = 本体 (MAC を除く n バイト, 8 の倍数)、len = フレームの LEN */
static void felica_mac(unsigned len, unsigned code, const uint8_t *body, unsigned n, uint8_t *mac)
{
    memset(mac, 0, 8);
    mac[0] = (uint8_t)len; mac[1] = (uint8_t)code;
    for (unsigned i = 0; i < n; i += 8u) des_enc1(body + i, mac);
}

/* 乱数 8 バイト */
#ifndef HOST_TEST
static void random8(uint8_t *o)
{
    static uint16_t x;
    x ^= (uint16_t)TIM21->CNT;
    for (uint32_t i = 0; i < 8u; i++) {
        x ^= felica_crc((const uint8_t *)&rxring[(WR_IDX() + 16u * i) & (RXM & ~15u)], 32);
        x  = (uint16_t)(x * 0x6255u + 0x3619u + TIM21->CNT);
        o[i] = (uint8_t)(x ^ (x >> 8));
    }
}
#else
static uint8_t host_random[8] = { 0xAC, 0x84, 0x7A, 0x08, 0xC1, 0x93, 0xAE, 0x58 };
static void random8(uint8_t *o) { memcpy(o, host_random, 8); for (int i = 0; i < 8; i++) host_random[i] = (uint8_t)(host_random[i] * 5u + 1u + (unsigned)i); }
#endif

/* ---------------------------------------------------------------- AES --- */
/*
 * AES-128 (FIPS 197)。暗号化は T 表 1 枚 (AES_TE, 1 KB) と回転で、復号 (相互認証の C1A を
 * 開くときだけ使う) はバイト単位で。鍵スケジュールは使うたびにその場で作る (176 バイト。
 * RAM に置きっぱなしにしない)。ワードはリトルエンディアン (行 0 が下位バイト) で、
 * Cortex-M0+ もホスト試験の PC もリトルエンディアンなので、バイト列と memcpy でやりとりする。
 * 表と組み方は tools/gen_aes_tables.py --check で pycryptodome と突き合わせてある。
 */
#include "../Inc/aes_tables.h"

typedef struct { uint32_t w[44]; } aes_ks;

#define ROTL32(x, n)    (((x) << (n)) | ((x) >> (32u - (n))))

static uint8_t xtime(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80u) ? 0x1Bu : 0u)); }

static uint32_t aes_subw(uint32_t t)
{
    return (uint32_t)AES_SBOX[t & 255u] | (uint32_t)AES_SBOX[(t >> 8) & 255u] << 8
         | (uint32_t)AES_SBOX[(t >> 16) & 255u] << 16 | (uint32_t)AES_SBOX[t >> 24] << 24;
}

static void aes_setkey(aes_ks *ks, const uint8_t *key)
{
    uint32_t *w = ks->w;
    uint8_t rc = 1;
    memcpy(w, key, 16);
    for (unsigned i = 4; i < 44u; i++) {
        uint32_t t = w[i - 1u];
        if ((i & 3u) == 0u) {
            t = aes_subw((t >> 8) | (t << 24)) ^ rc;     /* RotWord, SubWord, Rcon */
            rc = xtime(rc);
        }
        w[i] = w[i - 4u] ^ t;
    }
}

/* in → out (重なっていてよい) */
#ifndef HOST_TEST
__attribute__((optimize("O3")))
#endif
static void aes_encrypt(const aes_ks *ks, const uint8_t *in, uint8_t *out)
{
    const uint32_t *w = ks->w;
    uint32_t c[4], t0, t1, t2, t3;
    memcpy(c, in, 16);
    c[0] ^= w[0]; c[1] ^= w[1]; c[2] ^= w[2]; c[3] ^= w[3];
    for (unsigned r = 1; r < 10u; r++) {
        w += 4;
#define AES_COL(a, b, e, f) (AES_TE[(a) & 255u] ^ ROTL32(AES_TE[((b) >> 8) & 255u], 8u) \
                           ^ ROTL32(AES_TE[((e) >> 16) & 255u], 16u) ^ ROTL32(AES_TE[(f) >> 24], 24u))
        t0 = AES_COL(c[0], c[1], c[2], c[3]) ^ w[0];
        t1 = AES_COL(c[1], c[2], c[3], c[0]) ^ w[1];
        t2 = AES_COL(c[2], c[3], c[0], c[1]) ^ w[2];
        t3 = AES_COL(c[3], c[0], c[1], c[2]) ^ w[3];
#undef AES_COL
        c[0] = t0; c[1] = t1; c[2] = t2; c[3] = t3;
    }
    w += 4;                                              /* 最終ラウンド (MixColumns なし) */
    t0 = ((uint32_t)AES_SBOX[c[0] & 255u] | (uint32_t)AES_SBOX[(c[1] >> 8) & 255u] << 8
        | (uint32_t)AES_SBOX[(c[2] >> 16) & 255u] << 16 | (uint32_t)AES_SBOX[c[3] >> 24] << 24) ^ w[0];
    t1 = ((uint32_t)AES_SBOX[c[1] & 255u] | (uint32_t)AES_SBOX[(c[2] >> 8) & 255u] << 8
        | (uint32_t)AES_SBOX[(c[3] >> 16) & 255u] << 16 | (uint32_t)AES_SBOX[c[0] >> 24] << 24) ^ w[1];
    t2 = ((uint32_t)AES_SBOX[c[2] & 255u] | (uint32_t)AES_SBOX[(c[3] >> 8) & 255u] << 8
        | (uint32_t)AES_SBOX[(c[0] >> 16) & 255u] << 16 | (uint32_t)AES_SBOX[c[1] >> 24] << 24) ^ w[2];
    t3 = ((uint32_t)AES_SBOX[c[3] & 255u] | (uint32_t)AES_SBOX[(c[0] >> 8) & 255u] << 8
        | (uint32_t)AES_SBOX[(c[1] >> 16) & 255u] << 16 | (uint32_t)AES_SBOX[c[2] >> 24] << 24) ^ w[3];
    c[0] = t0; c[1] = t1; c[2] = t2; c[3] = t3;
    memcpy(out, c, 16);
}

/* 復号 (暗号化と同じ鍵スケジュールを逆に使う)。in → out (重なっていてよい) */
static void aes_decrypt(const aes_ks *ks, const uint8_t *in, uint8_t *out)
{
    const uint8_t *rk = (const uint8_t *)ks->w;          /* ラウンド r の鍵 = rk[16r..16r+15] */
    uint8_t s[16], t[16];
    for (unsigned i = 0; i < 16u; i++) s[i] = in[i] ^ rk[160u + i];
    for (unsigned r = 10; r-- > 0u; ) {
        for (unsigned i = 0; i < 16u; i++)               /* InvShiftRows, InvSubBytes: 行 k を右へ k */
            t[i] = AES_INV_SBOX[s[(i + 16u - 4u * (i & 3u)) & 15u]];
        for (unsigned i = 0; i < 16u; i++) t[i] ^= rk[16u * r + i];
        if (r == 0u) break;
        for (unsigned c = 0; c < 16u; c += 4u) {         /* InvMixColumns = 前処理 + MixColumns */
            uint8_t *a = &t[c];
            const uint8_t u = xtime(xtime((uint8_t)(a[0] ^ a[2]))), v = xtime(xtime((uint8_t)(a[1] ^ a[3])));
            a[0] ^= u; a[1] ^= v; a[2] ^= u; a[3] ^= v;
            const uint8_t x = (uint8_t)(a[0] ^ a[1] ^ a[2] ^ a[3]), a0 = a[0];
            a[0] ^= x ^ xtime((uint8_t)(a[0] ^ a[1]));
            a[1] ^= x ^ xtime((uint8_t)(a[1] ^ a[2]));
            a[2] ^= x ^ xtime((uint8_t)(a[2] ^ a[3]));
            a[3] ^= x ^ xtime((uint8_t)(a[3] ^ a0));
        }
        memcpy(s, t, 16);
    }
    memcpy(out, t, 16);
}

/* out = E[key](in) (重なっていてよい) */
static void aes_enc_key(const uint8_t *key, const uint8_t *in, uint8_t *out)
{
    aes_ks ks;
    aes_setkey(&ks, key);
    aes_encrypt(&ks, in, out);
}

/* CMAC の部分鍵: k ← k·x (GF(2^128)) */
static void cmac_dbl(uint8_t *k)
{
    const uint8_t carry = (uint8_t)((k[0] & 0x80u) ? 0x87u : 0u);
    for (unsigned i = 0; i < 15u; i++) k[i] = (uint8_t)((k[i] << 1) | (k[i + 1u] >> 7));
    k[15] = (uint8_t)((k[15] << 1) ^ carry);
}

/* AES-CMAC (RFC 4493) の先頭 8 バイト。メッセージ = b0 (16 バイト) || m (n バイト) */
static void aes_cmac8(const uint8_t *key, const uint8_t *b0, const uint8_t *m, unsigned n, uint8_t *mac)
{
    aes_ks ks;
    uint8_t x[16], k[16];
    aes_setkey(&ks, key);
    memset(k, 0, 16);
    aes_encrypt(&ks, k, k);
    cmac_dbl(k);                                         /* K1 */
    memcpy(x, b0, 16);
    if (n == 0u) {                                       /* b0 が最後の (満ちた) ブロック */
        for (unsigned j = 0; j < 16u; j++) x[j] ^= k[j];
    } else {
        for (;;) {
            aes_encrypt(&ks, x, x);
            const unsigned r = n < 16u ? n : 16u;
            for (unsigned j = 0; j < r; j++) x[j] ^= m[j];
            m += r; n -= r;
            if (n == 0u) {                               /* 最後のブロック */
                if (r < 16u) { x[r] ^= 0x80u; cmac_dbl(k); }   /* パディングして K2 */
                for (unsigned j = 0; j < 16u; j++) x[j] ^= k[j];
                break;
            }
        }
    }
    aes_encrypt(&ks, x, x);
    memcpy(mac, x, 8);
}

/* 認証の状態 (RAM。電源が切れる / Reset Mode / システム切り替えで Mode0 に戻る。
 * 相互認証中 (Mode1/2) は、そのシステム宛の Polling に答えずモードもそのまま) */
#define AUTH_SERVICE_MAX   16
static struct {
    uint8_t  mode;                       /* 0: 未認証  1: Authentication1 済み  2: 相互認証済み */
    uint8_t  aes;                        /* 1: AES (v2) の相互認証 */
    uint8_t  si, nsvc;
    uint16_t tn;                         /* 最後に使った番号 */
    uint8_t  c2b[16];                    /* Authentication2 で届くはずの値 (DES は先頭 8 バイト) */
    uint8_t  tid[6];
    const uint8_t *sv[AUTH_SERVICE_MAX]; /* Authentication1 のノード (サービスの定義ブロック。エリア / システムは NULL) */
    union {
        des_ks ks;                       /* DES: トランザクション鍵 R2 */
        struct {
            uint8_t kenc[16], kmac[16];  /* AES: セッション鍵 (暗号化 / MAC) */
            uint8_t c3c[4];              /* AES: Authentication1 v2 応答の C3C */
        };
    };
} au;

/* 暗号化コマンドを復号した中身を置く所 (txdyn の後ろ半分。応答 (txraw) は前半にしか組まないので、
 * 応答を符号化する (finish_tx) までは使える)。DES の暗号化 Read / Write もここを使う */
#define rxplain         (txdyn + MAX_TX_RAW)
typedef char rxplain_fits[(MAX_TX_ENC - MAX_TX_RAW >= MAX_RX) ? 1 : -1];

/* AES の暗号化フレーム  [LEN][コード][番号 2 LE][中身 (OFB)][MAC 8 (OFB)]
 *   IV  = 01 LEN コード 番号[2] トランザクションID[6] C3C[1..3] 00 00
 *   MAC = AES-CMAC[kmac](B0 || 中身) の先頭 8 バイト、B0 = 19 IV[1..13] 中身の長さ[2 BE]
 *   中身と MAC を IV からの OFB (鍵 kenc) で暗号化する。MAC は中身を 16 バイトに切り上げた
 *   位置の鍵ストリームで (端数のぶんは捨てる)。 */
static void aes_iv(uint8_t *iv, unsigned len, unsigned code, const uint8_t *tn)
{
    iv[0] = 0x01; iv[1] = (uint8_t)len; iv[2] = (uint8_t)code; iv[3] = tn[0]; iv[4] = tn[1];
    memcpy(&iv[5], au.tid, 6);
    memcpy(&iv[11], &au.c3c[1], 3);
    iv[14] = iv[15] = 0x00;
}

/* 中身 x (n バイト) と MAC mac (8 バイト) に OFB の鍵ストリームを XOR する (暗号化も復号も同じ) */
static void aes_ofb(const uint8_t *iv, uint8_t *x, unsigned n, uint8_t *mac)
{
    aes_ks ks;
    uint8_t s[16];
    aes_setkey(&ks, au.kenc);
    memcpy(s, iv, 16);
    for (unsigned i = 0; i < n; i += 16u) {
        aes_encrypt(&ks, s, s);
        for (unsigned j = 0; j < 16u && i + j < n; j++) x[i + j] ^= s[j];
    }
    aes_encrypt(&ks, s, s);
    for (unsigned j = 0; j < 8u; j++) mac[j] ^= s[j];
}

static void aes_frame_mac(const uint8_t *iv, const uint8_t *x, unsigned n, uint8_t *mac)
{
    uint8_t b0[16];
    memcpy(b0, iv, 14);
    b0[0] = 0x19; b0[14] = (uint8_t)(n >> 8); b0[15] = (uint8_t)n;
    aes_cmac8(au.kmac, b0, x, n, mac);
}

/* d[2..3] = 番号, d[4..4+n) = 中身 (平文) の応答に MAC を付けて暗号化する。戻り値 = フレームの LEN */
static int aes_finish(uint8_t *d, unsigned code, unsigned n)
{
    const unsigned len = 4u + n + 8u;
    uint8_t iv[16];
    d[1] = (uint8_t)code;
    aes_iv(iv, len, code, &d[2]);
    aes_frame_mac(iv, &d[4], n, &d[4u + n]);
    aes_ofb(iv, &d[4], n, &d[4u + n]);
    return (int)len;
}

/* 受けた暗号化コマンド p を復号して中身を out へ (p[0] - 12 バイト)。MAC が合えば 1 */
static int aes_open(const uint8_t *p, uint8_t *out)
{
    const unsigned n = p[0] - 12u;
    uint8_t iv[16], mac[8], m2[8];
    aes_iv(iv, p[0], p[1], &p[2]);
    memcpy(out, &p[4], n);
    memcpy(mac, &p[4u + n], 8);
    aes_ofb(iv, out, n, mac);
    aes_frame_mac(iv, out, n, m2);
    uint8_t diff = 0;
    for (unsigned j = 0; j < 8u; j++) diff |= (uint8_t)(mac[j] ^ m2[j]);
    return diff == 0u;
}

/* Polling 応答を、あるシステムのぶんだけ全部作っておく (受信後の処理時間を応答遅延の
 * 内に収めるため)。システム n の IDm は、上位ニブルに n を足したもの
 * (保存してある IDm の上位ニブルは普通 0 なので、上位ニブル = システム番号)。 */
static void prebuild_responses(void)
{
    uint8_t *d = &txraw[8];
    for (unsigned si = 0; si == 0 || si < fs_nsys; si++) {  /* 未フォーマットでもシステム 0 は作る */
        for (int rc = 0; rc < 3; rc++) {
            int len = 18;
            d[1] = 0x01;                         /* Polling Response */
            memcpy(&d[2],  idm, 8);
            memcpy(&d[10], fs_blk(FS_B_MFG) + 8, 8);         /* PMm */
            d[2] = (uint8_t)(d[2] + (si << 4));
            if (rc == 1) {                       /* System Code 要求 */
                d[18] = d[19] = 0xFF;
                if (si < fs_nsys) memcpy(&d[18], fs_blk(fs_sys[si].def), 2);
                len = 20;
            } else if (rc == 2) {                /* 通信性能要求 */
                d[18] = 0x00;
                d[19] = 0x01;                    /* 212 kbps のみ */
                len = 20;
            }
            txpoll_len[si][rc] = (uint8_t)finish_tx(txpoll[si][rc], len);
        }
    }
}

/* ====================================================== コマンド履歴 ==== */
/*
 * 受けたコマンドと、受信の失敗・起動を RAM のリングに残し、不揮発メモリにも書き写す。
 * 通信が止まったとき、最後にどのコマンドを受け、応答したか / なぜ応答しなかったか /
 * そもそも受信できていないか / リセットされたか、をあとから見るため。
 *
 *   RAM      : .noinit。電源が保たれていればリセット (BOR を含む) をまたいで残る。
 *              起動時に見出しが正しければ続きに「起動」を足す。壊れていれば (電源が
 *              切れていた) 不揮発の記録から直近 HIST_N 件を戻し、その続きに「起動」を足す。
 *   不揮発   : データ EEPROM はカードのデータで埋まっているので、フラッシュの bank 2
 *              (NV_BASE から NV_SIZE) に 1 件 64 バイト (半ページ) の記録を追記していく
 *              (一周したら古いページから消して使う)。プログラムは bank 1 にあり、bank 2 を
 *              書いている間 (1 回 3.2 ms) も bank 1 からの実行は止まらない。ただし同じ bank 2
 *              側にあるデータ EEPROM の後半を読むと書き終わるまで待たされるので、
 *              Polling で引く System Code は RAM に写してある (fs_sys[].sc)。
 *              交信中は書かない。最後の交信から NV_GAP 空いたら、まだ書いていない件を
 *              1 件ずつ書く。まとめて変わった (rep が増えた) 件は NV_REWRITE ごとに書き直す
 *              (読むときは同じ件の新しい方を使う)。RF での消去は「消去の印」を書き、
 *              それより前の記録は戻さない。
 *              電源が切れる直前の、まだ書いていない件 (交信が続いていた間の分) は残らない。
 *   まとめ   : 直前と同じコマンドに同じ結果なら 1 件にして数える。Polling と受信の失敗は、
 *              末尾に続く Polling / 受信の失敗 (HIST_IDLE_WIN 件まで) の中の同じものにまとめる
 *              (System Code を替えながら Polling し続けるリーダで履歴が埋まらないように)。
 *   処理中   : 受けたコマンドはまず cur に置き (pending = 1)、応答を送り終えてからリングへ
 *              移す。処理中に止まった / リセットされたなら cur に残り、次の起動でリングへ移す。
 *              止まったままだと書けないので、HardFault はすぐ、無限ループは IWDG (約 1 s) で
 *              リセットする。
 *   誤検出   : 位相が取れなかったトリガは件数にせず、次の 1 件の noise に数える。
 *   時計     : TIM22 (0.1 ms)。起動からの時間。
 *
 * 読み方 (tools/silica_hist.py が解読する):
 *   RF  : サービス FFFFh の Read Without Encryption (3 バイトのブロックリスト要素)。
 *         ブロック HIST_BLK + k   = hist (RAM) 全体を先頭から 16 バイトずつ
 *         ブロック HIST_NVBLK + k = 不揮発の記録 (NV_SIZE) を先頭から 16 バイトずつ
 *         HIST_BLK への Write で消去。履歴を読む / 消すコマンド自身は記録しない。
 *   SWD : シンボル hist をそのまま読む (HOTPLUG なら止めずに読める)。不揮発の記録は NV_BASE。
 */
#define HIST_N          36           /* 件数 (RAM の残りに合わせる) */
#define HIST_IDLE_WIN   4u           /* Polling / 受信の失敗をまとめるときに遡る件数 */
#define HIST_BLK        0x1000u      /* RF で読むときのブロック番号 (サービス FFFFh) */
#define HIST_NVBLK      0x2000u      /* RF で不揮発の記録を読むときのブロック番号 */
#define HIST_MAGIC      0x73486953u  /* "SiHs" */
#define HIST_VER        2u

#define NV_BASE         0x08018000u  /* フラッシュ bank 2 (0x08010000-0x0801FFFF) の後半 */
#define NV_SIZE         0x8000u      /* 32 KB = 256 ページ (128 B) = 512 件 */
#define NV_RECS         (NV_SIZE / 64u)
#define NV_BANK2        0x08010000u  /* プログラムがこれより下 (bank 1) に収まっていなければ使わない */
#define NV_TAG          0x6E486953u  /* "SiHn" */
#define NV_GAP          100u         /* 最後の交信からこれだけ空いたら書く [0.1 ms] */
#define NV_REWRITE      5000u        /* まとめて変わった件を書き直す間隔 [0.1 ms] */
#define NV_FAIL_MAX     16u          /* 書き込みの失敗がこれだけ続いたら、この起動の間は書かない */

enum { HK_CMD = 1, HK_RXERR = 2, HK_BOOT = 3 };                     /* kind */
enum { HR_PENDING = 0, HR_RESP = 1, HR_NORESP = 2 };                /* HK_CMD の result */
enum { HE_NOSYNC = 1, HE_TRUNC = 2, HE_BADLEN = 3, HE_OVERRUN = 4, HE_CRC = 5 };  /* HK_RXERR の result */
enum {                                                              /* 応答しなかった理由 (why) */
    NR_CMD = 1,          /* 未対応のコマンドコード */
    NR_FORMAT,           /* 長さ・形式が合わない */
    NR_IDM,              /* IDm が自分のものでない */
    NR_SYSTEM,           /* System Code / システム番号が無い */
    NR_NODE,             /* Authentication1: 知らないエリア / サービス */
    NR_KEYLIST,          /* Authentication1: 鍵付きサービスが無い / 鍵なしが先にある */
    NR_NOAUTH1,          /* Authentication2: Authentication1 が通っていない */
    NR_C2B,              /* Authentication2: C2B が合わない (鍵が違う) */
    NR_NOAUTH,           /* 暗号化 Read / Write: 相互認証していない */
    NR_MAC,              /* 暗号化 Read / Write: MAC / トランザクション ID が合わない */
    NR_SEQ,              /* 暗号化 Read / Write: 番号が増えていない */
    NR_NOKEY,            /* 相互認証: 鍵の無いノード (鍵Ver FFFFh) を連鎖に入れた */
    NR_MODE,             /* 相互認証中 (Mode1/2) には答えないコマンド */
};
enum { NT_ENT = 1, NT_CLEAR = 2 };                                  /* 不揮発の記録の type */
enum { NJ_MARK = 1, NJ_NEW, NJ_REW };                               /* 書いている記録の種類 */
#define HS_NVBUSY       0x40u        /* sys: 不揮発の書き込み中に受けた (処理が待たされたかもしれない) */

/* 1 件 = 32 バイト。kind ごとに使い方が違う欄がある:
 *   HK_CMD   t = フレーム末尾の時刻, why = 応答しなかった理由,
 *            rdt = フレーム末尾から応答の開始まで (無応答なら処理を終えるまで) [0.1 ms],
 *            prep = フレーム末尾から処理を終えるまで [0.1 ms, 255 で止まる]
 *            (まとめたときは rdt / prep とも最大値), rlen = 応答の LEN,
 *            rs0/rs1 = 応答の Status Flag 1/2 など,
 *            sys = システム番号 (bit7 = cmd[2..] が復号した中身 (暗号化 Read / Write),
 *                  bit6 = HS_NVBUSY)
 *   HK_RXERR t = 検出した時刻, why = 読めた LEN (HE_BADLEN), rdt = 変調の深さ D [LSB], prep = 跳ね上がり J,
 *            cmd = 読めたバイト (HE_CRC のみ), sys = HS_NVBUSY
 *   HK_BOOT  why = リセット要因 (RCC_CSR の上位 8 ビット), result = 1: HardFault からのリセット,
 *            rs0/rs1 = 起動回数
 *   kind = 0 は空き (不揮発の記録から戻したとき、書く前に電源が切れていた件) */
typedef struct {
    uint8_t  kind, result, why, rep;     /* rep: まとめた回数 (255 で止まる) */
    uint32_t t;                          /* 最初の時刻 [0.1 ms, 起動から] */
    uint16_t span;                       /* 最初から最後までの時間 [ms] (rep > 1) */
    uint8_t  noise, prep;                /* noise: この直前の誤検出の数 */
    uint16_t rdt;
    uint8_t  rlen, rs0, rs1, sys;
    uint8_t  cmd[14];                    /* LEN, コード, それ以降 (IDm は除く) */
} hist_ent;
typedef char hist_ent_is_32[(sizeof(hist_ent) == 32) ? 1 : -1];

/* 不揮発の記録 1 件 = 64 バイト (フラッシュの半ページ) */
typedef struct {
    uint32_t tag;                        /* NV_TAG */
    uint32_t wseq;                       /* 書いた順の番号 (1 から。消去をまたいで続く) */
    uint32_t gen;                        /* 消去の世代 (hist.gen) */
    uint32_t seq;                        /* この件の通し番号 (hist.seq の数え方) */
    hist_ent e;                          /* 件 (type = NT_ENT) */
    uint32_t now;                        /* 書いたときの時計 [0.1 ms] */
    uint16_t boots;                      /* 書いたときの起動回数 */
    uint8_t  type, rsv0;                 /* NT_ENT / NT_CLEAR */
    uint32_t rsv1;
    uint32_t sum;                        /* 先頭 15 語の検査値 (nv_sum) */
} nv_rec;
typedef char nv_rec_is_64[(sizeof(nv_rec) == 64) ? 1 : -1];

static struct {
    uint32_t magic;
    uint32_t seq;                        /* これまでの件数。次は ent[seq % HIST_N] */
    uint32_t now;                        /* 最後に時計を読んだ時刻 [0.1 ms] (動いているかの目安) */
    uint16_t boots;                      /* 起動回数 */
    uint8_t  pending;                    /* cur が処理中 */
    uint8_t  noise;                      /* 最後の 1 件より後の誤検出の数 */
    uint8_t  n, esize, ver;              /* HIST_N, 32, HIST_VER */
    uint8_t  restored;                   /* この起動で不揮発の記録から戻した件数 */
    uint32_t check;                      /* ~magic */
    uint32_t gen;                        /* 消去の世代 (RF で消すたびに +1) */
    uint32_t nv_wseq;                    /* 次に書く記録の wseq */
    uint16_t nv_pos;                     /* 次に書く記録の位置 (0..NV_RECS-1) */
    uint16_t nv_err;                     /* 書き込みに失敗した回数 */
    uint16_t nv_busy;                    /* 書き込み中にコマンドを受けた回数 */
    uint16_t nv_lost;                    /* 書く前にリングから押し出された件数 */
    uint32_t nv_next;                    /* seq < nv_next の件は一度は書いた */
    uint16_t nv_sr;                      /* 最後に失敗したときの FLASH_SR */
    uint8_t  nv_on;                      /* 不揮発の記録を使っている */
    uint8_t  fault;                      /* HardFault でリセットした (次の「起動」に付ける) */
    hist_ent cur;
    hist_ent ent[HIST_N];
} hist NOINIT;
#define HIST_HDR        48u
#define HIST_BLOCKS     (sizeof(hist) / 16u)
typedef char hist_fits[(sizeof(hist) == HIST_HDR + 32u * (HIST_N + 1u) && sizeof(hist) % 16u == 0u) ? 1 : -1];

static uint8_t hist_skip;                /* このコマンドは記録しない (履歴の読み出し / 消去) */
static uint8_t hist_sec;                 /* 暗号化コマンドの rs0/rs1 を cmd_secure が書いた */
static uint8_t hist_nvb;                 /* このフレームを受けたとき不揮発の書き込み中だった */
static uint32_t hist_act;                /* 最後に交信した時刻 (NV_GAP の起点) */

/* 不揮発の書き込みの状態 (RAM。リセットで消えてよい) */
static uint8_t  nv_op;                   /* 進行中の操作: 0 なし, 1 消去, 2 書き込み, 3 EEPROM の語の消去 (db_step) */
static uint8_t  nv_turn;                 /* 待ち受け中の操作を履歴と高速書き込みの片付けで交互に */
static uint8_t  nv_job, nv_fails;        /* 書いている記録の種類 (NJ_*) / 続けて失敗した回数 */
static uint8_t  nv_marker;               /* 消去の印を書く */
static uint32_t nv_jseq;                 /* 書いている件の seq */
static uint32_t nv_dirty[2];             /* ent[k] が書いた記録より新しい (まとめて変わった) */
static uint32_t nv_rw_t;                 /* 最後に書き直した時刻 */

#ifndef HOST_TEST
static uint32_t ht_hi;                   /* TIM22 の一周 (6.5 s) の数 << 16 */

/* TIM22 = 0.1 ms のフリーラン。一周 6.5 s より頻繁に hist_time を呼ぶこと (wait_frame が約 1 ms ごと) */
static void hist_timer_init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_TIM22EN;
    TIM22->CR1 = TIM_CR1_URS;            /* UIF は一周したときだけ (UG で立つと 6.5 s 進んでしまう) */
    TIM22->PSC = 1356u * CPU_MUL - 1u;   /* fc / 1356 = 10 kHz */
    TIM22->ARR = 0xFFFF;
    TIM22->EGR = TIM_EGR_UG;
    TIM22->SR  = 0;
    TIM22->CR1 = TIM_CR1_URS | TIM_CR1_CEN;
}

static uint32_t hist_time(void)
{
    uint32_t c = TIM22->CNT;
    if (TIM22->SR & TIM_SR_UIF) {        /* 一周した。クリアしてから読み直せば取りこぼさない */
        TIM22->SR = (uint16_t)~TIM_SR_UIF;
        ht_hi += 0x10000u;
        c = TIM22->CNT;
    }
    return hist.now = ht_hi + c;
}

/* ---- 不揮発の記録: フラッシュの操作 (off = NV_BASE からの位置) ---- */
#define NV_PTR(off)     ((const uint8_t *)(NV_BASE + (off)))
#define NV_ERRS         (FLASH_SR_WRPERR | FLASH_SR_PGAERR | FLASH_SR_SIZERR | FLASH_SR_OPTVERR | \
                         FLASH_SR_RDERR | FLASH_SR_NOTZEROERR | FLASH_SR_FWWERR)
extern uint32_t _sidata, _sdata, _edata;

/* プログラム (.text から .data の初期値まで) が bank 1 に収まっているか */
static int nv_region_ok(void)
{
    const uint32_t end = (uint32_t)&_sidata + ((uint32_t)&_edata - (uint32_t)&_sdata);
    return end <= NV_BANK2;
}

static int nvhw_busy(void) { return (FLASH->SR & FLASH_SR_BSY) != 0u; }

static void nvhw_unlock(void)
{
    if (FLASH->PECR & FLASH_PECR_PELOCK)  { FLASH->PEKEYR  = 0x89ABCDEFu; FLASH->PEKEYR  = 0x02030405u; }
    if (FLASH->PECR & FLASH_PECR_PRGLOCK) { FLASH->PRGKEYR = 0x8C9DAEBFu; FLASH->PRGKEYR = 0x13141516u; }
    FLASH->SR = NV_ERRS | FLASH_SR_EOP;
}

/* ページ (128 B) の消去を始める (3.2 ms。終わりは nvhw_busy で見る) */
static void nvhw_erase(uint32_t off)
{
    nvhw_unlock();
    FLASH->PECR |= FLASH_PECR_ERASE | FLASH_PECR_PROG;
    *(volatile uint32_t *)(NV_BASE + off) = 0;
}

/* 16 語を続けて書く。RAM から実行する (フラッシュから命令を読むと、取り込みの途中で
 * 半ページ書き込みが打ち切られる: FWWERR + PGAERR。実機で確認。16 語目を書いたあとの
 * 3.3 ms は bank 1 から実行してよい。データ EEPROM の後半 / bank 2 を読むと待たされる) */
__attribute__((section(".RamFunc"), noinline))
static void nvhw_load16(volatile uint32_t *d, const uint32_t *w)
{
    for (uint32_t i = 0; i < 16u; i++) d[i] = w[i];
}

/* 半ページ (64 B) の書き込みを始める。16 語を続けて書くと書き込みが始まる (3.2 ms) */
static void nvhw_prog(uint32_t off, const uint32_t *w)
{
    nvhw_unlock();
    FLASH->PECR |= FLASH_PECR_FPRG | FLASH_PECR_PROG;
    nvhw_load16((volatile uint32_t *)(NV_BASE + off), w);
}

/* 終わった操作の後始末。戻り値 = エラーのビット (FLASH_SR) */
static uint32_t nvhw_end(void)
{
    const uint32_t e = FLASH->SR & NV_ERRS;
    FLASH->PECR &= ~(FLASH_PECR_FPRG | FLASH_PECR_PROG | FLASH_PECR_ERASE);
    FLASH->SR = NV_ERRS | FLASH_SR_EOP;
    FLASH->PECR |= FLASH_PECR_PRGLOCK;   /* プログラム領域は閉じる (データ EEPROM は nv_write_word が開ける) */
    return e;
}

/* IWDG: 約 1 s 待ち受けに戻らなければリセット (止まったコマンドを履歴に残すため) */
static void iwdg_start(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_DBGMCUEN;
    DBGMCU->APB1FZ |= DBGMCU_APB1_FZ_DBG_IWDG_STOP;   /* デバッガで止めている間は数えない */
    IWDG->KR  = 0xCCCCu;                 /* 開始 (LSI 37 kHz も動く) */
    IWDG->KR  = 0x5555u;
    IWDG->PR  = 3u;                      /* /32 → 約 1.16 kHz */
    IWDG->RLR = 1150u;                   /* 約 1 s (LSI のばらつきで 0.66-1.4 s) */
    while (IWDG->SR) { }
    IWDG->KR  = 0xAAAAu;
}
#define IWDG_KICK()     (IWDG->KR = 0xAAAAu)

/* HardFault_Handler (stm32l0xx_it.c) から: 印を付けてリセット */
void felica_fault(void)
{
    hist.fault = 1;
    NVIC_SystemReset();
}
#else
static uint32_t host_time;
static uint32_t hist_time(void) { return hist.now = host_time; }

/* 試験用の不揮発メモリ。消去は 0 (STM32L0 のフラッシュと同じ) */
static uint8_t  nv_mem[NV_SIZE] __attribute__((aligned(4)));
static int      nv_sim_busy;             /* 書き込み中のふり */
static uint32_t nv_sim_err;              /* 次の nvhw_end が返すエラー */
static unsigned nv_sim_failn;            /* これから失敗させる操作の数 (何も書かずに nv_sim_failerr) */
static uint32_t nv_sim_failerr = 0x100u;
static unsigned nv_sim_erases, nv_sim_progs;
static int      nv_sim_noregion;
#define NV_PTR(off)     ((const uint8_t *)nv_mem + (off))
static int nv_region_ok(void) { return !nv_sim_noregion; }
static int nvhw_busy(void) { return nv_sim_busy; }
static int nvhw_sim_fail(void) { if (!nv_sim_failn) return 0; nv_sim_failn--; nv_sim_err = nv_sim_failerr; return 1; }
static void nvhw_erase(uint32_t off) { if (nvhw_sim_fail()) return; memset(nv_mem + (off & ~127u), 0, 128); nv_sim_erases++; }
static void nvhw_prog(uint32_t off, const uint32_t *w)
{
    if (nvhw_sim_fail()) return;
    for (uint32_t i = 0; i < 64u; i++) if (nv_mem[off + i]) { nv_sim_err = 0x10000u; return; }  /* NOTZEROERR */
    memcpy(nv_mem + off, w, 64);
    nv_sim_progs++;
}
static uint32_t nvhw_end(void) { const uint32_t e = nv_sim_err; nv_sim_err = 0; return e; }
#define IWDG_KICK()     ((void)0)
#endif

#define NV_REC(i)       ((const nv_rec *)NV_PTR(64u * (uint32_t)(i)))

/* 記録の検査値 (FNV-1a を語ごとに) */
static uint32_t nv_sum(const uint32_t *w)
{
    uint32_t c = 0x811C9DC5u;
    for (uint32_t i = 0; i < 15u; i++) c = (c ^ w[i]) * 0x01000193u;
    return c;
}

static int nv_valid(const nv_rec *r)
{
    return r->tag == NV_TAG && r->sum == nv_sum((const uint32_t *)r);
}

static int nv_blank(uint32_t off, uint32_t n)
{
    const uint32_t *w = (const uint32_t *)NV_PTR(off);
    for (uint32_t i = 0; i < n / 4u; i++) if (w[i]) return 0;
    return 1;
}

static void nv_dirty_set(uint32_t s) { const uint32_t k = s % HIST_N; nv_dirty[k >> 5] |=  (1u << (k & 31u)); }
static void nv_dirty_clr(uint32_t s) { const uint32_t k = s % HIST_N; nv_dirty[k >> 5] &= ~(1u << (k & 31u)); }
static int  nv_dirty_get(uint32_t s) { const uint32_t k = s % HIST_N; return (int)((nv_dirty[k >> 5] >> (k & 31u)) & 1u); }

static void nv_fail(uint32_t err)
{
    if (hist.nv_err < 0xFFFFu) hist.nv_err++;
    hist.nv_sr = (uint16_t)(err >> 8 | (err & 0xFFu));   /* エラーのビットは 8-16 → 下位に寄せる */
    if (++nv_fails >= NV_FAIL_MAX) hist.nv_on = 0;       /* 書けない: この起動の間はあきらめる */
}

/* 進行中の操作が終わっていれば後始末する。まだ書いている途中なら 0 */
static int nv_finish(void)
{
    if (!nv_op) return 1;
    if (nvhw_busy()) return 0;
    const uint32_t err = nvhw_end();
    const unsigned op = nv_op;
    nv_op = 0;
    if (op == 3u) return 1;                                  /* 高速書き込みの片付け (失敗しても次の書き込みが消し直す) */
    if (op == 1u) {                                          /* 消去 */
        if (err) nv_fail(err); else nv_fails = 0;
        return 1;
    }
    const nv_rec *r = NV_REC(hist.nv_pos);                   /* 書いた記録を読み直す */
    const int ok = nv_valid(r) && r->wseq == hist.nv_wseq;
    hist.nv_pos = (uint16_t)((hist.nv_pos + 1u) % NV_RECS);  /* 失敗した場所は使わない */
    hist.nv_wseq++;                                          /* 失敗しても番号は進める (書きかけと重ねない) */
    if (ok) {
        nv_fails = 0;
        if (nv_job == NJ_MARK) nv_marker = 0;
        else if (nv_job == NJ_NEW && hist.nv_next == nv_jseq) hist.nv_next = nv_jseq + 1u;
    } else {
        nv_fail(err ? err : 0x80u);                         /* 0x80: 読み直したら違った */
        if (nv_job == NJ_REW) nv_dirty_set(nv_jseq);         /* もう一度 */
    }
    return 1;
}

/* 進行中の操作を待って終わらせる (データ EEPROM を書く前・履歴を消す前) */
static void nv_sync(void)
{
    while (!nv_finish()) { }
}

/* 次の 1 操作 (消去か、1 件の書き込み) を始める。始めたら 1 */
static int nv_step(uint32_t now)
{
    unsigned job;
    uint32_t s = 0;
    if (nv_marker) job = NJ_MARK;
    else if (hist.nv_next < hist.seq) {
        if (hist.seq - hist.nv_next > HIST_N) {              /* 書く前にリングから押し出された */
            const uint32_t lost = hist.seq - HIST_N - hist.nv_next;
            hist.nv_lost = (uint16_t)(hist.nv_lost + lost > 0xFFFFu ? 0xFFFFu : hist.nv_lost + lost);
            hist.nv_next = hist.seq - HIST_N;
        }
        job = NJ_NEW; s = hist.nv_next;
    } else {
        if (!(nv_dirty[0] | nv_dirty[1]) || now - nv_rw_t < NV_REWRITE) return 0;
        uint32_t lo = hist.seq > HIST_N ? hist.seq - HIST_N : 0u;
        while (lo < hist.nv_next && !nv_dirty_get(lo)) lo++;
        if (lo >= hist.nv_next) { nv_dirty[0] = nv_dirty[1] = 0; return 0; }   /* 残っていたのは古い印 */
        job = NJ_REW; s = lo;
    }

    /* 書く場所: ページの先頭ならページ全体が空であること (でなければ消す)。
     * 後半が空でなければ (前回途中で止まった) 次のページへ */
    uint32_t off = 64u * hist.nv_pos;
    if ((hist.nv_pos & 1u) && !nv_blank(off, 64u)) {
        hist.nv_pos = (uint16_t)((hist.nv_pos + 1u) % NV_RECS);
        off = 64u * hist.nv_pos;
    }
    if (!(hist.nv_pos & 1u) && !nv_blank(off, 128u)) { nvhw_erase(off); nv_op = 1; return 1; }

    union { nv_rec r; uint32_t w[16]; } u;
    memset(&u, 0, sizeof u);
    u.r.tag = NV_TAG; u.r.wseq = hist.nv_wseq; u.r.gen = hist.gen; u.r.seq = s;
    if (job != NJ_MARK) { u.r.e = hist.ent[s % HIST_N]; u.r.type = NT_ENT; nv_dirty_clr(s); }
    else u.r.type = NT_CLEAR;
    u.r.now = now; u.r.boots = hist.boots;
    u.r.sum = nv_sum(u.w);
    nvhw_prog(off, u.w);
    nv_op = 2; nv_job = (uint8_t)job; nv_jseq = s;
    if (job == NJ_REW) nv_rw_t = now;
    return 1;
}

/* 予備の語を消し始める (0 を書く = 消去だけ 3.3 ms)。EEPROM の後半なので、終わるのを
 * 待たずに戻って待ち受けを続ける (後半を読むと終わるまで待たされる: 履歴の書き込みと同じ) */
static void db_erase(unsigned b, unsigned w)
{
#ifndef HOST_TEST
    if (FLASH->PECR & FLASH_PECR_PELOCK) { FLASH->PEKEYR = 0x89ABCDEFu; FLASH->PEKEYR = 0x02030405u; }
    FLASH->SR = NV_ERRS | FLASH_SR_EOP;
    *(volatile uint32_t *)(FS_BASE + 16u * b + 4u * w) = 0;
    nv_op = 3;
#else
    fs_write_word(b, w, 0);
#endif
}

/* 高速書き込みの片付け: 使われなくなった予備の札、次に札が 0 の予備の中身を 1 語消し始める。
 * 始めたら 1。EEPROM の前半 (bank 1) にあるものは消さない (消している 3.3 ms はプログラムの実行が
 * 止まり、受信を取りこぼす)。1 回に見るのは予備 4 個まで (待ち受けのループを長く止めない) */
static int db_step(void)
{
    for (unsigned k = 0; k < 4u && db_left; k++) {
        const unsigned s = db_pos, tb = DB_TAGBLK(s), sb = DB_SLOT(s);
        if (fs_word(tb, s & 3u)) {
            const uint32_t v = db_tag(s);
            if ((!v || db_map[v & 0xFFu] != s) && tb >= DB_BANK2) { db_erase(tb, s & 3u); return 1; }
        } else if (sb >= DB_BANK2) {
            for (unsigned w = 0; w < 4u; w++) if (fs_word(sb, w)) { db_erase(sb, w); return 1; }
        }
        db_pos = (uint16_t)(s + 1u == db_p ? 0u : s + 1u);
        db_left--;
    }
    return 0;
}

/* 待ち受け中に約 1 ms ごと: 前の操作が終わっていて、交信が途切れていれば 1 つ進める
 * (履歴の書き込みと高速書き込みの片付けを交互に。片方に無ければもう片方) */
static void nv_poll(void)
{
    if (!nv_finish()) return;
    const uint32_t now = hist.now;
    if (now - hist_act < NV_GAP) return;
    nv_turn ^= 1u;
    if (!nv_turn && hist.nv_on && nv_step(now)) return;
    if (db_step()) return;
    if (nv_turn && hist.nv_on) nv_step(now);
}

/* RF からの消去: 消去の印をすぐ書く (磁界がすぐ切れても消えたままになるように。最大 約 7 ms) */
static void nv_clear_now(void)
{
    for (unsigned i = 0; i < 3u && hist.nv_on && nv_marker; i++) {
        if (!nv_step(hist_time())) break;
        nv_sync();
    }
}

/* 起動時: 最も新しい記録を探し、次に書く位置と番号を決める。戻り値 = その位置 (無ければ -1)。
 * tag と wseq だけで最大を探し、検査値が合わなければ (書きかけ) その次を探す。
 * 次の wseq は書きかけも含めた最大の次 (同じ番号を二度使わない。書きかけのビットは
 * 書くはずだった値の一部 (消去 = 0) なので、本来の値より大きくはならない) */
static int nv_scan(void)
{
    uint32_t lim = 0xFFFFFFFFu, top = 0;
    int h;
    for (;;) {
        uint32_t best = 0;
        h = -1;
        for (uint32_t i = 0; i < NV_RECS; i++) {
            const nv_rec *r = NV_REC(i);
            if (r->tag == NV_TAG && r->wseq > best && r->wseq < lim) { best = r->wseq; h = (int)i; }
        }
        if (best > top) top = best;
        if (h < 0 || nv_valid(NV_REC(h))) break;
        lim = best;
    }
    hist.nv_pos  = (uint16_t)(h < 0 ? 0u : ((uint32_t)h + 1u) % NV_RECS);
    hist.nv_wseq = top + 1u;
    return h;
}

/* h (最も新しい記録) から新しい順に、同じ世代の記録をたどる (消去の印・別の世代に来たら終わり)。
 * 戻り値 = この世代の件の seq の最大 + 1 (件が無ければ 0)。
 * place なら直近 HIST_N 件を hist.ent に戻す (同じ件は新しい版。無い件は空き) */
static uint32_t nv_walk(int h, int place)
{
    const uint32_t g = NV_REC(h)->gen;
    uint32_t end = 0, sq[HIST_N];
    uint8_t have[HIST_N];
    memset(have, 0, sizeof have);
    for (uint32_t i = 0; i < NV_RECS; i++) {
        const nv_rec *r = NV_REC(((uint32_t)h + NV_RECS - i) % NV_RECS);
        if (!nv_valid(r)) continue;                          /* 空き・書きかけ */
        if (r->gen != g || r->type == NT_CLEAR) break;       /* この世代の始まり */
        if (r->type != NT_ENT) continue;
        if (r->seq + 1u > end) end = r->seq + 1u;
        /* 記録は書いた時点の seq - HIST_N 以上の件。ここより前は戻す範囲より古い件だけ */
        if (r->seq + 2u * HIST_N < end) break;
        const uint32_t k = r->seq % HIST_N;
        if (have[k] && sq[k] >= r->seq) continue;            /* 同じ件の新しい版を見た */
        have[k] = 1; sq[k] = r->seq;
        if (place) hist.ent[k] = r->e;
    }
    if (place) {
        const uint32_t lo = end > HIST_N ? end - HIST_N : 0u;
        unsigned n = 0;
        for (uint32_t k = 0; k < HIST_N; k++) {
            if (have[k] && sq[k] >= lo) n++;
            else memset(&hist.ent[k], 0, sizeof hist.ent[k]);   /* 書く前に電源が切れた件 */
        }
        hist.restored = (uint8_t)n;
    }
    return end;
}

/* 電源が切れていた: h と同じ世代の記録から直近 HIST_N 件を RAM に戻す */
static void nv_restore(int h)
{
    const nv_rec *hr = NV_REC(h);
    hist.gen = hr->gen; hist.boots = hr->boots;
    hist.seq = hist.nv_next = nv_walk(h, 1);
}

/* 空にする。keep = 1 なら RF からの消去 (起動回数は残し、世代を進めて消去の印を書く) */
static void hist_clear(int keep)
{
    if (keep) nv_sync();
    const uint16_t boots = keep ? hist.boots : 0u;
    const uint32_t gen = keep ? hist.gen + 1u : 0u, wseq = hist.nv_wseq;
    const uint16_t pos = hist.nv_pos;
    const uint8_t on = hist.nv_on;
    memset(&hist, 0, sizeof hist);
    hist.magic = HIST_MAGIC; hist.check = ~HIST_MAGIC;
    hist.n = HIST_N; hist.esize = (uint8_t)sizeof(hist_ent); hist.ver = HIST_VER;
    hist.boots = boots;
    nv_dirty[0] = nv_dirty[1] = 0;
    if (keep) {
        hist.gen = gen; hist.nv_wseq = wseq; hist.nv_pos = pos; hist.nv_on = on;
        nv_marker = on;
    }
}

/* 待ち受け中に繰り返し起きるもの (Polling・受信の失敗) */
static int hist_idle(const hist_ent *e)
{
    return e->kind == HK_RXERR || (e->kind == HK_CMD && e->cmd[1] == 0x00);
}

/* 時刻・noise・rdt・prep・HS_NVBUSY 以外が同じ */
static int hist_same(const hist_ent *p, const hist_ent *e)
{
    return p->kind == e->kind && p->result == e->result && p->why == e->why &&
           p->rlen == e->rlen && p->rs0 == e->rs0 && p->rs1 == e->rs1 &&
           ((p->sys ^ e->sys) & (uint8_t)~HS_NVBUSY) == 0 &&
           memcmp(p->cmd, e->cmd, sizeof p->cmd) == 0;
}

/* 1 件足す。同じものがあればまとめる (直前と。Polling・受信の失敗は末尾の HIST_IDLE_WIN 件から) */
static void hist_put(const hist_ent *e)
{
    if (e->kind != HK_BOOT) {
        const uint32_t win = hist_idle(e) ? HIST_IDLE_WIN : 1u;
        for (uint32_t k = 1; k <= win && k <= hist.seq && k <= HIST_N; k++) {
            hist_ent *p = &hist.ent[(hist.seq - k) % HIST_N];
            if (hist_same(p, e)) {
                const uint32_t sp = (e->t - p->t) / 10u, nz = (uint32_t)p->noise + e->noise;
                if (p->rep < 255u) p->rep++;
                p->span  = (uint16_t)(sp > 0xFFFFu ? 0xFFFFu : sp);
                p->noise = (uint8_t)(nz > 255u ? 255u : nz);
                p->sys  |= (uint8_t)(e->sys & HS_NVBUSY);
                if (e->kind == HK_CMD) {                     /* 応答時間は最大を残す */
                    if (e->rdt > p->rdt) p->rdt = e->rdt;
                    if (e->prep > p->prep) p->prep = e->prep;
                } else { p->rdt = e->rdt; p->prep = e->prep; }
                nv_dirty_set(hist.seq - k);
                return;
            }
            if (!hist_idle(p)) break;                        /* その前は遡らない */
        }
    }
    hist.ent[hist.seq % HIST_N] = *e;
    hist.seq++;
}

/* コマンド p の LEN, コード, 中身 (IDm は飛ばす) を e->cmd に写す */
static void hist_summary(hist_ent *e, const uint8_t *p)
{
    const unsigned len = p[0], cmd = p[1];
    unsigned i = 2, s = (cmd == 0x00 || cmd == 0x14 || cmd == 0x16 || cmd == 0x44 || cmd == 0x46 || cmd == 0xF0) ? 2u : 10u;
    e->cmd[0] = p[0]; e->cmd[1] = p[1];
    for (; i < sizeof e->cmd && s < len; i++, s++) e->cmd[i] = p[s];
    for (; i < sizeof e->cmd; i++) e->cmd[i] = 0;
}

/* 受信できなかったフレーム。code = HE_*, t = 検出時刻 */
static void hist_rxerr(unsigned code, uint32_t t)
{
    hist_ent e;
    memset(&e, 0, sizeof e);
    e.kind = HK_RXERR; e.result = (uint8_t)code; e.rep = 1; e.t = t;
    e.noise = hist.noise; hist.noise = 0;
    e.rdt = rxstat.last_D; e.prep = (uint8_t)(rxstat.last_J > 255u ? 255u : rxstat.last_J);
    if (code == HE_BADLEN) e.why = rxbuf[0];
    if (code == HE_CRC) hist_summary(&e, rxbuf);
    if (hist_nvb) e.sys = HS_NVBUSY;
    hist_nvb = 0;
    hist_put(&e);
    hist_act = hist_time();
}

/* app_process の前に呼ぶ (応答期限の内側なので軽く)。t = フレームを検出した時刻 */
static void hist_cmd_begin(const uint8_t *p, uint32_t t)
{
    hist_ent *e = &hist.cur;
    e->kind = HK_CMD; e->result = HR_PENDING; e->why = 0; e->rep = 1;
    e->t = t; e->span = 0; e->noise = hist.noise; e->prep = 0; e->rdt = 0;
    e->rlen = 0; e->rs0 = 0; e->rs1 = 0; e->sys = 0;
    hist_summary(e, p);
    hist.noise = 0; hist_skip = 0; hist_sec = 0;
    hist_nvb |= (uint8_t)(nv_op && nvhw_busy());          /* 検出したときにも見ている (メインループ) */
    hist.pending = 1;
    __asm__ volatile ("" ::: "memory");  /* 処理中に止まっても cur が見えるように、先に書いておく */
}

/* app_process の直後に呼ぶ。nenc = 符号化した応答の長さ (0 = 無応答), t = いまの時刻。
 * rdt には仮に「検出から処理を終えるまで」を置く (hist_cmd_end で直す) */
static void hist_cmd_result(const uint8_t *p, int nenc, uint32_t t)
{
    hist_ent *e = &hist.cur;
    const uint32_t dt = t - e->t;
    e->rdt = (uint16_t)(dt > 0xFFFFu ? 0xFFFFu : dt);
    if (hist_nvb) {                                           /* app_process の sys を消さないように後で */
        e->sys |= HS_NVBUSY;
        if (hist.nv_busy < 0xFFFFu) hist.nv_busy++;
        hist_nvb = 0;
    }
    if (nenc <= 0) { e->result = HR_NORESP; return; }
    e->result = HR_RESP;
    e->rlen = (uint8_t)(nenc / 2 - 10);                       /* プリアンブル 6, SYNC 2, CRC 2 を除く */
    switch (p[1]) {
    case 0x00: case 0x10: case 0x12: case 0x14: case 0x16: case 0xF0:
    case 0x40: case 0x42: case 0x44: case 0x46:
        break;                                                /* 先に作った応答 / 暗号文 (暗号化 Read・Write は hist_sec) */
    default:
        e->rs0 = tx_sf[0]; e->rs1 = tx_sf[1];                 /* 応答の 11, 12 バイト目 (Status Flag 1/2 など) */
    }
}

/* 応答を送り終えた / 無応答と決めたあとに呼ぶ。cur をリングへ。
 * nenc = 送った応答の長さ (0 = 無応答), end_fc = 検出からフレーム末尾まで [fc] */
static void hist_cmd_end(int nenc, uint32_t end_fc)
{
    hist_ent *e = &hist.cur;
    const uint32_t now = hist_time();                          /* 送り終えた時刻 */
    const uint32_t fe = (end_fc + 678u) / 1356u;               /* 検出 → 末尾 [0.1 ms] */
    const uint32_t prep = (e->rdt > fe) ? e->rdt - fe : 0u;    /* 末尾 → 処理を終えた */
    e->prep = (uint8_t)(prep > 255u ? 255u : prep);
    e->rdt  = (uint16_t)prep;
    if (nenc > 0) {
        /* 送り終えた時刻から送信時間 (1 バイト = 8 SCK = 256 fc) を引くと送り始め */
        const int32_t d = (int32_t)(now - (256u * (uint32_t)nenc + 678u) / 1356u - (e->t + fe));
        e->rdt = (uint16_t)(d < 0 ? 0 : d > 0xFFFF ? 0xFFFF : d);
    }
    e->t += fe;                                                /* 時刻はフレーム末尾 */
    hist.pending = 0;
    hist_act = now;
    if (hist_skip) {                                          /* 履歴の読み出し: 記録しない */
        const uint32_t nz = (uint32_t)hist.noise + hist.cur.noise;
        hist.noise = (uint8_t)(nz > 255u ? 255u : nz);
        return;
    }
    hist_put(&hist.cur);
}

/* 起動時: 残っている履歴を確かめ (無ければ不揮発の記録から戻し)、処理中だったコマンドと「起動」を足す */
static void hist_boot(void)
{
    uint8_t rf = 0;
#ifndef HOST_TEST
    rf = (uint8_t)(RCC->CSR >> 24);       /* リセット要因 (LPWR WWDG IWDG SFT POR PIN OBL FW) */
    RCC->CSR |= RCC_CSR_RMVF;
#endif
    const int keep = hist.magic == HIST_MAGIC && hist.check == ~HIST_MAGIC && hist.n == HIST_N &&
                     hist.esize == sizeof(hist_ent) && hist.ver == HIST_VER && hist.pending <= 1u;
    const uint8_t fault = keep ? hist.fault : 0u;
    if (!keep) hist_clear(0);
    hist.fault = 0; hist.restored = 0;
    nv_op = 0; nv_marker = 0; nv_fails = 0; nv_rw_t = 0; hist_act = 0;
    nv_dirty[0] = nv_dirty[1] = 0;
    hist.nv_on = (uint8_t)nv_region_ok();
    if (hist.nv_on) {
        const int h = nv_scan();
        if (!keep) {
            if (h >= 0) nv_restore(h);
        } else if (h >= 0 && NV_REC(h)->gen == hist.gen) {   /* RAM が残っていた: 続きから書く */
            const uint32_t end = nv_walk(h, 0);
            hist.nv_next = end < hist.seq ? end : hist.seq;
        } else {                                             /* RAM で消したが印をまだ書いていない */
            hist.nv_next = 0;
            nv_marker = 1;
        }
    }
    if (hist.pending) { hist.pending = 0; hist_put(&hist.cur); }
    hist.boots++;

    hist_ent e;
    memset(&e, 0, sizeof e);
    e.kind = HK_BOOT; e.why = rf; e.result = fault; e.rep = 1; e.t = hist_time();
    e.noise = hist.noise; hist.noise = 0;
    e.rs0 = (uint8_t)hist.boots; e.rs1 = (uint8_t)(hist.boots >> 8);
    hist_put(&e);

    /* 「起動」と、RAM に残っていて書いていない件はここで書いてしまう (交信が切れ目なく続いた
     * ままカードを外されても、かざしたことは残るように。受信を始める前なので待ってよい。
     * ふだんは「起動」1 件で 3.2-6.4 ms) */
    for (unsigned i = 0; i < 2u * HIST_N + 4u && hist.nv_on && (nv_marker || hist.nv_next < hist.seq); i++) {
        if (!nv_step(hist.now)) break;
        nv_sync();
    }
}


/* app_process の中で: 応答しない理由を残して 0 を返す */
static int nr(unsigned why)
{
    hist.cur.why = (uint8_t)why;
    return 0;
}

/* ---------------------------------------------------- コマンド処理 --- */
/*
 * サービスコード 0xFFFF は SiliCa 互換の保守アクセス (SiliCa の write.py / read.py /
 * check.py が使う)。ブロック番号の意味:
 *   0x00-0x7F       : ユーザーブロック (物理番号そのまま。互換フォーマットでは 0-11)
 *   0x83            : 製造 ID ブロック IDm[8] + PMm[8]     (1 ブロック指定のときのみ)
 *   0x84            : ノードコード ×4 (LE)                 (同上。書くと再フォーマット)
 *   0x85            : System Code ×4 (BE)                  (同上。書くと再フォーマット)
 *   0xE0-0xE1       : 最後に応答できなかったコマンド (読み出しのみ, RAM)
 *   0x8000 + n      : EEPROM のブロック n (0-383) をそのまま (3 バイトのブロックリスト要素)。
 *                     管理ブロックの読み出し・発行用 (tools/silica_fs.py)。
 *                     EEPROM 全体の書き換え (silica_fs.py write) は、まずフォーマット情報 (8000h + 383) を
 *                     "SiC2" + 0 にして構造を外し (fs_mount が通らないので、書いている途中の構造を読まず、
 *                     高速書き込みの片付けも止まる)、B0-B382 を書いて読み返し、最後にフォーマット情報を書く。
 *   0x1000 + k      : コマンド履歴 (RAM) の k 番目の 16 バイト (3 バイトの要素。読み出し。
 *                     0x1000 への書き込みで消去)。「コマンド履歴」の節、tools/silica_hist.py。
 *   0x2000 + k      : コマンド履歴の不揮発の記録 (フラッシュ) の k 番目の 16 バイト (読み出し)。
 * それ以外のサービスコードは定義ブロックに従う。
 */

#define SF2_SERVICE_COUNT   0xA1
#define SF2_BLOCK_COUNT     0xA2
#define SF2_LIST_ORDER      0xA3
#define SF2_SERVICE_TYPE    0xA4     /* アクセス先がエリア / システム (Authentication1 のサービス一覧に書いたもの) */
#define SF2_ACCESS          0xA5     /* 認証が要るサービス / 読み出し専用への書き込み */
#define SF2_NO_SUCH_NODE    0xA6
#define SF2_BLOCK_LIST      0xA7
#define SF2_BLOCK_NUMBER    0xA8

#define SERVICE_LIST_MAX    16

static int status_res(uint8_t *d, uint8_t sf1, uint8_t sf2)
{
    d[10] = sf1; d[11] = sf2;
    return 12;
}

/* System Code → システム番号 (0xFF は 1 バイト単位のワイルドカード)。無ければ -1 */
static int find_system_index(uint8_t sc1, uint8_t sc2)
{
    for (unsigned i = 0; i < fs_nsys; i++) {
        const uint8_t *sd = fs_sys[i].sc;
        if ((sc1 == sd[0] || sc1 == 0xFF) && (sc2 == sd[1] || sc2 == 0xFF)) return (int)i;
    }
    return -1;
}

/* リストの i 番目 (0 から) のエラーを示す Status Flag 1 */
#define SF1_POS(i)          ((uint8_t)(1u << ((i) % 8u)))

/* サービスコードリスト (p[11..], m 個) を定義ブロックに引き当てる。sv[i] = NULL は保守アクセス。
 * 戻り値: 引き当てた個数 (m 未満なら、その順番のサービスが無い) */
static unsigned resolve_services(const uint8_t *p, unsigned si, unsigned m, const uint8_t **sv)
{
    for (unsigned i = 0; i < m; i++) {
        const unsigned code = LE16(&p[11u + 2u * i]);
        sv[i] = 0;
        if (code == 0xFFFFu) continue;
        sv[i] = fs_find(si, code);
        if (!sv[i] || IS_AREA(code)) return i;
    }
    return m;
}

typedef struct { uint8_t order; uint16_t num; } bel_t;

/* ブロックリスト (p[0..len), n 要素) を読む。要素の中身は check_element で調べる。
 * 戻り値 = リストのバイト数 (0 = 途中で切れている) */
static unsigned parse_block_list(const uint8_t *p, unsigned len, unsigned n, bel_t *e)
{
    unsigned q = 0;
    for (unsigned i = 0; i < n; i++) {
        if (q + 2u > len) return 0;
        const unsigned h = p[q];
        e[i].order = (uint8_t)h;                                            /* アクセスモードも含む */
        e[i].num   = p[q + 1u];
        if (h & 0x80u) q += 2u;                                             /* 2 バイト要素 */
        else {                                                              /* 3 バイト要素 */
            if (q + 3u > len) return 0;
            e[i].num |= (uint16_t)(p[q + 2u] << 8);
            q += 3u;
        }
    }
    return q;
}

/* ブロックリストの要素のアクセスモードとサービス順 (サービス m 個) を調べる。
 * 戻り値: 0 = 正常、それ以外は Status Flag 2 */
static unsigned check_element(const bel_t *e, unsigned m)
{
    if (e->order & 0x70u) return SF2_BLOCK_LIST;                            /* アクセスモードは 0 のみ */
    if ((e->order & 0x0Fu) >= m) return SF2_LIST_ORDER;
    return 0;
}

/* サービス sv のブロック num にあたるユーザーブロック番号 (num < ブロック数 であること) */
static unsigned svc_phys(const uint8_t *sv, unsigned num)
{
    const unsigned first = LE16(sv + 2);
    if (!IS_CYCLIC(sv[0])) return first + num;
    return first + 1u + (LE16(ud_blk(first)) + num) % LE16(sv + 4);         /* 先頭ブロック = 最新位置 */
}

/* 1 ブロック読む。戻り値: 0 = 成功、それ以外は Status Flag 2。
 * auth = 1: 相互認証済み (鍵付きサービスも読める) */
static unsigned blk_read(unsigned si, const uint8_t *sv, unsigned num, int single, uint8_t *dst, int auth)
{
    if (sv) {
        if (!auth && !(sv[0] & 0x01u)) return SF2_ACCESS;
        if (num >= LE16(sv + 4)) return SF2_BLOCK_NUMBER;
        memcpy(dst, ud_blk(svc_phys(sv, num)), 16);
        return 0;
    }
    if (num & 0x8000u) {
        if ((num & 0x7FFFu) > FS_B_INFO) return SF2_BLOCK_NUMBER;
        memcpy(dst, fs_blk(num & 0x7FFFu), 16);
    }
    else if (num >= HIST_BLK && num < HIST_BLK + HIST_BLOCKS) {
        memcpy(dst, (const uint8_t *)&hist + 16u * (num - HIST_BLK), 16);
        hist_skip = 1;
    }
    else if (num >= HIST_NVBLK && num < HIST_NVBLK + NV_SIZE / 16u) {
        memcpy(dst, NV_PTR(16u * (num - HIST_NVBLK)), 16);
        hist_skip = 1;
    }
    else if (num < 0x80u && num < fs_nuser) memcpy(dst, ud_blk(num), 16);
    else if (num == 0xE0 || num == 0xE1)    memcpy(dst, &lasterr[16u * (num - 0xE0u)], 16);
    else if (single && num == 0x83)       { memcpy(dst, idm, 8); memcpy(dst + 8, fs_blk(FS_B_MFG) + 8, 8); }
    else if (single && num == 0x84)         fs_get_svc(si, dst);
    else if (single && num == 0x85)         fs_get_sys(dst);
    else return SF2_BLOCK_NUMBER;
    return 0;
}

/* サービス属性 (コードの下位 6 ビット) が書き込めないもの: ランダム / サイクリックの読み出し専用、
 * パースのキャッシュバック / 減算 / 読み出し専用。パースは直接アクセス (10h 鍵付き, 11h 鍵なし) だけ書ける */
static int svc_readonly(unsigned attr)
{
    if ((attr & 0x38u) == 0x10u) return (attr & 0x3Eu) != 0x10u;
    return (attr & 0x02u) != 0u;
}

/* 1 ブロック書けるかを調べる。戻り値: 0 = 書ける、それ以外は Status Flag 2 */
static unsigned blk_check_write(const uint8_t *sv, unsigned num, int single, int auth)
{
    if (sv) {
        const unsigned attr = sv[0] & 0x3Fu, cnt = LE16(sv + 4);
        if (!auth && !(attr & 0x01u)) return SF2_ACCESS;
        if (svc_readonly(attr)) return SF2_ACCESS;
        if (IS_CYCLIC(attr) ? num != 0u : num >= cnt) return SF2_BLOCK_NUMBER;
        return 0;
    }
    if (num & 0x8000u) return ((num & 0x7FFFu) > FS_B_INFO) ? SF2_BLOCK_NUMBER : 0u;
    if (num == HIST_BLK) return 0;
    if (num < 0x80u && num < fs_nuser) return 0;
    if (single && num >= 0x83u && num <= 0x85u) return 0;
    return SF2_BLOCK_NUMBER;
}

/* 1 ブロック書く。*remount: 管理ブロックを書き換えたので構造を読み直す必要がある */
static unsigned blk_write(const uint8_t *sv, unsigned num, int single, const uint8_t *src, int *remount, int auth)
{
    const unsigned sf2 = blk_check_write(sv, num, single, auth);
    if (sf2) return sf2;
    if (sv) {
        const unsigned attr = sv[0] & 0x3Fu, cnt = LE16(sv + 4);
        const unsigned first = LE16(sv + 2);
        if (!IS_CYCLIC(attr)) { ud_write(first + num, src); return 0; }

        /* サイクリック: 最新位置を 1 つ戻してそこへ書く (読むときはそこがブロック 0)。
         * 最新位置は先頭ブロックにあるので、オーバーラップサービスからも同じに見える。
         * 書けるのはブロック 0 だけ。いちばん新しい記録と同じ中身なら何もしない (どちらも
         * AES のサンプルカードで確かめた。暗号化 Write v2 でも Write Without Encryption でも同じ) */
        if (memcmp(ud_blk(svc_phys(sv, 0)), src, 16) == 0) return 0;
        uint8_t t[16] = { 0 };
        const unsigned ptr = (LE16(ud_blk(first)) % cnt + cnt - 1u) % cnt;
        ud_write(first + 1u + ptr, src);
        t[0] = (uint8_t)ptr; t[1] = (uint8_t)(ptr >> 8);
        ud_write(first, t);
        return 0;
    }
    if (num & 0x8000u) {
        const unsigned b = num & 0x7FFFu;
        fs_write(b, src);
        if (b == FS_B_MFG) memcpy(idm, src, 8);
        *remount = 1;
    }
    else if (num == HIST_BLK) { hist_clear(1); nv_clear_now(); hist_skip = 1; }   /* 履歴を消す (中身は見ない) */
    else if (num < 0x80u && num < fs_nuser) ud_write(num, src);
    else if (single && num == 0x83) {
        fs_write(FS_B_MFG, src);
        memcpy(idm, src, 8);
        *remount = 1;
    }
    else if (single && (num == 0x84 || num == 0x85)) {
        /* ノード / システムの一覧を差し替えて作り直す (ユーザーブロックはそのまま) */
        uint8_t sys[16], svc[16];
        fs_get_sys(sys);
        fs_get_svc(0, svc);
        memcpy(num == 0x84 ? svc : sys, src, 8);
        fs_format(fs_blk(FS_B_MFG), sys, svc, USER_BLOCKS);
        *remount = 1;
    }
    return 0;
}

static int cmd_read(const uint8_t *p, unsigned si, uint8_t *d)
{
    const unsigned len = p[0], m = p[10];
    if (len < 16u) return nr(NR_FORMAT);
    if (m < 1u || m > SERVICE_LIST_MAX) return status_res(d, 0xFF, SF2_SERVICE_COUNT);
    if (len < 14u + 2u * m) return nr(NR_FORMAT);
    const unsigned n = p[11u + 2u * m];

    const uint8_t *sv[SERVICE_LIST_MAX];
    bel_t    e[BLOCK_MAX];
    if (n < 1u || n > BLOCK_MAX) return status_res(d, 0xFF, SF2_BLOCK_COUNT);
    if (parse_block_list(&p[12u + 2u * m], len - (12u + 2u * m), n, e) == 0) return nr(NR_FORMAT);
    const unsigned ns = resolve_services(p, si, m, sv);
    if (ns < m) return status_res(d, SF1_POS(ns), SF2_NO_SUCH_NODE);

    for (unsigned i = 0; i < n; i++) {
        unsigned sf2 = check_element(&e[i], m);
        if (!sf2) sf2 = blk_read(si, sv[e[i].order & 0x0Fu], e[i].num, n == 1u, &d[13u + 16u * i], 0);
        if (sf2) return status_res(d, SF1_POS(i), (uint8_t)sf2);
    }
    d[10] = 0x00; d[11] = 0x00;
    d[12] = (uint8_t)n;
    return 13 + 16 * (int)n;
}

static int cmd_write(const uint8_t *p, unsigned si, uint8_t *d)
{
    const unsigned len = p[0], m = p[10];
    if (len < 32u) return nr(NR_FORMAT);
    if (m < 1u || m > SERVICE_LIST_MAX) return status_res(d, 0xFF, SF2_SERVICE_COUNT);
    if (len < 14u + 2u * m) return nr(NR_FORMAT);
    const unsigned n = p[11u + 2u * m];

    const uint8_t *sv[SERVICE_LIST_MAX];
    bel_t    e[BLOCK_MAX];
    if (n < 1u || n > BLOCK_MAX) return status_res(d, 0xFF, SF2_BLOCK_COUNT);
    const unsigned bl = parse_block_list(&p[12u + 2u * m], len - (12u + 2u * m), n, e);
    if (bl == 0) return nr(NR_FORMAT);
    if (len != 12u + 2u * m + bl + 16u * n) return nr(NR_FORMAT);
    const unsigned ns = resolve_services(p, si, m, sv);
    if (ns < m) return status_res(d, SF1_POS(ns), SF2_NO_SUCH_NODE);

    /* 1 つでもエラーがあれば何も書かないように、書く前に全部の要素を調べる */
    for (unsigned i = 0; i < n; i++) {
        unsigned sf2 = check_element(&e[i], m);
        if (!sf2) sf2 = blk_check_write(sv[e[i].order & 0x0Fu], e[i].num, n == 1u, 0);
        if (sf2) return status_res(d, SF1_POS(i), (uint8_t)sf2);
    }

    int remount = 0;
    for (unsigned i = 0; i < n; i++)
        (void)blk_write(sv[e[i].order & 0x0Fu], e[i].num, n == 1u, &p[12u + 2u * m + bl + 16u * i], &remount, 0);
    if (remount) {
        /* 構造を読み直し、Polling 応答を作り直す (txraw を使うので、応答ヘッダを退避する) */
        uint8_t hdr[10];
        memcpy(hdr, d, 10);
        fs_mount();
        au.mode = 0;                                 /* 定義ブロックへのポインタが無効になる */
        prebuild_responses();
        memcpy(d, hdr, 10);
    }
    return status_res(d, 0x00, 0x00);
}

/* Authentication1。p[10] = エリア数, エリアコード…, サービス数, サービスコード…, C1A[8]。
 * 知らないノードがあれば無応答。
 * サービス一覧にはエリアやシステム (FFFFh) も書ける (実カードと同じ。改札機は
 * エリア 0000,4080,4081 / サービス 4081,408C,… のように送ってくる)。その鍵は鍵付き
 * サービスと同じに連鎖へ足す (USK = E[エリア鍵](…))。データは持たないので、暗号化
 * Read / Write でその順番を指すと A4h。
 * 鍵Ver が FFFFh のノード (DES 鍵が無い。AES だけのカード) を連鎖に入れると無応答。
 * 応答しないときは今の認証の状態をそのままにする (AES のサンプルカードと同じ。
 * Authentication1 (DES) を送っても、それまでの AES の相互認証は続く)。 */
static int cmd_auth1(const uint8_t *p, unsigned si, uint8_t *d)
{
    const unsigned len = p[0];
    uint8_t t[8], L[8], a[8], b[8];
    des_ks kL, ka, kb;

    if (si >= fs_nsys) return nr(NR_SYSTEM);
    if (len < 22u) return nr(NR_FORMAT);
    const unsigned na = p[10];
    if (na < 1u) return nr(NR_KEYLIST);                      /* エリアは 1 個以上 */
    if (len < 12u + 2u * na) return nr(NR_FORMAT);
    const unsigned ns = p[11u + 2u * na];
    if (ns < 1u || ns > AUTH_SERVICE_MAX || len != 20u + 2u * (na + ns)) return nr(NR_FORMAT);

    /* 先に全部確かめる (au はまだ変えない) */
    const uint8_t *sd = fs_blk(fs_sys[si].def);
    if (LE16(sd + 2) == 0xFFFFu) return nr(NR_NOKEY);       /* システム鍵が無い */
    for (unsigned i = 0; i < na; i++) {
        const unsigned code = LE16(&p[11u + 2u * i]);
        const uint8_t *nd = fs_find(si, code);
        if (!nd || !IS_AREA(code)) return nr(NR_NODE);
        if (LE16(nd + 6) == 0xFFFFu) return nr(NR_NOKEY);
    }
    unsigned keyed = 0, keyfree = 0;
    for (unsigned i = 0; i < ns; i++) {
        const unsigned code = LE16(&p[12u + 2u * na + 2u * i]);
        const uint8_t *nd = (code == 0xFFFFu) ? 0 : fs_find(si, code);
        if (code != 0xFFFFu && !nd) return nr(NR_NODE);
        if (nd && !IS_AREA(code) && (code & 1u)) { keyfree = 1; continue; }   /* 鍵なし: 鍵の連鎖には入れない */
        if (keyfree) return nr(NR_KEYLIST);                  /* 鍵付きは鍵なしより前に並ぶ */
        if (nd && LE16(nd + 6) == 0xFFFFu) return nr(NR_NOKEY);
        keyed = 1;
    }
    if (!keyed) return nr(NR_KEYLIST);                       /* 鍵付きサービスが要る */

    au.mode = 0; au.aes = 0;
    memcpy(t, sd + 4, 8);                                    /* システム鍵 */
    for (unsigned i = 0; i < na; i++) des_enc1(fs_find(si, LE16(&p[11u + 2u * i])) + 8, t);
    memcpy(L, t, 8);                                         /* GSK */
    for (unsigned i = 0; i < ns; i++) {
        const unsigned code = LE16(&p[12u + 2u * na + 2u * i]);
        const uint8_t *nd = (code == 0xFFFFu) ? 0 : fs_find(si, code);
        const int svc = nd && !IS_AREA(code);
        au.sv[i] = svc ? nd : 0;                             /* エリア / システムはデータを持たない */
        if (svc && (code & 1u)) continue;
        des_enc1(nd ? nd + 8 : sd + 4, t);                   /* システム (下位ビットは 1 でも鍵付き) */
    }
    for (unsigned i = 0; i < 8u; i++) L[i] ^= p[2u + i];     /* L = GSK ^ IDm */
    des_setkey(&kL, L);
    memcpy(a, t, 8);  des_crypt(&kL, a, a, 0);               /* α = E[L](USK) */
    des_setkey(&ka, a);
    memcpy(b, L, 8);  des_crypt(&ka, b, b, 0);               /* β = E[α](L) */
    des_setkey(&kb, b);

    uint8_t *r1 = &d[10], *r2 = &d[18];
    memcpy(r1, &p[len - 8u], 8);
    des3(&ka, &kL, r1, 1);                                   /* R1 */
    memcpy(au.tid, r1 + 2, 6);
    des3(&kL, &kb, r1, 0);                                   /* C1B */
    random8(r2);
    des_setkey(&au.ks, r2);                                  /* トランザクション鍵 */
    memcpy(au.c2b, r2, 8);
    des3(&ka, &kL, au.c2b, 0);                               /* C2B (照合用) */
    des3(&kL, &kb, r2, 0);                                   /* C2A */

    au.si = (uint8_t)si; au.nsvc = (uint8_t)ns; au.tn = 0; au.mode = 1;
    return 26;
}

/* 本体 (d[2..], n バイト, 8 の倍数) に MAC を付けて暗号化する。戻り値 = フレームの LEN */
static int secure_finish(uint8_t *d, unsigned code, unsigned n)
{
    d[1] = (uint8_t)code;
    felica_mac(2u + n + 8u, code, &d[2], n, &d[2u + n]);
    des_cbc(&au.ks, &d[2], n + 8u, 0);
    return (int)(2u + n + 8u);
}

/* Authentication2。応答 = 番号 0000, トランザクション ID, IDi, PMi (発行 ID ブロック)。
 * Mode2 で再送されたときは、暗号化 Read / Write の前なら同じように答える */
static int cmd_auth2(const uint8_t *p, unsigned si, uint8_t *d)
{
    if (au.aes) return nr(NR_NOAUTH1);                       /* AES の相互認証の途中 / 後: 何も変えない */
    const unsigned why = (p[0] != 18u) ? NR_FORMAT : (au.mode == 0u || si != au.si) ? NR_NOAUTH1
                       : (memcmp(&p[10], au.c2b, 8) != 0) ? NR_C2B : 0u;
    if (why) { au.mode = 0; return nr(why); }
    if (au.mode == 2u && au.tn != 0u) return nr(NR_NOAUTH1);
    au.mode = 2;
    d[2] = d[3] = 0;
    memcpy(&d[4], au.tid, 6);
    memcpy(&d[10], fs_blk(fs_sys[si].def + 1u), 16);
    return secure_finish(d, 0x13, 24);
}

/* 暗号化 Read (0x14) / Write (0x16)。認証していない・MAC や番号が合わないときは無応答 */
static int cmd_secure(const uint8_t *p, uint8_t *d)
{
    const unsigned len = p[0], cmd = p[1], cl = len - 2u;
    uint8_t  *b = rxplain, mac[8];
    bel_t    e[BLOCK_MAX];
    unsigned sf1 = 0, sf2 = 0, n = 0, bl = 0;

    if (au.mode != 2u || au.aes) return nr(NR_NOAUTH);      /* AES の相互認証では使えない (サンプルカードも無応答) */
    if (len < 26u || (cl & 7u)) return nr(NR_FORMAT);
    memcpy(b, &p[2], cl);
    des_cbc(&au.ks, b, cl, 1);
    felica_mac(len, cmd, b, cl - 8u, mac);
    const unsigned tn = LE16(b);
    if (memcmp(mac, &b[cl - 8u], 8) != 0 || memcmp(&b[2], au.tid, 6) != 0) return nr(NR_MAC);
    /* 履歴には復号した中身を残す: 番号[2] ブロック数 ブロックリスト… (sys の bit7 = 復号済み) */
    hist.cur.cmd[2] = b[0]; hist.cur.cmd[3] = b[1];
    memcpy(&hist.cur.cmd[4], &b[8], sizeof hist.cur.cmd - 4u);
    hist.cur.sys = (uint8_t)(0x80u | au.si);
    if (tn <= au.tn || tn == 0xFFFFu) return nr(NR_SEQ);
    au.tn = (uint16_t)(tn + 1u);

    const uint8_t *q = &b[8];                    /* 中身: ブロック数, ブロックリスト, (データ), パディング */
    const unsigned ql = cl - 16u;
    uint8_t *o = &d[10];                         /* 応答の中身 */
    n = q[0];
    if (n < 1u || n > BLOCK_MAX) { sf1 = 0xFF; sf2 = SF2_BLOCK_COUNT; }
    else if ((bl = parse_block_list(q + 1, ql - 1u, n, e)) == 0) { sf1 = 0xFF; sf2 = SF2_BLOCK_LIST; }
    else if (cmd == 0x16 && 1u + bl + 16u * n > ql) { sf1 = 0xFF; sf2 = SF2_BLOCK_LIST; }

    for (unsigned i = 0; i < n && !sf2; i++) {
        const uint8_t *sv = au.sv[e[i].order & 0x0Fu];
        sf2 = check_element(&e[i], au.nsvc);
        /* エリア / システムの順番 (au.sv = NULL) を指していないか先に見る。NULL のまま blk_read /
         * blk_write に渡すと保守アクセス (EEPROM そのもの) になってしまう */
        if (!sf2 && !sv) sf2 = SF2_SERVICE_TYPE;
        if (!sf2 && cmd == 0x14) sf2 = blk_read(au.si, sv, e[i].num, 0, &o[3u + 16u * i], 1);
        if (!sf2 && cmd == 0x16) sf2 = blk_check_write(sv, e[i].num, 0, 1);
        if (sf2) sf1 = SF1_POS(i);
    }

    unsigned ol = 2;
    if (!sf2 && cmd == 0x14) {
        o[2] = (uint8_t)n; ol = 3u + 16u * n;
    } else if (!sf2) {
        int remount = 0;
        for (unsigned i = 0; i < n; i++)
            (void)blk_write(au.sv[e[i].order & 0x0Fu], e[i].num, 0, &q[1u + bl + 16u * i], &remount, 1);
    }
    o[0] = (uint8_t)sf1; o[1] = (uint8_t)sf2;
    hist.cur.rs0 = o[0]; hist.cur.rs1 = o[1]; hist_sec = 1;

    d[2] = (uint8_t)au.tn; d[3] = (uint8_t)(au.tn >> 8);
    memcpy(&d[4], au.tid, 6);
    unsigned bn = 8u + ol;
    while (bn & 7u) d[2u + bn++] = 0x00;         /* パディング */
    return secure_finish(d, cmd + 1u, bn);
}

/* ---------------------------------------------------- AES のコマンド --- */
/*
 * Authentication1 v2 (40h) / Authentication2 v2 (42h) / Read v2 (44h) / Write v2 (46h)、
 * Request Service v2 (32h)。仕様の出どころは felica-rs (soltia48) の secure/v2_aes.rs。細かい
 * 振る舞い (無応答になる条件、Status Flag、モード) は AES 対応のサンプルカード
 * (System 0018) で 1 つずつ確かめて合わせた (host_test/aes_test.py が同じ試験を両方に流す)。
 * 鍵はブロック構造の AES 鍵ブロック (aes_base) から。
 */
#define AES_BLOCK_MAX   15           /* Read v2 / Write v2 のブロック数の上限 (Read v2 15 ブロック = LEN 255) */
static const uint8_t AES_KENC_IN[16] = { 0x01, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00 };
static const uint8_t AES_KMAC_IN[16] = { 0x02, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00 };

/* ノード code (FFFFh = システム) の鍵バージョン。無いノードはどちらも FFFFh */
static void node_kvs(unsigned si, unsigned code, unsigned *akv, unsigned *dkv)
{
    *akv = *dkv = 0xFFFFu;
    if (si >= fs_nsys) return;
    const unsigned base = aes_base(si);
    if (code == 0xFFFFu) {
        *dkv = LE16(fs_blk(fs_sys[si].def) + 2);
        *akv = aes_kv(si, base, 0);
        return;
    }
    for (unsigned i = 0; i < fs_sys[si].nnode; i++) {
        const uint8_t *nd = fs_blk(fs_node_blk(si, i));
        if (LE16(nd) == code) { *dkv = LE16(nd + 6); *akv = aes_kv(si, base, 1u + i); return; }
    }
}

/* 鍵なしサービス (鍵の連鎖に入れない)。システム FFFFh とエリアは鍵付き */
#define KEYFREE_SVC(code)   ((code) != 0xFFFFu && !IS_AREA(code) && ((code) & 1u))

/* Authentication1 v2。p[10] = 0, p[11] = ノード数 n (1..16), ノードコード (LE) ×n, C1A[16]
 * (後ろの余りは見ない)。ノードはエリア・システム (FFFFh)・サービスを好きな順に書けて、重なってもよい。
 * 鍵なしサービスは鍵の連鎖に入れず、並びの最後にまとめる (鍵なしサービスのあとに鍵付きのノードを
 * 書くと無応答)。鍵なしサービスしか無い・知らないノード・AES 鍵の無いノード (鍵Ver FFFFh) も無応答。
 *   t = 01 01 00×13 80、書いた順に t = E[ノードの AES 鍵](t) → 縮退鍵、h = 縮退鍵 ^ 個別化鍵
 *   α = E[h](01 02 00 00 00 00 IDm 01 00),  β = E[h](02 02 00 00 00 00 IDm 01 00)
 *   β' = β ^ (C3C || 00×12)   (C3C はカードの乱数 4 バイト。応答の最後に付ける)
 *   R1 = D[α](C1A),  C1B = E[β'](R1),  C2A = E[β'](R2),  C2B = E[α](R2) (Authentication2 で照合)
 *   kenc = E[R2](01 03 00×12 01 00),  kmac = E[R2](02 03 00×12 01 00),  トランザクション ID = R1[2..7]
 * 鍵が違っても応答はする (リーダの側で C1B が合わない)。応答しないときは今の認証の状態をそのままにする。
 * 応答の期限 (サンプルカードの PMm で 1 ノード 8.5 ms) に間に合うよう、ここでは乱数 (random8。
 * 1 回 1 ms 余りかかる) を 1 回だけ取り、R2 = E[α](乱数 8 || R1[8..15]) とする (α を知らなければ
 * 予測できない)。kenc / kmac は Authentication2 v2 が通ったときに作る (それまで au.kenc に R2 を置く) */
static int cmd_auth1_aes(const uint8_t *p, unsigned si, uint8_t *d)
{
    static const uint8_t NODE_INIT[16] = { 0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80 };
    const unsigned len = p[0];
    if (si >= fs_nsys) return nr(NR_SYSTEM);
    if (len < 12u) return nr(NR_FORMAT);
    const unsigned n = p[11];
    if (p[10] != 0u || n < 1u || n > AUTH_SERVICE_MAX || len < 28u + 2u * n) return nr(NR_FORMAT);

    /* 先に全部確かめる (au はまだ変えない) */
    const unsigned base = aes_base(si);
    unsigned keyfree = 0, keyed = 0;
    for (unsigned i = 0; i < n; i++) {
        const unsigned code = LE16(&p[12u + 2u * i]);
        const int e = aes_entry(si, code);
        if (e < 0) return nr(NR_NODE);
        if (KEYFREE_SVC(code)) { keyfree = 1; continue; }
        if (keyfree) return nr(NR_KEYLIST);                  /* 鍵なしサービスの後ろは鍵なしサービスだけ */
        if (aes_kv(si, base, (unsigned)e) == 0xFFFFu) return nr(NR_NOKEY);
        keyed = 1;
    }
    if (!keyed) return nr(NR_KEYLIST);

    aes_ks ks;
    uint8_t t[16], a[16], b[16], r[8];
    memcpy(t, NODE_INIT, 16);
    for (unsigned i = 0; i < n; i++) {
        const unsigned code = LE16(&p[12u + 2u * i]);
        const int e = aes_entry(si, code);
        au.sv[i] = (e > 0 && !IS_AREA(code)) ? fs_blk(fs_node_blk(si, (unsigned)e - 1u)) : 0;
        if (KEYFREE_SVC(code)) continue;
        aes_enc_key(aes_key(base, (unsigned)e), t, t);
    }
    au.mode = 0; au.aes = 1;                                 /* ここから先は必ず応答する */
    const uint8_t *ik = fs_blk(base);                        /* 個別化鍵 */
    for (unsigned i = 0; i < 16u; i++) t[i] ^= ik[i];        /* h */
    aes_setkey(&ks, t);
    a[0] = 0x01; a[1] = 0x02; memset(&a[2], 0, 4); memcpy(&a[6], &p[2], 8); a[14] = 0x01; a[15] = 0x00;
    memcpy(b, a, 16); b[0] = 0x02;
    aes_encrypt(&ks, a, a);                                  /* α */
    aes_encrypt(&ks, b, b);                                  /* β */
    random8(r);
    memcpy(au.c3c, r, 4);
    for (unsigned i = 0; i < 4u; i++) b[i] ^= r[i];          /* β' */

    uint8_t *c1b = &d[10], *c2a = &d[26];
    aes_setkey(&ks, a);
    aes_decrypt(&ks, &p[12u + 2u * n], c1b);                 /* R1 */
    memcpy(au.tid, c1b + 2, 6);
    memcpy(c2a, r, 8); memcpy(c2a + 8, c1b + 8, 8);
    aes_encrypt(&ks, c2a, c2a);                              /* R2 */
    aes_encrypt(&ks, c2a, au.c2b);                           /* C2B (照合用) = E[α](R2) */
    memcpy(au.kenc, c2a, 16);                                /* kenc / kmac は Authentication2 v2 で */
    aes_setkey(&ks, b);
    aes_encrypt(&ks, c1b, c1b);                              /* C1B = E[β'](R1) */
    aes_encrypt(&ks, c2a, c2a);                              /* C2A = E[β'](R2) */
    memcpy(&d[42], au.c3c, 4);

    au.si = (uint8_t)si; au.nsvc = (uint8_t)n; au.tn = 0; au.mode = 1;
    return 46;
}

/* Authentication2 v2。p[10..25] = C2B (後ろの余りは見ない)。応答 = [43][番号 0000][IDi PMi][MAC] (暗号文)。
 * Mode1 で C2B が合えば Mode2。合わなければ無応答で Mode1 のまま (正しい C2B をあとで送れば通る)。
 * Mode2 でも、暗号化コマンドをまだ受けていなければもう一度答える (サンプルカードと同じ) */
static int cmd_auth2_aes(const uint8_t *p, unsigned si, uint8_t *d)
{
    if (p[0] < 26u) return nr(NR_FORMAT);
    if (!au.aes || si != au.si || !(au.mode == 1u || (au.mode == 2u && au.tn == 0u))) return nr(NR_NOAUTH1);
    if (memcmp(&p[10], au.c2b, 16) != 0) return nr(NR_C2B);
    if (au.mode == 1u) {                                     /* セッション鍵を作る (au.kenc に R2 がある) */
        aes_ks ks;
        aes_setkey(&ks, au.kenc);
        aes_encrypt(&ks, AES_KENC_IN, au.kenc);
        aes_encrypt(&ks, AES_KMAC_IN, au.kmac);
    }
    au.mode = 2;
    d[2] = d[3] = 0;
    memcpy(&d[4], fs_blk(fs_sys[si].def + 1u), 16);         /* 発行 ID ブロック (IDi, PMi) */
    return aes_finish(d, 0x43, 16);
}

/* Read v2 (44h) / Write v2 (46h)。中身 = ブロック数 n, ブロックリスト, (Write: データ 16×n)。
 * ブロックリストの「順番」は Authentication1 v2 のノードの順。応答の中身 = Status Flag 1, 2
 * (Read で正常なら続けてブロック数, データ)。応答の番号 = コマンドの番号 + 1。
 * 相互認証していない・MAC が合わない・番号が前の応答の番号より大きくないときは無応答
 * (認証の状態はそのまま)。サンプルカードで確かめた規則:
 *   n = 0 / 16 以上                           → FF A2 (リストが途中で切れていても)
 *   リスト・データが途中で切れている          → 無応答 (後ろの余りは見ない)
 *   要素ごとに順に: アクセスモードが 0 でない → A7、順番がノード数以上 → A3、エリア / システム → A6、
 *   ブロック番号が範囲外 (サイクリックの Write は 0 以外) → A8、書けないサービスへの Write → A5。
 *   Status Flag 1 はエラーになった最初の要素 k (1 から) のビット 1 << ((k - 1) % 8)。
 *   Write はどれかの要素がエラーなら何も書かない。鍵なしサービスも読み書きできる */
static int cmd_secure_aes(const uint8_t *p, uint8_t *d)
{
    const unsigned len = p[0], cmd = p[1];
    uint8_t *b = rxplain, *o = &d[4];
    bel_t    e[AES_BLOCK_MAX];
    unsigned sf1 = 0, sf2 = 0, q = 1;

    if (!au.aes || au.mode != 2u) return nr(NR_NOAUTH);
    if (len < 13u) return nr(NR_FORMAT);
    const unsigned pl = len - 12u;                           /* 中身の長さ */
    if (!aes_open(p, b)) return nr(NR_MAC);
    /* 履歴には復号した中身を残す: 番号[2] ブロック数 ブロックリスト… (sys の bit7 = 復号済み) */
    hist.cur.cmd[2] = p[2]; hist.cur.cmd[3] = p[3];
    memset(&hist.cur.cmd[4], 0, sizeof hist.cur.cmd - 4u);
    memcpy(&hist.cur.cmd[4], b, pl < sizeof hist.cur.cmd - 4u ? pl : sizeof hist.cur.cmd - 4u);
    hist.cur.sys = (uint8_t)(0x80u | au.si);
    const unsigned tn = LE16(&p[2]);
    if (tn <= au.tn || tn == 0xFFFFu) return nr(NR_SEQ);

    const unsigned n = b[0];
    if (n < 1u || n > AES_BLOCK_MAX) { sf1 = 0xFF; sf2 = SF2_BLOCK_COUNT; }
    else {
        for (unsigned i = 0; i < n; i++) {                   /* 形だけ読む (切れていたら無応答) */
            if (q + 2u > pl) return nr(NR_FORMAT);
            e[i].order = b[q];                               /* 先頭バイトそのまま (アクセスモードも) */
            e[i].num = b[q + 1u];
            if (b[q] & 0x80u) q += 2u;
            else {
                if (q + 3u > pl) return nr(NR_FORMAT);
                e[i].num |= (uint16_t)(b[q + 2u] << 8);
                q += 3u;
            }
        }
        if (cmd == 0x46u && q + 16u * n > pl) return nr(NR_FORMAT);
        for (unsigned i = 0; i < n && !sf2; i++) {
            const unsigned h = e[i].order, k = h & 0x0Fu, num = e[i].num;
            const uint8_t *sv = k < au.nsvc ? au.sv[k] : 0;
            if (h & 0x70u)                                   sf2 = SF2_BLOCK_LIST;
            else if (k >= au.nsvc)                           sf2 = SF2_LIST_ORDER;
            else if (!sv)                                    sf2 = SF2_NO_SUCH_NODE;
            else if ((cmd == 0x46u && IS_CYCLIC(sv[0])) ? num != 0u : num >= LE16(sv + 4)) sf2 = SF2_BLOCK_NUMBER;
            else if (cmd == 0x46u && svc_readonly(sv[0] & 0x3Fu)) sf2 = SF2_ACCESS;
            if (sf2) sf1 = 1u << (i % 8u);
        }
    }
    au.tn = (uint16_t)(tn + 1u);

    unsigned ol = 2;
    if (!sf2 && cmd == 0x44u) {
        for (unsigned i = 0; i < n; i++)
            (void)blk_read(au.si, au.sv[e[i].order & 0x0Fu], e[i].num, 0, &o[3u + 16u * i], 1);
        o[2] = (uint8_t)n;
        ol = 3u + 16u * n;
    } else if (!sf2) {
        int remount = 0;                                     /* サービスだけなので管理ブロックは書かない */
        for (unsigned i = 0; i < n; i++)
            (void)blk_write(au.sv[e[i].order & 0x0Fu], e[i].num, 0, &b[q + 16u * i], &remount, 1);
    }
    o[0] = (uint8_t)sf1; o[1] = (uint8_t)sf2;
    hist.cur.rs0 = o[0]; hist.cur.rs1 = o[1]; hist_sec = 1;
    d[2] = (uint8_t)au.tn; d[3] = (uint8_t)(au.tn >> 8);
    return aes_finish(d, cmd + 1u, ol);
}

/* Request Service v2。応答 = Status Flag 1, 2, 暗号の種類 41h (AES), ノード数,
 * AES の鍵バージョン ×n, DES の鍵バージョン ×n。無いノードはどちらも FFFFh。
 * ノード数 0 / 33 以上は FF A1 */
static int cmd_rsv2(const uint8_t *p, unsigned si, uint8_t *d)
{
    const unsigned len = p[0];
    if (len < 11u) return nr(NR_FORMAT);
    const unsigned n = p[10];
    if (n < 1u || n > 32u) return status_res(d, 0xFF, SF2_SERVICE_COUNT);
    if (len < 11u + 2u * n) return nr(NR_FORMAT);
    d[10] = 0x00; d[11] = 0x00; d[12] = 0x41; d[13] = (uint8_t)n;
    for (unsigned i = 0; i < n; i++) {
        unsigned akv, dkv;
        node_kvs(si, LE16(&p[11u + 2u * i]), &akv, &dkv);
        d[14u + 2u * i] = (uint8_t)akv;           d[15u + 2u * i] = (uint8_t)(akv >> 8);
        d[14u + 2u * (n + i)] = (uint8_t)dkv;     d[15u + 2u * (n + i)] = (uint8_t)(dkv >> 8);
    }
    return 14 + 4 * (int)n;
}

/* Read / Write Without Encryption のサービスが全部 FFFFh (SiliCa の保守アクセス。履歴の読み出し
 * tools/silica_hist.py など)。認証中でもこれには答える */
static int maint_only(const uint8_t *p)
{
    const unsigned m = p[10];
    if (m < 1u || p[0] < 11u + 2u * m) return 0;
    for (unsigned i = 0; i < m; i++)
        if (LE16(&p[11u + 2u * i]) != 0xFFFFu) return 0;
    return 1;
}

static void save_error(const uint8_t *p)
{
    unsigned len = p[0];
    if (len > sizeof lasterr) len = sizeof lasterr;
    memset(lasterr, 0, sizeof lasterr);
    memcpy(lasterr, p, len);
}

/*
 * 受信コマンド p (p[0] = LEN) を処理する。応答があれば *enc に符号化済みデータを
 * 指させて長さを返す。0 = 無応答。
 */
static int app_process(const uint8_t *p, const uint8_t **enc)
{
    const unsigned len = p[0], cmd = p[1];
    uint8_t *d = &txraw[8];
    int rl;

    if (cmd == 0x00) {                           /* Polling (IDm 照合なし) */
        if (len != 6u) return nr(NR_FORMAT);
        const unsigned rc = (p[4] > 0x02u) ? 0u : p[4];      /* 予約の Request Code は要求なしと同じ */
        int si = find_system_index(p[2], p[3]);
        if (p[2] == 0xFF && p[3] == 0xFF) si = 0;    /* ワイルドカードには必ず答える */
        if (si < 0) return nr(NR_SYSTEM);
        hist.cur.sys = (uint8_t)si;
        /* 相互認証中は、そのシステム宛の Polling に答えない (モードもそのまま。Reset Mode で
         * Mode0 に戻る)。別のシステム宛ならシステム切り替えになり、Mode0 に戻して答える */
        if (au.mode && (unsigned)si == au.si) return nr(NR_MODE);
        au.mode = 0;
        /* TSN (p[5]) は見ない。1 枚しか居ないのでスロット 0 固定。 */
        *enc = txpoll[si][rc];
        return txpoll_len[si][rc];
    }

    *enc = txdyn;
    if (cmd == 0xF0 && len >= 3u && p[2] == 0x00) {  /* Echo (試験用, 非標準) */
        memcpy(d, p, len);
        return finish_tx(txdyn, (int)len);
    }

    if (cmd == 0x14 || cmd == 0x16) {            /* 暗号化 Read / Write (IDm は付かない) */
        rl = cmd_secure(p, d);
        return rl > 0 ? finish_tx(txdyn, rl) : 0;
    }
    if (cmd == 0x44 || cmd == 0x46) {            /* Read v2 / Write v2 (AES。IDm は付かない) */
        rl = cmd_secure_aes(p, d);
        return rl > 0 ? finish_tx(txdyn, rl) : 0;
    }

    /* IDm 照合。上位ニブルはシステムの選択: 保存してある IDm の上位ニブルからの差が
     * システム番号 (Polling 応答で名乗ったもの)。 */
    if (cmd & 1u) return nr(NR_CMD);
    if (len < 10u) return nr(NR_FORMAT);
    if ((p[2] & 0x0F) != (idm[0] & 0x0F) || memcmp(&p[3], &idm[1], 7) != 0) return nr(NR_IDM);
    const unsigned si = ((unsigned)(p[2] >> 4) - (idm[0] >> 4)) & 0x0Fu;
    hist.cur.sys = (uint8_t)si;
    if (si != 0u && si >= fs_nsys) return nr(NR_SYSTEM);
    if (si != au.si) au.mode = 0;                /* システム切り替え: 相互認証を解除する */

    d[1] = (uint8_t)(cmd + 1u);
    memcpy(&d[2], &p[2], 8);

    switch (cmd) {
    case 0x02: {                                 /* Request Service */
        if (len < 11u) return nr(NR_FORMAT);
        const unsigned n = p[10];
        if (n < 1u || n > 32u || len < 11u + 2u * n) return nr(NR_FORMAT);
        d[10] = (uint8_t)n;
        for (unsigned i = 0; i < n; i++) {       /* 鍵バージョン: DES のものがあればそれ、無ければ AES。無いノードは FFFF */
            unsigned akv, dkv;
            node_kvs(si, LE16(&p[11u + 2u * i]), &akv, &dkv);
            if (dkv == 0xFFFFu) dkv = akv;
            d[11u + 2u * i] = (uint8_t)dkv; d[12u + 2u * i] = (uint8_t)(dkv >> 8);
        }
        rl = 11 + 2 * (int)n;
        break;
    }
    case 0x32:                                   /* Request Service v2 */
        rl = cmd_rsv2(p, si, d);
        break;
    case 0x04:                                   /* Request Response */
        if (len != 10u) return nr(NR_FORMAT);
        d[10] = au.mode;
        rl = 11;
        break;
    case 0x10:                                   /* Authentication1 */
        if (au.mode && au.aes) return nr(NR_MODE);
        rl = cmd_auth1(p, si, d);
        break;
    case 0x12:                                   /* Authentication2 (応答は全体が暗号文) */
        rl = cmd_auth2(p, si, d);
        break;
    case 0x40:                                   /* Authentication1 v2 (AES) */
        if (au.mode && !au.aes) return nr(NR_MODE);
        rl = cmd_auth1_aes(p, si, d);
        break;
    case 0x42:                                   /* Authentication2 v2 (応答は IDm 無しの暗号文) */
        rl = cmd_auth2_aes(p, si, d);
        break;
    case 0x3E:                                   /* Reset Mode (後ろの余りは見ない: サンプルカードと同じ) */
        if (len < 12u) return nr(NR_FORMAT);
        au.mode = 0;
        rl = status_res(d, 0x00, 0x00);
        break;
    case 0x06:                                   /* Read Without Encryption */
        if (au.mode && !maint_only(p)) return nr(NR_MODE);
        rl = cmd_read(p, si, d);
        if (rl == 12) save_error(p);
        break;
    case 0x08:                                   /* Write Without Encryption */
        if (au.mode && !maint_only(p)) return nr(NR_MODE);
        rl = cmd_write(p, si, d);
        break;
    case 0x0A: {                                 /* Search Service Code */
        if (len != 12u) return nr(NR_FORMAT);
        const unsigned idx = LE16(&p[10]);
        d[10] = d[11] = 0xFF;
        rl = 12;
        if (si < fs_nsys && idx < fs_sys[si].nnode) {
            const uint8_t *nd = fs_blk(fs_node_blk(si, idx));
            memcpy(&d[10], nd, 2);
            if (IS_AREA(LE16(nd))) {             /* エリアは End Service Code も返す */
                memcpy(&d[12], nd + 2, 2);
                rl = 14;
            }
        }
        break;
    }
    case 0x0C: {                                 /* Request System Code */
        if (len != 10u) return nr(NR_FORMAT);
        if (fs_nsys == 0) return nr(NR_SYSTEM);
        for (unsigned i = 0; i < fs_nsys; i++) memcpy(&d[11u + 2u * i], fs_blk(fs_sys[i].def), 2);
        d[10] = fs_nsys;
        rl = 11 + 2 * (int)fs_nsys;
        break;
    }
    default:                                     /* 未対応 */
        return nr(NR_CMD);
    }
    if (rl <= 0) return 0;
    return finish_tx(txdyn, rl);
}

#ifndef HOST_TEST
/*
 * NSS を落として TIM2(SCK) を回すだけ。SPI が MISO を叩いて負荷変調になる。
 * 1 バイト = 8 SCK = 256 CPU サイクルあるので TXE ポーリングで余裕。
 */
static void transmit(const uint8_t *enc, int nenc)
{
    SPI1->DR = enc[0];                      /* NSS を落とす前に先込め */

    TIM2->CNT = 0;                          /* SCK = L から始める     */
    GPIOA->BSRR = GPIO_BSRR_BR_1;           /* NSS = L → MSB が MISO に出る */
    TIM2->CR1 |= TIM_CR1_CEN;               /* 16 カウント後に最初の立ち上がり */

    for (int i = 1; i < nenc; i++) {
        while (!(SPI1->SR & SPI_SR_TXE)) { }
        SPI1->DR = enc[i];
    }

    /* 最終バイトがシフタに移った時点で TXE が立つ。そこから 8 周期で出切る */
    while (!(SPI1->SR & SPI_SR_TXE)) { }
    TIM2->SR = (uint16_t)~TIM_SR_UIF;
    for (int i = 0; i < 8; i++) {
        while (!(TIM2->SR & TIM_SR_UIF)) { }
        TIM2->SR = (uint16_t)~TIM_SR_UIF;
    }

    TIM2->CR1 &= ~TIM_CR1_CEN;
    TIM2->CNT  = 0;                         /* SCK = L で停止 */
    GPIOA->BSRR = GPIO_BSRR_BS_1;           /* NSS = H → MISO Hi-Z */

    (void)SPI1->DR;                         /* RXNE / OVR を掃除 */
    (void)SPI1->SR;
    (void)SPI1->DR;
}

/* ============================================================ main ===== */

#ifdef DIAG_EEPROM
#error "DIAG_EEPROM は使えない: データ EEPROM は全体をブロック構造 (FS_BASE) が使っている"
/* ---- 診断: 受信イベントをデータ EEPROM に記録する (SWD が使えない電源条件用) ----
 * 1 イベント = 1 語 (書き込み 約 3 ms)。
 *   bit31-28 種別 (1 位相なし 2 SYNC なし 3 Manchester 4 CRC 5 未対応
 *                  6 Polling 応答 7 Read 応答 8 起動)
 *   bit27-16 直前のイベントからの時間 [ブロック ≒ wait_frame 1024 周]
 *   bit15-0  詳細 (応答: bit15 遅れ, bit14-8 余裕[0.1ms], bit7-0 RC<<4|TSN または ブロック数<<4|先頭ブロック
 *                  未対応/CRC: コマンド<<8 | LEN,  失敗: フレーム長[サンプル]) */
#define EE_BASE   0x08080000u
#define EE_WORDS  512u                 /* 0x08080800 以降はカードデータ (FS_BASE) */
static uint32_t dg_blocks, dg_last, dg_next;

static void ee_write(uint32_t addr, uint32_t v)
{
    if (FLASH->PECR & FLASH_PECR_PELOCK) { FLASH->PEKEYR = 0x89ABCDEFu; FLASH->PEKEYR = 0x02030405u; }
    *(volatile uint32_t *)addr = v;
    while (FLASH->SR & FLASH_SR_BSY) { }
}
static void dg_boot_init(void)
{
    for (dg_next = 0; dg_next < EE_WORDS; dg_next++)
        if (*(volatile uint32_t *)(EE_BASE + 4u * dg_next) == 0u) break;
    if (dg_next < EE_WORDS) ee_write(EE_BASE + 4u * dg_next++, 0x80000000u | (RCC->CSR >> 24));
    RCC->CSR |= RCC_CSR_RMVF;
}
static uint32_t dg_short;                           /* 記録しなかった短い誤検出の数 */
/* イベントはその場で書く (約 3 ms 受信が止まるが、電源が切れる前に残すことを優先) */
static void dg_put(uint32_t cat, uint32_t detail)
{
    uint32_t dt = dg_blocks - dg_last; if (dt > 0xFFFu) dt = 0xFFFu;
    dg_last = dg_blocks;
    if (dg_next < EE_WORDS) ee_write(EE_BASE + 4u * dg_next++, (cat << 28) | (dt << 16) | (detail & 0xFFFFu));
}
static void dg_event(uint32_t cat, int nb, uint32_t trig, uint32_t stop)
{
    uint32_t len = (stop - trig) & RXM;
    if (cat == 1u && len < 40u) { dg_short++; return; }   /* レベルの段差等による誤検出 */
    if (cat >= 4u) dg_put(cat, ((uint32_t)rxbuf[1] << 8) | rxbuf[0]);
    else {
        dg_put(cat, len);
        if (len >= 400u) {                          /* 長い失敗: 12 = min>>4 | max>>4, 13 = 大きな変化の数 */
            uint32_t mn = 0xFFFFu, mx = 0, big = 0, pv = rxring[trig & RXM];
            for (uint32_t i = 0; i < len; i++) {
                uint32_t v = rxring[(trig + i) & RXM];
                if (v < mn) mn = v;
                if (v > mx) mx = v;
                if (v > pv + 100u || pv > v + 100u) big++;
                pv = v;
            }
            dg_put(12u, ((mn >> 4) << 8) | (mx >> 4));
            dg_put(13u, big);
        }
    }
    (void)nb;
}
/* wait_frame の 1 ブロックごとに呼ぶ。起動後の生存マーカーを残す:
 *   9: 約 20 ブロック後、まだ何も受けていなければ (詳細 = 無変調レベル T)
 *  11: その直後 (詳細 = 無変調区間の振れ幅 pp << 8 | 短い誤検出の数)
 *  10: 約 400 ブロック後 (詳細 = 短い誤検出の数) */
static void dg_block(uint32_t T, uint32_t pp)
{
    dg_blocks++;
    if (dg_blocks == 20u && dg_last == 0u) {
        if (pp > 255u) pp = 255u;
        dg_put(9u, T);
        dg_put(11u, (pp << 8) | (dg_short > 255u ? 255u : dg_short));
    }
    if (dg_blocks == 400u) dg_put(10u, dg_short);
}
#define DG_EVENT(c, nb) dg_event((c), (nb), trig, stop)
#define DG_RESP(c, d)   dg_put((c), (d))
#else
#define DG_EVENT(c, nb) ((void)0)
#define DG_RESP(c, d)   ((void)0)
#endif


/* リング位置 w から n サンプルぶん経つまで待つ (その間にした処理の時間は含まれる) */
static void skip_since(uint32_t w, uint32_t n)
{
    while (((WR_IDX() - w) & RXM) < n) { }
}

/* n サンプルぶん待つ */
static void skip_samples(uint32_t n)
{
    skip_since(WR_IDX(), n);
}

/*
 * 変調の立ち下がり (2 サンプル = 28 fc 前より M 以上低いサンプル) を待つ。
 * しきい値 M は TRIG_TH + 無変調時に見えた最大の落差の 1/2。
 *
 * 以前は「無変調レベルの底 T より十分低いサンプル」を待っていたが、自分の応答の
 * 直後は負荷変調で VCC が下がっていて ENV が 1〜2 ms かけて戻ってくるため、
 *   低いレベルで誤検出 → 底 T が下がる → 戻ったあとのフレームが T に届かない
 * となり、応答の直後 (約 2 ms 以内) に来た次のコマンドを 2 割ほど取りこぼしていた。
 * 落差で見ればレベルのゆっくりした変動に影響されない。VCC が発振している場合の
 * のこぎり波 (ゆっくり下がって一気に上がる) にも反応しにくい。
 * それでも誤検出したら、呼び出し側が位相チェックですぐ捨てる。
 *
 * 戻り値: 見つけたリング位置。*Tout に無変調レベルの底 (統計用) を返す。
 */
/* 呼び出しをまたいで保持する (誤検出のあとすぐ再武装でき、更新も止まらない) */
static uint32_t wf_T, wf_M = TRIG_TH, wf_bmin = 0xFFFFu, wf_bmax, wf_fall, wf_n = 1024u - 128u;

static uint32_t wait_frame(uint32_t *Tout)
{
    uint32_t T = wf_T, M = wf_M, bmin = wf_bmin, bmax = wf_bmax, fall = wf_fall, n = wf_n;

    for (;;) {
        uint32_t idx = (WR_IDX() - 1u) & RXM;
        uint32_t v   = rxring[idx];
        uint32_t dv  = rxring[(idx - 2u) & RXM] - v;    /* 落差。上昇なら巨大な値になる */

        /* dv < 4096: まだ ADC が書いていない場所 (0xFFFF) との比較を除く */
        if (dv >= M && dv < 4096u) {
            wf_T = T; wf_M = M; wf_bmin = bmin; wf_bmax = bmax; wf_fall = fall; wf_n = n;
            rxstat.last_T = (uint16_t)T; *Tout = T; return idx;
        }
        if (dv < 4096u && dv > fall) fall = dv;
        if (v < bmin) bmin = v;
        if (v > bmax) bmax = v;
        if (++n == 1024u) {                 /* 約 1ms ごとに更新 */
            T = bmin;
            M = TRIG_TH + (fall >> 1);
#ifdef DIAG_EEPROM
            dg_block(T, bmax - bmin);
#endif
            hist_time();                    /* 履歴の時計を進める (TIM22 の一周より頻繁に) */
            nv_poll();                      /* 交信が途切れていれば履歴を 1 件フラッシュへ */
            IWDG_KICK();
            bmin = 0xFFFFu; bmax = 0; fall = 0; n = 0;
        }
    }
}

int felica_run(void)
{
    /* NSS(PA1) を H にして SPI スレーブを非選択に。MX_GPIO_Init は L で
     * 初期化するので、放置すると最初の送信まで MISO(LMOD) が駆動され続け、
     * 受信中のアンテナに負荷をかけてしまう。 */
    GPIOA->BSRR = GPIO_BSRR_BS_1;

#if CPU_MUL == 2u
    clock_x2();
#endif
    fs_boot();                                  /* 初回だけ: フォーマット (約 0.2 s) */
    prebuild_responses();
    tim21_init();
    tim2_init();
    spi1_init();
    hist_timer_init();
    hist_boot();                                /* 残っていた履歴に「起動」を足す */
    iwdg_start();                               /* 以後、約 1 s 待ち受けに戻らなければリセット */
    /* リングは「とても高い値」で埋めておく (起動直後のフレームで、まだ ADC が
     * 書いていない部分を読んでも変調や跳ね上がりに見えないように)。
     * 一周ぶん待つと 2 ms かかるので待たない。 */
    memset(rxring, 0xFF, sizeof rxring);
    adc_init();
    if (memcmp(idm, RANDOM_ID_MARKER, 8) == 0) {
        skip_samples(160);
        random_idm();
        prebuild_responses();
    }
#ifdef DIAG_EEPROM
    dg_boot_init();
#endif


    for (;;) {
        uint32_t T0 = 0;
        uint32_t trig = wait_frame(&T0);
        rxstat.triggers++;

        /* リング位置 ↔ 時刻の対応を 1 点取る */
        uint32_t ref_idx = WR_IDX();
        while (WR_IDX() == ref_idx) { }
        uint32_t ref_fc = NOW_FC();                     /* ≒ サンプル ref_idx が載った時刻 */
        const uint32_t t_det = hist_time();             /* 履歴の時刻 (同じ瞬間, 0.1 ms) */
        hist_nvb = (uint8_t)(nv_op && nvhw_busy());     /* フラッシュに書いている最中に受け始めた */

        /* 本物のフレームなら、先頭 64 サンプルにプリアンブルの立ち下がりが並ぶ。
         * 無ければ誤検出 (VCC の発振など) なので、すぐ待ち受けに戻る。
         * フレームの直前で誤検出していた場合も、戻ってすぐ本物で検出し直せる。 */
        const int32_t J0 = rx_jump(trig);       /* 待ち時間のうちに (フレーム直前の無変調区間を使う) */
        while (((WR_IDX() - trig) & RXM) < EST_SAMPLES + 2u) { }
        const int ph0 = rx_phase_at(trig, T0);
        if (ph0 < 0) {
            /* 誤検出 (VCC の発振など)。すぐ待ち受けに戻る */
            rxstat.no_phase++;
            if (hist.noise < 255u) hist.noise++;
            continue;
        }
        rxstat.last_ph = (uint16_t)ph0;

        /* フレーム終端まで取り込みながら、半ビット列の取り出しを進める。
         * 変調とみなす変化量は変調の深さの 1/3 (下限 ACT_TH)。深い変調 (スマホ) では
         * VCC の発振による揺れを変調と見誤らないようにする。 */
        uint32_t act = ACT_TH;
        if (rx_depth / 3u > act) act = rx_depth / 3u;
        rx_x_begin(trig, ph0);
        xs_J = J0;
        xs_live = 1;
        /* 長さの上限は MAX_HB (リングを何周してもよい)。取り出しが ADC に一周遅れ
         * かけたら rx_x_feed が中断する */
        while (!rx_x_feed(WR_IDX(), (int32_t)act)) { }

        /* ADC を止めてバッファを確定し、落ち着いて復調する */
        ADC1->CR |= ADC_CR_ADSTP;
        while (ADC1->CR & ADC_CR_ADSTP) { }
        uint32_t stop = WR_IDX();

        uint32_t end_idx = 0, end_off = 0;
        uint32_t t0 = NOW_FC();
        int nb = rx_decode(trig, stop, T0, &end_idx, &end_off);
        if (nb > 0) rxstat.last_decode = (uint16_t)(((NOW_FC() - t0) & TIME_MASK) >> 2);

        ADC1->CR |= ADC_CR_ADSTART;                     /* 取り込み再開 */

        if (nb < 0) {
            const uint32_t w = WR_IDX();
            hist_rxerr(nb == -7 ? HE_OVERRUN : nb == -6 ? HE_TRUNC : nb == -4 ? HE_BADLEN : HE_NOSYNC, t_det);
            DG_EVENT(nb == -2 ? 1u : nb == -5 ? 2u : 3u, nb); skip_since(w, 64); continue;
        }
        if (!frame_ok(rxbuf, nb)) {
            const uint32_t w = WR_IDX();
            rxstat.bad_crc++; hist_rxerr(HE_CRC, t_det); DG_EVENT(4u, nb); skip_since(w, 64); continue;
        }

        /* フレーム末尾の時刻 [fc]。半ビット 0 (xs_p0) は ref_idx の少し前。差を符号付きで取り、
         * フレーム末尾までのサンプル数を足す (長いフレームはリングを一周するので、
         * リング位置どうしの差では測れない) */
        const int32_t d0 = (int32_t)((xs_p0 - ref_idx + RXN / 2u) & RXM) - (int32_t)(RXN / 2u);
        const uint32_t t_end = ref_fc + SMP * (uint32_t)(d0 + (int32_t)end_idx) + end_off - RX_LATENCY_CNT;

        const uint8_t *enc;
        hist_cmd_begin(rxbuf, t_det);
        const uint32_t f0 = NOW_FC(), h0 = hist_time();
        int nenc = app_process(rxbuf, &enc);
        const uint32_t h1 = hist_time();
        hist_cmd_result(rxbuf, nenc, h1);
        if (nenc <= 0) {
            const uint32_t w = WR_IDX();
            save_error(rxbuf);
            hist_cmd_end(0, t_end - ref_fc);
            rxstat.not_polling++; DG_EVENT(5u, nb); skip_since(w, 64); continue;
        }
        if (rxbuf[1] == 0x06) rxstat.reads++;

        /* Polling の TSN (rxbuf[5]) は見ない。1 枚しか居ないのでスロット 0 固定。
         * 応答開始 = フレーム末尾 + 2.417ms。間に合わなければ 1.208ms ずつ後ろへ。
         * (Read も同じ格子で返す。上限は PMm で申告した時間) */
        uint32_t target = t_end + RESP_DELAY_CNT + RESP_TRIM_CNT;

        /* 処理が長かったとき (暗号化 Write の EEPROM 書き込み、AES の Read v2 15 ブロックなど):
         * TIM21 は 18 bit (19.3 ms) で一周するので、下の「半周以上なら過ぎている」だけでは
         * 9.7 ms より前に過ぎた時刻を未来と取り違え、一周ぶん (19.3 ms) 遅れて応答してしまう。
         * hist_time (0.1 ms) で処理中に何周したかを補ってフレーム末尾からの経過を出し、
         * 過ぎたスロットをまとめて飛ばす (応答はその次のスロット) */
        {
            uint32_t el = (NOW_FC() - f0) & TIME_MASK;                     /* 処理時間 (一周未満の部分) [fc] */
            const int32_t d = (int32_t)((h1 - h0) * 1356u - el);           /* ≒ 周回数 × 2^18 (± 0.1 ms。0.1 ms = 1356 fc) */
            el += (uint32_t)((d + (int32_t)(TIME_MASK + 1u) / 2) >> 18) << 18;   /* 一周 (2^18 fc) の数を補う */
            const uint32_t since = ((f0 - t_end) & TIME_MASK) + el;        /* フレーム末尾から今まで */
            if (since >= RESP_DELAY_CNT + RESP_TRIM_CNT) {
                const uint32_t n = (since - RESP_DELAY_CNT - RESP_TRIM_CNT) / SLOT_CNT + 1u;
                target += n * SLOT_CNT;
                rxstat.late += n;
            }
        }

        /* 残り時間 (18bit 周回)。半周以上なら既に過ぎている → 次のスロットへ */
        uint32_t remain = (target - NOW_FC()) & TIME_MASK;
        rxstat.last_margin = (uint16_t)(remain >> 2);
#ifdef DIAG_EEPROM
        uint32_t dg_late = remain > (TIME_MASK >> 1);
#endif
        while (remain > (TIME_MASK >> 1)) {
            target += SLOT_CNT;
            remain  = (target - NOW_FC()) & TIME_MASK;
            rxstat.late++;
        }
        while (((target - NOW_FC()) & TIME_MASK) <= (TIME_MASK >> 1)) { }

        transmit(enc, nenc);
        const uint32_t w_tx = WR_IDX();
        rxstat.responses++;
        hist_cmd_end(nenc, t_end - ref_fc);     /* 次の受信までの待ち (下の 256 サンプル) の間に済ませる */
#ifdef DIAG_EEPROM
        {
            uint32_t mg = rxstat.last_margin / 339u; if (mg > 127u) mg = 127u;      /* 0.1 ms 単位 */
            uint32_t info = (rxbuf[1] == 0x00) ? (((uint32_t)rxbuf[4] << 4) | (rxbuf[5] & 15u))
                                               : (((uint32_t)rxbuf[13] << 4) | (rxbuf[15] & 15u));
            DG_RESP(rxbuf[1] == 0x00 ? 6u : 7u, (dg_late ? 0x8000u : 0u) | (mg << 8) | (info & 0xFFu));
        }
#endif

        skip_since(w_tx, 256);      /* 自分の負荷変調の余韻が抜けるのを待つ */
    }
}
#endif /* !HOST_TEST */
