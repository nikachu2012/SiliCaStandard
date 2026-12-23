/* AES の部品 (felica_poll_emu.c「AES」) のホスト試験。FIPS 197 と RFC 4493 の例。
 *   cc -Wall -O1 -fsanitize=address,undefined -o aes_unit host_test/aes_unit.c && ./aes_unit */
#ifndef HOST_TEST
#define HOST_TEST
#endif
#include <stdio.h>
#include <stdlib.h>
#include "../Core/Src/felica_poll_emu.c"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void aes_dec_key(const uint8_t *key, const uint8_t *in, uint8_t *out)
{
    aes_ks ks;
    aes_setkey(&ks, key);
    aes_decrypt(&ks, in, out);
}

static void hex(const char *s, uint8_t *o)
{
    for (; s[0] && s[1]; s += 2) { unsigned v; sscanf(s, "%2x", &v); *o++ = (uint8_t)v; }
}

int main(void)
{
    uint8_t k[16], x[16], y[16], z[16], m[64], mac[8];

    /* FIPS 197 C.1 */
    hex("000102030405060708090a0b0c0d0e0f", k);
    hex("00112233445566778899aabbccddeeff", x);
    hex("69c4e0d86a7b0430d8cdb78070b4c55a", z);
    aes_enc_key(k, x, y);
    CHECK(memcmp(y, z, 16) == 0);
    aes_dec_key(k, y, y);
    CHECK(memcmp(y, x, 16) == 0);

    /* FIPS 197 B */
    hex("2b7e151628aed2a6abf7158809cf4f3c", k);
    hex("3243f6a8885a308d313198a2e0370734", x);
    hex("3925841d02dc09fbdc118597196a0b32", z);
    aes_enc_key(k, x, y);
    CHECK(memcmp(y, z, 16) == 0);
    aes_dec_key(k, z, y);
    CHECK(memcmp(y, x, 16) == 0);

    /* 暗号化と復号が往復する (鍵・平文を変えて) */
    for (int i = 0; i < 1000; i++) {
        for (int j = 0; j < 16; j++) { k[j] = (uint8_t)(i * 7 + j * 13); x[j] = (uint8_t)(i * 31 + j * 3); }
        aes_enc_key(k, x, y);
        aes_dec_key(k, y, z);
        CHECK(memcmp(z, x, 16) == 0);
    }

    /* RFC 4493 の例 2-4 (メッセージの先頭 16 バイトを b0 として渡す) */
    hex("2b7e151628aed2a6abf7158809cf4f3c", k);
    hex("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710", m);
    hex("070a16b46b4d4144", z);
    aes_cmac8(k, m, m + 16, 0, mac);
    CHECK(memcmp(mac, z, 8) == 0);
    hex("dfa66747de9ae630", z);
    aes_cmac8(k, m, m + 16, 24, mac);
    CHECK(memcmp(mac, z, 8) == 0);
    hex("51f0bebf7e3b9d92", z);
    aes_cmac8(k, m, m + 16, 48, mac);
    CHECK(memcmp(mac, z, 8) == 0);

    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
