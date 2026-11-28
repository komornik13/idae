/* Challenge 4: compile-time XOR string obfuscation.
 * No arguments. Strings are stored XOR-encrypted in .rdata; decrypt_str()
 * recovers each one into a caller buffer at runtime and use_string()
 * consumes it. Each string has its own 1-byte key.
 */
#include <stdio.h>
#include <string.h>

#define MAX_ENC 24

typedef struct {
    unsigned char key;
    unsigned char len;
    unsigned char data[MAX_ENC];
} enc_str_t;

/* "licensed-build-2026" key 0x5C
 * "api.example.internal" key 0x3B
 * "FLAG{emulate_the_xor}" key 0xA7
 * "config.dat" key 0x19 */
static const enc_str_t g_enc[4] = {
    { 0x5C, 19, { 0x30, 0x35, 0x3F, 0x39, 0x32, 0x2F, 0x39, 0x38, 0x71, 0x3E,
                  0x29, 0x35, 0x30, 0x38, 0x71, 0x6E, 0x6C, 0x6E, 0x6A } },
    { 0x3B, 20, { 0x5A, 0x4B, 0x52, 0x15, 0x5E, 0x43, 0x5A, 0x56, 0x4B, 0x57,
                  0x5E, 0x15, 0x52, 0x55, 0x4F, 0x5E, 0x49, 0x55, 0x5A, 0x57 } },
    { 0xA7, 21, { 0xE1, 0xEB, 0xE6, 0xE0, 0xDC, 0xC2, 0xCA, 0xD2, 0xCB, 0xC6,
                  0xD3, 0xC2, 0xF8, 0xD3, 0xCF, 0xC2, 0xF8, 0xDF, 0xC8, 0xD5,
                  0xDA } },
    { 0x19, 10, { 0x7A, 0x76, 0x77, 0x7F, 0x70, 0x7E, 0x37, 0x7D, 0x78, 0x6D } }
};

__declspec(dllexport) __declspec(noinline)
unsigned int decrypt_str(unsigned int idx, char *out)
{
    const enc_str_t *e;
    unsigned int i;

    if (idx >= 4)
        return 0;
    e = &g_enc[idx];
    for (i = 0; i < e->len; i++)
        out[i] = (char)(e->data[i] ^ e->key);
    out[e->len] = '\0';
    return e->len;
}

__declspec(dllexport) __declspec(noinline)
unsigned int use_string(const char *s)
{
    unsigned int h = 0;
    while (*s)
        h = h * 31u + (unsigned char)*s++;
    return h;
}

int main(void)
{
    char buf[MAX_ENC + 4];
    unsigned int i, len, h;

    for (i = 0; i < 4; i++) {
        len = decrypt_str(i, buf);
        h = use_string(buf);
        printf("[%u] len=%u hash=%08X %s\n", i, len, h, buf);
    }
    return 0;
}
