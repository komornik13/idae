/* Challenge 3: staged decode + hash.
 * No arguments. Decodes an embedded string with an LCG keystream, hashes
 * the plaintext with FNV-1a (32-bit), then prints the plaintext forwards
 * when the hash is even and reversed when it is odd.
 *
 * Output format: "fnv=0x%08X\n" then the (possibly reversed) text line.
 */
#include <stdio.h>
#include <stdint.h>

#define SEED 0x1337BEEFu
#define LEN  14

static const unsigned char blob[LEN] = {
    0xAA, 0xB7, 0x39, 0x46, 0x90, 0xF2, 0x53, 0xDF,
    0xB6, 0x9B, 0xF0, 0xA5, 0x84, 0xC3
};

static uint32_t lcg_next(uint32_t *state)
{
    *state = *state * 1103515245u + 12345u;
    return (*state >> 16) & 0xFFu;
}

int main(void)
{
    char buf[LEN + 1];
    uint32_t state = SEED;
    uint32_t h = 0x811C9DC5u;
    int i;

    for (i = 0; i < LEN; i++)
        buf[i] = (char)(blob[i] ^ lcg_next(&state));
    buf[LEN] = '\0';

    for (i = 0; i < LEN; i++) {
        h ^= (unsigned char)buf[i];
        h *= 0x01000193u;
    }

    printf("fnv=0x%08X\n", h);

    if (h & 1u) {
        for (i = LEN - 1; i >= 0; i--)
            putchar(buf[i]);
        putchar('\n');
    } else {
        printf("%s\n", buf);
    }
    return 0;
}
