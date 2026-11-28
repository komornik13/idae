/* Challenge 1: key check.
 * Usage: check_key.exe <12-char key>
 * Prints GRANTED on success, FAIL otherwise. Exit code 0 / 1.
 */
#include <stdio.h>
#include <string.h>

static const unsigned char target[12] = {
    0x26, 0x14, 0x48, 0x60, 0xCC, 0x80, 0xE3, 0xA2, 0x05, 0x53, 0x4A, 0x8C
};

static unsigned char rotl8(unsigned char v, unsigned int n)
{
    n &= 7;
    return (unsigned char)((v << n) | (v >> ((8 - n) & 7)));
}

int main(int argc, char **argv)
{
    unsigned int i;
    unsigned char c;

    if (argc != 2 || strlen(argv[1]) != 12) {
        puts("FAIL");
        return 1;
    }

    for (i = 0; i < 12; i++) {
        c = (unsigned char)argv[1][i] ^ (unsigned char)(0x5A + 7 * i);
        c = rotl8(c, i % 3 + 1);
        if (c != target[i]) {
            puts("FAIL");
            return 1;
        }
    }

    puts("GRANTED");
    return 0;
}
