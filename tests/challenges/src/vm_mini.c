/* Challenge 2: tiny stack VM.
 * No arguments. Runs an embedded bytecode program and prints one number.
 *
 * Opcodes (1-byte opcode, operand bytes follow where noted):
 *   00 HALT
 *   01 PUSH imm8
 *   02 ADD      03 SUB      04 MUL      05 XOR   (pop b, pop a, push a op b)
 *   06 DUP
 *   07 JNZ addr8   (pop; jump to addr if nonzero)
 *   08 PRINT       (pop; printf "%u")
 *   09 LOAD idx8   (push mem[idx])
 *   0A STORE idx8  (pop into mem[idx])
 */
#include <stdio.h>
#include <stdint.h>

static const unsigned char program[] = {
    0x01, 20,   0x0A, 1,            /* n = 20           */
    0x01, 0,    0x0A, 0,            /* acc = 0          */
    0x09, 1,    0x06, 0x04,         /* L: n, n, n*n     */
    0x01, 0x2B, 0x05,               /* ^ 0x2B           */
    0x09, 0,    0x02, 0x0A, 0,      /* acc += t         */
    0x09, 1,    0x01, 1, 0x03,      /* n - 1            */
    0x06, 0x0A, 1,                  /* n = n-1 (kept)   */
    0x07, 8,                        /* JNZ L            */
    0x09, 0,    0x08,               /* print acc        */
    0x00                            /* HALT             */
};

int main(void)
{
    uint32_t stack[32];
    uint32_t mem[16] = {0};
    uint32_t a, b;
    unsigned int sp = 0, pc = 0;

    for (;;) {
        unsigned char op = program[pc++];
        switch (op) {
        case 0x00:
            return 0;
        case 0x01:
            stack[sp++] = program[pc++];
            break;
        case 0x02:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a + b;
            break;
        case 0x03:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a - b;
            break;
        case 0x04:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a * b;
            break;
        case 0x05:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a ^ b;
            break;
        case 0x06:
            stack[sp] = stack[sp - 1];
            sp++;
            break;
        case 0x07: {
            unsigned char target = program[pc++];
            if (stack[--sp] != 0)
                pc = target;
            break;
        }
        case 0x08:
            printf("%u\n", (unsigned int)stack[--sp]);
            break;
        case 0x09:
            stack[sp++] = mem[program[pc++]];
            break;
        case 0x0A:
            mem[program[pc++]] = stack[--sp];
            break;
        default:
            printf("bad opcode\n");
            return 2;
        }
    }
}
