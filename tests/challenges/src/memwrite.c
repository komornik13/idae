/* Challenge 6: API argument capture. Writes only into this process's own
 * VirtualAlloc'd buffers, using the process handle from GetCurrentProcess().
 *
 * Three write paths for the same 64-byte payload:
 *   1) WriteProcessMemory            (kernel32)
 *   2) NtWriteVirtualMemory          (ntdll, via GetProcAddress)
 *   3) NtWriteVirtualMemory          (runtime-built direct syscall thunk)
 *
 * The payload is deterministic: xorshift64 PRNG, with every 8th lane mixed
 * with (uint8_t)(sin(i)*127+128).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <windows.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *pfn_NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

#define PAYLOAD_LEN 64

__declspec(dllexport) __declspec(noinline)
void gen_payload(unsigned char *out, unsigned int n)
{
    uint64_t x = 0x9E3779B97F4A7C15ULL;
    unsigned int i;
    for (i = 0; i < n; i++) {
        unsigned char b;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        b = (unsigned char)(x & 0xFF);
        if ((i % 8) == 0)
            b ^= (unsigned char)((int)(sin((double)i) * 127.0 + 128.0));
        out[i] = b;
    }
}

__declspec(dllexport) __declspec(noinline)
uint32_t fnv1a(const unsigned char *p, unsigned int n)
{
    uint32_t h = 0x811C9DC5u;
    unsigned int i;
    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x01000193u;
    }
    return h;
}

__declspec(dllexport) __declspec(noinline)
int write_wpm(void *dst, const void *src, SIZE_T n)
{
    SIZE_T written = 0;
    return WriteProcessMemory(GetCurrentProcess(), dst, src, n, &written) && written == n;
}

__declspec(dllexport) __declspec(noinline)
int write_ntapi(void *dst, const void *src, SIZE_T n)
{
    pfn_NtWriteVirtualMemory fn = (pfn_NtWriteVirtualMemory)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteVirtualMemory");
    SIZE_T written = 0;
    if (!fn)
        return 0;
    return fn(GetCurrentProcess(), dst, (PVOID)src, n, &written) == 0;
}

/* Same thunk layout as ntcalls: mov r10,rcx ; mov eax,<ssn> ; syscall ; ret */
__declspec(dllexport) __declspec(noinline)
void *build_syscall_thunk(const char *export_name)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    const unsigned char *stub;
    unsigned char *mem;
    DWORD ssn;

    stub = (const unsigned char *)GetProcAddress(ntdll, export_name);
    /* stub = 4C 8B D1 (mov r10,rcx) | B8 imm32 (mov eax,ssn) | ... */
    if (!stub || stub[3] != 0xB8)
        return NULL;
    ssn = *(const DWORD *)(stub + 4);

    mem = (unsigned char *)VirtualAlloc(NULL, 16, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_EXECUTE_READWRITE);
    if (!mem)
        return NULL;
    mem[0] = 0x4C; mem[1] = 0x8B; mem[2] = 0xD1;
    mem[3] = 0xB8;
    mem[4] = (unsigned char)(ssn);
    mem[5] = (unsigned char)(ssn >> 8);
    mem[6] = (unsigned char)(ssn >> 16);
    mem[7] = (unsigned char)(ssn >> 24);
    mem[8] = 0x0F; mem[9] = 0x05; mem[10] = 0xC3;
    return mem;
}

int main(void)
{
    unsigned char payload[PAYLOAD_LEN];
    unsigned char *dst[3];
    unsigned int k;
    int ok[3];
    int identical = 1;
    pfn_NtWriteVirtualMemory direct;

    gen_payload(payload, PAYLOAD_LEN);

    for (k = 0; k < 3; k++) {
        dst[k] = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                                               PAGE_READWRITE);
        if (!dst[k])
            return 1;
    }

    ok[0] = write_wpm(dst[0], payload, PAYLOAD_LEN);
    ok[1] = write_ntapi(dst[1], payload, PAYLOAD_LEN);

    direct = (pfn_NtWriteVirtualMemory)build_syscall_thunk("NtWriteVirtualMemory");
    ok[2] = 0;
    if (direct) {
        SIZE_T written = 0;
        ok[2] = (direct(GetCurrentProcess(), dst[2], (PVOID)payload, PAYLOAD_LEN, &written) == 0)
                && written == PAYLOAD_LEN;
    }

    printf("payload_fnv=0x%08X\n", fnv1a(payload, PAYLOAD_LEN));
    printf("write1 WriteProcessMemory ok=%d fnv=0x%08X\n", ok[0], fnv1a(dst[0], PAYLOAD_LEN));
    printf("write2 NtWriteVirtualMemory(export) ok=%d fnv=0x%08X\n", ok[1], fnv1a(dst[1], PAYLOAD_LEN));
    printf("write3 NtWriteVirtualMemory(syscall) ok=%d fnv=0x%08X\n", ok[2], fnv1a(dst[2], PAYLOAD_LEN));

    for (k = 0; k < 3; k++)
        if (memcmp(dst[k], payload, PAYLOAD_LEN) != 0)
            identical = 0;
    printf("all_identical=%d\n", identical);
    return 0;
}
