/* Challenge 5: documented ntdll calls plus one runtime-built direct syscall.
 * No arguments. All ntdll routines are resolved with GetProcAddress so the
 * binary has no import-library dependency on them.
 *
 * The direct syscall reads the SSN out of ntdll's own NtQuerySystemInformation
 * stub (mov eax, imm32 at offset 4), builds a tiny RWX thunk and calls it.
 * The SSN is environment-dependent (Windows build), so it is not hardcoded.
 */
#include <stdio.h>
#include <stdint.h>
#include <windows.h>

typedef LONG NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef NTSTATUS (NTAPI *pfn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef VOID     (NTAPI *pfn_RtlInitUnicodeString)(MY_UNICODE_STRING *, PCWSTR);
typedef ULONG    (NTAPI *pfn_RtlComputeCrc32)(ULONG, const VOID *, ULONG);

static const unsigned char crc_buf[16] = {
    0x00, 0x01, 0x02, 0x03, 0x10, 0x20, 0x30, 0x40,
    0x55, 0xAA, 0xFF, 0x7E, 0x81, 0x42, 0x24, 0x18
};

__declspec(dllexport) __declspec(noinline)
ULONG test_unicode_string(MY_UNICODE_STRING *us, PCWSTR lit)
{
    pfn_RtlInitUnicodeString fn = (pfn_RtlInitUnicodeString)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlInitUnicodeString");
    if (!fn)
        return 0xFFFFFFFFu;
    fn(us, lit);
    return us->Length;
}

__declspec(dllexport) __declspec(noinline)
ULONG test_crc32(const VOID *buf, ULONG n)
{
    pfn_RtlComputeCrc32 fn = (pfn_RtlComputeCrc32)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlComputeCrc32");
    if (!fn)
        return 0;
    return fn(0, buf, n);
}

__declspec(dllexport) __declspec(noinline)
NTSTATUS test_query_basic(PVOID buf, ULONG len, PULONG ret)
{
    pfn_NtQuerySystemInformation fn = (pfn_NtQuerySystemInformation)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    if (!fn)
        return -1;
    return fn(0 /* SystemBasicInformation */, buf, len, ret);
}

/* Build an RWX thunk:  mov r10,rcx ; mov eax,<ssn> ; syscall ; ret */
__declspec(dllexport) __declspec(noinline)
void *build_syscall_thunk(const char *export_name)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    const unsigned char *stub;
    unsigned char *mem;
    DWORD ssn;
    static const unsigned char tail[] = { 0x0F, 0x05, 0xC3 }; /* syscall; ret */

    stub = (const unsigned char *)GetProcAddress(ntdll, export_name);
    /* stub = 4C 8B D1 (mov r10,rcx) | B8 imm32 (mov eax,ssn) | ... */
    if (!stub || stub[3] != 0xB8)
        return NULL;
    ssn = *(const DWORD *)(stub + 4);

    mem = (unsigned char *)VirtualAlloc(NULL, 16, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_EXECUTE_READWRITE);
    if (!mem)
        return NULL;
    mem[0] = 0x4C; mem[1] = 0x8B; mem[2] = 0xD1;             /* mov r10, rcx */
    mem[3] = 0xB8;                                           /* mov eax, ssn */
    mem[4] = (unsigned char)(ssn);
    mem[5] = (unsigned char)(ssn >> 8);
    mem[6] = (unsigned char)(ssn >> 16);
    mem[7] = (unsigned char)(ssn >> 24);
    mem[8] = tail[0]; mem[9] = tail[1]; mem[10] = tail[2];
    return mem;
}

int main(void)
{
    MY_UNICODE_STRING us;
    unsigned char sysinfo[64];
    ULONG ret = 0;
    NTSTATUS st;
    ULONG page_size;
    pfn_NtQuerySystemInformation direct;

    printf("unicode_len=%lu\n", test_unicode_string(&us, L"ReverseMe"));
    printf("unicode_max=%u\n", us.MaximumLength);
    printf("crc32=0x%08lX\n", test_crc32(crc_buf, sizeof(crc_buf)));

    memset(sysinfo, 0, sizeof(sysinfo));
    st = test_query_basic(sysinfo, sizeof(sysinfo), &ret);
    page_size = *(ULONG *)(sysinfo + 8);
    printf("basic_info status=0x%08lX pagesize=%lu\n", (unsigned long)st, page_size);

    /* Direct syscall path (environment-dependent SSN). */
    direct = (pfn_NtQuerySystemInformation)build_syscall_thunk("NtQuerySystemInformation");
    if (direct) {
        memset(sysinfo, 0, sizeof(sysinfo));
        st = direct(0, sysinfo, sizeof(sysinfo), &ret);
        printf("direct_syscall status=0x%08lX pagesize=%lu\n",
               (unsigned long)st, *(ULONG *)(sysinfo + 8));
    } else {
        printf("direct_syscall unavailable\n");
    }
    return 0;
}
