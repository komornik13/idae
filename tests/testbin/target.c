// idalab emulation test target. Exported so IDA names them without a PDB.
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define API __declspec(dllexport) __declspec(noinline)

API int add_mul(int a, int b) { return (a + b) * 3; }

API int classify(int x) {
    if (x < 0) return -1;
    if (x == 0) return 0;
    if (x > 100) return 2;
    return 1;
}

static const unsigned char k_secret[] = { 's'^0x5a, 'e'^0x5a, 'c'^0x5a, 'r'^0x5a, 'e'^0x5a, 't'^0x5a };
API int check_key(const char *s) {
    if (!s) return -2;
    size_t n = strlen(s);
    if (n != sizeof(k_secret)) return -1;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)(s[i] ^ 0x5a) != k_secret[i]) return 0;
    return 1;
}

volatile int g_mode = 1;
volatile int g_counter;
API int is_enabled(void) { return g_mode == 3; }        // a "getter"
API int feature_gate(int x) {
    g_counter++;
    if (!is_enabled()) return x;
    if (IsDebuggerPresent()) return -1;
    return x * 2;
}

API DWORD timed_work(void) {
    DWORD t0 = GetTickCount();
    HMODULE self = GetModuleHandleA(NULL);
    DWORD t1 = GetTickCount();
    return (t1 - t0) + (self ? 1 : 0);
}

typedef struct { int a; int b; const char *name; int (*cb)(int); } item_t;
API int use_struct(item_t *it) {
    int r = it->a * it->b;
    if (it->name && it->name[0] == 'X') r += 1000;
    if (it->cb) r = it->cb(r);
    return r;
}

API char *dupstr(const char *s) {
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    memcpy(p, s, n + 1);
    for (size_t i = 0; i < n; i++) if (p[i] >= 'a' && p[i] <= 'z') p[i] -= 32;
    return p;
}

API uint32_t fnv1a(const uint8_t *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

API double scale(double x, float y) { return x * y + 0.5; }

API int read_file_magic(const wchar_t *path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD magic = 0, got = 0;
    BOOL ok = ReadFile(h, &magic, 4, &got, NULL);
    CloseHandle(h);
    if (!ok || got != 4) return -2;
    return magic == 0x464c457f ? 1 : 0;
}

typedef int (WINAPI *msgbox_t)(HWND, LPCSTR, LPCSTR, UINT);
API int dyn_resolve(void) {
    HMODULE u = LoadLibraryA("user32.dll");
    if (!u) return -1;
    msgbox_t mb = (msgbox_t)GetProcAddress(u, "MessageBoxA");
    if (!mb) return -2;
    return mb(NULL, "hi", "t", 0);
}

int main(int argc, char **argv) {
    item_t it = { 2, 3, "Xy", NULL };
    return add_mul(argc, 2) + classify(argc) + check_key(argv[0]) + feature_gate(argc) + (int)timed_work()
         + use_struct(&it) + (int)fnv1a((const uint8_t *)argv[0], 3) + (int)scale(1.0, 2.0f) + (dupstr("a")[0])
         + read_file_magic(L"x") + dyn_resolve();
}
