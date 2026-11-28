#include <immintrin.h>
#include <stdint.h>
#define API __declspec(dllexport) __declspec(noinline)
// sum 32 int32 with AVX2
API int32_t avx_sum(const int32_t *p) {
    __m256i acc = _mm256_setzero_si256();
    for (int i = 0; i < 32; i += 8) acc = _mm256_add_epi32(acc, _mm256_loadu_si256((const __m256i *)(p + i)));
    __m128i lo = _mm256_castsi256_si128(acc), hi = _mm256_extracti128_si256(acc, 1);
    __m128i s = _mm_add_epi32(lo, hi);
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0x4e));
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0xb1));
    return _mm_cvtsi128_si32(s);
}
API int avx_memeq32(const uint8_t *a, const uint8_t *b) {
    __m256i x = _mm256_loadu_si256((const __m256i *)a), y = _mm256_loadu_si256((const __m256i *)b);
    return _mm256_movemask_epi8(_mm256_cmpeq_epi8(x, y)) == -1;
}
int main(void) { int32_t v[32] = {0}; return avx_sum(v) + avx_memeq32((const uint8_t*)v, (const uint8_t*)v); }
