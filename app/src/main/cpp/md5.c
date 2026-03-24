#include "md5.h"
#include <string.h>
#include <stdio.h>

#define S11 7
#define S12 12
#define S13 17
#define S14 22
#define S21 5
#define S22 9
#define S23 14
#define S24 20
#define S31 4
#define S32 11
#define S33 16
#define S34 23
#define S41 6
#define S42 10
#define S43 15
#define S44 21

static uint32_t F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
static uint32_t G(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
static uint32_t H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
static uint32_t I(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }
static uint32_t ROTATE_LEFT(uint32_t x, uint32_t n) { return (x << n) | (x >> (32 - n)); }

static void FF(uint32_t* a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
    *a = ROTATE_LEFT(*a + F(b, c, d) + x + ac, s) + b;
}
static void GG(uint32_t* a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
    *a = ROTATE_LEFT(*a + G(b, c, d) + x + ac, s) + b;
}
static void HH(uint32_t* a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
    *a = ROTATE_LEFT(*a + H(b, c, d) + x + ac, s) + b;
}
static void II(uint32_t* a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t ac) {
    *a = ROTATE_LEFT(*a + I(b, c, d) + x + ac, s) + b;
}

static void MD5Transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], x[16];
    for (int i = 0, j = 0; i < 16; i++, j += 4) {
        x[i] = ((uint32_t)block[j]) | (((uint32_t)block[j + 1]) << 8) |
               (((uint32_t)block[j + 2]) << 16) | (((uint32_t)block[j + 3]) << 24);
    }
    FF(&a, b, c, d, x[ 0], S11, 0xd76aa478); FF(&d, a, b, c, x[ 1], S12, 0xe8c7b756);
    FF(&c, d, a, b, x[ 2], S13, 0x242070db); FF(&b, c, d, a, x[ 3], S14, 0xc1bdceee);
    FF(&a, b, c, d, x[ 4], S11, 0xf57c0faf); FF(&d, a, b, c, x[ 5], S12, 0x4787c62a);
    FF(&c, d, a, b, x[ 6], S13, 0xa8304613); FF(&b, c, d, a, x[ 7], S14, 0xfd469501);
    FF(&a, b, c, d, x[ 8], S11, 0x698098d8); FF(&d, a, b, c, x[ 9], S12, 0x8b44f7af);
    FF(&c, d, a, b, x[10], S13, 0xffff5bb1); FF(&b, c, d, a, x[11], S14, 0x895cd7be);
    FF(&a, b, c, d, x[12], S11, 0x6b901122); FF(&d, a, b, c, x[13], S12, 0xfd987193);
    FF(&c, d, a, b, x[14], S13, 0xa679438e); FF(&b, c, d, a, x[15], S14, 0x49b40821);
    GG(&a, b, c, d, x[ 1], S21, 0xf61e2562); GG(&d, a, b, c, x[ 6], S22, 0xc040b340);
    GG(&c, d, a, b, x[11], S23, 0x265e5a51); GG(&b, c, d, a, x[ 0], S24, 0xe9b6c7aa);
    GG(&a, b, c, d, x[ 5], S21, 0xd62f105d); GG(&d, a, b, c, x[10], S22,  0x2441453);
    GG(&c, d, a, b, x[15], S23, 0xd8a1e681); GG(&b, c, d, a, x[ 4], S24, 0xe7d3fbc8);
    GG(&a, b, c, d, x[ 9], S21, 0x21e1cde6); GG(&d, a, b, c, x[14], S22, 0xc33707d6);
    GG(&c, d, a, b, x[ 3], S23, 0xf4d50d87); GG(&b, c, d, a, x[ 8], S24, 0x455a14ed);
    GG(&a, b, c, d, x[13], S21, 0xa9e3e905); GG(&d, a, b, c, x[ 2], S22, 0xfcefa3f8);
    GG(&c, d, a, b, x[ 7], S23, 0x676f02d9); GG(&b, c, d, a, x[12], S24, 0x8d2a4c8a);
    HH(&a, b, c, d, x[ 5], S31, 0xfffa3942); HH(&d, a, b, c, x[ 8], S32, 0x8771f681);
    HH(&c, d, a, b, x[11], S33, 0x6d9d6122); HH(&b, c, d, a, x[14], S34, 0xfde5380c);
    HH(&a, b, c, d, x[ 1], S31, 0xa4beea44); HH(&d, a, b, c, x[ 4], S32, 0x4bdecfa9);
    HH(&c, d, a, b, x[ 7], S33, 0xf6bb4b60); HH(&b, c, d, a, x[10], S34, 0xbebfbc70);
    HH(&a, b, c, d, x[13], S31, 0x289b7ec6); HH(&d, a, b, c, x[ 0], S32, 0xeaa127fa);
    HH(&c, d, a, b, x[ 3], S33, 0xd4ef3085); HH(&b, c, d, a, x[ 6], S34,  0x4881d05);
    HH(&a, b, c, d, x[ 9], S31, 0xd9d4d039); HH(&d, a, b, c, x[12], S32, 0xe6db99e5);
    HH(&c, d, a, b, x[15], S33, 0x1fa27cf8); HH(&b, c, d, a, x[ 2], S34, 0xc4ac5665);
    II(&a, b, c, d, x[ 0], S41, 0xf4292244); II(&d, a, b, c, x[ 7], S42, 0x432aff97);
    II(&c, d, a, b, x[14], S43, 0xab9423a7); II(&b, c, d, a, x[ 5], S44, 0xfc93a039);
    II(&a, b, c, d, x[12], S41, 0x655b59c3); II(&d, a, b, c, x[ 3], S42, 0x8f0ccc92);
    II(&c, d, a, b, x[10], S43, 0xffeff47d); II(&b, c, d, a, x[ 1], S44, 0x85845dd1);
    II(&a, b, c, d, x[ 8], S41, 0x6fa87e4f); II(&d, a, b, c, x[15], S42, 0xfe2ce6e0);
    II(&c, d, a, b, x[ 6], S43, 0xa3014314); II(&b, c, d, a, x[13], S44, 0x4e0811a1);
    II(&a, b, c, d, x[ 4], S41, 0xf7537e82); II(&d, a, b, c, x[11], S42, 0xbd3af235);
    II(&c, d, a, b, x[ 2], S43, 0x2ad7d2bb); II(&b, c, d, a, x[ 9], S44, 0xeb86d391);
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

void compute_md5_bin(const void* b_input, size_t len, unsigned char output[16]) {
    const uint8_t* input = (const uint8_t*)b_input;
    uint32_t state[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    uint64_t msg_len_bits = (uint64_t)len * 8;
    
    // 我们手动处理 Padding，避免使用 std::vector
    // 简化处理：由于我们的输入通常很短（小于 512 字节）
    uint8_t padded[1024];
    memset(padded, 0, 1024);
    memcpy(padded, input, len);
    padded[len] = 0x80;
    
    size_t padded_len = len + 1;
    while ((padded_len % 64) != 56) padded_len++;
    
    for (int i = 0; i < 8; i++) padded[padded_len + i] = (msg_len_bits >> (i * 8)) & 0xFF;
    padded_len += 8;
    
    for (size_t i = 0; i < padded_len; i += 64) {
        MD5Transform(state, &padded[i]);
    }
    
    for (int i = 0; i < 4; i++) {
        output[i * 4] = (state[i] & 0xFF);
        output[i * 4 + 1] = ((state[i] >> 8) & 0xFF);
        output[i * 4 + 2] = ((state[i] >> 16) & 0xFF);
        output[i * 4 + 3] = ((state[i] >> 24) & 0xFF);
    }
}
