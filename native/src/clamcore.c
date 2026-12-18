/* libclamcore implementation. See clamcore.h for the contract:
 * no allocation, no I/O, caller-owned buffers, explicit lengths. */
#include "clamcore.h"
#include <string.h>

/* ---- SHA-256 (FIPS 180-4) ---- */
static const uint32_t K[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(clam_sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

void clam_sha256_init(clam_sha256_ctx *c) {
    static const uint32_t H0[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, H0, sizeof H0); c->len = 0; c->buflen = 0;
}
void clam_sha256_update(clam_sha256_ctx *c, const uint8_t *data, size_t len) {
    c->len += len;
    while (len) {
        size_t take = 64 - c->buflen; if (take > len) take = len;
        memcpy(c->buf + c->buflen, data, take);
        c->buflen += take; data += take; len -= take;
        if (c->buflen == 64) { sha256_block(c, c->buf); c->buflen = 0; }
    }
}
void clam_sha256_final(clam_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    clam_sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->buflen != 56) clam_sha256_update(c, &zero, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8*i));
    /* write length directly to avoid recursing through update's len count */
    memcpy(c->buf + 56, lb, 8);
    sha256_block(c, c->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)(c->h[i]);
    }
    clam_wipe(c, sizeof *c);
}
int clam_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    if (!out || (!data && len)) return -1;
    clam_sha256_ctx c; clam_sha256_init(&c);
    clam_sha256_update(&c, data, len);
    clam_sha256_final(&c, out);
    return 0;
}

/* ---- FNV-1a 64 ---- */
uint64_t clam_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 1469598103934665603ULL;
    if (!data) return h;
    for (size_t i = 0; i < len; i++) { h ^= data[i]; h *= 1099511628211ULL; }
    return h;
}

/* ---- bounded case-insensitive search ---- */
static char lower_ascii(char ch) {
    return (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
}
long clam_find_ci(const char *hay, size_t hlen, const char *ndl, size_t nlen) {
    if (!hay || !ndl || nlen == 0 || nlen > hlen) return -1;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && lower_ascii(hay[i+j]) == lower_ascii(ndl[j])) j++;
        if (j == nlen) return (long)i;
    }
    return -1;
}

/* ---- zero-width / bidi controls in UTF-8 ---- */
size_t clam_count_zero_width(const uint8_t *data, size_t len) {
    size_t count = 0;
    if (!data) return 0;
    for (size_t i = 0; i < len;) {
        uint32_t cp; size_t adv;
        uint8_t b = data[i];
        if (b < 0x80) { cp = b; adv = 1; }
        else if ((b & 0xE0) == 0xC0 && i + 1 < len) {
            cp = ((uint32_t)(b & 0x1F) << 6) | (data[i+1] & 0x3F); adv = 2; }
        else if ((b & 0xF0) == 0xE0 && i + 2 < len) {
            cp = ((uint32_t)(b & 0x0F) << 12) | ((uint32_t)(data[i+1] & 0x3F) << 6) |
                 (data[i+2] & 0x3F); adv = 3; }
        else if ((b & 0xF8) == 0xF0 && i + 3 < len) {
            cp = ((uint32_t)(b & 0x07) << 18) | ((uint32_t)(data[i+1] & 0x3F) << 12) |
                 ((uint32_t)(data[i+2] & 0x3F) << 6) | (data[i+3] & 0x3F); adv = 4; }
        else { cp = 0; adv = 1; }
        if ((cp >= 0x200B && cp <= 0x200D) || cp == 0x2060 || cp == 0xFEFF ||
            (cp >= 0x202A && cp <= 0x202E))
            count++;
        i += adv;
    }
    return count;
}

/* ---- guaranteed wipe ---- */
void clam_wipe(volatile void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    if (!p) return;
    for (size_t i = 0; i < len; i++) p[i] = 0;
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}
