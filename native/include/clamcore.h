/* libclamcore -- the C core of ClamAI.
 *
 * Kept deliberately tiny and auditable: this is the only C in the
 * system, it owns NO memory (caller provides every buffer), every
 * function is length-in / length-out with explicit bounds, and it
 * never allocates, never opens files, never touches the network.
 * Rust owns all memory that crosses this FFI boundary and frees it.
 *
 * Jobs:
 *   - clam_sha256: vault integrity hashing (the file stays intact)
 *   - clam_fnv1a64: fast fingerprint hashing for the vault index
 *   - clam_find_ci: case-insensitive bounded substring search
 *     (fingerprint matching over live traffic)
 *   - clam_count_zero_width: obfuscation signal (UTF-8 aware)
 *   - clam_wipe: guaranteed memory wipe for solve sessions
 *     (volatile, not elidable by the optimiser)
 */
#ifndef CLAMCORE_H
#define CLAMCORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t buflen;
} clam_sha256_ctx;

void clam_sha256_init(clam_sha256_ctx *ctx);
void clam_sha256_update(clam_sha256_ctx *ctx, const uint8_t *data, size_t len);
void clam_sha256_final(clam_sha256_ctx *ctx, uint8_t out[32]);
/* One-shot: hash data[0..len) into out[32]. Returns 0 on success. */
int clam_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

uint64_t clam_fnv1a64(const uint8_t *data, size_t len);

/* Case-insensitive (ASCII) search of needle in haystack, both
 * length-bounded and NOT required to be NUL-terminated.
 * Returns offset of first match, or -1. */
long clam_find_ci(const char *haystack, size_t haystack_len,
                  const char *needle, size_t needle_len);

/* Count zero-width / bidi-control codepoints (U+200B..U+200D,
 * U+2060, U+FEFF, U+202A..U+202E) in UTF-8 text. */
size_t clam_count_zero_width(const uint8_t *data, size_t len);

/* Wipe memory in a way the compiler may not optimise away.
 * Used when a solve session forgets its dossier. */
void clam_wipe(volatile void *ptr, size_t len);

#ifdef __cplusplus
}
#endif
#endif
