/* ELF fixture for find_crypto_constants. Built by .github/workflows/fixtures.yml,
 * then committed: cryptotab in this directory is that workflow's artifact.
 * cryptotab_tables.h comes from gen_tables.py. Each table is read by one
 * function with a run-time index, so the compiler keeps the whole table and the
 * reference stays in that function.
 */
#include <stdio.h>
#include <string.h>

#include "cryptotab_tables.h"

static const char chacha_const[] = "expand 32-byte k";

__attribute__((noinline)) unsigned use_sbox(unsigned i) { return aes_sbox[i & 0xff]; }

__attribute__((noinline)) unsigned use_k256(unsigned i) { return sha256_k[i % sizeof sha256_k]; }

__attribute__((noinline)) unsigned use_crc(unsigned i) { return crc32_table[i % sizeof crc32_table]; }

__attribute__((noinline)) unsigned use_td(unsigned i) {
    return aes_td0_doubled[i % sizeof aes_td0_doubled];
}

__attribute__((noinline)) unsigned use_chacha(unsigned i) {
    return (unsigned char)chacha_const[i % (sizeof chacha_const - 1)];
}

__attribute__((noinline)) unsigned use_not_sha1(unsigned i) { return not_sha1[i % sizeof not_sha1]; }

int main(int argc, char **argv) {
    unsigned i = (unsigned)argc + (unsigned)strlen(argv[0]);
    printf("%u\n", use_sbox(i) + use_k256(i) + use_crc(i) + use_td(i) + use_chacha(i) +
                       use_not_sha1(i));
    return 0;
}
