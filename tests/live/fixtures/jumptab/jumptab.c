// Jump-table fixture for recover_jump_tables: x86-64 PIE, clang -O2, so every
// dense switch becomes a relative table (LEA t,[T]; MOVSXD x,[t+i*4]; ADD x,t;
// JMP x). fixtures.yml builds it and prints the disassembly of each table jump.
//
//   unbounded  default is __builtin_unreachable(): no bounds check before the jump,
//              so the length can only come from the next referenced address.
//   folded     Rust's enum niche fold: tag 9 maps to case 0 (CMP; CMOVNZ), no check.
//   mixed      an unbounded switch and a bounded one (CMP; JA) in one function.
//   masked     the index is masked to 0..7 (AND 7).
//
// Each case calls a different function, so no case becomes a lookup table and
// the targets are reached only through the table.
//
//   jumptab 3 c 5   runs case 3 of unbounded, tag 5 of folded, mixed(3, 'c'), masked(5)

#include <stdio.h>
#include <stdlib.h>

volatile int sink;

__attribute__((noinline)) void put(const char *s) {
    sink += s[0];
    puts(s);
}

__attribute__((noinline)) void unbounded(unsigned k) {
    switch (k) {
    case 0: put("u-zero"); break;
    case 1: put("u-one"); break;
    case 2: put("u-two"); break;
    case 3: put("u-three"); break;
    case 4: put("u-four"); break;
    case 5: put("u-five"); break;
    case 6: put("u-six"); break;
    case 7: put("u-seven"); break;
    default: __builtin_unreachable();
    }
}

__attribute__((noinline)) void folded(const unsigned char *tag) {
    unsigned t = *tag;
    unsigned k = t == 9 ? 0 : t;
    switch (k) {
    case 0: put("f-none"); break;
    case 1: put("f-a"); break;
    case 2: put("f-b"); break;
    case 3: put("f-c"); break;
    case 4: put("f-d"); break;
    case 5: put("f-e"); break;
    case 6: put("f-f"); break;
    case 7: put("f-g"); break;
    case 8: put("f-h"); break;
    default: __builtin_unreachable();
    }
}

__attribute__((noinline)) void mixed(unsigned op, int ch) {
    switch (op) {
    case 0: put("m-load"); break;
    case 1: put("m-store"); break;
    case 2: put("m-add"); break;
    case 3: put("m-sub"); break;
    case 4: put("m-jump"); break;
    case 5: put("m-call"); break;
    default: __builtin_unreachable();
    }
    switch (ch) {
    case 'a': put("c-a"); break;
    case 'b': put("c-b"); break;
    case 'c': put("c-c"); break;
    case 'd': put("c-d"); break;
    case 'e': put("c-e"); break;
    case 'f': put("c-f"); break;
    case 'g': put("c-g"); break;
    case 'h': put("c-h"); break;
    case 'i': put("c-i"); break;
    case 'j': put("c-j"); break;
    default: put("c-other"); break;
    }
}

__attribute__((noinline)) void masked(unsigned v) {
    switch (v & 7) {
    case 0: put("k-0"); break;
    case 1: put("k-1"); break;
    case 2: put("k-2"); break;
    case 3: put("k-3"); break;
    case 4: put("k-4"); break;
    case 5: put("k-5"); break;
    case 6: put("k-6"); break;
    case 7: put("k-7"); break;
    }
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: jumptab <0-7> <letter> <0-9>\n");
        return 2;
    }
    unsigned k = (unsigned)atoi(argv[1]) & 7;
    unsigned char tag = (unsigned char)atoi(argv[3]);
    if (tag > 9) {
        tag = 9;
    }
    unbounded(k);
    folded(&tag);
    mixed(k % 6, argv[2][0]);
    masked((unsigned)atoi(argv[3]));
    return 0;
}
