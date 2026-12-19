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
// Each case calls its own function with no arguments: had the cases called one
// function with different strings, clang 22 would turn every switch into a lookup
// table of string offsets and one call (fixtures run 50547815403), and LLVM never
// merges calls to different functions into one indirect call.
//
//   jumptab 3 c 5   runs case 3 of unbounded, tag 5 of folded, mixed(3, 'c'), masked(5)

#include <stdio.h>
#include <stdlib.h>

volatile int sink;

#define CASE(name, n)                                                          \
    __attribute__((noinline)) void name(void) {                                \
        sink += (n) * 7 + 1;                                                   \
        puts(#name);                                                           \
    }

CASE(u0, 0) CASE(u1, 1) CASE(u2, 2) CASE(u3, 3) CASE(u4, 4) CASE(u5, 5) CASE(u6, 6) CASE(u7, 7)
CASE(f0, 10) CASE(f1, 11) CASE(f2, 12) CASE(f3, 13) CASE(f4, 14) CASE(f5, 15) CASE(f6, 16)
CASE(f7, 17) CASE(f8, 18)
CASE(m0, 20) CASE(m1, 21) CASE(m2, 22) CASE(m3, 23) CASE(m4, 24) CASE(m5, 25)
CASE(c0, 30) CASE(c1, 31) CASE(c2, 32) CASE(c3, 33) CASE(c4, 34) CASE(c5, 35) CASE(c6, 36)
CASE(c7, 37) CASE(c8, 38) CASE(c9, 39) CASE(cother, 40)
CASE(k0, 50) CASE(k1, 51) CASE(k2, 52) CASE(k3, 53) CASE(k4, 54) CASE(k5, 55) CASE(k6, 56)
CASE(k7, 57)

__attribute__((noinline)) void unbounded(unsigned k) {
    switch (k) {
    case 0: u0(); break;
    case 1: u1(); break;
    case 2: u2(); break;
    case 3: u3(); break;
    case 4: u4(); break;
    case 5: u5(); break;
    case 6: u6(); break;
    case 7: u7(); break;
    default: __builtin_unreachable();
    }
}

__attribute__((noinline)) void folded(const unsigned char *tag) {
    unsigned t = *tag;
    unsigned k = t == 9 ? 0 : t;
    switch (k) {
    case 0: f0(); break;
    case 1: f1(); break;
    case 2: f2(); break;
    case 3: f3(); break;
    case 4: f4(); break;
    case 5: f5(); break;
    case 6: f6(); break;
    case 7: f7(); break;
    case 8: f8(); break;
    default: __builtin_unreachable();
    }
}

__attribute__((noinline)) void mixed(unsigned op, int ch) {
    switch (op) {
    case 0: m0(); break;
    case 1: m1(); break;
    case 2: m2(); break;
    case 3: m3(); break;
    case 4: m4(); break;
    case 5: m5(); break;
    default: __builtin_unreachable();
    }
    switch (ch) {
    case 'a': c0(); break;
    case 'b': c1(); break;
    case 'c': c2(); break;
    case 'd': c3(); break;
    case 'e': c4(); break;
    case 'f': c5(); break;
    case 'g': c6(); break;
    case 'h': c7(); break;
    case 'i': c8(); break;
    case 'j': c9(); break;
    default: cother(); break;
    }
}

__attribute__((noinline)) void masked(unsigned v) {
    switch (v & 7) {
    case 0: k0(); break;
    case 1: k1(); break;
    case 2: k2(); break;
    case 3: k3(); break;
    case 4: k4(); break;
    case 5: k5(); break;
    case 6: k6(); break;
    case 7: k7(); break;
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
