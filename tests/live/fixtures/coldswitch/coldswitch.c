// Switches GCC splits (-O2 -freorder-blocks-and-partition): the cases that call a cold
// function move to `NAME.cold`, which has an unwind entry of its own, and the relative
// jump table leads straight into it. For recover_jump_tables: such a case belongs to
// the jump's function although it lies outside the jump's unwind entry.
//
//   cs_bounded  has a bounds check before the jump
//   cs_guessed  default is __builtin_unreachable(): the length has to be guessed
//
// Built twice: with -fno-ipa-ra both functions save registers across the switch, so the
// cold parts start inside a frame; without it (coldswitch_frameless) neither does.
// Every cold case stores a constant of its own (0xC01d..).

#define KEEP __attribute__((noinline, used))

volatile long sink_value;

#define HOT(name, n) \
    KEEP long name(long x) { sink_value = x + (n); return x * (n); }
#define COLD(name, n) \
    __attribute__((cold, noinline, used)) void name(long x) { sink_value = x - (n); }

HOT(h0, 3) HOT(h1, 5) HOT(h2, 7) HOT(h3, 11) HOT(h4, 13) HOT(h5, 17)
HOT(g0, 19) HOT(g1, 23) HOT(g2, 29) HOT(g3, 31) HOT(g4, 37)
COLD(x0, 41) COLD(x1, 43) COLD(x2, 47) COLD(y0, 53) COLD(y1, 59)

KEEP long cs_bounded(const unsigned char *p, long a, long b) {
    long total = a;
    for (; *p; p++) {
        switch (*p) {
        case 'a': total += h0(b); break;
        case 'b': x0(total); sink_value = 0xC01d1; total ^= b; break;
        case 'c': total += h1(b); break;
        case 'd': total -= h2(total); break;
        case 'e': x1(b); sink_value = 0xC01d2; total += 2; break;
        case 'f': total += h3(a); break;
        case 'g': total -= h4(b); break;
        case 'h': x2(a); sink_value = 0xC01d3; total -= b; break;
        case 'i': total += h5(total); break;
        default: total++; break;
        }
    }
    return total;
}

KEEP long cs_guessed(const unsigned char *p, long a, long b) {
    long total = b;
    for (; *p; p++) {
        switch (*p & 0x7f) {
        case 0: total += g0(b); break;
        case 1: total -= g1(a); break;
        case 2: y0(total); sink_value = 0xC01d4; total ^= a; break;
        case 3: total += g2(total); break;
        case 4: total -= g3(b); break;
        case 5: y1(b); sink_value = 0xC01d5; total += 9; break;
        case 6: total += g4(a); break;
        default: __builtin_unreachable();
        }
    }
    return total;
}

int main(int argc, char **argv) {
    long r = cs_bounded((const unsigned char *)argv[argc - 1], argc, 3);
    return (int)(r + cs_guessed((const unsigned char *)"\1\3\6", argc, r)) & 1;
}
