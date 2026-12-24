// Jump tables written by hand with label addresses, for recover_jump_tables on AArch64.
//
//   st_format  glibc vfprintf's: a class per character, then an offset per class from a
//              label (ldrb; ldrsw; add; br). The label's address is kept on the stack, as
//              vfprintf's is when it runs out of registers (volatile here), and the length
//              only follows from the largest class in the first table.
//   st_run     a token-threaded interpreter: `goto *labels[*pc++]`, one jump per handler
//              through a table of pointers (ldr x,[t,i,lsl #3]; br). Built without PIE, so
//              no relocation marks the pointers.
//
// Every handler stores a constant of its own (0x5a0.. and 0x5b0..).

#define KEEP __attribute__((noinline, used))

volatile long sink_value;

KEEP long st_format(const unsigned char *p, long a, long b) {
    static const unsigned char classes[] = {
        1, 0, 2, 0, 3, 4, 0, 5, 6, 1, 0, 2, 7, 3, 0, 4,
    };
#define OFF(l) (int)((const char *)&&l - (const char *)&&unknown)
    static const int steps[] = {
        OFF(unknown), OFF(flag), OFF(width), OFF(prec), OFF(mod), OFF(dec), OFF(hex), OFF(str),
    };
    const char *volatile base = (const char *)&&unknown;
    long total = a;
next:
    if ((unsigned char)(*p - 0x40) >= sizeof classes) {
        return total;
    }
    {
        long off = steps[classes[*p++ - 0x40]];
        goto *(const void *)(base + off);
    }
unknown:
    sink_value = 0x5a01; total ^= b; goto next;
flag:
    sink_value = 0x5a02; total += b; goto next;
width:
    sink_value = 0x5a03; total *= b; goto next;
prec:
    sink_value = 0x5a04; total -= b; goto next;
mod:
    sink_value = 0x5a05; total <<= 3; goto next;
dec:
    sink_value = 0x5a06; total = -total; goto next;
hex:
    sink_value = 0x5a07; total |= b; goto next;
str:
    sink_value = 0x5a08; total &= b; goto next;
}

KEEP long st_run(const unsigned char *pc, long acc) {
    static const void *const labels[] = {
        &&push, &&add, &&mul, &&neg, &&xor_, &&stop,
    };
    long stack[16];
    long *sp = stack;
    goto *labels[*pc++];
push:
    sink_value = 0x5b01; *sp++ = acc; acc = *pc++; goto *labels[*pc++];
add:
    sink_value = 0x5b02; acc += *--sp; goto *labels[*pc++];
mul:
    sink_value = 0x5b03; acc *= *--sp; goto *labels[*pc++];
neg:
    sink_value = 0x5b04; acc = -acc; goto *labels[*pc++];
xor_:
    sink_value = 0x5b05; acc ^= *pc++; goto *labels[*pc++];
stop:
    sink_value = 0x5b06;
    return acc;
}

int main(int argc, char **argv) {
    static const unsigned char program[] = {0, 7, 0, 9, 1, 3, 4, 5, 5};
    long r = st_format((const unsigned char *)argv[argc - 1], argc, 3);
    return (int)(r + st_run(program, argc)) & 1;
}
