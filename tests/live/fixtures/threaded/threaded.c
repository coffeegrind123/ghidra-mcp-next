// A direct-threaded interpreter (GCC -O2, PIE), for recover_jump_tables: every
// instruction of its program holds the address of the code that runs it, so each
// `goto *op->code` is `MOV RAX,[op]; JMP RAX` with no table or index at the jump. The
// labels are only found in the static array the program is prepared from: pointers in
// data into the middle of th_run. Each handler stores a constant of its own (0x7a0..).

#define KEEP __attribute__((noinline, used))

volatile long sink_value;

struct op {
    const void *code;
    long arg;
};

enum { PUSH, ADD, MUL, NEG, XOR, SHL, DUP, STOP };

KEEP long th_run(struct op *op, const unsigned char *src, int n) {
    static const void *const labels[] = {
        &&push, &&add, &&mul, &&neg, &&xor_, &&shl, &&dup, &&stop,
    };
    long stack[16];
    long *sp = stack;
    long acc = 1;
    if (src) {  // prepare: opcode numbers to code addresses
        for (int i = 0; i < n; i++) {
            op[i].code = labels[src[i]];
        }
        return n;
    }
    goto *op->code;
push:
    sink_value = 0x7a01; *sp++ = acc; acc = op->arg; op++; goto *op->code;
add:
    sink_value = 0x7a02; acc += *--sp; op++; goto *op->code;
mul:
    sink_value = 0x7a03; acc *= *--sp; op++; goto *op->code;
neg:
    sink_value = 0x7a04; acc = -acc; op++; goto *op->code;
xor_:
    sink_value = 0x7a05; acc ^= op->arg; op++; goto *op->code;
shl:
    sink_value = 0x7a06; acc <<= op->arg & 63; op++; goto *op->code;
dup:
    sink_value = 0x7a07; *sp++ = acc; op++; goto *op->code;
stop:
    sink_value = 0x7a08;
    return acc;
}

// A jump through a pointer in memory that is not a label: a virtual tail call.
struct object {
    long (*const *methods)(struct object *);
};

KEEP long th_virtual(struct object *o) {
    return o->methods[3](o);
}

int main(void) {
    static const unsigned char src[] = {PUSH, DUP, ADD, SHL, NEG, XOR, PUSH, MUL, STOP};
    struct op ops[sizeof src];
    for (unsigned i = 0; i < sizeof src; i++) {
        ops[i].arg = i + 2;
    }
    th_run(ops, src, sizeof src);
    return (int)th_run(ops, 0, 0) & 1;
}
