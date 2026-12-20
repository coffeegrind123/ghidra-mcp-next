// Calls between a shared library's own functions through GOT slots, for
// repair_got_flow. Built by fixtures.yml with -fno-plt for x86-64 and AArch64,
// each kept with symbols and stripped. Default visibility makes every exported
// function preemptible, so calls to it load the target from the GOT:
// `call *[GOT]` / `jmp *[GOT]` on x86-64, `adrp; ldr; blr` / `br` on AArch64.
// Rust code built without a PLT has the same calls everywhere.

#define API __attribute__((visibility("default"), noinline))
#define LOCAL __attribute__((noinline))

volatile long sink_value;

// Noreturn chain: gf_die traps; gf_index_fail ends in a GOT call to gf_die.
API __attribute__((noreturn)) void gf_die(long code) {
    sink_value = code;
    __builtin_trap();
}

API __attribute__((noreturn)) void gf_index_fail(long i, long n) {
    gf_die(i * 31 + n);
}

// Its bounds failure is a GOT call to a noreturn function, the last
// instruction of its body: falling through reaches gf_after.
API long gf_get(const long *a, long n, long i) {
    if (i < 0 || i >= n) {
        gf_index_fail(i, n);
    }
    return a[i] * 3;
}

API long gf_after(long x) {
    sink_value = x;
    return x * x + 7;
}

// Tail calls: jmp / br through the GOT slot of an exported function.
API long gf_forward(const long *a, long n) {
    return gf_get(a, n, n - 1);
}

API long gf_pick(long k, long x) {
    if (k & 1) {
        return gf_after(x);
    }
    return gf_after(x + 1) + 2;
}

// A tail call through a constant pointer of our own: only the slot reaches
// gf_hidden, which a stripped copy leaves without a name.
LOCAL long gf_hidden(long x) {
    sink_value = x;
    return x ^ 0x5a5a;
}

static long (*const volatile gf_slot)(long) = gf_hidden;

API long gf_via_slot(long x) {
    return gf_slot(x + 1);
}
