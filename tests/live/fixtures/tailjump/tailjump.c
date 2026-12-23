// Conditional and unconditional tail jumps to other functions, for
// repair_tail_jumps. Built by fixtures.yml: clang -Os folds a tail call into the
// branch before it (`jne tj_slow`), which Ghidra leaves a jump, so tj_slow's code
// decompiles into its callers.

#define KEEP __attribute__((noinline, used))
#define HIDDEN __attribute__((visibility("hidden")))

volatile long sink_value;

// Called and jumped to: evidence "called".
HIDDEN KEEP long tj_slow(long x, long y) {
    sink_value = x;
    sink_value = y;
    return x * y + 0x1234;
}

HIDDEN KEEP long tj_caller(long x) {
    return tj_slow(x, 2) + 1;
}

HIDDEN KEEP long tj_guard(long x, long y) {
    if (x > y) {
        return tj_slow(x, y);
    }
    return 0;
}

// Only jumped to, by two functions: evidence "shared".
HIDDEN KEEP long tj_shared(long x) {
    sink_value = x;
    return x ^ 0x5678;
}

HIDDEN KEEP long tj_first(long x) {
    sink_value = 1;
    if (x & 1) {
        return tj_shared(x);
    }
    return 1;
}

HIDDEN KEEP long tj_second(long x) {
    sink_value = 2;
    if (x & 2) {
        return tj_shared(x);
    }
    return 2;
}

// Jumped to by one function only and never called: evidence "frame", since the stack
// is as at a call. Only its FDE and that tell it from a cold part.
HIDDEN KEEP long tj_lone(long x) {
    sink_value = x;
    return x ^ 0x6789;
}

HIDDEN KEEP long tj_only(long x) {
    sink_value = 3;
    if (x & 4) {
        return tj_lone(x);
    }
    return 3;
}

int main(int argc, char **argv) {
    (void)argv;
    return (int)(tj_caller(argc) + tj_guard(argc, 3) + tj_first(argc) + tj_second(argc) + tj_only(argc));
}
