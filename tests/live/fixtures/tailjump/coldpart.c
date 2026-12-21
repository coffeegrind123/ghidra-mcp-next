// A function GCC splits into a hot and a cold part (`cp_split` / `cp_split.cold`,
// -O2 -freorder-blocks-and-partition). The cold part has an unwind entry of its own
// and is reached by a conditional jump, like a tail call, but it is the same
// function: repair_tail_jumps must leave the jump alone.

#define KEEP __attribute__((noinline, used))

volatile long sink_value;

__attribute__((cold, noinline)) void cp_report(long x) {
    sink_value = x;
}

KEEP long cp_split(long x, long y) {
    if (x > y) {
        cp_report(x);
        cp_report(y);
        sink_value = 0x4321;
        return x - y;
    }
    return x * y;
}

int main(int argc, char **argv) {
    (void)argv;
    return (int)cp_split(argc, 3);
}
