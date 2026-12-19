// Shared library half of the coverage fixture: its own module in the drcov
// module table, mapped as several segments (drcov table version 3+ lists each
// segment with containing_id), so block offsets must be rebased per segment.

#define API __attribute__((visibility("default"), noinline))

volatile int lib_sink;

API int lib_classify(int v) {
    if (v < 0) {
        lib_sink = -v;
        return -1;
    }
    if (v > 100) {
        lib_sink = v - 100;
        return 1;
    }
    lib_sink = v;
    return 0;
}

API int lib_never(int v) {
    lib_sink = v * 3;
    return lib_sink + 1;
}
