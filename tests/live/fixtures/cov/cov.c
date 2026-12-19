// Coverage fixture for import_coverage: fixtures.yml runs it under DynamoRIO's
// drcov with different arguments, so each log covers different branches.
//
//   cov a      -> path_a, lib_classify(5)
//   cov b 200  -> path_b (loop 3 times), lib_classify(200)
//   (no args)  -> neither path; usage only
//
// never_called is reachable only through a never-taken branch, so it is never
// covered. Built as a PIE (image base 0 at run time, 0x100000 in Ghidra) and as a
// non-PIE executable (0x400000), to check the base mapping both ways.

#include <stdio.h>
#include <stdlib.h>

int lib_classify(int v);
int lib_never(int v);

volatile int sink;

__attribute__((noinline)) int path_a(int x) {
    if (x & 1) {
        sink = x * 7;
    } else {
        sink = x + 9;
    }
    return lib_classify(5) + sink;
}

__attribute__((noinline)) int path_b(int n) {
    int total = 0;
    for (int i = 0; i < 3; i++) {
        if (n > i * 50) {
            total += n - i;
        } else {
            total -= i;
        }
    }
    return total + lib_classify(n);
}

__attribute__((noinline)) int never_called(int v) {
    sink = v ^ 0x5a5a;
    return lib_never(sink);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        puts("usage: cov a | cov b N");
        return 2;
    }
    if (argv[1][0] == 'a') {
        printf("%d\n", path_a(argc));
        return 0;
    }
    if (argv[1][0] == 'b') {
        int n = argc > 2 ? atoi(argv[2]) : 1;
        printf("%d\n", path_b(n));
        return 0;
    }
    if (argv[1][0] == 'z' && argc > 40) {
        return never_called(argc);
    }
    return 1;
}
