/* Fixture for emulate_function's stack arguments, memory presets and written-
 * memory report. Built by .github/workflows/fixtures.yml (clang + lld, no C
 * library), then committed:
 *
 *   emucall_x64.so   x86-64 ELF: sum8's g and h are the first stack arguments
 *   emucall_x86.dll  i386 PE (cdecl): every argument is on the stack, and
 *                    purge_caller calls kernel32's Sleep, which pops its own
 *                    argument (stdcall)
 *
 * key, counter and out are 64-byte aligned so no two of them are adjacent and
 * each write shows as its own range.
 */

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
__declspec(dllimport) void __stdcall Sleep(unsigned long ms);
#else
#define EXPORT __attribute__((visibility("default")))
#endif

#define ALIGNED __attribute__((aligned(64)))

EXPORT ALIGNED unsigned char key[4] = {'K', 'E', 'Y', '!'};
EXPORT ALIGNED unsigned int counter = 100;
EXPORT ALIGNED unsigned char out[8];

/* Each argument weighted by its position, so a swapped or missing one shows. */
EXPORT __attribute__((noinline)) long sum8(long a, long b, long c, long d, long e, long f,
                                           long g, long h)
{
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h;
}

/* Reads the global key, writes the global out and counter. */
EXPORT __attribute__((noinline)) unsigned int xor_out(const unsigned char *in, int n)
{
    for (int i = 0; i < n && i < 8; i++) {
        out[i] = in[i] ^ key[i & 3];
    }
    counter += n;
    return counter;
}

/* Reads through a pointer passed as a plain value. */
EXPORT __attribute__((noinline)) int deref(const int *p)
{
    return *p + 1;
}

#ifdef _WIN32
/* keep lives on the stack across the call; it is read back from the right
 * slot only if the call popped Sleep's argument. */
EXPORT __attribute__((noinline)) int purge_caller(int a)
{
    volatile int keep = a;
    Sleep(5);
    return keep;
}
#endif
