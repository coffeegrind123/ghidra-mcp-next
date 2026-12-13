// Trap-only functions and outlined fragments, for find_trap_functions and
// find_outlined_functions. Built by fixtures.yml for AArch64 (-Oz -moutline, the
// machine outliner) and x86-64, each kept with symbols and stripped.
//
// Exported (default visibility): the roots a test decompiles. Everything else is
// hidden, so a stripped copy has no name for it.

#define API __attribute__((visibility("default"), noinline))
#define LOCAL __attribute__((noinline))

volatile const char *crash_message;
volatile int sink_value;

LOCAL int sink4(int a, int b, int c, int d) {
    sink_value = a ^ b ^ c ^ d;
    return sink_value;
}

// Trap-only: every path ends in __builtin_trap (brk #0x3e8 on AArch64, ud2 on x86).
LOCAL void die_plain(void) {
    crash_message = "plain";
    __builtin_trap();
}

LOCAL void die_code(int code) {
    crash_message = code > 3 ? "big" : "small";
    if (code == 7) {
        sink_value = code;
    }
    __builtin_trap();
}

// Trap-only only through die_code: found on the second pass of the fixpoint.
LOCAL void die_chain(int code) {
    sink_value = code * 5;
    die_code(code + 1);
}

// Controls. checked returns on one path; debug_only resumes after
// __builtin_debugtrap (brk #0xf000 / int3); spin_debug never returns but has no
// fatal trap. None of them is trap-only.
API int checked(int x) {
    if (x < 0) {
        die_plain();
    }
    if (x > 1000) {
        die_chain(x);
    }
    return x * 3;
}

API void debug_only(int x) {
    sink_value = x;
    __builtin_debugtrap();
    sink_value = x + 1;
}

API void spin_debug(void) {
    for (;;) {
        __builtin_debugtrap();
    }
}

// Families with the same code after a call: r lives in a callee-saved register
// across the first call, so what the outliner shares reads it.
struct rec {
    int a, b, c, d;
    int *p;
};

#define USE(n)                                              \
    API int use##n(struct rec *r, int k) {                  \
        int t = sink4(k, n, 2, 3);                          \
        if (r->p == 0) {                                    \
            die_code(n);                                    \
        }                                                   \
        return sink4(r->a + t, r->b, r->c, r->d) + *r->p;   \
    }

USE(1)
USE(2)
USE(3)
USE(4)
USE(5)
USE(6)
USE(7)
USE(8)

#define SUM(n)                                              \
    API int sum##n(struct rec *r, struct rec *s, int k) {   \
        int t = sink4(k, n, s->a, s->b);                    \
        int u = sink4(r->a, r->b, s->c, t);                 \
        return sink4(u, r->c, r->d, s->d);                  \
    }

SUM(1)
SUM(2)
SUM(3)
SUM(4)
SUM(5)
SUM(6)
