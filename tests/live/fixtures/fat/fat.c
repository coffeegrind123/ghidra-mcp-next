// A dylib with one function per slice, so a test can tell which slice loaded.
// Built for x86_64 and arm64 and joined into a fat Mach-O by fixtures.yml.

int fat_shared(int x) {
    return x * 3 + 1;
}

#if defined(__aarch64__)
int fat_arm64_only(int x) {
    return x ^ 0x5a;
}
#else
int fat_x86_64_only(int x) {
    return x ^ 0xa5;
}
#endif
