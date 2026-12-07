// SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// API hashing fixture: no import table. Finds kernel32 through the PEB's loader
// list and resolves exports by a hash of their names, as packed or position-
// independent code does. Two hash functions: ROR13-add (four APIs, one of them,
// RtlMoveMemory, absent from Ghidra's Windows type archive) and FNV-1a 32 (two).
// Truth: truth.json. Behaviour: prints "hi" and exits.
// Built by .github/workflows/fixtures.yml (clang + lld-link, freestanding).

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define H_GETSTDHANDLE 0x7487D823u
#define H_WRITEFILE 0xE80A791Fu
#define H_VIRTUALALLOC 0x91AFCA54u
#define H_RTLMOVEMEMORY 0xCF14E85Bu
#define F_LOADLIBRARYA 0x53B2070Fu
#define F_EXITPROCESS 0x0E80FD3Au

typedef void *(*get_std_handle_t)(u32);
typedef int (*write_file_t)(void *, const void *, u32, u32 *, void *);
typedef void *(*virtual_alloc_t)(void *, u64, u32, u32);
typedef void (*move_memory_t)(void *, const void *, u64);
typedef void *(*load_library_t)(const char *);
typedef void (*exit_process_t)(u32);

static u32 ror13(const char *s) {
    u32 h = 0;
    while (*s) {
        h = (h >> 13) | (h << 19);
        h += (u8)*s++;
    }
    return h;
}

static u32 fnv1a(const char *s) {
    u32 h = 0x811C9DC5u;
    while (*s) {
        h ^= (u8)*s++;
        h *= 0x01000193u;
    }
    return h;
}

// PEB->Ldr->InMemoryOrderModuleList: entry 0 is the exe, 1 ntdll, 2 kernel32.
static u8 *kernel32_base(void) {
    u8 *peb;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    u8 *ldr = *(u8 **)(peb + 0x18);
    u8 *link = *(u8 **)(ldr + 0x20);
    link = *(u8 **)link;
    link = *(u8 **)link;
    return *(u8 **)(link + 0x20);
}

static void *resolve(u8 *base, u32 want, u32 (*hash)(const char *)) {
    u8 *nt = base + *(u32 *)(base + 0x3C);
    u8 *exp = base + *(u32 *)(nt + 0x88);
    u32 count = *(u32 *)(exp + 0x18);
    u32 *names = (u32 *)(base + *(u32 *)(exp + 0x20));
    u16 *ords = (u16 *)(base + *(u32 *)(exp + 0x24));
    u32 *funcs = (u32 *)(base + *(u32 *)(exp + 0x1C));
    for (u32 i = 0; i < count; i++) {
        if (hash((const char *)(base + names[i])) == want) {
            return base + funcs[ords[i]];
        }
    }
    return 0;
}

void apihash_entry(void) {
    u8 *k32 = kernel32_base();
    get_std_handle_t get_std_handle = resolve(k32, H_GETSTDHANDLE, ror13);
    write_file_t write_file = resolve(k32, H_WRITEFILE, ror13);
    virtual_alloc_t virtual_alloc = resolve(k32, H_VIRTUALALLOC, ror13);
    move_memory_t move_memory = resolve(k32, H_RTLMOVEMEMORY, ror13);
    load_library_t load_library = resolve(k32, F_LOADLIBRARYA, fnv1a);
    exit_process_t exit_process = resolve(k32, F_EXITPROCESS, fnv1a);

    load_library("kernel32.dll");
    char *buf = virtual_alloc(0, 4096, 0x3000, 4);
    move_memory(buf, "hi\n", 3);
    u32 written;
    write_file(get_std_handle((u32)-11), buf, 3, &written, 0);
    exit_process(0);
}
