/* ELF fixture for get_call_arguments: imports called through GOT slots with no
 * PLT. Built by .github/workflows/fixtures.yml (gcc -fno-plt, relocation
 * relaxation off), then committed: gotcall in this directory is that workflow's
 * artifact. The two call shapes are written in asm so no compiler can change them:
 *
 *   got_direct  call *getenv@GOTPCREL(%rip)         the call reads the slot
 *   got_loaded  mov strtol@GOTPCREL(%rip),%rax ...  the slot is read first,
 *               call *%rax                          the call comes later
 */
#include <stdlib.h>

__asm__(
    ".text\n"
    ".globl got_direct\n"
    ".type got_direct,@function\n"
    "got_direct:\n"
    "  sub $8,%rsp\n"
    "  lea .Lhome(%rip),%rdi\n"
    "  call *getenv@GOTPCREL(%rip)\n"
    "  add $8,%rsp\n"
    "  ret\n"
    ".size got_direct,.-got_direct\n"
    ".globl got_loaded\n"
    ".type got_loaded,@function\n"
    "got_loaded:\n"
    "  sub $8,%rsp\n"
    "  mov strtol@GOTPCREL(%rip),%rax\n"
    "  lea .Lnum(%rip),%rdi\n"
    "  xor %esi,%esi\n"
    "  mov $16,%edx\n"
    "  call *%rax\n"
    "  add $8,%rsp\n"
    "  ret\n"
    ".size got_loaded,.-got_loaded\n"
    ".section .rodata\n"
    ".Lhome: .asciz \"GOTCALL_HOME\"\n"
    ".Lnum: .asciz \"2a\"\n"
    ".text\n");

char *got_direct(void);
long got_loaded(void);

int main(void) { return got_direct() == NULL && got_loaded() == 42 ? 0 : 1; }
