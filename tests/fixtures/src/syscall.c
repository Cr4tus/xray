#include "common.h"
void report(void) {
    puts("report");
#ifdef NEW
#ifdef __aarch64__
    __asm__ volatile("svc #0" ::: "memory", "x0");
#else
    __asm__ volatile("syscall" ::: "memory", "rax", "rcx", "r11");
#endif
#endif
}
