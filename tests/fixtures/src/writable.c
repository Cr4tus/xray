#include "common.h"
void report(void) { puts("report"); }
#ifdef NEW
__asm__(".section .wx,\"awx\",@progbits\n.byte 0\n.previous");
#endif
