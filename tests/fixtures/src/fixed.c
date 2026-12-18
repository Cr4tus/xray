#include "common.h"
extern void extra(void);
static __attribute__((noinline)) void announce(void) {
    puts("start");
#ifdef NEW
    puts("/etc/fixed/secret");
#endif
}
void _start(void) { announce(); extra(); for (;;) {} }
