#include "common.h"
extern int mprotect(void *, unsigned long, int);
void report(void) {
    puts("report");
#ifdef NEW
    mprotect(0, 4096, 7);
#endif
}
