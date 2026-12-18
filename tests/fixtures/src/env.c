#include "common.h"
void report(void) {
    puts("DEMO_HOME");
#ifdef NEW
    puts("LD_PRELOAD");
#endif
}
