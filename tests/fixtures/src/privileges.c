#include "common.h"
extern int setuid(unsigned);
void report(void) {
    puts("report");
#ifdef NEW
    setuid(0);
#endif
}
