#include "common.h"
extern int unlink(const char *);
void report(void) {
    puts("report");
#ifdef NEW
    unlink("x");
#endif
}
