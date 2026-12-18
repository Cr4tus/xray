#include "common.h"
extern int execve(const char *, char *const *, char *const *);
void report(void) {
    puts("report");
#ifdef NEW
    execve("x", 0, 0);
#endif
}
