#include "common.h"
extern void *dlopen(const char *, int), *dlsym(void *, const char *);
void report(void) {
    puts("report");
#ifdef NEW
    dlsym(dlopen("x", 2), "y");
#endif
}
