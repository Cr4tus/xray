#include "common.h"
extern void *memcpy(void *, const void *, unsigned long);
extern void *__memcpy_chk(void *, const void *, unsigned long, unsigned long);
void report(char *to, const char *from, unsigned long n) {
#ifdef NEW
    puts("/usr/share/demo-1.3.0/data");
    puts("https://example.com/docs/1.3.0/guide");
    puts("/build/demo-1.3.0/src/report.c");
    __memcpy_chk(to, from, n, 64);
#else
    puts("/usr/share/demo-1.2.0/data");
    puts("https://example.com/docs/1.2.0/guide");
    puts("/build/demo-1.2.0/src/report.c");
    memcpy(to, from, n);
#endif
}
