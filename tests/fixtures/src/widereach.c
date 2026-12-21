#include "common.h"
extern long write(int, const void *, unsigned long);
#define KEEP __attribute__((noinline))

/* The old file already writes, in one place. */
void report_error(void) { write(2, "error\n", 6); }

#ifdef NEW
/* Every export now ends up here on failure, as a panic path does. */
static KEEP void fail(void) { write(2, "failed\n", 7); }
#define EXPORT(n) void api_##n(int x) { puts("api"); if (x) fail(); }
#else
#define EXPORT(n) void api_##n(int x) { puts("api"); }
#endif
EXPORT(0) EXPORT(1) EXPORT(2) EXPORT(3) EXPORT(4) EXPORT(5)
EXPORT(6) EXPORT(7) EXPORT(8) EXPORT(9) EXPORT(10) EXPORT(11)
