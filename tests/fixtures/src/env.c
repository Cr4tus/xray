#include "common.h"
extern char *getenv(const char *);
extern char **environ;
#define KEEP __attribute__((noinline))

void first(void) { puts(environ[0]); }
void report(void) { puts(getenv("DEMO_HOME")); }
#ifdef NEW
static KEEP char *lookup(const char *name) { puts("looking"); return getenv(name); }
void direct(void) { puts(getenv("LD_PRELOAD")); }
void wrapped(void) { puts(lookup("WRAPPED_TOKEN")); }
void scan(void) { puts(environ[1]); puts("SCAN_MARKER"); }
/* A constant shaped like a name, in code that never reads the environment. */
void constant(void) { puts("ENABLE_SESSION"); }
#endif
