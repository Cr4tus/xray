#include "common.h"
extern void *fopen(const char *, const char *);
extern int socket(int, int, int), connect(int, const void *, unsigned);
extern long getrandom(void *, unsigned long, unsigned);
/* Weak, so whether it is there at run time is not known. */
extern char *getenv(const char *) __attribute__((weak));
#define KEEP __attribute__((noinline))

/* The old file already imports all three, through this function. */
void other(void) {
    fopen("/var/lib/demo/state", "r");
    connect(socket(2, 1, 0), 0, 0);
    getrandom(0, 0, 0);
    if (getenv) puts(getenv("DEMO_HOME"));
    puts("other");
}
#ifdef NEW
void use_env(void) {
    if (getenv) puts(getenv("DEMO_HOME"));
    puts("env");
}
#endif

static KEEP void helper(void) {
    connect(socket(2, 1, 0), 0, 0);
    puts("helper");
}

void send_data(void) {
    puts("send");
#ifdef NEW
    helper();
#endif
}

void load_state(void) {
    puts("load");
#ifdef NEW
    fopen("/var/lib/demo/state", "r");
#endif
}

/* Calls only puts, in both files. */
void quiet(void) { puts("quiet"); }
