#include "common.h"
void report(void) { puts("report"); }
#ifdef NEW
static void chosen(void) {}
static void (*pick(void))(void) { return chosen; }
void dispatch(void) __attribute__((ifunc("pick")));
#endif
