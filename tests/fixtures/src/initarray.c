#include "common.h"
__attribute__((constructor)) static void setup(void) { puts("starting"); }
#ifdef NEW
__attribute__((constructor)) static void implant(void) { puts("starting"); }
#endif
void report(void) { puts("report"); }
