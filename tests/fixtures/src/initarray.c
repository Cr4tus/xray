#include "common.h"
#ifdef PADDING
void padding(void) { puts("pad"); puts("pad"); puts("pad"); }
#endif
__attribute__((constructor)) static void setup(void) { puts("starting"); }
#ifdef NEW
__attribute__((constructor)) static void implant(void) { puts("starting"); }
#endif
void report(void) { puts("report"); }
