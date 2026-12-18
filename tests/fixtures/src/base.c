#include "common.h"
#ifdef PADDING
void padding(void) { puts("pad"); puts("pad"); puts("pad"); }
#endif
__attribute__((constructor)) static void setup(void) { puts("starting"); }
void report(void) { char buffer[64]; buffer[0] = 0; puts(buffer); }
