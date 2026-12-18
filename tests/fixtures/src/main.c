#include "common.h"
extern void extra(void);
void _start(void) { puts("main"); extra(); for (;;) {} }
