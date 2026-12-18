#include "common.h"
#ifdef NEW
__attribute__((used)) static const unsigned char blob[] = {
#include "blob.inc"
};
#endif
void report(void) { puts("report"); }
