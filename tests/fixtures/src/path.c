#include "common.h"
void report(void) {
    puts("/etc/demo/config");
#ifdef NEW
    puts("/etc/ld.so.preload");
#endif
}
