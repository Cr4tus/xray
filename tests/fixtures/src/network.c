#include "common.h"
extern int socket(int, int, int), connect(int, const void *, unsigned);
void report(void) {
    puts("report");
#ifdef NEW
    connect(socket(2, 1, 0), 0, 0);
#endif
}
