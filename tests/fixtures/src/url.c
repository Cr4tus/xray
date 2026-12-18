#include "common.h"
void report(void) {
    puts("https://updates.example.com/v1/check");
#ifdef NEW
    puts("https://collector.example.net/v1/upload");
#endif
}
