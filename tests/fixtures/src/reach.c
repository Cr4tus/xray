#include "common.h"
extern int socket(int, int, int), connect(int, const void *, unsigned);
extern int system(const char *);
extern char *getenv(const char *);
#define KEEP __attribute__((noinline))

void api(int i) {
    puts("api");
}
#ifdef NEW
static KEEP void leaf(void) {
    connect(socket(2, 1, 0), 0, 0);
    puts("https://reach.example.net/upload");
    puts("leaf");
}
static KEEP void middle(void) { leaf(); puts("middle"); }
void send_report(void) { middle(); puts("sent"); }

__attribute__((constructor)) static void boot(void) { puts(getenv("BOOT_TOKEN")); }

static void hidden(void) { system("/bin/sh -c id"); puts("done"); }
void (*const handlers[])(void) = {hidden};
void dispatch(int i) { handlers[i](); puts("dispatched"); }

const char *const mirrors[] = {"https://mirror-a.example.net/", "https://mirror-b.example.net/"};
void pick(int i) { puts(mirrors[i]); }
#endif
