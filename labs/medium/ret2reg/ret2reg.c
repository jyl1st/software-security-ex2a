#include <string.h>
#include <unistd.h>

char src[512];

__attribute__((noinline))
void dispatch(void (*f)(void)) {
    f();
}

void noop(void) {
}

__attribute__((noinline))
void vuln(void) {
    char buf[128];
    memcpy(buf, src, 256);
}

int main(void) {
    dispatch(noop);
    read(STDIN_FILENO, src, sizeof(src));
    vuln();
    return 0;
}
