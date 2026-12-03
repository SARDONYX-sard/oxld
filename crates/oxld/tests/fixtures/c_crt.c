#include <stdio.h>
#include <stdlib.h>
static int sq(int x) { return x * x; }
int g_table[4] = {1, 2, 3, 4};
int *g_ptr = &g_table[2];
__declspec(thread) int tls_counter = 5;
int main(int argc, char **argv) {
    tls_counter += 1;
    printf("hello CRT: argc=%d sq=%d ptr=%d tls=%d\n", argc, sq(7), *g_ptr, tls_counter);
    char *p = malloc(16);
    snprintf(p, 16, "%s", "heap ok");
    puts(p);
    free(p);
    return 3;
}
