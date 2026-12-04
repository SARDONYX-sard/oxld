// Control Flow Guard: indirect calls to valid targets work, and (with an
// argument) a call into the middle of a function is stopped by Windows.
#include <stdio.h>
#include <setjmp.h>
typedef int (*fn)(int);
static int sq(int x) { return x * x; }
int add1(int x) { return x + 1; }
__declspec(noinline) int call(fn f, int v) { return f(v); }
jmp_buf jb;
int main(int argc, char **argv) {
    fn tbl[2] = { sq, add1 };
    int r = call(tbl[argc & 1], 7);
    if (!setjmp(jb)) { printf("cfg: %d\n", r); longjmp(jb, 1); }
    printf("jumped\n");
    if (argc > 1) { fn bad = (fn)((char*)sq + 1); printf("%d\n", call(bad, 1)); }
    return r & 0xff;
}
