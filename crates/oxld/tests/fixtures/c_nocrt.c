#include <windows.h>
static const char msg[] = "hello from oxld\n";
int counter = 41;
void mainCRTStartup(void) {
    DWORD n;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    WriteFile(h, msg, sizeof(msg) - 1, &n, 0);
    ExitProcess(counter + 1);
}
