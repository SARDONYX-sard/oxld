// /GUARD:CF with /DELAYLOAD: until the first call, the address of a
// delay-loaded function is its load thunk, so calling it through a pointer
// (a CFG-checked indirect call) needs the thunk in the valid-target table.
#include <windows.h>
#include <stdio.h>

typedef DWORD(WINAPI *size_fn)(LPCSTR, LPDWORD);
typedef int(WINAPI *metrics_fn)(int);

int main(void) {
    // Declared `__declspec(dllimport)`: the pointer is read from the delay
    // IAT slot (listed in `.giats$y`), i.e. it is the load thunk itself.
    metrics_fn volatile g = GetSystemMetrics;
    printf("metrics_ok %d\n", g(SM_CXSCREEN) >= 0);
    // Not dllimport: the pointer is the import thunk `jmp [__imp_...]`.
    size_fn volatile f = GetFileVersionInfoSizeA;
    char path[MAX_PATH];
    GetSystemDirectoryA(path, MAX_PATH);
    lstrcatA(path, "\\kernel32.dll");
    DWORD handle = 0;
    printf("size_ok %d\n", f(path, &handle) > 0);
    return 0;
}
