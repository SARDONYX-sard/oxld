// /DELAYLOAD test: version.dll must not be loaded until the first call
// into it, and the call must then work (through __delayLoadHelper2).
#include <windows.h>
#include <stdio.h>

int main(void) {
    int before = GetModuleHandleA("version.dll") != NULL;
    // Any file with a version resource: kernel32.dll itself.
    char path[MAX_PATH];
    GetSystemDirectoryA(path, MAX_PATH);
    lstrcatA(path, "\\kernel32.dll");
    DWORD handle = 0;
    DWORD size = GetFileVersionInfoSizeA(path, &handle);
    int after = GetModuleHandleA("version.dll") != NULL;
    // A second call goes straight through the patched IAT slot.
    DWORD size2 = GetFileVersionInfoSizeA(path, &handle);
    printf("before %d after %d size_ok %d same %d\n", before, after, size > 0, size == size2);
    return 0;
}
