#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>

static int static_counter = 3;
int global_value = 7;

__declspec(noinline) int helper(int x) {
    return x * 2 + static_counter;
}

int main(void) {
    HANDLE p = GetCurrentProcess();
    char buf[sizeof(SYMBOL_INFO) + 256];
    SYMBOL_INFO *si = (SYMBOL_INFO *)buf;
    IMAGEHLP_LINE64 line;
    IMAGEHLP_MODULE64 mi;
    DWORD64 addr = (DWORD64)(void *)helper, disp = 0;
    DWORD d2 = 0;
    SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_UNDNAME);
    if (!SymInitialize(p, NULL, TRUE)) {
        printf("init failed\n");
        return 1;
    }
    memset(&mi, 0, sizeof(mi));
    mi.SizeOfStruct = sizeof(mi);
    if (SymGetModuleInfo64(p, addr, &mi))
        printf("symtype %d lines %d\n", (int)mi.SymType, (int)mi.LineNumbers);
    memset(buf, 0, sizeof(buf));
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 255;
    if (SymFromAddr(p, addr + 1, &disp, si))
        printf("sym %s+%llu\n", si->Name, disp);
    memset(&line, 0, sizeof(line));
    line.SizeOfStruct = sizeof(line);
    if (SymGetLineFromAddr64(p, addr, &d2, &line)) {
        const char *f = strrchr(line.FileName, '\\');
        printf("line %s:%lu\n", f ? f + 1 : line.FileName, line.LineNumber);
    }
    if (SymFromName(p, "global_value", si))
        printf("var %s\n", si->Name);
    if (SymFromName(p, "static_counter", si))
        printf("static %s\n", si->Name);
    printf("%d\n", helper(1));
    return 0;
}
