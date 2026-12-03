#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>

static int static_counter = 3;
int global_value = 7;

struct Point {
    int x;
    long long y;
};
struct Point g_point = {1, 2};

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
    if (SymGetTypeFromName(p, mi.BaseOfImage, "Point", si))
        printf("type %s size %lu\n", si->Name, si->Size);
    if (SymFromName(p, "g_point", si)) {
        DWORD tag = 0;
        SymGetTypeInfo(p, mi.BaseOfImage, si->TypeIndex, TI_GET_SYMTAG, &tag);
        printf("var %s size %lu tag %lu\n", si->Name, si->Size, tag);
    }
    printf("%d\n", helper(g_point.x));
    return 0;
}
