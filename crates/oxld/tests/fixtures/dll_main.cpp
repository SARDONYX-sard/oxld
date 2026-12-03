// Uses every export of dll_lib.cpp through its import library.
#include <cstdio>
#include <stdexcept>
#include <string>
#include <windows.h>

extern "C" __declspec(dllimport) int add(int, int);
__declspec(dllimport) std::string greet(const std::string &);
extern "C" __declspec(dllimport) int counter;
extern "C" int def_only(int); // no dllimport: called through the import thunk
extern "C" int triple(int);
__declspec(dllimport) int may_throw(int);
extern "C" __declspec(dllimport) int was_attached();

int main() {
    printf("%d %s %d %d %d %d\n", add(2, 3), greet("dll").c_str(), counter, def_only(5), triple(4),
           was_attached());
    try {
        may_throw(-1);
    } catch (const std::exception &e) {
        printf("caught %s\n", e.what());
    }
    // Look an export up by ordinal, as some programs do.
    HMODULE h = GetModuleHandleA("mylib.dll");
    auto by_ordinal = reinterpret_cast<int (*)(int)>(GetProcAddress(h, MAKEINTRESOURCEA(7)));
    printf("ordinal 7: %d\n", by_ordinal ? by_ordinal(10) : -1);
    return 0;
}
