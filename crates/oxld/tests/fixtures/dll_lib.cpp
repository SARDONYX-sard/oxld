// A DLL exporting functions and data in every way link.exe supports:
// __declspec(dllexport) (a `/EXPORT` directive in the object) and a .def file.
#include <stdexcept>
#include <string>
#include <windows.h>

extern "C" __declspec(dllexport) int add(int a, int b) { return a + b; }

// C++ export: exported under its decorated name.
__declspec(dllexport) std::string greet(const std::string &name) { return "hello, " + name; }

// Data export: importers get only `__imp_counter`.
extern "C" __declspec(dllexport) int counter = 41;

// Exported only through dll_lib.def (as `def_only` @7 and as `triple`).
extern "C" int def_only(int x) { return x * 3; }

// Throws across the DLL boundary: needs the DLL's .pdata to unwind.
__declspec(dllexport) int may_throw(int x) {
    if (x < 0) {
        throw std::runtime_error("negative");
    }
    return x;
}

static int attached = 0;

// Called by the CRT's _DllMainCRTStartup (the DLL entry point).
BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        attached = 1;
    }
    return TRUE;
}

extern "C" __declspec(dllexport) int was_attached() { return attached; }
