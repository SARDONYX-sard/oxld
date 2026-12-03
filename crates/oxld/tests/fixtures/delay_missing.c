// /DELAYLOAD of a DLL that does not exist: __delayLoadHelper2 raises an SEH
// exception, which must unwind through the linker-made tail merge (its
// .pdata entry) to reach this handler.
#include <windows.h>
#include <stdio.h>
#include <delayimp.h>
__declspec(dllimport) int ghost_fn(int);
int main(void) {
    __try {
        printf("r %d\n", ghost_fn(1));
    } __except (GetExceptionCode() == VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        printf("caught missing dll\n");
    }
    return 0;
}
