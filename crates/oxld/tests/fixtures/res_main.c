// Looks up every resource of res.rc at run time.
#include <stdio.h>
#include <windows.h>

static const char *find(LPCWSTR type, LPCWSTR name, WORD lang) {
    HRSRC r = FindResourceExW(NULL, type, name, lang);
    return r ? (const char *)LockResource(LoadResource(NULL, r)) : "(missing)";
}

int main(void) {
    wchar_t s1[16], s2[16];
    LoadStringW(NULL, 1, s1, 16);
    LoadStringW(NULL, 2, s2, 16);
    printf("%ls %ls\n", s1, s2);
    printf("%s\n", find(MAKEINTRESOURCEW(10), L"MYDATA", MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)));
    printf("%s\n", find(MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(7), MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)));
    printf("%s\n", find(MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(7), MAKELANGID(LANG_JAPANESE, SUBLANG_DEFAULT)));
    printf("%s\n", find(L"NAMED", L"CUSTOM", MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)));
    // The embedded manifest (type 24 = RT_MANIFEST, ID 1), if any.
    HRSRC m = FindResourceW(NULL, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(24));
    printf("manifest: %lu bytes\n", m ? SizeofResource(NULL, m) : 0);
    return 0;
}
