// x86 calling conventions decorate symbol names differently; the DLL must
// export them under the names link.exe uses (see dll_x86_conv.def).
__declspec(dllexport) int cd_exp(int a) { return a + 1; }            // _cd_exp
__declspec(dllexport) int __stdcall sc_exp(int a) { return a + 2; }  // _sc_exp@4
__declspec(dllexport) int __fastcall fc_exp(int a) { return a + 3; } // @fc_exp@4
__declspec(dllexport) int data_exp = 5;

// Exported through the .def file only.
int cd_def(int a) { return a + 4; }
int __stdcall sc_def(int a, int b) { return a + b; }
int __fastcall fc_def(int a) { return a + 6; }
int __stdcall sc_defdec(int a) { return a + 7; }
int cd_alias(int a) { return a + 8; }
