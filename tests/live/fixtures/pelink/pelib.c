/* PE DLL + EXE fixture for import_directory / resolve_import. Built without a C
 * runtime by .github/workflows/fixtures.yml (clang + lld-link, /Brepro), then
 * committed: the dll and exe in this directory are that workflow's artifact.
 * pelib.def names the DLL PELIB.DLL (the file is pelib.dll: PE resolves DLL names
 * case-insensitively) and exports pe_secret by ordinal 7 only. */

int pe_add(int a, int b) { return a + b; }

int pe_secret(int n) { return n ^ 0x5a; }
