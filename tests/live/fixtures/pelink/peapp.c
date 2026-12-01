/* Imports pe_add by name and pe_secret by ordinal (see pelib.c). */

__declspec(dllimport) int pe_add(int a, int b);
__declspec(dllimport) int pe_secret(int n);

int pe_app_entry(void) { return pe_add(2, 3) + pe_secret(4); }
