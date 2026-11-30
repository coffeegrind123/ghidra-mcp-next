/* PE + PDB fixture for load_pdb. Built without a C runtime by
 * .github/workflows/fixtures.yml (clang-cl + lld-link, /Brepro), then committed:
 * the exe and pdb in this directory are that workflow's artifact. Built again with
 * -DPDB_OTHER_BUILD as other.exe/other.pdb: a PDB that does not match pdbfix.exe. */

typedef struct pdb_point {
    int x;
    int y;
    const char *label;
} pdb_point;

typedef enum pdb_color { PDB_RED = 1, PDB_GREEN = 2, PDB_BLUE = 4 } pdb_color;

pdb_point pdb_origin = {3, 4, "origin"};
volatile int pdb_counter;

__declspec(noinline) int pdb_manhattan(const pdb_point *a, const pdb_point *b)
{
    int dx = a->x - b->x;
    int dy = a->y - b->y;
    return (dx < 0 ? -dx : dx) + (dy < 0 ? -dy : dy);
}

__declspec(noinline) pdb_color pdb_pick(int n)
{
    pdb_counter += n;
    return n & 1 ? PDB_RED : (n & 2 ? PDB_GREEN : PDB_BLUE);
}

#ifdef PDB_OTHER_BUILD
__declspec(noinline) int pdb_other(int n) { return n * 3; }
#endif

int pdb_entry(void)
{
    pdb_point p = {pdb_counter, 7, "p"};
    return pdb_manhattan(&p, &pdb_origin) + (int)pdb_pick(p.y);
}
