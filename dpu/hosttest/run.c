/* Loads a dpuexport file, runs the DPU kernel source natively, and compares the
 * output region byte for byte with the Rust reference. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
uint8_t *g_mram;
#include "../benchmark/PNMABAC/support/common.h"
extern dpu_arguments_t DPU_INPUT_ARGUMENTS;
int dpu_main(void);

static uint32_t rd(FILE *f) { uint32_t x; if (fread(&x, 4, 1, f) != 1) exit(3); return x; }

int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    char m[4];
    if (!f || fread(m, 1, 4, f) != 4 || memcmp(m, "PNMD", 4)) { fprintf(stderr, "bad file\n"); return 2; }
    rd(f);
    uint32_t al = rd(f);
    if (fread(&DPU_INPUT_ARGUMENTS, 1, al, f) != al) return 3;
    uint32_t ml = rd(f);
    g_mram = aligned_alloc(8, (ml + 7) & ~7u);
    if (fread(g_mram, 1, ml, f) != ml) return 3;
    uint32_t oo = rd(f), ol = rd(f);
    uint8_t *exp = malloc(ol);
    if (fread(exp, 1, ol, f) != ol) return 3;
    dpu_main();
    for (uint32_t i = 0; i < ol; i++)
        if (g_mram[oo + i] != exp[i]) { printf("MISMATCH at output byte %u\n", i); return 1; }
    printf("OK %u output bytes match\n", ol);
    return 0;
}
