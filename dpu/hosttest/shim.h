/* Host-side stand-ins for the UPMEM DPU runtime, used only to check the
 * kernel's output against the Rust reference before running uPIMulator. */
#ifndef SHIM_H
#define SHIM_H
#include <stdint.h>
#include <string.h>
#define __mram_ptr
#define __host
#define __dma_aligned __attribute__((aligned(8)))
#ifndef NR_TASKLETS
#define NR_TASKLETS 1
#endif
extern uint8_t *g_mram;
#define DPU_MRAM_HEAP_POINTER ((uintptr_t)0)
static inline uint32_t me(void) { return 0; }
static inline void mram_read(const void *src, void *dst, uint32_t n) {
    uintptr_t a = (uintptr_t)src;
    if ((a & 7) || (n & 7) || n > 2048 || ((uintptr_t)dst & 7)) __builtin_trap();
    memcpy(dst, g_mram + a, n);
}
static inline void mram_write(const void *src, void *dst, uint32_t n) {
    uintptr_t a = (uintptr_t)dst;
    if ((a & 7) || (n & 7) || n > 2048 || ((uintptr_t)src & 7)) __builtin_trap();
    memcpy(g_mram + a, src, n);
}
#endif
