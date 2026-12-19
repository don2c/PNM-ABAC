/*
 * PNM-ABAC release path on one UPMEM DPU.
 * Per request: constant-work policy evaluation over N_MAX padded instructions,
 * revalidation of six key versions read from MRAM, capability
 * kappa = HMAC-SHA256(key, rid|oid|sess|S_read) truncated to 16 bytes, an audit
 * record in MRAM, and a 4 KiB copy from the protected object region to the
 * export aperture. Locks, update traffic and log durability are not modelled.
 * Modes: 0 eval, 1 +revalidate, 2 +kappa and audit, 3 +copy (full),
 *        4 full with variable-work evaluation (ablation).
 */
#include <stdint.h>
#ifdef HOSTSIM
#include "../../../hosttest/shim.h"
#else
#include <defs.h>
#include <mram.h>
#include <barrier.h>
#endif
#include "../support/common.h"

__host dpu_arguments_t DPU_INPUT_ARGUMENTS;

#ifndef HOSTSIM
BARRIER_INIT(my_barrier, NR_TASKLETS);
#endif

/* ------------------------------------------------------------ SHA-256 */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t st[8], const uint8_t *blk, uint32_t *w) {
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[4 * i] << 24) | ((uint32_t)blk[4 * i + 1] << 16) |
               ((uint32_t)blk[4 * i + 2] << 8) | (uint32_t)blk[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR(w[i - 15], 7) ^ ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROTR(w[i - 2], 17) ^ ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static const uint32_t H0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

/* Shared WRAM state, written by tasklet 0 before the barrier. */
static __dma_aligned uint8_t key64[64];
static __dma_aligned uint32_t code[2 * N_MAX]; /* lo, hi word per instruction */
static uint32_t ist[8], ost[8]; /* HMAC inner/outer midstates */

/* Per-tasklet WRAM buffers. */
static __dma_aligned uint8_t rec[NR_TASKLETS][REC];
static __dma_aligned uint8_t buf[NR_TASKLETS][CHUNK];
static __dma_aligned uint8_t out8[NR_TASKLETS][AUD];
static __dma_aligned uint32_t vtmp[NR_TASKLETS][2];
static uint32_t wsch[NR_TASKLETS][64];
static uint8_t blk[NR_TASKLETS][64];

static inline uint32_t ld32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void st32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8); p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24);
}

/* ------------------------------------------------------------ evaluators */
/* Constant work: every request executes all N_MAX instructions with the same
 * operation sequence; the opcode only selects table entries. */
static uint32_t __attribute__((noinline)) eval_ct(const uint32_t *a) {
    uint32_t stk[64];
    for (int i = 0; i < 64; i++) stk[i] = 0;
    uint32_t sp = 0;
    uint32_t vals[16], widx[16], dsp[16];
    for (int i = 0; i < 16; i++) { vals[i] = 0; widx[i] = 63; dsp[i] = 0; }
    dsp[1] = dsp[2] = dsp[3] = dsp[4] = dsp[5] = 1;
    dsp[6] = dsp[7] = (uint32_t)-1;
    for (int k = 0; k < N_MAX; k++) {
        uint32_t lo = code[2 * k];
        uint32_t op = lo & 15;
        uint32_t f1 = (lo >> 4) & 15;
        uint32_t f2 = (lo >> 8) & 15;
        uint32_t imm = lo >> 16;
        uint32_t hi = code[2 * k + 1] & 0xffff;
        uint32_t x = a[f1], y = a[f2];
        uint32_t lt16x = (x < 16), lt16y = (y < 16);
        uint32_t top = stk[(sp - 1) & 63], sec = stk[(sp - 2) & 63];
        vals[1] = ((imm >> (x & 15)) & 1) & lt16x;
        vals[2] = (x == y);
        vals[3] = (x == imm);
        vals[4] = (x >= imm) & (x <= hi);
        vals[5] = ((x >> (y & 15)) & 1) & lt16y;
        vals[6] = top & sec;
        vals[7] = top | sec;
        vals[8] = top ^ 1;
        widx[1] = widx[2] = widx[3] = widx[4] = widx[5] = sp;
        widx[6] = widx[7] = sp - 2;
        widx[8] = sp - 1;
        stk[widx[op] & 63] = vals[op];
        sp = (sp + dsp[op]) & 63;
    }
    return stk[0] == 1;
}

/* Variable work: only the real instructions, with a branch per opcode. */
static uint32_t __attribute__((noinline)) eval_var(const uint32_t *a, uint32_t n) {
    uint32_t stk[64];
    uint32_t sp = 0;
    for (uint32_t k = 0; k < n; k++) {
        uint32_t lo = code[2 * k];
        uint32_t op = lo & 15, f1 = (lo >> 4) & 15, f2 = (lo >> 8) & 15, imm = lo >> 16;
        uint32_t hi = code[2 * k + 1] & 0xffff;
        uint32_t x = a[f1], y = a[f2];
        switch (op) {
        case 1: stk[sp++] = x < 16 ? (imm >> x) & 1 : 0; break;
        case 2: stk[sp++] = (x == y); break;
        case 3: stk[sp++] = (x == imm); break;
        case 4: stk[sp++] = (x >= imm && x <= hi); break;
        case 5: stk[sp++] = y < 16 ? (x >> y) & 1 : 0; break;
        case 6: stk[sp - 2] &= stk[sp - 1]; sp--; break;
        case 7: stk[sp - 2] |= stk[sp - 1]; sp--; break;
        case 8: stk[sp - 1] ^= 1; break;
        default: break;
        }
    }
    return stk[0] == 1;
}

/* ------------------------------------------------------------ kernel */
int main(void) {
    uint32_t t = me();
    uint32_t base = (uint32_t)DPU_MRAM_HEAP_POINTER;
    dpu_arguments_t args = DPU_INPUT_ARGUMENTS;

    if (t == 0) {
        mram_read((__mram_ptr void const *)(base + OFF_KEY), key64, 64);
        for (uint32_t off = 0; off < N_MAX * 8; off += CHUNK)
            mram_read((__mram_ptr void const *)(base + OFF_CODE + off), ((uint8_t *)code) + off, CHUNK);
        uint8_t pad[64];
        for (int i = 0; i < 8; i++) { ist[i] = H0[i]; ost[i] = H0[i]; }
        for (int i = 0; i < 64; i++) pad[i] = key64[i] ^ 0x36;
        sha256_block(ist, pad, wsch[0]);
        for (int i = 0; i < 64; i++) pad[i] = key64[i] ^ 0x5c;
        sha256_block(ost, pad, wsch[0]);
    }
#ifndef HOSTSIM
    barrier_wait(&my_barrier);
#endif

    uint8_t *r = rec[t];
    uint32_t *w = wsch[t];
    uint8_t *b = blk[t];
    for (uint32_t i = t; i < args.n_req; i += NR_TASKLETS) {
        mram_read((__mram_ptr void const *)(base + OFF_REQ + i * REC), r, REC);
        uint32_t rid = ld32(r), oid = ld32(r + 4), sess = ld32(r + 8);
        uint32_t a[16];
        for (int f = 0; f < 16; f++) a[f] = f < NF ? ld32(r + 60 + 4 * f) : 0;

        uint32_t d = args.mode == 4 ? eval_var(a, args.n_ins) : eval_ct(a);
        uint32_t status = d;

        if (args.mode >= 1 && d) {
            uint32_t fresh = 1;
            for (int j = 0; j < 6; j++) {
                uint32_t k = ld32(r + 12 + 4 * j);
                uint32_t addr = base + OFF_VER + 4 * k;
                mram_read((__mram_ptr void const *)(addr & ~7u), vtmp[t], 8);
                uint32_t cur = vtmp[t][(addr >> 2) & 1];
                fresh &= (cur == ld32(r + 36 + 4 * j));
            }
            status = fresh ? 1 : 2;
        }

        uint8_t *o = out8[t];
        for (int j = 0; j < AUD; j++) o[j] = 0;
        st32(o, status);
        if (args.mode >= 2 && status == 1) {
            /* inner: H(ipad || msg), msg = rid|oid|sess|S_read (36 bytes) */
            uint32_t s[8];
            for (int j = 0; j < 8; j++) s[j] = ist[j];
            for (int j = 0; j < 64; j++) b[j] = 0;
            for (int j = 0; j < 36; j++) b[j] = r[j < 12 ? j : j + 24];
            b[36] = 0x80;
            b[62] = (800 >> 8) & 0xff; b[63] = 800 & 0xff; /* (64+36)*8 bits */
            sha256_block(s, b, w);
            /* outer: H(opad || inner) */
            for (int j = 0; j < 64; j++) b[j] = 0;
            for (int j = 0; j < 8; j++) {
                b[4 * j] = s[j] >> 24; b[4 * j + 1] = s[j] >> 16; b[4 * j + 2] = s[j] >> 8; b[4 * j + 3] = s[j];
            }
            b[32] = 0x80;
            b[62] = (768 >> 8) & 0xff; b[63] = 768 & 0xff; /* (64+32)*8 bits */
            for (int j = 0; j < 8; j++) s[j] = ost[j];
            sha256_block(s, b, w);
            for (int j = 0; j < 4; j++) {
                o[8 + 4 * j] = s[j] >> 24; o[9 + 4 * j] = s[j] >> 16; o[10 + 4 * j] = s[j] >> 8; o[11 + 4 * j] = s[j];
            }
        }
        if (args.mode >= 2) {
            /* audit record: status, rid, oid, sess, kappa[16] */
            uint8_t au[AUD];
            st32(au, status); st32(au + 4, rid); st32(au + 8, oid); st32(au + 12, sess);
            for (int j = 0; j < 16; j++) au[16 + j] = o[8 + j];
            for (int j = 0; j < AUD; j++) buf[t][j] = au[j];
            mram_write(buf[t], (__mram_ptr void *)(base + args.off_aud + i * AUD), AUD);
        }
        if (args.mode >= 3 && status == 1) {
            uint32_t src = base + args.off_obj + oid * OBJ;
            uint32_t dst = base + args.off_ap + i * OBJ;
            for (uint32_t off = 0; off < OBJ; off += CHUNK) {
                mram_read((__mram_ptr void const *)(src + off), buf[t], CHUNK);
                mram_write(buf[t], (__mram_ptr void *)(dst + off), CHUNK);
            }
        }
        /* result record: status, pad, kappa[16] */
        mram_write(o, (__mram_ptr void *)(base + args.off_out + i * RES), RES);
    }
    return 0;
}
