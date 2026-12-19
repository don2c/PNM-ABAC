#ifndef _PNMABAC_COMMON_H_
#define _PNMABAC_COMMON_H_
#include <stdint.h>

/* Layout shared with dpuexport (Rust) and pnmabac.go (uPIMulator assembler). */
#define N_MAX 256
#define NF 10
#define NKEYS 1024
#define OBJ 4096
#define REC 104
#define RES 24
#define AUD 32
#define CHUNK 512
#define OFF_KEY 0
#define OFF_CODE 64
#define OFF_VER (OFF_CODE + N_MAX * 8)
#define OFF_REQ (OFF_VER + NKEYS * 4)

typedef struct {
    uint32_t n_req;
    uint32_t mode;
    uint32_t n_ins;
    uint32_t off_obj;
    uint32_t off_out;
    uint32_t off_aud;
    uint32_t off_ap;
    uint32_t pad;
} dpu_arguments_t;

#endif
