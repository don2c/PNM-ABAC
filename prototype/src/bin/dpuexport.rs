//! Exports one near-memory workload for the UPMEM DPU kernel (benchmark PNMABAC
//! in uPIMulator): the compiled microcode, version table, requests and objects as
//! the DPU's MRAM input, plus the byte-exact expected output region. The expected
//! output is computed here with the prototype's own compiler, evaluators and HMAC,
//! so the simulator's byte comparison checks the DPU kernel against the prototype.
use pnmabac::policy::*;
use pnmabac::sha256::hmac_sha256;
use std::fs;

pub const NKEYS: usize = 1024;
pub const NOBJ: usize = 16;
pub const OBJ: usize = 4096;
pub const REC: usize = 104; // rid, oid, sess, keys[6], sread[6], attrs[10], pad
pub const RES: usize = 24; // status, pad, kappa[16]
pub const AUD: usize = 32; // type, rid, oid, sess, kappa[16]

pub const OFF_KEY: usize = 0;
pub const OFF_CODE: usize = 64;
pub const OFF_VER: usize = OFF_CODE + N_MAX * 8;
pub const OFF_REQ: usize = OFF_VER + NKEYS * 4;

fn arg(v: &[String], k: &str, d: u64) -> u64 {
    v.iter().position(|x| x == k).and_then(|i| v.get(i + 1)).map(|s| s.parse().unwrap()).unwrap_or(d)
}

fn put32(b: &mut Vec<u8>, off: usize, x: u32) {
    b[off..off + 4].copy_from_slice(&x.to_le_bytes());
}

fn main() {
    let v: Vec<String> = std::env::args().collect();
    let out = v.iter().position(|x| x == "--out").map(|i| v[i + 1].clone()).expect("--out");
    let n = arg(&v, "--n", 64) as usize;
    let npred = arg(&v, "--npred", 16) as usize;
    let mode = arg(&v, "--mode", 3) as u32; // 0 eval, 1 +revalidate, 2 +kappa/audit, 3 +copy, 4 full with variable-work eval
    let mix = arg(&v, "--mix", 0) != 0; // include denied and stale requests
    let seed = arg(&v, "--seed", 20261216);
    let mut r = Rng(seed | 1);

    let c = compile(&padded_equivalent(npred)).expect("compile");
    assert_eq!(c.padded.len(), N_MAX);

    let off_obj = (OFF_REQ + n * REC + 7) & !7;
    let off_out = off_obj + NOBJ * OBJ;
    let off_aud = off_out + n * RES;
    let off_ap = off_aud + n * AUD;
    let total = off_ap + n * OBJ;
    let mut mram = vec![0u8; total];

    // HMAC key (32 bytes, zero padded to 64)
    let mut key = [0u8; 32];
    for k in key.iter_mut() {
        *k = (r.next() & 0xff) as u8;
    }
    mram[OFF_KEY..OFF_KEY + 32].copy_from_slice(&key);
    for (i, ins) in c.padded.iter().enumerate() {
        mram[OFF_CODE + 8 * i..OFF_CODE + 8 * i + 8].copy_from_slice(&ins.to_le_bytes());
    }
    let mut ver = vec![0u32; NKEYS];
    for (i, x) in ver.iter_mut().enumerate() {
        *x = 1 + (r.below(1000) as u32);
        put32(&mut mram, OFF_VER + 4 * i, *x);
    }
    for o in 0..NOBJ {
        for j in 0..OBJ {
            mram[off_obj + o * OBJ + j] = ((o * 131 + j * 7 + (seed as usize)) & 0xff) as u8;
        }
    }

    let mut expect = vec![0u8; total - off_out];
    let (mut ng, mut nd, mut ns) = (0, 0, 0);
    for i in 0..n {
        let rid = 1000 + i as u32;
        let oid = r.below(NOBJ as u64) as u32;
        let sess = 7 + r.below(50) as u32;
        let mut keys = [0u32; 6];
        for k in keys.iter_mut() {
            *k = r.below(NKEYS as u64) as u32;
        }
        let mut sread = [0u32; 6];
        for j in 0..6 {
            sread[j] = ver[keys[j] as usize];
        }
        // grant-eligible attributes for the base policy
        let purpose = 1 + r.below(2);
        let dept = r.below(8);
        let mut a: Attrs = [1 + r.below(3), dept, dept, r.below(4), purpose, 1 << purpose, 0, 0, 480 + r.below(660), 0];
        let kind = if mix { i % 4 } else { 0 }; // 0,1 grant; 2 deny; 3 stale
        if kind == 2 {
            match r.below(3) {
                0 => a[F_REVOKED] = 1,
                1 => a[F_CONSENT] = 0,
                _ => a[F_CLOCK] = 1200,
            }
        }
        if kind == 3 {
            let j = r.below(6) as usize;
            sread[j] = sread[j].wrapping_sub(1);
        }
        let d_ct = eval_ct(&c.padded, &a);
        let d_fast = eval_fast(&c.code, &a);
        let d_src = interp(&c.ast, &a);
        assert!(d_ct == d_fast && d_fast == d_src, "evaluator disagreement");
        let fresh = (0..6).all(|j| sread[j] == ver[keys[j] as usize]);

        let ro = OFF_REQ + i * REC;
        put32(&mut mram, ro, rid);
        put32(&mut mram, ro + 4, oid);
        put32(&mut mram, ro + 8, sess);
        for j in 0..6 {
            put32(&mut mram, ro + 12 + 4 * j, keys[j]);
            put32(&mut mram, ro + 36 + 4 * j, sread[j]);
        }
        for f in 0..NF {
            put32(&mut mram, ro + 60 + 4 * f, a[f] as u32);
        }

        // expected status
        let status: u32 = if mode == 0 {
            d_ct as u32
        } else if !d_ct {
            0
        } else if fresh {
            1
        } else {
            2
        };
        match status {
            1 => ng += 1,
            2 => ns += 1,
            _ => nd += 1,
        }
        let mut kappa = [0u8; 16];
        if mode >= 2 && status == 1 {
            let mut msg = Vec::with_capacity(36);
            for x in [rid, oid, sess] {
                msg.extend_from_slice(&x.to_le_bytes());
            }
            for x in sread {
                msg.extend_from_slice(&x.to_le_bytes());
            }
            kappa.copy_from_slice(&hmac_sha256(&key, &msg)[..16]);
        }
        let e = i * RES;
        expect[e..e + 4].copy_from_slice(&status.to_le_bytes());
        expect[e + 8..e + 24].copy_from_slice(&kappa);
        if mode >= 2 {
            let au = (off_aud - off_out) + i * AUD;
            expect[au..au + 4].copy_from_slice(&status.to_le_bytes());
            expect[au + 4..au + 8].copy_from_slice(&rid.to_le_bytes());
            expect[au + 8..au + 12].copy_from_slice(&oid.to_le_bytes());
            expect[au + 12..au + 16].copy_from_slice(&sess.to_le_bytes());
            expect[au + 16..au + 32].copy_from_slice(&kappa);
        }
        if mode >= 3 && status == 1 {
            let ap = (off_ap - off_out) + i * OBJ;
            let so = off_obj + oid as usize * OBJ;
            expect[ap..ap + OBJ].copy_from_slice(&mram[so..so + OBJ]);
        }
    }

    // DPU_INPUT_ARGUMENTS: 8 x u32
    let mut args = vec![0u8; 32];
    let fields = [n as u32, mode, c.code.len() as u32, off_obj as u32, off_out as u32, off_aud as u32, off_ap as u32, 0];
    for (k, x) in fields.iter().enumerate() {
        args[4 * k..4 * k + 4].copy_from_slice(&x.to_le_bytes());
    }

    let mut f = Vec::new();
    f.extend_from_slice(b"PNMD");
    for x in [1u32, args.len() as u32] {
        f.extend_from_slice(&x.to_le_bytes());
    }
    f.extend_from_slice(&args);
    f.extend_from_slice(&(mram.len() as u32).to_le_bytes());
    f.extend_from_slice(&mram);
    f.extend_from_slice(&(off_out as u32).to_le_bytes());
    f.extend_from_slice(&(expect.len() as u32).to_le_bytes());
    f.extend_from_slice(&expect);
    fs::write(&out, f).expect("write");
    println!(
        "wrote {} n={} npred={} real_ins={} mode={} grant={} deny={} stale={} mram={}B",
        out, n, npred, c.code.len(), mode, ng, nd, ns, total
    );
}
