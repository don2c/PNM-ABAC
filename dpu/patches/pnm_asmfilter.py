"""Rewrites assembly from the UPMEM clang 10 toolchain (johnramsden/upmem image)
into the subset that uPIMulator's linker parses (it was written for SDK 2023.2.0):
drops debug sections and .loc/.file/.cfi directives and comments, removes the
',unique,N' section suffix, and turns '.comm sym,size,align' into a .bss object.
Instructions are not changed."""
import os, re, sys


def filt(src):
    out = []
    skip = False
    for line in src.splitlines():
        s = line.strip()
        if s.startswith('.section'):
            skip = '.debug' in s
            if skip:
                continue
        if skip:
            continue
        m = re.match(r'\.comm\s+([\w.$]+)\s*,\s*(\d+)\s*,\s*(\d+)', s)
        if m:
            sym, size, al = m.group(1), int(m.group(2)), int(m.group(3))
            p2 = al.bit_length() - 1
            out += [f"\t.type\t{sym},@object", f"\t.section\t.bss.{sym},\"aw\",@nobits",
                    f"\t.globl\t{sym}", f"\t.p2align\t{p2}", f"{sym}:", f"\t.zero\t{size}",
                    f"\t.size\t{sym}, {size}"]
            continue
        if re.match(r'\.(loc|cfi_\w+)\b', s):
            continue
        if re.match(r'\.file\s+\d+', s):
            continue
        if s.startswith('//'):
            continue
        line = re.sub(r'\s*//.*$', '', line)
        if s.startswith('.section'):
            line = re.sub(r',unique,\d+\s*$', '', line)
        if not line.strip():
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def run(root):
    n = 0
    for d, _, fs in os.walk(root):
        for f in fs:
            if f.endswith('.c.o'):
                p = os.path.join(d, f)
                t = filt(open(p).read())
                open(p, 'w').write(t)
                n += 1
    print(f"pnm_asmfilter: rewrote {n} assembly files under {root}")


if __name__ == "__main__":
    run(sys.argv[1])
