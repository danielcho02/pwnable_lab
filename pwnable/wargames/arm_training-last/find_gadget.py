from pwn import *

context.clear(arch="arm", bits=32, os="linux", endian="little")

files = [
    "./arm_training-last",
    "./libc.so.6",
]

REGS = [
    "r0", "r1", "r2", "r3",
    "r4", "r5", "r6", "r7",
    "r8", "r9", "r10", "fp",
    "ip", "sp", "lr", "pc"
]

def mask_to_regs(mask):
    return [REGS[i] for i in range(16) if mask & (1 << i)]

def scan_arm(elf):
    """
    ARM mode:
    pop {..., pc} == ldmia sp!, {..., pc}
    encoding: e8bdXXXX
    little endian: XX XX bd e8
    """
    print(f"\n[ARM gadgets] {elf.path}")

    for seg in elf.segments:
        if not (seg.header.p_flags & 1):   # executable segment only
            continue

        base = seg.header.p_vaddr
        size = seg.header.p_filesz
        data = elf.read(base, size)

        for off in range(0, len(data) - 4, 4):
            word = u32(data[off:off + 4])

            # ldmia sp!, reglist
            if (word & 0xffff0000) == 0xe8bd0000:
                mask = word & 0xffff

                # pc 포함 + r0 포함
                if (mask & (1 << 15)) and (mask & 1):
                    addr = base + off
                    regs = mask_to_regs(mask)
                    print(hex(addr), "pop {" + ", ".join(regs) + "}")

def scan_thumb(elf):
    """
    Thumb mode:
    pop {..., pc}
    encoding: bdXX
    little endian: XX bd
    Thumb gadget 주소는 addr | 1 로 써야 함
    """
    print(f"\n[Thumb gadgets] {elf.path}")

    for seg in elf.segments:
        if not (seg.header.p_flags & 1):
            continue

        base = seg.header.p_vaddr
        size = seg.header.p_filesz
        data = elf.read(base, size)

        for off in range(0, len(data) - 2, 2):
            half = u16(data[off:off + 2])

            # Thumb pop {..., pc}
            if (half & 0xff00) == 0xbd00:
                regmask = half & 0xff

                # r0 포함
                if regmask & 1:
                    addr = (base + off) | 1
                    regs = [f"r{i}" for i in range(8) if regmask & (1 << i)]
                    regs.append("pc")
                    print(hex(addr), "pop {" + ", ".join(regs) + "} ; thumb")

for f in files:
    elf = ELF(f, checksec=False)
    scan_arm(elf)
    scan_thumb(elf)
