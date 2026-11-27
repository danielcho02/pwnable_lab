from pathlib import Path
import struct

MASK = 0xffffffff

def ror(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK

def custom_sha256(msg, K):
    h = [
        0x6a09e667,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ]

    bit_len = len(msg) * 8

    msg = bytearray(msg)
    msg.append(0x80)

    while len(msg) % 64 != 56:
        msg.append(0)

    msg += bit_len.to_bytes(8, "big")

    for off in range(0, len(msg), 64):
        block = msg[off:off + 64]

        w = list(struct.unpack(">16I", block))

        for i in range(16, 64):
            s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK)

        a, b, c, d, e, f, g, hh = h

        for i in range(64):
            S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (hh + S1 + ch + K[i] + w[i]) & MASK

            S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & MASK

            hh = g
            g = f
            f = e
            e = (d + temp1) & MASK
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & MASK

        h = [(x + y) & MASK for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

    return b"".join(x.to_bytes(4, "big") for x in h)

data = Path("./prob").read_bytes()

K = list(struct.unpack("<64I", data[0x20c0:0x20c0 + 64 * 4]))

msg = b"I will evolve into SUPER FLAG!!!!"
digest = custom_sha256(msg, K).hex()

print("DH{" + digest + "}")