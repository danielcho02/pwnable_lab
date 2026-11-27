from PIL import Image

def rol8(x, n):
    x &= 0xff
    n &= 7
    if n == 0:
        return x
    return ((x << n) | (x >> (8 - n))) & 0xff

def ror8(x, n):
    x &= 0xff
    n &= 7
    if n == 0:
        return x
    return ((x >> n) | (x << (8 - n))) & 0xff

def extract_target(path):
    img = Image.open(path).convert("RGBA")
    w, h = img.size
    pix = img.tobytes()

    bits = []

    for y in range(40):
        for x in range(w):
            r = pix[(y * w + x) * 4]
            bits.append(r & 1)

    for y in range(h - 40, h):
        for x in range(w):
            r = pix[(y * w + x) * 4]
            bits.append(r & 1)

    data = bytearray(len(bits) // 8)

    for i, bit in enumerate(bits):
        data[i // 8] = ((data[i // 8] << 1) | bit) & 0xff

    length = (data[0] << 8) | data[1]
    return bytes(data[2:2 + length])

table = [
    (0, 3,   0, 83),
    (2, 1,   0, 165),
    (4, 180, 0, 72),
    (6, 4,   0, 32),
    (8, 0,   0, 66),
    (10, 4,  0, 140),
    (5, 250, 0, 66),
    (7, 3,   0, 123),
    (9, 0,   0, 242),
    (11, 7,  0, 236),
    (1, 1,   1, 213),
    (3, 253, 0, 171),
    (13, 2,  0, 169),
    (12, 7,  0, 92),
    (7, 2,   0, 179),
    (2, 2,   0, 98),
    (4, 5,   0, 196),
    (6, 249, 0, 136),
    (8, 0,   0, 238),
    (10, 7,  0, 213),
    (5, 6,   0, 166),
]

def mask(key, seed, i):
    return rol8((key + seed + i) & 0xff, 1)

def inverse_byte(y, i, op, key, flag, seed):
    m = mask(key, seed, i) if flag else 0

    z = y ^ m

    if op == 0:
        x = z ^ key

    elif op == 1:
        x = (z - key) & 0xff

    elif op == 2:
        x = (z + key) & 0xff

    elif op == 3:
        x = ror8(z, key & 7)

    elif op == 4:
        x = rol8(z, key & 7)

    elif op == 5:
        x = z ^ ((key + i) & 0xff)

    elif op == 6:
        x = z ^ seed

    elif op == 7:
        x = z ^ (key ^ seed)

    elif op == 8:
        x = (z - key - seed) & 0xff

    elif op == 9:
        x = (z + (key ^ seed)) & 0xff

    elif op == 10:
        x = ror8(z, (key + 1) & 7)

    elif op == 11:
        x = rol8(z, (key + 1) & 7)

    elif op == 12:
        x = ror8(z ^ key, 4)

    elif op == 13:
        x = z ^ rol8((key + seed) & 0xff, 1)

    else:
        x = z

    return x & 0xff

def invert(target):
    arr = bytearray(target)

    for op, key, flag, seed in reversed(table):
        for i in range(len(arr)):
            arr[i] = inverse_byte(arr[i], i, op, key, flag, seed)

    return bytes(arr)

target = extract_target("requiem.png")

print("[+] target length:", len(target))
print("[+] target hex:", target.hex())

flag = invert(target)

print("[+] flag:", flag.decode())