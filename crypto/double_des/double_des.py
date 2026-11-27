from pwn import *
from Crypto.Cipher import DES
from tqdm import trange

io = remote("host3.dreamhack.games", 20824)
io.recvuntil(b"Hint for you :> ")
hint = bytes.fromhex(io.recvline().strip().decode())
print(f"Hint :> {hint.hex()}")

plain = b"DreamHack_blocks"

table = {}

for i in trange(2**16):
    key1 = b"Dream_" + i.to_bytes(2, "big")
    cipher1 = DES.new(key1, DES.MODE_ECB)
    mid = cipher1.encrypt(plain)
    table[mid] = key1

found_key1 = None
found_key2 = None

for j in trange(2**16):
    key2 = j.to_bytes(2, "big") + b"Hacker"
    cipher2 = DES.new(key2, DES.MODE_ECB)
    mid = cipher2.decrypt(hint)

    if mid in table:
        found_key1 = table[mid]
        found_key2 = key2
        print(f"Found key1: {found_key1}")
        print(f"Found key2: {found_key2}")
        break

cipher1 = DES.new(found_key1, DES.MODE_ECB)
cipher2 = DES.new(found_key2, DES.MODE_ECB)

target = b"give_me_the_flag"
msg = cipher2.encrypt(cipher1.encrypt(target))

io.sendlineafter(b"Send your encrypted message(hex) > ", msg.hex().encode())
io.interactive()