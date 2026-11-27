from pwn import *

# origin = b'&-17'
# result = bytes([i ^ 0x42 for i in origin])
# print(result)

p = remote("host3.dreamhack.games",10508)
p.sendline(b'dosu print')
print(p.recvall())