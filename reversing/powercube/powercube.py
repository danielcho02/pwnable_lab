import hashlib

x0 = 0xDEADBEEFDEADBEEF
loops = 0x456BEEFCAFEBABD + 1
MOD64 = 1 << 64
exponent = pow(3, loops, 1 << 62)
final_value = pow(x0, exponent, MOD64)
raw = final_value.to_bytes(8, 'little')
digest = hashlib.sha256(raw).hexdigest()

print(f"DH{{{digest}}}")
