section .data
v: db 15,8,17,31,8,26,39,43,3,50,61,47,49,33
n equ $ - v
section .bss
o: resb 64
section .text
global _start
_start:
  mov esi, v
  mov edi, o
  mov ecx, n
.l:
  lodsb
  xor al, 0x5c
  stosb
  loop .l
  mov eax, 4
  mov ebx, 1
  mov ecx, o
  mov edx, n
  int 0x80
  mov eax, 1
  xor ebx, ebx
  int 0x80
