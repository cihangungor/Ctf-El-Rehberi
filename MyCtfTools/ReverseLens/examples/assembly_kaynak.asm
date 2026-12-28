; Program ekrana hicbir sey yazmiyor. Flag nerede?
section .data
sifreli db 22,23,12,6,23,5,62,32,54,54,36,44,33,47,56,34,46,32,56,45,32,46,60
boy equ $-sifreli
section .bss
acik resb 64
section .text
global _start
_start:
    mov ecx, boy
    mov esi, sifreli
    mov edi, acik
.dongu:
    lodsb
    xor al, 0x42
    dec al
    stosb
    loop .dongu
    mov eax, 1
    xor ebx, ebx
    int 0x80
