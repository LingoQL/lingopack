.section __TEXT,__text
.globl _main
_main:
    sub sp, sp, #16
    mov x0, #1
    adrp x1, message@PAGE
    add x1, x1, message@PAGEOFF
    mov x2, #28
    mov x16, #4
    svc #0
    mov w0, #0
    add sp, sp, #16
    ret

.section __TEXT,__cstring
message:
    .asciz "hello from assembly fixture\n"