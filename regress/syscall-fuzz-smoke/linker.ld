/* Load base 0x13400000: nothing else in regress/ uses it (the bases run from 0x8040000 up to
 * 0x13300000). See regress/socketpair-syscall-smoke/linker.ld's own comment for the full "why
 * this address" story. */
ENTRY(_start)

SECTIONS
{
    . = 0x13400000;

    .text : {
        *(.text*)
    }

    /* W^X: code, read-only data and writable data never share a page. */
    . = ALIGN(4096);

    .rodata : {
        *(.rodata*)
    }

    . = ALIGN(4096);

    .data : {
        *(.data*)
    }

    .bss : {
        *(.bss*)
    }

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
    }
}
