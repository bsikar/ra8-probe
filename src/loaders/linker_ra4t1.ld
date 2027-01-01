/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Brighton Sikarskie */
/* PIC SRAM0 / CMSIS .FLM linker script for RA4T1 Code/Data Flash loader. */
/* Fits well inside RA4T1's 40 KiB SRAM0 at 0x2000_0000. */

ENTRY(_loader_trampoline)

MEMORY
{
    SRAM (rwx) : ORIGIN = 0x20000000, LENGTH = 16K
}

SECTIONS
{
    PrgCode : ALIGN(4)
    {
        KEEP(*(.text.header))
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > SRAM

    PrgData : ALIGN(4)
    {
        *(.data .data.*)
        . = ALIGN(4);
        *(.bss .bss.* COMMON)
        . = ALIGN(4);
    } > SRAM

    DevDscr : ALIGN(4)
    {
        KEEP(*(DevDscr))
        . = ALIGN(4);
    } > SRAM

    /DISCARD/ :
    {
        *(.ARM.exidx* .ARM.extab*)
        *(.debug*)
        *(.comment)
        *(.note*)
    }
}
