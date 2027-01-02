/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Brighton Sikarskie */
/* PIC SRAM / CMSIS .FLM linker script for RA8D2 / RA8P1 OSPI-B external NOR loader. */

ENTRY(_loader_trampoline)

MEMORY
{
    SRAM (rwx) : ORIGIN = 0x22000000, LENGTH = 64K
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
