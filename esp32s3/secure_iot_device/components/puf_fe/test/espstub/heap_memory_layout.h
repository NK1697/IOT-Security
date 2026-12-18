#pragma once
/* Host stub of ESP-IDF heap_memory_layout.h.
 * The real macro places the region in the ELF section ".reserved_memory_address", which the IDF linker
 * script collects. Host builds do not need that table, and Mach-O (macOS Clang) rejects ELF-style section
 * names, so the stub just defines an ordinary unused constant. Works on GCC/ELF and Clang/Mach-O. */
#include <stdint.h>
typedef struct { intptr_t start; intptr_t end; } soc_reserved_region_t;
#define SOC_RESERVE_MEMORY_REGION(START, END, NAME) \
    __attribute__((unused)) static const soc_reserved_region_t reserved_region_##NAME = { (START), (END) };
