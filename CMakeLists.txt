# Project setup
project (vali-lib-acpica)
enable_language (C)

set (SOURCES_COMMON
    source/common/ahids.c
    source/common/ahuuids.c
)

file(GLOB SOURCES_VALI      source/os_specific/service_layers/osvalik*.c)
file(GLOB SOURCES_DISPATCH  source/components/dispatcher/*.c)
file(GLOB SOURCES_EVENTS    source/components/events/*.c)
file(GLOB SOURCES_EXECUTER  source/components/executer/*.c)
file(GLOB SOURCES_HARDWARE  source/components/hardware/*.c)
file(GLOB SOURCES_NAMESPACE source/components/namespace/*.c)
file(GLOB SOURCES_PARSER    source/components/parser/*.c)
file(GLOB SOURCES_RESOURCES source/components/resources/*.c)
# The AML debugger and disassembler are not built (acvali.h keeps them off),
# and rsdump.c is only used by the debugger.
list(FILTER SOURCES_RESOURCES EXCLUDE REGEX ".*/rsdump\\.c$")
file(GLOB SOURCES_TABLES    source/components/tables/*.c)
file(GLOB SOURCES_UTILITIES source/components/utilities/*.c)

add_library(libacpi
    ${SOURCES_COMMON}
    ${SOURCES_VALI}
    ${SOURCES_DISPATCH}
    ${SOURCES_EVENTS}
    ${SOURCES_EXECUTER}
    ${SOURCES_HARDWARE}
    ${SOURCES_NAMESPACE}
    ${SOURCES_PARSER}
    ${SOURCES_RESOURCES}
    ${SOURCES_TABLES}
    ${SOURCES_UTILITIES}
)
target_compile_options(libacpi PRIVATE $<$<STREQUAL:${VALI_ARCH},aarch64>:-mgeneral-regs-only> $<$<NOT:$<STREQUAL:${VALI_ARCH},aarch64>>:-mno-sse> -Wno-unused-const-variable)
target_compile_definitions(libacpi PRIVATE -DACPI_LARGE_NAMESPACE_NODE -DACPI_LIBRARY -DLIBC_KERNEL -D__LIBDS_KERNEL__)
target_include_directories(libacpi PRIVATE ../libds/include ../../kernel/include ../../boot/include ../libddk/include ../libos/include ../libc/include)
target_include_directories(libacpi PUBLIC source/include)

# libacpi-user: the same ACPICA code built for userspace, with the userspace
# OS layer (osvaliu*.c) in place of the kernel's (docs/acpi-device-bus-design.md).
# deviced links it. Until stage A3 deviced only starts the table manager, and
# the kernel's interpreter is the only one that runs AML.
file(GLOB SOURCES_VALI_USER source/os_specific/service_layers/osvaliu*.c)
add_library(libacpi-user
    ${SOURCES_COMMON}
    ${SOURCES_VALI_USER}
    ${SOURCES_DISPATCH}
    ${SOURCES_EVENTS}
    ${SOURCES_EXECUTER}
    ${SOURCES_HARDWARE}
    ${SOURCES_NAMESPACE}
    ${SOURCES_PARSER}
    ${SOURCES_RESOURCES}
    ${SOURCES_TABLES}
    ${SOURCES_UTILITIES}
)
target_compile_options(libacpi-user PRIVATE -Wno-unused-const-variable)

# Code that includes the ACPICA headers must see the same configuration as
# the library, so the definitions are public.
target_compile_definitions(libacpi-user PUBLIC -DACPI_LARGE_NAMESPACE_NODE -DACPI_LIBRARY)
target_include_directories(libacpi-user PUBLIC source/include source/include/platform)

# The runtime libraries are not linked here, to avoid cyclic dependencies.
# deviced links them.
target_include_directories(libacpi-user PRIVATE ../libddk/include ../libos/include ../libc/include)
