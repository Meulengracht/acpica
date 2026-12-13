# Project setup
project (vali-lib-acpica)
enable_language (C)

set (SOURCES_COMMON
    source/common/ahids.c
    source/common/ahuuids.c
)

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

# libacpi-user: ACPICA built for userspace, with the userspace OS layer
# (osvaliu*.c). deviced links it and runs the one AML interpreter
# (docs/acpi-device-bus-design.md). The kernel builds no ACPICA code and only
# uses the headers for the table layouts.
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
