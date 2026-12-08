/**
 * Copyright 2017, Philip Meulengracht
 *
 * This program is free software : you can redistribute it and / or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation ? , either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 *
 */

#define __MODULE "ACPI-MEMORY"

#include <acpi.h>
#include <accommon.h>
#include <acevents.h>
#include <acinterp.h>
#include <acpiinterface.h>
#include <arch/mmu.h>
#include <memoryspace.h>
#include <debug.h>

/**
 * @brief Maps a physical ACPICA range using the architecture's memory policy.
 *
 * Memory initialization must have completed. ACPICA uses this entry point for
 * tables and SystemMemory operation regions, so it must not assume that every
 * request describes device registers. The architecture decides which ranges
 * it can safely map and supplies their cache attributes.
 */
void*
AcpiOsMapMemory(
    _In_ ACPI_PHYSICAL_ADDRESS physical,
    _In_ ACPI_SIZE             length)
{
    size_t                              pageSize = GetMemorySpacePageSize();
    size_t                              offset = (size_t)(physical % pageSize);
    size_t                              mappedLength;
    struct FirmwareMemoryClassification classification;
    vaddr_t                             address;
    oserr_t                             status;

    // Check both address and size arithmetic before narrowing to paddr_t or
    // rounding. On i386, ACPICA's 64-bit physical address can exceed what the
    // mapper represents. The entire final page must also be representable.
    if (!length || physical > (paddr_t)-1 || length - 1 > (paddr_t)-1 - physical) {
        return NULL;
    }

    if (length > SIZE_MAX - offset || length + offset > SIZE_MAX - (pageSize - 1)) {
        return NULL;
    }

    mappedLength = (length + offset + pageSize - 1) & ~(pageSize - 1);
    physical -= offset;
    if (mappedLength - 1 > (paddr_t)-1 - physical) {
        return NULL;
    }

    // The kernel's own interpreter may map any class of memory. Only the
    // cache and device flags are used.
    status = ArchFirmwareClassifyMemory(physical, mappedLength, &classification);
    if (status != OS_EOK) {
        return NULL;
    }

    // Use the domain's kernel space for both operations. Table references may
    // outlive the thread that requested them. PERSISTENT prevents unmapping a
    // table view from freeing physical pages supplied by firmware.
    status = MemorySpaceMap(
        GetDomainMemorySpace(),
        &(struct MemorySpaceMapOptions) {
            .PhysicalStart = (paddr_t)physical,
            .Length = mappedLength,
            .Flags = MAPPING_COMMIT | MAPPING_PERSISTENT | classification.MappingFlags,
            .PlacementFlags = MAPPING_PHYSICAL_CONTIGUOUS | MAPPING_VIRTUAL_GLOBAL
        },
        &address
    );
    if (status != OS_EOK) {
        return NULL;
    }
    return (void*)(address + offset);
}

/**
 * @brief Removes one ACPICA mapping without releasing its physical pages.
 *
 * Address and length must be the exact pair returned to ACPICA by MapMemory.
 * Reconstruct the same page range, including the original physical offset.
 */
void
AcpiOsUnmapMemory(
    _In_ void*     logicalAddress,
    _In_ ACPI_SIZE length)
{
    size_t  pageSize = GetMemorySpacePageSize();
    vaddr_t address = (vaddr_t)logicalAddress;
    size_t  offset = address % pageSize;
    size_t  mappedLength;
    oserr_t status;

    if (!length || length > SIZE_MAX - offset || length + offset > SIZE_MAX - (pageSize - 1)) {
        return;
    }

    mappedLength = (length + offset + pageSize - 1) & ~(pageSize - 1);
    status = MemorySpaceUnmap(
        GetDomainMemorySpace(),
        address - offset,
        mappedLength
    );
    if (status != OS_EOK) {
        ERROR("Failed to unmap ACPICA memory at 0x%llx", (unsigned long long)address);
    }
}

/**
 * @brief Checks one register access from ACPICA and maps the register.
 *
 * Used by AcpiOsReadMemory and AcpiOsWriteMemory. The register is mapped
 * through AcpiOsMapMemory, so its cache and device flags come from
 * ArchFirmwareClassifyMemory like every other ACPICA mapping.
 *
 * @param address The physical address of the register.
 * @param width The access width in bits. Must be 8, 16, 32 or 64.
 * @param mappingOut Receives the virtual address of the register. The caller
 *                   unmaps it with AcpiOsUnmapMemory and width / 8 bytes.
 * @return AE_OK on success.
 *         AE_BAD_PARAMETER for any other width.
 *         AE_BAD_ADDRESS if the address is not aligned to the width, or does
 *         not fit the physical address type of this architecture.
 *         AE_NO_MEMORY if the register could not be mapped.
 */
static ACPI_STATUS
__MapRegister(
    _In_  ACPI_PHYSICAL_ADDRESS address,
    _In_  UINT32                width,
    _Out_ void**                mappingOut)
{
    UINT32 bytes = width / 8;
    void*  mapping;

    if (width != 8 && width != 16 && width != 32 && width != 64) {
        ERROR("ACPI register: 0x%llx has an unsupported width of %u bits",
              (unsigned long long)address, width);
        return AE_BAD_PARAMETER;
    }

    // The register may be Device memory, and an unaligned access to Device
    // memory faults on AArch64. Refuse it here instead.
    if (address & (bytes - 1)) {
        WARNING("ACPI register: 0x%llx is not aligned to its width of %u bits",
                (unsigned long long)address, width);
        return AE_BAD_ADDRESS;
    }

    // On i386 the physical address type is 32 bits wide. Refuse a higher
    // address instead of cutting it down to another register. An aligned
    // address below the limit always has room for the whole register.
    if (address > (paddr_t)-1) {
        WARNING("ACPI register: 0x%llx (%u bits) is above the physical address range",
                (unsigned long long)address, width);
        return AE_BAD_ADDRESS;
    }

    mapping = AcpiOsMapMemory(address, bytes);
    if (mapping == NULL) {
        ERROR("ACPI register: mapping 0x%llx (%u bits) failed",
              (unsigned long long)address, width);
        return AE_NO_MEMORY;
    }
    *mappingOut = mapping;
    return AE_OK;
}

/**
 * @brief Reads one register at a physical address with one access of the
 * given width.
 *
 * ACPICA calls this for fixed registers that firmware places in memory, such
 * as the reset register, sleep registers and GPE blocks. Each call maps the
 * page of the register, does one volatile load and unmaps the page again. On
 * i386 a 64-bit load is done as two 32-bit loads.
 *
 * Known limit: on x86 ACPICA reads the GPE status registers from the SCI
 * interrupt handler. If firmware gives a GPE block as memory, this runs in
 * interrupt context. MemorySpaceMap and MemorySpaceUnmap only take spinlocks
 * and the heap lock there, which are all safe in an interrupt handler, but
 * each unmap allocates from the heap and sends a TLB invalidation interrupt
 * to every other core and waits for them. That is slow for an interrupt
 * handler. No pre-mapped register cache exists yet.
 *
 * @param Address The physical address of the register. Must be aligned to the
 *                width.
 * @param Value Receives the value, zero-extended to 64 bits. Set to 0 on any
 *              failure, as AcpiHwRead uses the value without checking the
 *              status.
 * @param Width The access width in bits: 8, 16, 32 or 64.
 * @return AE_OK, or the error from __MapRegister.
 */
ACPI_STATUS
AcpiOsReadMemory(
    _In_  ACPI_PHYSICAL_ADDRESS Address,
    _Out_ UINT64*               Value,
    _In_  UINT32                Width)
{
    void*       mapping;
    ACPI_STATUS status;

    *Value = 0;
    status = __MapRegister(Address, Width, &mapping);
    if (ACPI_FAILURE(status)) {
        return status;
    }

    if (Width == 8) {
        *Value = *(volatile UINT8*)mapping;
    } else if (Width == 16) {
        *Value = *(volatile UINT16*)mapping;
    } else if (Width == 32) {
        *Value = *(volatile UINT32*)mapping;
    } else {
        *Value = *(volatile UINT64*)mapping;
    }

    // Logs its own failure. The value was read, so the read still succeeded.
    AcpiOsUnmapMemory(mapping, Width / 8);
    return AE_OK;
}

/**
 * @brief Writes one register at a physical address with one access of the
 * given width.
 *
 * The counterpart of AcpiOsReadMemory, with the same mapping steps and the
 * same limit in interrupt context. Only the low Width bits of Value are
 * written.
 *
 * @param Address The physical address of the register. Must be aligned to the
 *                width.
 * @param Value The value to write.
 * @param Width The access width in bits: 8, 16, 32 or 64.
 * @return AE_OK, or the error from __MapRegister. Nothing is written on
 *         failure.
 */
ACPI_STATUS
AcpiOsWriteMemory(
    _In_ ACPI_PHYSICAL_ADDRESS Address,
    _In_ UINT64                Value,
    _In_ UINT32                Width)
{
    void*       mapping;
    ACPI_STATUS status;

    status = __MapRegister(Address, Width, &mapping);
    if (ACPI_FAILURE(status)) {
        return status;
    }

    if (Width == 8) {
        *(volatile UINT8*)mapping = (UINT8)Value;
    } else if (Width == 16) {
        *(volatile UINT16*)mapping = (UINT16)Value;
    } else if (Width == 32) {
        *(volatile UINT32*)mapping = (UINT32)Value;
    } else {
        *(volatile UINT64*)mapping = Value;
    }

    // Logs its own failure. The unmap waits for the write to complete
    // before the mapping is gone.
    AcpiOsUnmapMemory(mapping, Width / 8);
    return AE_OK;
}

/**
 * @brief The SystemMemory operation region handler, which refuses unaligned
 * accesses to Device memory and passes everything else to ACPICA's default
 * handler (AcpiExSystemMemorySpaceHandler).
 *
 * The default handler accesses the register with one plain load or store of
 * BitWidth bits and does not check the address for alignment. An unaligned
 * access to Device memory raises an alignment fault on AArch64, which is a
 * kernel panic. Normal memory allows unaligned accesses.
 *
 * An aligned access costs one compare. For an unaligned access the page or
 * pages the access covers are given to ArchFirmwareClassifyMemory, which is
 * the same question AcpiOsMapMemory asks before mapping them. If the answer has
 * MAPPING_DEVICE, the access is refused. In every other case, including a
 * failure of the hook, the default handler runs and returns its own result.
 * No architecture other than AArch64 answers with MAPPING_DEVICE, so this only
 * refuses accesses there.
 *
 * @param Function ACPI_READ or ACPI_WRITE.
 * @param Address The physical address of the access.
 * @param BitWidth The access width in bits. ACPICA passes 8, 16, 32 or 64.
 * @param Value The value to write, or receives the value read.
 * @param HandlerContext Not used, passed on to the default handler.
 * @param RegionContext The context AcpiEvSystemMemoryRegionSetup created for
 *                      the region, passed on to the default handler.
 * @return AE_AML_ALIGNMENT if the access is unaligned and covers Device
 *         memory, otherwise the result of the default handler.
 */
static ACPI_STATUS
__SystemMemoryHandler(
    _In_    UINT32                Function,
    _In_    ACPI_PHYSICAL_ADDRESS Address,
    _In_    UINT32                BitWidth,
    _InOut_ UINT64*               Value,
    _In_    void*                 HandlerContext,
    _In_    void*                 RegionContext)
{
    size_t                              pageSize = GetMemorySpacePageSize();
    UINT32                              bytes = BitWidth / 8;
    ACPI_PHYSICAL_ADDRESS               first;
    ACPI_PHYSICAL_ADDRESS               last;
    struct FirmwareMemoryClassification classification;
    oserr_t                             status;

    // Aligned accesses go straight to the default handler. So does an access
    // that runs past the end of the address space, which the default handler
    // fails to map.
    if (!(Address & (bytes - 1)) || bytes - 1 > (ACPI_PHYSICAL_ADDRESS)-1 - Address) {
        return AcpiExSystemMemorySpaceHandler(
            Function,
            Address,
            BitWidth,
            Value,
            HandlerContext,
            RegionContext
        );
    }

    // Ask about every page the access covers. An unaligned access can cross
    // into the next page.
    first = Address & ~(ACPI_PHYSICAL_ADDRESS)(pageSize - 1);
    last = (Address + bytes - 1) & ~(ACPI_PHYSICAL_ADDRESS)(pageSize - 1);

    // A failed hook means the default handler will not be able to map the
    // range either, and it then logs and returns its own error.
    status = ArchFirmwareClassifyMemory(first, (size_t)(last - first) + pageSize, &classification);
    if (status == OS_EOK && (classification.MappingFlags & MAPPING_DEVICE)) {
        WARNING("ACPI SystemMemory: refused unaligned %u-bit access at 0x%llx (Device memory)",
                BitWidth, (unsigned long long)Address);
        return AE_AML_ALIGNMENT;
    }

    return AcpiExSystemMemorySpaceHandler(
        Function,
        Address,
        BitWidth,
        Value,
        HandlerContext,
        RegionContext
    );
}

#if defined(__OSCONFIG_ACPI_INTERPRETER_KERNEL)
// Only the kernel's interpreter installs a region handler. In a build where
// deviced runs AML, the kernel loads no namespace, and acpiinterface.h
// poisons this name (acpi_interpreter.h).
ACPI_STATUS
AcpiOsInstallSystemMemoryHandler(void)
{
    ACPI_STATUS status;

    // AcpiEvSystemMemoryRegionSetup creates the region context that the
    // default handler expects, so the default handler can be called with it.
    status = AcpiInstallAddressSpaceHandler(
        ACPI_ROOT_OBJECT,
        ACPI_ADR_SPACE_SYSTEM_MEMORY,
        __SystemMemoryHandler,
        AcpiEvSystemMemoryRegionSetup,
        NULL
    );
    if (ACPI_FAILURE(status)) {
        ERROR("ACPI SystemMemory: installing the region handler failed: %u", status);
        return status;
    }
    return AE_OK;
}
#endif //__OSCONFIG_ACPI_INTERPRETER_KERNEL
