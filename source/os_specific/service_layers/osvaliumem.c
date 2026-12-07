/**
 * Copyright 2026, Philip Meulengracht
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
 * The userspace OS layer of ACPICA (libacpi-user), part 2 of 3: physical
 * memory. ACPICA reads the tables and AML reads and writes physical memory
 * through mappings from FirmwareMemoryMap. The kernel picks the memory type
 * of each mapping and refuses RAM it uses itself, so this layer never asks
 * for a type. It does keep the rule of the kernel's layer (osvalikmem.c): no
 * unaligned access to Device memory, as that faults on AArch64. In deviced
 * the fault would stop the service.
 */

#include <acpi.h>
#include <accommon.h>
#include <acevents.h>
#include <acinterp.h>
#include <acvaliu.h>
#include <ddk/firmware.h>
#include <os/syslog.h>

/**
 * @brief Maps a physical range for ACPICA with the memory type the kernel
 * picks.
 *
 * ACPICA uses this for tables and for SystemMemory operation regions. The
 * kernel rounds the range out to whole pages and returns the address of
 * physical itself. A refusal is logged here with the error, and the kernel
 * logs why it refused.
 */
void*
AcpiOsMapMemory(
    ACPI_PHYSICAL_ADDRESS Where,
    ACPI_SIZE             Length)
{
    OSFirmwareMemoryRequest_t request = { .Physical = Where, .Length = Length };
    OSFirmwareMemoryMapping_t mapping;
    oserr_t                   status;

    status = FirmwareMemoryMap(&request, &mapping);
    if (status != OS_EOK) {
        WARNING("ACPI memory: mapping 0x%llx (0x%llx bytes) failed: %u",
                (unsigned long long)Where, (unsigned long long)Length, status);
        return NULL;
    }
    return mapping.Address;
}

/**
 * @brief Removes a mapping made by AcpiOsMapMemory. Address and length are
 * the pair AcpiOsMapMemory returned and was given.
 */
void
AcpiOsUnmapMemory(
    void*     LogicalAddress,
    ACPI_SIZE Length)
{
    oserr_t status;

    status = FirmwareMemoryUnmap(LogicalAddress, Length);
    if (status != OS_EOK) {
        ERROR("ACPI memory: unmapping %p (0x%llx bytes) failed: %u",
              LogicalAddress, (unsigned long long)Length, status);
    }
}

/**
 * @brief Checks one register access from ACPICA and maps the register.
 *
 * Used by AcpiOsReadMemory and AcpiOsWriteMemory, with the rules of the
 * kernel's layer. The width must be 8, 16, 32 or 64 bits, and the address
 * must be aligned to it, as the register may be Device memory. The register
 * is mapped through AcpiOsMapMemory like every other ACPICA mapping.
 *
 * @param address    The physical address of the register.
 * @param width      The access width in bits.
 * @param mappingOut Receives the address of the register. The caller unmaps
 *                   it with AcpiOsUnmapMemory and width / 8 bytes.
 * @return AE_OK. AE_BAD_PARAMETER for any other width. AE_BAD_ADDRESS if the
 *         address is not aligned to the width. AE_NO_MEMORY if the register
 *         could not be mapped.
 */
static ACPI_STATUS
__MapRegister(
    ACPI_PHYSICAL_ADDRESS address,
    UINT32                width,
    void**                mappingOut)
{
    UINT32 bytes = width / 8;
    void*  mapping;

    if (width != 8 && width != 16 && width != 32 && width != 64) {
        ERROR("ACPI register: 0x%llx has an unsupported width of %u bits",
              (unsigned long long)address, width);
        return AE_BAD_PARAMETER;
    }

    if (address & (bytes - 1)) {
        WARNING("ACPI register: 0x%llx is not aligned to its width of %u bits",
                (unsigned long long)address, width);
        return AE_BAD_ADDRESS;
    }

    // The kernel refuses an address above the physical address range of the
    // architecture, so no separate check is needed here.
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
 * page of the register, does one volatile load and unmaps the page again.
 * On 32-bit builds a 64-bit load may be done as two 32-bit loads.
 *
 * @param Address The physical address of the register. Must be aligned to the
 *                width.
 * @param Value   Receives the value, zero-extended to 64 bits. Set to 0 on any
 *                failure, as AcpiHwRead uses the value without checking the
 *                status.
 * @param Width   The access width in bits: 8, 16, 32 or 64.
 * @return AE_OK, or the error from __MapRegister.
 */
ACPI_STATUS
AcpiOsReadMemory(
    ACPI_PHYSICAL_ADDRESS Address,
    UINT64*               Value,
    UINT32                Width)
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
 * given width. The counterpart of AcpiOsReadMemory, with the same mapping
 * steps. Only the low Width bits of Value are written.
 *
 * @param Address The physical address of the register. Must be aligned to the
 *                width.
 * @param Value   The value to write.
 * @param Width   The access width in bits: 8, 16, 32 or 64.
 * @return AE_OK, or the error from __MapRegister. Nothing is written on
 *         failure.
 */
ACPI_STATUS
AcpiOsWriteMemory(
    ACPI_PHYSICAL_ADDRESS Address,
    UINT64                Value,
    UINT32                Width)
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

    // Logs its own failure.
    AcpiOsUnmapMemory(mapping, Width / 8);
    return AE_OK;
}

/**
 * @brief Tells whether the bytes of one access lie in Device memory.
 *
 * Maps the bytes with FirmwareMemoryMap, which answers the memory type the
 * kernel picks for their pages, and removes the mapping again. This is the
 * question the kernel's handler asks its classifier.
 *
 * @return 1 for Device memory, 0 for Normal memory or when the kernel refuses
 *         the bytes. The default handler then fails to map them as well, and
 *         reports that itself.
 */
static int
__IsDeviceMemory(
    ACPI_PHYSICAL_ADDRESS address,
    UINT32                bytes)
{
    OSFirmwareMemoryRequest_t request = { .Physical = address, .Length = bytes };
    OSFirmwareMemoryMapping_t mapping;
    oserr_t                   status;

    status = FirmwareMemoryMap(&request, &mapping);
    if (status != OS_EOK) {
        return 0;
    }

    status = FirmwareMemoryUnmap(mapping.Address, mapping.Length);
    if (status != OS_EOK) {
        ERROR("ACPI SystemMemory: unmapping the probe of 0x%llx failed: %u",
              (unsigned long long)address, status);
    }
    return mapping.Kind == OSFIRMWAREMEMORY_DEVICE;
}

/**
 * @brief The SystemMemory operation region handler, which refuses unaligned
 * accesses to Device memory and passes everything else to ACPICA's default
 * handler (AcpiExSystemMemorySpaceHandler).
 *
 * The default handler accesses the region with one plain load or store of
 * BitWidth bits and does not check the address for alignment. An unaligned
 * access to Device memory raises an alignment fault on AArch64, which would
 * stop deviced. Normal memory allows unaligned accesses.
 *
 * An aligned access costs one compare. For an unaligned access the kernel is
 * asked about the bytes (__IsDeviceMemory). If they are Device memory, the
 * access is refused. In every other case, including a refusal by the kernel,
 * the default handler runs and returns its own result. Only AArch64 answers
 * Device memory today, so this only refuses accesses there.
 *
 * @param Function       ACPI_READ or ACPI_WRITE.
 * @param Address        The physical address of the access.
 * @param BitWidth       The access width in bits. ACPICA passes 8, 16, 32 or 64.
 * @param Value          The value to write, or receives the value read.
 * @param HandlerContext Not used, passed on to the default handler.
 * @param RegionContext  The context AcpiEvSystemMemoryRegionSetup created for
 *                       the region, passed on to the default handler.
 * @return AE_AML_ALIGNMENT if the access is unaligned and covers Device
 *         memory, otherwise the result of the default handler.
 */
static ACPI_STATUS
__SystemMemoryHandler(
    UINT32                Function,
    ACPI_PHYSICAL_ADDRESS Address,
    UINT32                BitWidth,
    UINT64*               Value,
    void*                 HandlerContext,
    void*                 RegionContext)
{
    UINT32 bytes = BitWidth / 8;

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

    if (__IsDeviceMemory(Address, bytes)) {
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
