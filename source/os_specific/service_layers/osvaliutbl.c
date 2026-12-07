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
 * The userspace OS layer of ACPICA (libacpi-user), part 3 of 3: the root of
 * the tables. The kernel found the RSDP at boot and gives its physical
 * address through FirmwareQuery (docs/acpi-device-bus-design.md, D4).
 * ACPICA then reads every table from physical memory through
 * AcpiOsMapMemory. Nothing is overridden.
 */

#include <acpi.h>
#include <accommon.h>
#include <ddk/firmware.h>
#include <os/syslog.h>

ACPI_PHYSICAL_ADDRESS
AcpiOsGetRootPointer(void)
{
    OSFirmwareInfo_t info;
    oserr_t          status;

    status = FirmwareQuery(&info);
    if (status != OS_EOK) {
        ERROR("AcpiOsGetRootPointer: FirmwareQuery failed: %u", status);
        return 0;
    }
    
    if (!(info.Available & OSFIRMWARE_ACPI) || info.Acpi.RsdpAddress == 0) {
        WARNING("AcpiOsGetRootPointer: the kernel knows no ACPI tables");
        return 0;
    }
    return (ACPI_PHYSICAL_ADDRESS)info.Acpi.RsdpAddress;
}

ACPI_STATUS
AcpiOsPredefinedOverride(
    const ACPI_PREDEFINED_NAMES* InitVal,
    ACPI_STRING*                 NewVal)
{
    if (InitVal == NULL || NewVal == NULL) {
        return AE_BAD_PARAMETER;
    }

    *NewVal = NULL;
    return AE_OK;
}

ACPI_STATUS
AcpiOsTableOverride(
    ACPI_TABLE_HEADER*  ExistingTable,
    ACPI_TABLE_HEADER** NewTable)
{
    if (ExistingTable == NULL || NewTable == NULL) {
        return AE_BAD_PARAMETER;
    }

    *NewTable = NULL;
    return AE_OK;
}

ACPI_STATUS
AcpiOsPhysicalTableOverride(
    ACPI_TABLE_HEADER*     ExistingTable,
    ACPI_PHYSICAL_ADDRESS* NewAddress,
    UINT32*                NewTableLength)
{
    if (ExistingTable == NULL || NewAddress == NULL || NewTableLength == NULL) {
        return AE_BAD_PARAMETER;
    }

    *NewAddress = 0;
    *NewTableLength = 0;
    return AE_OK;
}
