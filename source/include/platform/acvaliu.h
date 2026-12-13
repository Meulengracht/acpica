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
 * Calls of the userspace OS layer of ACPICA (libacpi-user) that ACPICA
 * itself does not declare. Include after <acpi.h>.
 */

#ifndef __ACVALIU_H__
#define __ACVALIU_H__

/**
 * @brief Installs the SystemMemory operation region handler of the userspace
 * OS layer (osvaliumem.c) at the namespace root.
 *
 * The handler refuses an unaligned access to Device memory and passes every
 * other access to ACPICA's default handler, as the kernel's handler does. Only
 * code that loads the namespace calls this, after AcpiInitializeSubsystem and
 * before AcpiLoadTables. No stage before A3 does.
 *
 * @return AE_OK, or the error of AcpiInstallAddressSpaceHandler, which is
 *         also logged.
 */
ACPI_STATUS
AcpiOsInstallSystemMemoryHandler(void);

/*
 * The calls below are not part of the layer. The program that runs the AML
 * thread implements them (deviced, services/deviced/firmware/acpi), and the
 * layer calls them for PCI configuration space, deferred work and the SCI.
 */

/**
 * @brief Queues deferred work from ACPICA (AcpiOsExecute) for the AML thread,
 * which runs it between its requests. ACPICA queues notify handlers this way.
 *
 * @param type     The kind of work, for the log.
 * @param function The work. Runs on the AML thread.
 * @param context  Passed to function.
 * @return AE_OK, AE_BAD_PARAMETER for a missing function, AE_NO_MEMORY, or
 *         AE_NOT_EXIST when the AML thread is not running.
 */
ACPI_STATUS
AcpiAmlQueueWork(
    ACPI_EXECUTE_TYPE      type,
    ACPI_OSD_EXEC_CALLBACK function,
    void*                  context);

/**
 * @brief Returns when all work queued with AcpiAmlQueueWork has run
 * (AcpiOsWaitEventsComplete). On the AML thread itself the queued work runs
 * inside this call.
 */
void
AcpiAmlWaitWork(void);

/**
 * @brief Reads or writes PCI configuration space for AML, through the ECAM
 * windows of the MCFG. Accesses that are invalid or that no window covers
 * never touch hardware.
 *
 * @param id    ACPICA's segment, bus, device and function.
 * @param reg   Byte offset in the function's configuration space.
 * @param value The value to write, or receives the value read.
 * @param width Access size (8, 16 or 32 bits).
 * @param write Non-zero for a write.
 * @return ACPICA status.
 */
ACPI_STATUS
AcpiPciConfig(
    ACPI_PCI_ID* id,
    UINT32       reg,
    UINT64*      value,
    UINT32       width,
    int          write);

/**
 * @brief Does a port access that falls in a PM1 or GPE event block of the
 * SCI (services/deviced/firmware/acpi/sci.c). The SCI's fast handler masks
 * enable bits in hardware, so reads of an enable register answer the value
 * ACPICA wrote, and writes keep the masked bits off.
 *
 * @param address First port of the access.
 * @param width   Access width in bits (8, 16 or 32).
 * @param value   The value to write, or receives the value read.
 * @param write   Non-zero for a write.
 * @return AE_OK when done, AE_NOT_FOUND when the access is not in an event
 *         block or the SCI is not set up (the layer then does the access
 *         itself), AE_AML_ILLEGAL_ADDRESS when it only partly lies in one,
 *         or AE_ERROR.
 */
ACPI_STATUS
AcpiSciPortAccess(
    ACPI_IO_ADDRESS address,
    UINT32          width,
    UINT32*         value,
    int             write);

/**
 * @brief Installs ACPICA's SCI handler (AcpiOsInstallInterruptHandler). The
 * SCI job runs it each time the SCI fires.
 *
 * @param interruptNumber Must be the SCI of the FADT.
 * @param routine         ACPICA's SCI handler.
 * @param context         Passed to routine.
 * @return AE_OK, AE_BAD_PARAMETER for another interrupt or a missing
 *         routine, AE_ALREADY_EXISTS, or AE_NOT_EXIST when the SCI is not
 *         set up.
 */
ACPI_STATUS
AcpiSciInstallHandler(
    UINT32           interruptNumber,
    ACPI_OSD_HANDLER routine,
    void*            context);

/**
 * @brief Removes ACPICA's SCI handler (AcpiOsRemoveInterruptHandler) and
 * waits until the SCI job no longer runs it.
 *
 * @return AE_OK, or AE_NOT_EXIST when that routine is not installed.
 */
ACPI_STATUS
AcpiSciRemoveHandler(
    UINT32           interruptNumber,
    ACPI_OSD_HANDLER routine);

/**
 * @brief Returns when the SCI job does not run ACPICA's SCI handler. Part of
 * AcpiOsWaitEventsComplete. Returns at once on the SCI job itself and when
 * there is no SCI.
 */
void
AcpiSciWaitIdle(void);

#endif //!__ACVALIU_H__
