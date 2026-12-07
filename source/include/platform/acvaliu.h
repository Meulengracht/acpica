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

#endif //!__ACVALIU_H__
