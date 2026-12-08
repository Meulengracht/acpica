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
 * The userspace OS layer of ACPICA (libacpi-user), part 1 of 3: setup,
 * memory allocation, locks, semaphores, time, output, I/O ports and the
 * entry points later stages fill in. deviced links it
 * (docs/acpi-device-bus-design.md). osvaliumem.c maps physical memory and
 * osvaliutbl.c finds the tables.
 *
 * AcpiOsExecute, AcpiOsWaitEventsComplete and PCI configuration space go to
 * deviced's AML thread and ECAM code (acvaliu.h) in a build where deviced
 * runs the AML interpreter. In a build where the kernel runs it, they fail
 * with an error line, as deviced must not run AML there.
 *
 * Entry points that are not built yet fail with an error line that names
 * the stage that builds them:
 * - Interrupts (the SCI on x86): stage A4.
 * - AcpiOsEnterSleep: stage A4.
 */

#include <acpi.h>
#include <accommon.h>
#include <acvaliu.h>
#include <ddk/io.h>
#include <os/syslog.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <threads.h>
#include <time.h>

#define _COMPONENT ACPI_OS_SERVICES
ACPI_MODULE_NAME("vali_user_interface")

/**
 * A counting semaphore built on a mutex and a condition variable. Units is
 * the number of units that can be taken now, and never exceeds MaxUnits.
 * Locks (AcpiOsCreateLock) and ACPICA's mutexes are semaphores with one unit.
 */
struct __Semaphore {
    mtx_t  Lock;
    cnd_t  Signal;
    UINT32 Units;
    UINT32 MaxUnits;
};

/**
 * One range of I/O ports that AML used, registered with the kernel and
 * acquired the first time an access fell inside it.
 */
struct __PortWindow {
    DeviceIo_t Io;
};

// ACPICA prints one message in several pieces, so the pieces are collected
// here and logged one line at a time.
static char   g_outputLine[512];
static size_t g_outputLength;

// The port ranges registered so far. g_portLock guards the list. ACPICA can
// read ports from more than one thread.
static mtx_t                g_portLock;
static struct __PortWindow* g_portWindows;
static size_t               g_portWindowCount;

// Line prefixes of ACPICA's error reports (AcpiError, AcpiBiosError and
// AcpiException). Lines that start with one of them are logged as warnings,
// everything else at debug level. The kernel OS layer uses the same rule.
static const char* const g_errorPrefixes[] = {
    "ACPI Error",
    "Firmware Error",
    "ACPI Exception"
};

ACPI_STATUS
AcpiOsInitialize(void)
{
    int status;

    status = mtx_init(&g_portLock, mtx_plain);
    if (status != thrd_success) {
        ERROR("AcpiOsInitialize: creating the port lock failed (%i)", status);
        return AE_NO_MEMORY;
    }
    return AE_OK;
}

ACPI_STATUS
AcpiOsTerminate(void)
{
    return AE_OK;
}

void*
AcpiOsAllocate(
    ACPI_SIZE Size)
{
    return malloc(Size);
}

void
AcpiOsFree(
    void* Memory)
{
    free(Memory);
}

ACPI_THREAD_ID
AcpiOsGetThreadId(void)
{
    // ACPICA uses the ID to tell which thread holds a mutex. Zero would read
    // as "no owner" in some checks, so the ID is never zero.
    return (ACPI_THREAD_ID)(uintptr_t)thrd_current() + 1;
}

/******************************************************************************
 * Semaphores and locks
 *****************************************************************************/

ACPI_STATUS
AcpiOsCreateSemaphore(
    UINT32          MaxUnits,
    UINT32          InitialUnits,
    ACPI_SEMAPHORE* OutHandle)
{
    struct __Semaphore* semaphore;

    if (OutHandle == NULL || MaxUnits == 0 || InitialUnits > MaxUnits) {
        return AE_BAD_PARAMETER;
    }

    semaphore = malloc(sizeof(struct __Semaphore));
    if (semaphore == NULL) {
        return AE_NO_MEMORY;
    }
    if (mtx_init(&semaphore->Lock, mtx_plain) != thrd_success) {
        free(semaphore);
        return AE_NO_MEMORY;
    }
    if (cnd_init(&semaphore->Signal) != thrd_success) {
        mtx_destroy(&semaphore->Lock);
        free(semaphore);
        return AE_NO_MEMORY;
    }
    semaphore->Units    = InitialUnits;
    semaphore->MaxUnits = MaxUnits;
    *OutHandle = semaphore;
    return AE_OK;
}

ACPI_STATUS
AcpiOsDeleteSemaphore(
    ACPI_SEMAPHORE Handle)
{
    struct __Semaphore* semaphore = Handle;

    if (semaphore == NULL) {
        return AE_BAD_PARAMETER;
    }
    cnd_destroy(&semaphore->Signal);
    mtx_destroy(&semaphore->Lock);
    free(semaphore);
    return AE_OK;
}

/**
 * @brief Takes Units units from a semaphore, waiting at most Timeout
 * milliseconds for them.
 *
 * Timeout 0 never waits, and ACPI_WAIT_FOREVER (0xFFFF) waits without a
 * limit. Any other value waits until that many milliseconds have passed on
 * the UTC clock, the clock cnd_timedwait counts in.
 *
 * @return AE_OK when the units were taken. AE_TIME when they were not
 *         available within the time limit. AE_BAD_PARAMETER for a missing
 *         semaphore or more units than it can ever hold.
 */
ACPI_STATUS
AcpiOsWaitSemaphore(
    ACPI_SEMAPHORE Handle,
    UINT32         Units,
    UINT16         Timeout)
{
    struct __Semaphore* semaphore = Handle;
    struct timespec     deadline;
    ACPI_STATUS         result = AE_OK;
    int                 status;

    if (semaphore == NULL || Units == 0 || Units > semaphore->MaxUnits) {
        return AE_BAD_PARAMETER;
    }

    if (Timeout != 0 && Timeout != ACPI_WAIT_FOREVER) {
        if (timespec_get(&deadline, TIME_UTC) != TIME_UTC) {
            ERROR("AcpiOsWaitSemaphore: reading the UTC clock failed");
            return AE_ERROR;
        }
        deadline.tv_sec  += Timeout / 1000;
        deadline.tv_nsec += (long)(Timeout % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec  += 1;
            deadline.tv_nsec -= 1000000000L;
        }
    }

    status = mtx_lock(&semaphore->Lock);
    if (status != thrd_success) {
        ERROR("AcpiOsWaitSemaphore: taking the semaphore lock failed (%i)", status);
        return AE_ERROR;
    }
    while (semaphore->Units < Units) {
        if (Timeout == 0) {
            result = AE_TIME;
            break;
        }
        if (Timeout == ACPI_WAIT_FOREVER) {
            status = cnd_wait(&semaphore->Signal, &semaphore->Lock);
        } else {
            status = cnd_timedwait(&semaphore->Signal, &semaphore->Lock, &deadline);
        }
        if (status == thrd_timedout) {
            result = AE_TIME;
            break;
        }
        if (status != thrd_success) {
            ERROR("AcpiOsWaitSemaphore: waiting failed (%i)", status);
            result = AE_ERROR;
            break;
        }
    }
    if (result == AE_OK) {
        semaphore->Units -= Units;
    }
    mtx_unlock(&semaphore->Lock);
    return result;
}

ACPI_STATUS
AcpiOsSignalSemaphore(
    ACPI_SEMAPHORE Handle,
    UINT32         Units)
{
    struct __Semaphore* semaphore = Handle;
    int                 status;

    if (semaphore == NULL || Units == 0) {
        return AE_BAD_PARAMETER;
    }

    status = mtx_lock(&semaphore->Lock);
    if (status != thrd_success) {
        ERROR("AcpiOsSignalSemaphore: taking the semaphore lock failed (%i)", status);
        return AE_ERROR;
    }
    if (Units > semaphore->MaxUnits - semaphore->Units) {
        mtx_unlock(&semaphore->Lock);
        ERROR("AcpiOsSignalSemaphore: %u units would exceed the maximum of %u", Units, semaphore->MaxUnits);
        return AE_LIMIT;
    }
    semaphore->Units += Units;
    cnd_broadcast(&semaphore->Signal);
    mtx_unlock(&semaphore->Lock);
    return AE_OK;
}

ACPI_STATUS
AcpiOsCreateLock(
    ACPI_SPINLOCK* OutHandle)
{
    return AcpiOsCreateSemaphore(1, 1, OutHandle);
}

void
AcpiOsDeleteLock(
    ACPI_SPINLOCK Handle)
{
    ACPI_STATUS status = AcpiOsDeleteSemaphore(Handle);
    if (ACPI_FAILURE(status)) {
        ERROR("AcpiOsDeleteLock: deleting the lock failed (0x%x)", status);
    }
}

ACPI_CPU_FLAGS
AcpiOsAcquireLock(
    ACPI_SPINLOCK Handle)
{
    ACPI_STATUS status = AcpiOsWaitSemaphore(Handle, 1, ACPI_WAIT_FOREVER);
    if (ACPI_FAILURE(status)) {
        ERROR("AcpiOsAcquireLock: taking the lock failed (0x%x)", status);
    }
    return 0;
}

void
AcpiOsReleaseLock(
    ACPI_SPINLOCK  Handle,
    ACPI_CPU_FLAGS Flags)
{
    ACPI_STATUS status;

    (void)Flags;
    status = AcpiOsSignalSemaphore(Handle, 1);
    if (ACPI_FAILURE(status)) {
        ERROR("AcpiOsReleaseLock: releasing the lock failed (0x%x)", status);
    }
}

/******************************************************************************
 * Time
 *****************************************************************************/

/**
 * @brief Reads the monotonic clock in nanoseconds.
 */
static UINT64
__MonotonicNanoseconds(void)
{
    struct timespec now;

    if (timespec_get(&now, TIME_MONOTONIC) != TIME_MONOTONIC) {
        ERROR("AcpiOsGetTimer: reading the monotonic clock failed");
        return 0;
    }
    return (UINT64)now.tv_sec * 1000000000ULL + (UINT64)now.tv_nsec;
}

void
AcpiOsSleep(
    UINT64 Milliseconds)
{
    struct timespec duration = {
        .tv_sec  = (time_t)(Milliseconds / 1000),
        .tv_nsec = (long)(Milliseconds % 1000) * 1000000L
    };
    int status;

    status = thrd_sleep(&duration, NULL);
    if (status != 0) {
        ERROR("AcpiOsSleep: sleeping %llu ms failed (%i)", (unsigned long long)Milliseconds, status);
    }
}

void
AcpiOsStall(
    UINT32 Microseconds)
{
    UINT64 end = __MonotonicNanoseconds() + (UINT64)Microseconds * 1000ULL;

    // A stall must not give up the CPU, so it waits in a loop.
    while (__MonotonicNanoseconds() < end) { }
}

UINT64
AcpiOsGetTimer(void)
{
    // ACPICA counts in 100 nanosecond units.
    return __MonotonicNanoseconds() / 100;
}

/******************************************************************************
 * Output
 *****************************************************************************/

// Logs the collected line and empties it. An empty line is dropped.
static void
__FlushOutputLine(void)
{
    if (g_outputLength == 0) {
        return;
    }

    g_outputLine[g_outputLength] = '\0';
    g_outputLength = 0;
    for (size_t i = 0; i < sizeof(g_errorPrefixes) / sizeof(g_errorPrefixes[0]); i++) {
        if (!strncmp(g_outputLine, g_errorPrefixes[i], strlen(g_errorPrefixes[i]))) {
            WARNING("%s", g_outputLine);
            return;
        }
    }
    DEBUG("%s", g_outputLine);
}

void ACPI_INTERNAL_VAR_XFACE
AcpiOsPrintf(
    const char* Format,
    ...)
{
    va_list arguments;

    va_start(arguments, Format);
    AcpiOsVprintf(Format, arguments);
    va_end(arguments);
}

void
AcpiOsVprintf(
    const char* Format,
    va_list     Args)
{
    char   buffer[sizeof(g_outputLine)];
    int    bytesFormatted;
    size_t length;
    int    cut = 0;

    // vsnprintf returns the full length even when it had to cut the text.
    // Text that does not fit in one buffer is cut, and the cut is marked
    // with "...". A cut text also ends its line, as its newline may have
    // been cut off.
    bytesFormatted = vsnprintf(buffer, sizeof(buffer), Format, Args);
    if (bytesFormatted < 0) {
        return;
    }

    length = (size_t)bytesFormatted;
    if (length >= sizeof(buffer)) {
        length = sizeof(buffer) - 1;
        memcpy(&buffer[length - 3], "...", 3);
        cut = 1;
    }

    for (size_t i = 0; i < length; i++) {
        if (buffer[i] == '\n') {
            __FlushOutputLine();
            continue;
        }

        // A line longer than the buffer is logged in parts. The last byte
        // is kept for the terminating zero.
        if (g_outputLength == sizeof(g_outputLine) - 1) {
            __FlushOutputLine();
        }
        g_outputLine[g_outputLength++] = buffer[i];
    }

    if (cut) {
        __FlushOutputLine();
    }
}

void
AcpiOsRedirectOutput(
    void* Destination)
{
    (void)Destination;
}

ACPI_STATUS
AcpiOsSignal(
    UINT32 Function,
    void*  Info)
{
    ACPI_SIGNAL_FATAL_INFO* fatal = Info;

    // AML Fatal opcodes and breakpoints. Both are logged and the interpreter
    // goes on, as a fault in AML must not stop deviced.
    if (Function == ACPI_SIGNAL_FATAL && fatal != NULL) {
        ERROR("AcpiOsSignal: AML Fatal, type 0x%x code 0x%x argument 0x%x",
              fatal->Type, fatal->Code, fatal->Argument);
    } else if (Function == ACPI_SIGNAL_BREAKPOINT) {
        WARNING("AcpiOsSignal: AML breakpoint: %s", Info != NULL ? (const char*)Info : "");
    }
    return AE_OK;
}

void
AcpiOsTracePoint(
    ACPI_TRACE_EVENT_TYPE Type,
    BOOLEAN               Begin,
    UINT8*                Aml,
    char*                 Pathname)
{
    (void)Type;
    (void)Begin;
    (void)Aml;
    (void)Pathname;
}

/******************************************************************************
 * I/O ports (SystemIO regions, PM1 and GPE registers on x86)
 *****************************************************************************/

/**
 * @brief Finds the registered port window that holds the bytes
 * [port, port + bytes), or registers one for exactly these bytes.
 *
 * The kernel lets a process use a port only after the process registered
 * and acquired a range that holds it, and refuses a range that overlaps a
 * range registered before. So a window is registered the first time AML uses
 * its ports, and reused after that. An access that only partly overlaps a
 * window can't get a window of its own and is refused. The caller holds
 * g_portLock.
 *
 * @param port      First port of the access.
 * @param bytes     Width of the access in bytes (1, 2 or 4).
 * @param windowOut Receives the window.
 * @return AE_OK, AE_AML_ILLEGAL_ADDRESS for a partial overlap, AE_NO_MEMORY
 *         when the list can't grow, or AE_ACCESS when the kernel refuses
 *         the range.
 */
static ACPI_STATUS
__FindPortWindow(
    ACPI_IO_ADDRESS       port,
    UINT32                bytes,
    struct __PortWindow** windowOut)
{
    struct __PortWindow* windows;
    struct __PortWindow  window = { 0 };
    ACPI_IO_ADDRESS      base;
    ACPI_IO_ADDRESS      end;
    oserr_t              status;

    for (size_t i = 0; i < g_portWindowCount; i++) {
        base = g_portWindows[i].Io.Access.Port.Base;
        end = base + g_portWindows[i].Io.Access.Port.Length;
        if (port >= base && port + bytes <= end) {
            *windowOut = &g_portWindows[i];
            return AE_OK;
        }
        if (port < end && base < port + bytes) {
            WARNING("ACPI ports: ports 0x%x-0x%x only partly overlap the registered ports 0x%x-0x%x",
                    (unsigned int)port, (unsigned int)(port + bytes - 1), (unsigned int)base,
                    (unsigned int)(end - 1));
            return AE_AML_ILLEGAL_ADDRESS;
        }
    }

    windows = realloc(g_portWindows, (g_portWindowCount + 1) * sizeof(struct __PortWindow));
    if (windows == NULL) {
        ERROR("ACPI ports: no memory for the window of ports 0x%x-0x%x",
              (unsigned int)port, (unsigned int)(port + bytes - 1));
        return AE_NO_MEMORY;
    }
    g_portWindows = windows;

    status = DeviceIoCreatePort(&window.Io, (uint16_t)port, bytes);
    if (status != OS_EOK) {
        WARNING("ACPI ports: registering ports 0x%x-0x%x failed: %u",
                (unsigned int)port, (unsigned int)(port + bytes - 1), status);
        return AE_ACCESS;
    }

    status = DeviceIoAcquire(&window.Io);
    if (status != OS_EOK) {
        WARNING("ACPI ports: acquiring ports 0x%x-0x%x failed: %u",
                (unsigned int)port, (unsigned int)(port + bytes - 1), status);
        status = DeviceIoDestroy(&window.Io);
        if (status != OS_EOK) {
            ERROR("ACPI ports: releasing the registration of ports 0x%x failed: %u",
                  (unsigned int)port, status);
        }
        return AE_ACCESS;
    }

    g_portWindows[g_portWindowCount] = window;
    *windowOut = &g_portWindows[g_portWindowCount++];
    return AE_OK;
}

/**
 * @brief Checks one port access and finds its window.
 *
 * Widths of 8, 16 and 32 bits are accepted. The access must lie within the
 * 64 KiB port space. ACPICA has already refused the legacy ports in
 * AcpiProtectedPorts (hwvalid.c) before it gets here.
 */
static ACPI_STATUS
__PreparePortAccess(
    ACPI_IO_ADDRESS       address,
    UINT32                width,
    struct __PortWindow** windowOut)
{
    UINT32      bytes = width / 8;
    ACPI_STATUS status;

    if (width != 8 && width != 16 && width != 32) {
        ERROR("ACPI ports: port 0x%x has an unsupported width of %u bits", (unsigned int)address, width);
        return AE_BAD_PARAMETER;
    }
    if (address > 0x10000 - bytes) {
        ERROR("ACPI ports: port 0x%llx (%u bits) is outside the port space",
              (unsigned long long)address, width);
        return AE_BAD_ADDRESS;
    }
#if defined(__i386__) || defined(__amd64__)
    if (mtx_lock(&g_portLock) != thrd_success) {
        ERROR("ACPI ports: taking the port lock failed");
        return AE_ERROR;
    }
    status = __FindPortWindow(address, bytes, windowOut);
    mtx_unlock(&g_portLock);
#else
    ERROR("ACPI ports: port 0x%x was used, this architecture has no I/O ports", (unsigned int)address);
    status = AE_SUPPORT;
#endif
    return status;
}

ACPI_STATUS
AcpiOsReadPort(
    ACPI_IO_ADDRESS Address,
    UINT32*         Value,
    UINT32          Width)
{
    struct __PortWindow* window;
    ACPI_STATUS          status;

    *Value = 0;
    status = __PreparePortAccess(Address, Width, &window);
    if (ACPI_FAILURE(status)) {
        return status;
    }
    *Value = (UINT32)DeviceIoRead(&window->Io, Address - window->Io.Access.Port.Base, Width / 8);
    return AE_OK;
}

ACPI_STATUS
AcpiOsWritePort(
    ACPI_IO_ADDRESS Address,
    UINT32          Value,
    UINT32          Width)
{
    struct __PortWindow* window;
    ACPI_STATUS          status;
    oserr_t              oserr;

    status = __PreparePortAccess(Address, Width, &window);
    if (ACPI_FAILURE(status)) {
        return status;
    }
    oserr = DeviceIoWrite(&window->Io, Address - window->Io.Access.Port.Base, Value, Width / 8);
    if (oserr != OS_EOK) {
        ERROR("ACPI ports: writing port 0x%x failed: %u", (unsigned int)Address, oserr);
        return AE_ERROR;
    }
    return AE_OK;
}

/******************************************************************************
 * PCI configuration space and deferred work. deviced serves them when it
 * runs the AML interpreter.
 *****************************************************************************/

ACPI_STATUS
AcpiOsReadPciConfiguration(
    ACPI_PCI_ID* PciId,
    UINT32       Reg,
    UINT64*      Value,
    UINT32       Width)
{
    *Value = 0;
#if defined(__OSCONFIG_ACPI_INTERPRETER_DEVICED)
    return AcpiPciConfig(PciId, Reg, Value, Width, 0);
#else
    ERROR("AcpiOsReadPciConfiguration: %u:%u:%u.%u register 0x%x: AML runs in the kernel in this build",
          PciId->Segment, PciId->Bus, PciId->Device, PciId->Function, Reg);
    (void)Width;
    return AE_NOT_IMPLEMENTED;
#endif
}

ACPI_STATUS
AcpiOsWritePciConfiguration(
    ACPI_PCI_ID* PciId,
    UINT32       Reg,
    UINT64       Value,
    UINT32       Width)
{
#if defined(__OSCONFIG_ACPI_INTERPRETER_DEVICED)
    return AcpiPciConfig(PciId, Reg, &Value, Width, 1);
#else
    ERROR("AcpiOsWritePciConfiguration: %u:%u:%u.%u register 0x%x: AML runs in the kernel in this build",
          PciId->Segment, PciId->Bus, PciId->Device, PciId->Function, Reg);
    (void)Value;
    (void)Width;
    return AE_NOT_IMPLEMENTED;
#endif
}

ACPI_STATUS
AcpiOsExecute(
    ACPI_EXECUTE_TYPE      Type,
    ACPI_OSD_EXEC_CALLBACK Function,
    void*                  Context)
{
#if defined(__OSCONFIG_ACPI_INTERPRETER_DEVICED)
    return AcpiAmlQueueWork(Type, Function, Context);
#else
    ERROR("AcpiOsExecute: work of type %u: AML runs in the kernel in this build", Type);
    (void)Function;
    (void)Context;
    return AE_NOT_IMPLEMENTED;
#endif
}

void
AcpiOsWaitEventsComplete(void)
{
#if defined(__OSCONFIG_ACPI_INTERPRETER_DEVICED)
    AcpiAmlWaitWork();
#else
    // AcpiOsExecute queues nothing in this build, so there is nothing to wait for.
#endif
}

/******************************************************************************
 * Entry points of later stages. Each fails with an error line.
 *****************************************************************************/

ACPI_STATUS
AcpiOsInstallInterruptHandler(
    UINT32            InterruptNumber,
    ACPI_OSD_HANDLER  ServiceRoutine,
    void*             Context)
{
    ERROR("AcpiOsInstallInterruptHandler: interrupt %u: the SCI comes with stage A4", InterruptNumber);
    (void)ServiceRoutine;
    (void)Context;
    return AE_NOT_IMPLEMENTED;
}

ACPI_STATUS
AcpiOsRemoveInterruptHandler(
    UINT32            InterruptNumber,
    ACPI_OSD_HANDLER  ServiceRoutine)
{
    (void)InterruptNumber;
    (void)ServiceRoutine;
    return AE_NOT_EXIST;
}

ACPI_STATUS
AcpiOsEnterSleep(
    UINT8  SleepState,
    UINT32 RegaValue,
    UINT32 RegbValue)
{
    ERROR("AcpiOsEnterSleep: sleep state %u: sleep comes with stage A4", SleepState);
    (void)RegaValue;
    (void)RegbValue;
    return AE_NOT_IMPLEMENTED;
}
