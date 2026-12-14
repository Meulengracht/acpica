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
 * AcpiOsExecute, AcpiOsWaitEventsComplete, PCI configuration space, the
 * SCI (AcpiOsInstallInterruptHandler) and port accesses to the PM1 and GPE
 * event blocks go to deviced (acvaliu.h).
 *
 * AcpiOsEnterSleep is not built. The kernel writes the sleep registers
 * itself, so ACPICA never calls it.
 */

#include <acpi.h>
#include <accommon.h>
#include <acvaliu.h>
#include <ddk/io.h>
#include <errno.h>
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
 * the monotonic clock. The wait uses usched_cnd_timedwait, which <threads.h>
 * declares on Vali and which takes a TIME_MONOTONIC deadline. The C11
 * cnd_timedwait takes a TIME_UTC time, and a change of the wall clock between
 * two waits of the loop below would end the wait early.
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
        if (timespec_get(&deadline, TIME_MONOTONIC) != TIME_MONOTONIC) {
            ERROR("AcpiOsWaitSemaphore: reading the monotonic clock failed");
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
            if (status != thrd_success) {
                ERROR("AcpiOsWaitSemaphore: waiting failed (%i)", status);
                result = AE_ERROR;
                break;
            }
            continue;
        }

        // usched_cnd_timedwait returns -1 with errno ETIME when the deadline
        // passed, and the mutex is held again in either case.
        if (usched_cnd_timedwait(&semaphore->Signal, &semaphore->Lock, &deadline) != 0) {
            if (errno == ETIME) {
                result = AE_TIME;
                break;
            }
            ERROR("AcpiOsWaitSemaphore: waiting failed (errno %i)", errno);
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
    // The PM1 and GPE event blocks belong to the SCI, which keeps their
    // enable registers in step with its fast handler.
    status = AcpiSciPortAccess(Address, Width, Value, 0);
    if (status != AE_NOT_FOUND) {
        return status;
    }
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

    // See AcpiOsReadPort.
    status = AcpiSciPortAccess(Address, Width, &Value, 1);
    if (status != AE_NOT_FOUND) {
        return status;
    }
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
 * The global lock of the FACS (x86). ACPICA calls these through
 * ACPI_ACQUIRE_GLOBAL_LOCK and ACPI_RELEASE_GLOBAL_LOCK (acvali.h).
 *****************************************************************************/

#if defined(__i386__) || defined(__amd64__)
// The lock field of the FACS (ACPI 6.5, 5.2.10.1). Bit 1 says the lock is
// held, bit 0 that the other side waits for it. The FACS is 64-byte
// aligned, so the field is aligned too.
#define __GLOBAL_LOCK_PENDING 0x1U
#define __GLOBAL_LOCK_HELD    0x2U

static UINT32*
__GlobalLockField(
    void* Facs)
{
    return (UINT32*)((UINT8*)Facs + ACPI_OFFSET(ACPI_TABLE_FACS, GlobalLock));
}

/**
 * @brief Tries to take the global lock, as ACPI 6.5, 5.2.10.1 describes and
 * Linux's __acpi_acquire_global_lock does. When firmware holds the lock, the
 * pending bit is set, so firmware raises the global lock event (GBL_STS)
 * when it gives the lock back.
 *
 * @return Non-zero when the lock was taken, 0 when it is held and marked
 *         pending.
 */
unsigned char
AcpiOsAcquireGlobalLock(
    void* Facs)
{
    UINT32* lock = __GlobalLockField(Facs);
    UINT32  old;
    UINT32  new;

    old = __atomic_load_n(lock, __ATOMIC_SEQ_CST);
    do {
        new = (old & ~(__GLOBAL_LOCK_HELD | __GLOBAL_LOCK_PENDING)) | __GLOBAL_LOCK_HELD;
        if (old & __GLOBAL_LOCK_HELD) {
            new |= __GLOBAL_LOCK_PENDING;
        }
    } while (!__atomic_compare_exchange_n(lock, &old, new, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
    return !(old & __GLOBAL_LOCK_HELD);
}

/**
 * @brief Gives the global lock back, as Linux's __acpi_release_global_lock
 * does.
 *
 * @return Non-zero when firmware waits for the lock. ACPICA then writes
 *         GBL_RLS, so firmware gets its event.
 */
unsigned char
AcpiOsReleaseGlobalLock(
    void* Facs)
{
    UINT32* lock = __GlobalLockField(Facs);
    UINT32  old;
    UINT32  new;

    old = __atomic_load_n(lock, __ATOMIC_SEQ_CST);
    do {
        new = old & ~(__GLOBAL_LOCK_HELD | __GLOBAL_LOCK_PENDING);
    } while (!__atomic_compare_exchange_n(lock, &old, new, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
    return (old & __GLOBAL_LOCK_PENDING) != 0;
}
#endif

/******************************************************************************
 * PCI configuration space, deferred work and the SCI. deviced serves them
 * (acvaliu.h).
 *****************************************************************************/

ACPI_STATUS
AcpiOsReadPciConfiguration(
    ACPI_PCI_ID* PciId,
    UINT32       Reg,
    UINT64*      Value,
    UINT32       Width)
{
    *Value = 0;
    return AcpiPciConfig(PciId, Reg, Value, Width, 0);
}

ACPI_STATUS
AcpiOsWritePciConfiguration(
    ACPI_PCI_ID* PciId,
    UINT32       Reg,
    UINT64       Value,
    UINT32       Width)
{
    return AcpiPciConfig(PciId, Reg, &Value, Width, 1);
}

ACPI_STATUS
AcpiOsExecute(
    ACPI_EXECUTE_TYPE      Type,
    ACPI_OSD_EXEC_CALLBACK Function,
    void*                  Context)
{
    return AcpiAmlQueueWork(Type, Function, Context);
}

void
AcpiOsWaitEventsComplete(void)
{
    // ACPICA's SCI handler first, as it may queue more work.
    AcpiSciWaitIdle();
    AcpiAmlWaitWork();
}

ACPI_STATUS
AcpiOsInstallInterruptHandler(
    UINT32            InterruptNumber,
    ACPI_OSD_HANDLER  ServiceRoutine,
    void*             Context)
{
    return AcpiSciInstallHandler(InterruptNumber, ServiceRoutine, Context);
}

ACPI_STATUS
AcpiOsRemoveInterruptHandler(
    UINT32            InterruptNumber,
    ACPI_OSD_HANDLER  ServiceRoutine)
{
    return AcpiSciRemoveHandler(InterruptNumber, ServiceRoutine);
}

/******************************************************************************
 * Entry points that are not built. Each fails with an error line.
 *****************************************************************************/

ACPI_STATUS
AcpiOsEnterSleep(
    UINT8  SleepState,
    UINT32 RegaValue,
    UINT32 RegbValue)
{
    ERROR("AcpiOsEnterSleep: sleep state %u: the kernel enters sleep states itself", SleepState);
    (void)RegaValue;
    (void)RegbValue;
    return AE_NOT_IMPLEMENTED;
}
