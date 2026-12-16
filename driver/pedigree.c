/*
 * agentlock.sys: the enforcing half of agentlock.
 *
 * It registers a process-creation callback and, for every process about to start, asks the user-mode policy service
 * (agentlock-svc) over a filter communication port whether to allow it. A "deny" answer sets CreationStatus, so the
 * process never runs. The policy itself lives entirely in the service.
 *
 * It is a file-system minifilter only to use the filter manager's communication port, which checks the security
 * descriptor of whoever connects (administrators and SYSTEM only). It filters no file operations.
 *
 * FAILS OPEN, deliberately, for the audit phase: if the service is not connected, does not answer within
 * AGENTLOCK_TIMEOUT_MS, or the message cannot be built, the process starts. See docs/driver.md.
 *
 * Design references: System Informer's KSystemInformer (informer_process.c, comms.c) and Rempart (process
 * notification plus FltSendMessage). No code is taken from either.
 */

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "protocol.h"

#define AGENTLOCK_TAG 'kLgA'
#define AGENTLOCK_TIMEOUT_MS 2000

static PFLT_FILTER gFilter;
static PFLT_PORT gServerPort;
static PFLT_PORT gClientPort;
static HANDLE gServicePid;
static BOOLEAN gNotifyRegistered;

DRIVER_INITIALIZE DriverEntry;

/* Copy a counted string into the message, truncated to `max` characters. Returns the characters copied. */
static USHORT CopyString(PWCHAR dest, USHORT max, PCUNICODE_STRING src)
{
    USHORT n;
    if (src == NULL || src->Buffer == NULL) {
        return 0;
    }
    n = src->Length / sizeof(WCHAR);
    if (n > max) {
        n = max;
    }
    RtlCopyMemory(dest, src->Buffer, n * sizeof(WCHAR));
    return n;
}

static VOID SendExit(HANDLE pid)
{
    AGENTLOCK_MESSAGE_HEADER msg;
    LARGE_INTEGER timeout;

    if (gClientPort == NULL) {
        return;
    }
    RtlZeroMemory(&msg, sizeof(msg));
    msg.Kind = AGENTLOCK_KIND_EXIT;
    msg.Pid = HandleToULong(pid);
    timeout.QuadPart = 0; /* Do not wait: an exit needs no answer, and may be dropped if the service is busy. */
    (VOID)FltSendMessage(gFilter, &gClientPort, &msg, sizeof(msg), NULL, NULL, &timeout);
}

static VOID ProcessNotify(PEPROCESS process, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    PAGENTLOCK_MESSAGE_HEADER msg;
    PWCHAR text;
    AGENTLOCK_REPLY reply;
    ULONG replyLength = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(process);

    if (info == NULL) {
        SendExit(pid);
        return;
    }
    /* No service: fail open. The service's own children are never asked about, so it cannot deadlock on itself. */
    if (gClientPort == NULL || info->CreatingThreadId.UniqueProcess == gServicePid) {
        return;
    }

    msg = (PAGENTLOCK_MESSAGE_HEADER)ExAllocatePool2(POOL_FLAG_PAGED, AGENTLOCK_MAX_MESSAGE, AGENTLOCK_TAG);
    if (msg == NULL) {
        return;
    }
    msg->Kind = AGENTLOCK_KIND_START;
    msg->Pid = HandleToULong(pid);
    msg->ParentPid = HandleToULong(info->ParentProcessId);
    msg->CreatorPid = HandleToULong(info->CreatingThreadId.UniqueProcess);
    text = (PWCHAR)(msg + 1);
    msg->ImageLength = CopyString(text, AGENTLOCK_MAX_IMAGE, info->ImageFileName);
    msg->CommandLineLength =
        CopyString(text + msg->ImageLength, AGENTLOCK_MAX_COMMAND_LINE, info->CommandLine);
    msg->CommandLineTruncated =
        info->CommandLine != NULL && info->CommandLine->Length / sizeof(WCHAR) > AGENTLOCK_MAX_COMMAND_LINE;

    RtlZeroMemory(&reply, sizeof(reply));
    timeout.QuadPart = -10000LL * AGENTLOCK_TIMEOUT_MS;
    status = FltSendMessage(gFilter, &gClientPort, msg,
                            (ULONG)(sizeof(*msg) + (msg->ImageLength + msg->CommandLineLength) * sizeof(WCHAR)),
                            &reply, &replyLength, &timeout);
    ExFreePoolWithTag(msg, AGENTLOCK_TAG);

    /* STATUS_TIMEOUT is a success code, so test for it explicitly: a late service means allow. */
    if (status == STATUS_SUCCESS && replyLength >= sizeof(reply) && reply.Verdict == AGENTLOCK_VERDICT_DENY) {
        info->CreationStatus = STATUS_ACCESS_DENIED;
    }
}

static NTSTATUS PortConnect(PFLT_PORT client, PVOID cookie, PVOID context, ULONG contextLength, PVOID *connectionCookie)
{
    UNREFERENCED_PARAMETER(cookie);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(contextLength);
    UNREFERENCED_PARAMETER(connectionCookie);
    /* Runs in the connecting process: remember it so its own children are not sent back to it. */
    gServicePid = PsGetCurrentProcessId();
    gClientPort = client;
    return STATUS_SUCCESS;
}

static VOID PortDisconnect(PVOID connectionCookie)
{
    UNREFERENCED_PARAMETER(connectionCookie);
    FltCloseClientPort(gFilter, &gClientPort);
    gServicePid = NULL;
}

static NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS flags)
{
    UNREFERENCED_PARAMETER(flags);
    if (gNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE);
        gNotifyRegistered = FALSE;
    }
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
    }
    FltUnregisterFilter(gFilter);
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,            /* flags */
    NULL,         /* contexts */
    NULL,         /* operation callbacks: none, no file filtering */
    FilterUnload,
};

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName = RTL_CONSTANT_STRING(AGENTLOCK_PORT_NAME);

    UNREFERENCED_PARAMETER(registryPath);

    status = FltRegisterFilter(driver, &gRegistration, &gFilter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Only administrators and SYSTEM may connect. */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        status = FltCreateCommunicationPort(gFilter, &gServerPort, &oa, NULL, PortConnect, PortDisconnect, NULL, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(gFilter);
    }
    if (NT_SUCCESS(status)) {
        /* Needs the image linked with /INTEGRITYCHECK. */
        status = PsSetCreateProcessNotifyRoutineEx(ProcessNotify, FALSE);
        gNotifyRegistered = NT_SUCCESS(status);
    }
    if (!NT_SUCCESS(status)) {
        if (gServerPort != NULL) {
            FltCloseCommunicationPort(gServerPort);
        }
        FltUnregisterFilter(gFilter);
    }
    return status;
}
