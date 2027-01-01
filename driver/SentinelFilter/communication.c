/*
 * communication.c — Filter communication port callbacks.
 *
 * Handles user-mode ↔ kernel-mode message passing:
 *   - User-mode → Kernel: MSG_ADD_BLOCK, MSG_REMOVE_BLOCK, MSG_QUERY_STATUS
 *   - Kernel → User-mode: MSG_BLOCK_EVENT (sent from SfPreCreate)
 *
 * Security: only one client at a time (the Sentinel service), enforced by
 * MaxConnections=1 in FltCreateCommunicationPort and DACL restricting to
 * admin/SYSTEM.
 *
 * Copyright (c) 2026 Sentinel Project. All rights reserved.
 */

#include <fltKernel.h>
#include "SentinelFilter.h"
#include "blocklist.h"

/* External globals from SentinelFilter.c. */
extern PFLT_FILTER     g_FilterHandle;
extern PFLT_PORT       g_ClientPort;
extern EX_RUNDOWN_REF  g_ClientPortRundown;
extern BLOCKLIST       g_Blocklist;
extern ULONG           g_TotalBlocks;

/* ----------------------------------------------------------------------- */
/* Connect callback                                                        */
/* ----------------------------------------------------------------------- */

NTSTATUS SfPortConnect(
    PFLT_PORT ClientPort,
    PVOID     ServerPortCookie,
    PVOID     ConnectionContext,
    ULONG     SizeOfContext,
    PVOID    *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionCookie);

    /* Store client port handle safely under rundown protection. */
    ExReInitializeRundownProtection(&g_ClientPortRundown);
    InterlockedExchangePointer((PVOID *)&g_ClientPort, ClientPort);

    DbgPrint("[SentinelFilter] User-mode client connected\n");
    return STATUS_SUCCESS;
}

/* ----------------------------------------------------------------------- */
/* Disconnect callback                                                     */
/* ----------------------------------------------------------------------- */

void SfPortDisconnect(PVOID ConnectionCookie)
{
    PFLT_PORT port;
    UNREFERENCED_PARAMETER(ConnectionCookie);

    /* Wait for active SfPreCreate sends to finish before closing client port. */
    port = (PFLT_PORT)InterlockedExchangePointer((PVOID *)&g_ClientPort, NULL);
    if (port) {
        ExWaitForRundownProtectionRelease(&g_ClientPortRundown);
        FltCloseClientPort(g_FilterHandle, &port);
    }

    DbgPrint("[SentinelFilter] User-mode client disconnected\n");
}

/* ----------------------------------------------------------------------- */
/* Message callback                                                        */
/* ----------------------------------------------------------------------- */

NTSTATUS SfPortMessage(
    PVOID  PortCookie,
    PVOID  InputBuffer,
    ULONG  InputBufferLength,
    PVOID  OutputBuffer,
    ULONG  OutputBufferLength,
    PULONG ReturnOutputBufferLength)
{
    SENTINEL_COMMAND *cmd;
    ULONG             copyLen;
    NTSTATUS          status = STATUS_SUCCESS;
    int               rc;

    UNREFERENCED_PARAMETER(PortCookie);

    /* Validate input. */
    if (!InputBuffer || InputBufferLength < sizeof(ULONG)) {
        return STATUS_INVALID_PARAMETER;
    }

    cmd = (SENTINEL_COMMAND *)SfAllocNonPaged(sizeof(SENTINEL_COMMAND));
    if (!cmd) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(cmd, sizeof(SENTINEL_COMMAND));

    copyLen = InputBufferLength < sizeof(SENTINEL_COMMAND)
        ? InputBufferLength
        : (ULONG)sizeof(SENTINEL_COMMAND);

    __try {
        RtlCopyMemory(cmd, InputBuffer, copyLen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
        return GetExceptionCode();
    }

    switch (cmd->type) {

    case MSG_ADD_BLOCK:
        if (InputBufferLength < sizeof(SENTINEL_COMMAND)) {
            ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
            return STATUS_BUFFER_TOO_SMALL;
        }
        /* Ensure null termination in our private kernel copy. */
        cmd->path[SENTINEL_MAX_PATH - 1] = L'\0';

        rc = blocklist_add(&g_Blocklist, cmd->path);
        if (rc == BL_SUCCESS) {
            DbgPrint("[SentinelFilter] Blocked path added: %ws\n", cmd->path);
        } else if (rc == BL_ERR_DUPLICATE) {
            DbgPrint("[SentinelFilter] Path already blocked: %ws\n", cmd->path);
        } else {
            DbgPrint("[SentinelFilter] Failed to add path (rc=%d)\n", rc);
            ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        break;

    case MSG_REMOVE_BLOCK:
        if (InputBufferLength < sizeof(SENTINEL_COMMAND)) {
            ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
            return STATUS_BUFFER_TOO_SMALL;
        }
        cmd->path[SENTINEL_MAX_PATH - 1] = L'\0';

        rc = blocklist_remove(&g_Blocklist, cmd->path);
        if (rc == BL_SUCCESS) {
            DbgPrint("[SentinelFilter] Blocked path removed: %ws\n", cmd->path);
        } else {
            DbgPrint("[SentinelFilter] Path not found for removal: %ws\n",
                     cmd->path);
            /* Not an error — path may have been removed already. */
        }
        break;

    case MSG_QUERY_STATUS:
        if (!OutputBuffer ||
            OutputBufferLength < sizeof(SENTINEL_REPLY)) {
            ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
            return STATUS_BUFFER_TOO_SMALL;
        }
        {
            SENTINEL_REPLY reply;
            reply.status          = 0;
            reply.blocklist_count = blocklist_count(&g_Blocklist);
            reply.blocks_total    = g_TotalBlocks;
            __try {
                RtlCopyMemory(OutputBuffer, &reply, sizeof(SENTINEL_REPLY));
                if (ReturnOutputBufferLength)
                    *ReturnOutputBufferLength = sizeof(SENTINEL_REPLY);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
                return GetExceptionCode();
            }
        }
        break;

    default:
        DbgPrint("[SentinelFilter] Unknown message type: %u\n", cmd->type);
        ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
        return STATUS_INVALID_PARAMETER;
    }

    ExFreePoolWithTag(cmd, SENTINEL_POOL_TAG);
    return status;
}
