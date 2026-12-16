/*
 * The message format between agentlock.sys and agentlock-svc. The service's Rust definitions (src/bin/agentlock-svc.rs)
 * must match this layout exactly.
 */
#pragma once

#define AGENTLOCK_PORT_NAME L"\\AgentlockPort"

#define AGENTLOCK_KIND_START 1
#define AGENTLOCK_KIND_EXIT 2

#define AGENTLOCK_VERDICT_ALLOW 0
#define AGENTLOCK_VERDICT_DENY 1

/* Characters. A UNICODE_STRING holds at most 65534 bytes, so a command line is never longer than 32767 characters
 * and is never cut; the truncation flag stays as a guard. The image path is cut at 1024, which only makes it fail to
 * match a program. */
#define AGENTLOCK_MAX_IMAGE 1024
#define AGENTLOCK_MAX_COMMAND_LINE 32767

/* Followed by ImageLength WCHARs of image path (an NT path, such as \??\C:\... or \Device\HarddiskVolume3\...), then
 * CommandLineLength WCHARs of command line. Neither is null-terminated. */
typedef struct _AGENTLOCK_MESSAGE_HEADER {
    unsigned long Kind;
    unsigned long Pid;
    unsigned long ParentPid;
    unsigned long CreatorPid;
    unsigned short ImageLength;
    unsigned short CommandLineLength;
    unsigned long CommandLineTruncated;
} AGENTLOCK_MESSAGE_HEADER, *PAGENTLOCK_MESSAGE_HEADER;

#define AGENTLOCK_MAX_MESSAGE \
    (sizeof(AGENTLOCK_MESSAGE_HEADER) + (AGENTLOCK_MAX_IMAGE + AGENTLOCK_MAX_COMMAND_LINE) * sizeof(wchar_t))

typedef struct _AGENTLOCK_REPLY {
    unsigned long Verdict;
} AGENTLOCK_REPLY, *PAGENTLOCK_REPLY;
