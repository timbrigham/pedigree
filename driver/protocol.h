/*
 * The message format between pedigree.sys and pedigree-svc. The service's Rust definitions (src/bin/pedigree-svc.rs)
 * must match this layout exactly.
 */
#pragma once

#define PEDIGREE_PORT_NAME L"\\PedigreePort"

#define PEDIGREE_KIND_START 1
#define PEDIGREE_KIND_EXIT 2

#define PEDIGREE_VERDICT_ALLOW 0
#define PEDIGREE_VERDICT_DENY 1

/* Characters. A UNICODE_STRING holds at most 65534 bytes, so a command line is never longer than 32767 characters
 * and is never cut; the truncation flag stays as a guard. The image path is cut at 1024, which only makes it fail to
 * match a program. */
#define PEDIGREE_MAX_IMAGE 1024
#define PEDIGREE_MAX_COMMAND_LINE 32767

/* Followed by ImageLength WCHARs of image path (an NT path, such as \??\C:\... or \Device\HarddiskVolume3\...), then
 * CommandLineLength WCHARs of command line. Neither is null-terminated. */
typedef struct _PEDIGREE_MESSAGE_HEADER {
    unsigned long Kind;
    unsigned long Pid;
    unsigned long ParentPid;
    unsigned long CreatorPid;
    unsigned short ImageLength;
    unsigned short CommandLineLength;
    unsigned long CommandLineTruncated;
} PEDIGREE_MESSAGE_HEADER, *PPEDIGREE_MESSAGE_HEADER;

#define PEDIGREE_MAX_MESSAGE \
    (sizeof(PEDIGREE_MESSAGE_HEADER) + (PEDIGREE_MAX_IMAGE + PEDIGREE_MAX_COMMAND_LINE) * sizeof(wchar_t))

typedef struct _PEDIGREE_REPLY {
    unsigned long Verdict;
} PEDIGREE_REPLY, *PPEDIGREE_REPLY;
