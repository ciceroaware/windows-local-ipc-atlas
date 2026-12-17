# Primary Specifications, External Analyses, & Cross-Verification Guide

This document provides the authoritative reference map, external security and kernel research catalog, multi-language open-source implementation oracles, and executable verification playbooks for building and auditing Windows Named Pipe (`npfs.sys`) Inter-Process Communication (IPC) libraries in **any programming language** (C, C++, Rust, Go, Zig, C#, etc.) across `x64`, `x86` Windows 32-bit on Windows 64-bit (WoW64), and `ARM64`, classified by explicit provenance tier (see [Evidence Classification](#evidence-classification)).

- **Verification Baseline:** Windows 11 Build `26300` / Windows Software Development Kit (SDK) `10.0.28000.0` (external URLs and SDK paths checked `2026-12-17`)
- **Companion Documents:**
  - Suite overview, reading paths, & [Glossary](README.md#glossary) → [`README.md`](README.md)
  - 18 pre-design architectural verification questions → [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md)
  - Coding-agent & implementer invariant checklist → [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md)
  - Named Pipe framing, buffer quotas, cancellation, overlapped I/O, I/O Completion Ports (IOCP), Windows Thread Pool I/O (`PTP_IO`), `CreateIoRing`, & C99 Application Binary Interface (ABI) → [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md)
  - Squatting defenses, `FILE_CREATE_PIPE_INSTANCE (0x0004)` hardening, Security Quality of Service (SQOS), `TSA://ProcUnique`, AppContainer (AC) namespaces, & pre-connected handle handoff → [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md)

> [!NOTE]
> **Citation Policy (Checked `2026-12-17`):** Every external URL, Microsoft Open Specification reference, and local Windows SDK `10.0.28000.0` header path, line number, and file size in this document was checked on `2026-12-17` against its published source or local SDK installation. Where individual edition-dependent book chapter/page numbers are not enumerated, only the root publication and ISBN are cited.

---

## Table of Contents

- [Evidence Classification](#evidence-classification)
- [1. Primary Official Specifications & Local SDK Oracle](#1-primary-official-specifications--local-sdk-oracle)
  - [1.1 Microsoft Learn — Win32 Named Pipe APIs & Conceptual Guides](#11-microsoft-learn--win32-named-pipe-apis--conceptual-guides)
  - [1.2 Microsoft Learn — Overlapped I/O, IOCP, Thread Pool I/O, `CreateIoRing`, & AppContainer](#12-microsoft-learn--overlapped-io-iocp-thread-pool-io-createioring--appcontainer)
  - [1.3 Microsoft Open Specifications — `[MS-FSCC]`, `[MS-SMB2]`, & `[MS-DTYP]`](#13-microsoft-open-specifications--ms-fscc-ms-smb2--ms-dtyp)
  - [1.4 Local Windows SDK `10.0.28000.0` Authoritative Headers (Ground-Truth Oracle)](#14-local-windows-sdk-100280000-authoritative-headers-ground-truth-oracle)
- [2. Secondary Sources — Security Research, Internals, & Multi-Language Open-Source Oracles](#2-secondary-sources--security-research-internals--multi-language-open-source-oracles)
  - [2.1 James Forshaw (Google Project Zero / Tyranid's Lair) & `NtObjectManager`](#21-james-forshaw-google-project-zero--tyranids-lair--ntobjectmanager)
  - [2.2 Carsten Sandker (`csandker.io`) & Yarden Shafir (`windows-internals.com`)](#22-carsten-sandker-csandkerio--yarden-shafir-windows-internalscom)
  - [2.3 Books & Microsoft Developer Blogs (*Windows Internals* & *The Old New Thing*)](#23-books--microsoft-developer-blogs-windows-internals--the-old-new-thing)
  - [2.4 Multi-Language Open-Source Software (OSS) Reference Implementations](#24-multi-language-open-source-software-oss-reference-implementations)
- [3. Practical Cross-Verification Matrix & Verification Playbooks](#3-practical-cross-verification-matrix--verification-playbooks)
  - [3.1 Topic-by-Topic Cross-Verification Matrix](#31-topic-by-topic-cross-verification-matrix)
  - [3.2 Verification Playbook A: Security, Squatting, SQOS, & AppContainer Audit](#32-verification-playbook-a-security-squatting-sqos--appcontainer-audit)
  - [3.3 Verification Playbook B: Overlapped, IOCP, `ERROR_MORE_DATA`, & `PTP_IO` Stress Matrix](#33-verification-playbook-b-overlapped-iocp-error_more_data--ptp_io-stress-matrix)
  - [3.4 Verification Playbook C: Cross-Language `x86` / `x64` C99 ABI & Foreign Function Interface (FFI) Pinning Checks](#34-verification-playbook-c-cross-language-x86--x64-c99-abi--foreign-function-interface-ffi-pinning-checks)

---

## Evidence Classification

Throughout this documentation suite ([`README.md`](README.md), [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md), [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md), [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md), [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md), and this reference), claims use the shared six-tier Atlas provenance taxonomy so implementers can distinguish formal protocol guarantees from SDK header contracts and build-specific `npfs.sys` observations:

| Tag | Authoritative Source | What It Guarantees | What It Does **Not** Guarantee (Scope Boundary) |
|---|---|---|---|
| **`[SPEC]`** | Formal Microsoft Open Specifications: `[MS-FSCC]` (`FSCTL_PIPE_*`), `[MS-SMB2]` (`IPC$` pipe transport), and `[MS-DTYP]` (SDDL grammar and access-check syntax). | Normative FSCTL request/response structures, SMB2 pipe encapsulation rules, and formal SDDL string syntax. | Does **not** specify local `npfs.sys` internal queue accounting, `npfs!NpCreateClientEnd` access-mask stripping, `CreateIoRing` ring internals, or Windows user-mode Win32 error translations. |
| **`[API]`** | Public Microsoft Learn Win32 Named Pipe, Overlapped I/O, IOCP, Thread Pool I/O (`PTP_IO`), `CreateIoRing`, Security, and AppContainer documentation. | Supported public Win32 API contracts, parameter semantics, documented error codes, and documented caveats (e.g., `PIPE_READMODE_BYTE` client default, `WaitNamedPipeW` sentinels, `CancelIoEx` async lifetime, `OpenAsSelf` semantics). | Does **not** grant stability guarantees to interfaces Microsoft Learn marks as `Reserved` (such as `TokenSecurityAttributes`) or undocumented kernel fast paths (`npfs!NpCreateClientEnd` or `kernelbase!ReadFile` warning-status translation). |
| **`[SDK]`** | Installed Windows SDK `10.0.28000.0` C headers (`um\namedpipeapi.h`, `um\winbase.h`, `um\fileapi.h`, `um\ioapiset.h`, `um\threadpoolapiset.h`, `um\synchapi.h`, `um\ioringapi.h`, `um\ntioring_x.h`, `um\minwinbase.h`, `um\winnt.h`, `shared\winerror.h`, `shared\ntstatus.h`, `shared\sddl.h`, `um\aclapi.h`, `um\accctrl.h`, `um\userenv.h`, `shared\bcrypt.h`). | Exact C struct definitions, field names, enum values, sizes, byte offsets, numeric constants, and DLL import boundaries for Windows SDK `10.0.28000.0`. | Does **not** ship Windows Driver Kit (WDK)-only user-mode structs (`TOKEN_SECURITY_ATTRIBUTES_INFORMATION`, `TOKEN_SECURITY_ATTRIBUTE_V1`) or runtime behavior omitted from header declarations. |
| **`[MIDL]`** | *Used in the sibling [`winrpc_ncalrpc/`](../winrpc_ncalrpc/README.md) module* — golden C stub output emitted by `midl.exe 8.01.0628`. | Included here for full six-tier parity across the Windows Local IPC Atlas; applies to RPC NDR / NDR64 descriptor artifacts in `winrpc_ncalrpc/`. | Not applicable to Win32 Named Pipe (`npfs.sys`) APIs, which do not invoke `midl.exe`. |
| **`[OBSERVED]`** | Live empirical tests and probes executed against Windows 11 Build `26300` (`npfs.sys`, `kernelbase.dll`, Security Reference Monitor, `CreateIoRing` `IORING_VERSION_4`). | Reproducible runtime behavior, SDDL / AppContainer / Restricted-Token enforcement outcomes, IOCP / `PTP_IO` skip-mode `ERROR_MORE_DATA (234)` interaction, `TSA://ProcUnique` stability, and crash-detection latencies on Windows 11 Build `26300`. | Not a formal OS ABI contract; undocumented details (such as `npfs!NpCreateClientEnd` `0x0004` stripping, `TokenSecurityAttributes` `TSA://ProcUnique` layout, `OpenAsSelf = FALSE` `TOKEN_QUERY` behavior, or micro-benchmark timings) may change across Windows updates or build settings. |
| **`[RECOMMENDED]`** | Engineering patterns, defensive defaults, and architectural guidance synthesized from the sources above (e.g., hardened `0x0012019B` SDDL, `[2, 0xFFFFFFFE]` `WaitNamedPipeW` clamping, bounded EOF-ACK vs. explicit application ACK, pre-connected private handle handoff). | Defensive best practices that satisfy known OS invariants and mitigate documented security, squatting, race, UAF, and reliability hazards. | Not the only valid implementation strategy; applications with different threat models or deployment constraints may adapt them while preserving the underlying `[SPEC]` / `[API]` / `[SDK]` invariants. |

---

## 1. Primary Official Specifications & Local SDK Oracle

### 1.1 Microsoft Learn — Win32 Named Pipe APIs & Conceptual Guides

Every Windows Named Pipe Application Programming Interface (API) entry below targets the canonical Win32 Unicode (`*W`) or neutral symbol documented on Microsoft Learn:

| API / Topic | Official Page Title | URL | Key Engineering Notes (`[API]`) |
|---|---|---|---|
| Named Pipes Overview | *Named Pipes* | <https://learn.microsoft.com/windows/win32/ipc/named-pipes> | Conceptual overview of `npfs.sys` client/server architecture, byte vs. message modes, and instance pooling |
| Pipe Namespace | *Pipe Names* | <https://learn.microsoft.com/en-us/windows/win32/ipc/pipe-names> | `\\.\pipe\<Name>` syntax and AppContainer `\\.\pipe\LOCAL\<Name>` prefix rules (Windows 10 v1709+) |
| Security & Access Rights | *Named Pipe Security and Access Rights* | <https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights> | Default Security Descriptor (SD), `FILE_CREATE_PIPE_INSTANCE (0x0004)`, and `FILE_GENERIC_READ` / `FILE_GENERIC_WRITE` mapping |
| `CreateNamedPipeW` | *CreateNamedPipeW function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew> | `FILE_FLAG_FIRST_PIPE_INSTANCE`, `FILE_FLAG_OVERLAPPED`, `PIPE_TYPE_MESSAGE`, `PIPE_READMODE_MESSAGE`, `PIPE_REJECT_REMOTE_CLIENTS`, buffer quotas, and `nMaxInstances` |
| `CreateFileW` | *CreateFileW function (fileapi.h)* | <https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew> | Client connection handle flags, `FILE_FLAG_OVERLAPPED`, and `SECURITY_SQOS_PRESENT` + `SECURITY_IDENTIFICATION` / `SECURITY_ANONYMOUS` / `SECURITY_CONTEXT_TRACKING` |
| `ConnectNamedPipe` | *ConnectNamedPipe function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-connectnamedpipe> | Overlapped connect race codes (`ERROR_IO_PENDING = 997`, `ERROR_PIPE_CONNECTED = 535`, `ERROR_NO_DATA = 232`) |
| `DisconnectNamedPipe` | *DisconnectNamedPipe function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-disconnectnamedpipe> | Server-side disconnect for instance reuse; causes client I/O to fail with `ERROR_PIPE_NOT_CONNECTED (233)` and discards unread server writes |
| `TransactNamedPipe` | *TransactNamedPipe function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-transactnamedpipe> | Combined write+read transaction on `PIPE_READMODE_MESSAGE` handles (fails with `ERROR_BAD_PIPE = 230` in byte read mode; returns `ERROR_MORE_DATA = 234` on partial reads) |
| `CallNamedPipeW` | *CallNamedPipeW function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-callnamedpipew> | Synchronous one-shot connect + transact + close helper for short message-mode Remote Procedure Call (RPC)-like exchanges |
| `WaitNamedPipeW` | *WaitNamedPipeW function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-waitnamedpipew> | Client backoff wait for an available listening instance when `CreateFileW` returns `ERROR_PIPE_BUSY (231)` |
| `PeekNamedPipe` | *PeekNamedPipe function (namedpipeapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe> | Non-destructive inspect reporting `lpTotalBytesAvail` across queued messages vs. `lpBytesLeftThisMessage` for the active message |
| `SetNamedPipeHandleState` | *SetNamedPipeHandleState function (namedpipeapi.h)* | <https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-namedpipeapi-setnamedpipehandlestate> | Mandatory client switch to `PIPE_READMODE_MESSAGE (0x02)`; requires `FILE_WRITE_ATTRIBUTES` on the client handle |
| `GetNamedPipeInfo` | *GetNamedPipeInfo function (namedpipeapi.h)* | <https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-namedpipeapi-getnamedpipeinfo> | Queries pipe-wide flags (including `PIPE_TYPE_MESSAGE` and `PIPE_REJECT_REMOTE_CLIENTS = 0x8`), buffer sizes, and max instances |
| `GetNamedPipeClientProcessId` | *GetNamedPipeClientProcessId function (winbase.h)* | <https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid> | Retrieves the Process Identifier (PID) of the client that opened the pipe (subject to PID-reuse Time-of-Check to Time-of-Use [TOCTOU] and handle-duplication spoofing) |
| `GetNamedPipeServerProcessId` | *GetNamedPipeServerProcessId function (winbase.h)* | <https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid> | Retrieves the server PID (useful for diagnostics; cross-sandbox `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` fails under default process security descriptors unless a higher Integrity Level (IL) server grants `0x1000` to client principals or runs as a boot-claimed service) |
| `ImpersonateNamedPipeClient` | *ImpersonateNamedPipeClient function (namedpipeapi.h)* | <https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient> | Attaches the client's security context to the calling thread for `OpenThreadToken(..., OpenAsSelf = TRUE)` and `TSA://ProcUnique` inspection (pair with `RevertToSelf`) |

---

### 1.2 Microsoft Learn — Overlapped I/O, IOCP, Thread Pool I/O, `CreateIoRing`, & AppContainer

| API / Topic | Official Page Title | URL | Key Engineering Notes (`[API]`) |
|---|---|---|---|
| Overlapped I/O Model | *Synchronous and Overlapped Input and Output* | <https://learn.microsoft.com/en-us/windows/win32/fileio/synchronous-and-overlapped-input-and-output> | Core `FILE_FLAG_OVERLAPPED`, `OVERLAPPED` lifetime, and `ERROR_IO_PENDING (997)` contract |
| Completion Skip Modes | *SetFileCompletionNotificationModes function (winbase.h)* | <https://learn.microsoft.com/en-us/windows/win32/fileio/setfilecompletionnotificationmodes> | `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (0x1)` and `FILE_SKIP_SET_EVENT_ON_HANDLE (0x2)`; suppresses `STATUS_SUCCESS` packets but **not** `STATUS_BUFFER_OVERFLOW` (`ERROR_MORE_DATA = 234`) |
| `CreateIoCompletionPort` | *CreateIoCompletionPort function (ioapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/fileio/createiocompletionport> | Creates an IOCP or associates overlapped pipe handles with a completion key |
| `GetQueuedCompletionStatus` | *GetQueuedCompletionStatus function (ioapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/fileio/getqueuedcompletionstatus> | Dequeues a single overlapped completion packet (`lpNumberOfBytesTransferred`, `lpCompletionKey`, `lpOverlapped`) |
| `GetQueuedCompletionStatusEx` | *GetQueuedCompletionStatusEx function (ioapiset.h)* | <https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-getqueuedcompletionstatusex> | Batched dequeue into `OVERLAPPED_ENTRY[]` for high-throughput multi-pipe event loops |
| `CreateThreadpoolIo` | *CreateThreadpoolIo function (threadpoolapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-createthreadpoolio> | Associates an overlapped handle with the Windows thread pool (`PTP_IO`) |
| `StartThreadpoolIo` | *StartThreadpoolIo function (threadpoolapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-startthreadpoolio> | Must be invoked *before* every overlapped pipe call on a `PTP_IO`-bound handle |
| `CancelThreadpoolIo` | *CancelThreadpoolIo function (threadpoolapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-cancelthreadpoolio> | Balances `StartThreadpoolIo` whenever no completion callback will fire: `(ok && skipModeOn) \|\| (!ok && err != ERROR_IO_PENDING)` |
| `WaitForThreadpoolIoCallbacks` | *WaitForThreadpoolIoCallbacks function (threadpoolapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-waitforthreadpooliocallbacks> | Deterministic teardown fence before closing handles or freeing per-connection state |
| `CancelIoEx` | *CancelIoEx function (ioapiset.h)* | <https://learn.microsoft.com/en-us/windows/win32/fileio/cancelioex-function> | Cross-thread cancellation of pending I/O (including synchronous `FlushFileBuffers`); callers **must** still wait for completion before freeing `OVERLAPPED` or buffers |
| `CreateIoRing` | *CreateIoRing function (ioringapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/ioringapi/nf-ioringapi-createioring> | Initializes Windows 11 kernel I/O Ring queues (`IORING_VERSION_4 = 400` on Windows 11 Build `26300`) |
| `BuildIoRingReadFile` | *BuildIoRingReadFile function (ioringapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/ioringapi/nf-ioringapi-buildioringreadfile> | Enqueues a read submission entry on a connected overlapped pipe handle (`0x800700EA` on chunked reads, `0x8007006D` on End of File [EOF], `0x80070218` pre-connect) |
| AppContainer Sandbox | *AppContainer for Legacy Applications* | <https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-apps> | AppContainer token model, `S-1-15-2-1` (`ALL APPLICATION PACKAGES`), and isolated `\AppContainerNamedObjects\` namespaces |
| `CreateAppContainerProfile` | *CreateAppContainerProfile function (userenv.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-createappcontainerprofile> | Programmatic creation of zero-capability AppContainer profiles for security verification tests (clean up with `DeleteAppContainerProfile`) |

> [!NOTE]
> `BuildIoRingWriteFile` (declared in local Windows SDK `10.0.28000.0` `um\ioringapi.h`) does not currently have a standalone Microsoft Learn landing page; verify its signature and `IORING_VERSION_4` flags directly against `um\ioringapi.h` (§1.4).

---

### 1.3 Microsoft Open Specifications — `[MS-FSCC]`, `[MS-SMB2]`, & `[MS-DTYP]`

Local Named Pipes execute directly inside the Windows kernel Named Pipe File System (`npfs.sys`) via NT I/O Request Packets (IRPs) without touching the network stack. When a Named Pipe is accessed across a network share (`\\<Host>\pipe\<Name>`) or Server Message Block (SMB) loopback (`\\127.0.0.1\pipe\<Name>`), Windows encapsulates pipe operations over SMB2/SMB3 `IPC$` (the SMB administrative pipe share) using File System Control (FSCTL) codes defined in `[MS-FSCC]` and `[MS-SMB2]`:

| Specification | Document / Section | URL | Relevance & Scope Boundary (`[SPEC]`) |
|---|---|---|---|
| **`[MS-FSCC]`** | *File System Control Codes* (Overview) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b654cc30-f38d-4a17-8e6d-c58ecb539c94> | Canonical specification of NT file system control codes shared by local `npfs.sys` and remote SMB2 transports |
| **`[MS-FSCC]`** | `FSCTL_PIPE_TRANSCEIVE` Request (`0x0011C017`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1a084ef2-19bc-4340-97f6-39d1b0687799> | Underlying FSCTL backing `TransactNamedPipe`; requires `FILE_PIPE_MESSAGE_MODE` |
| **`[MS-FSCC]`** | `FSCTL_PIPE_PEEK` Request (`0x0011400C`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1359c402-b0aa-43d9-a359-fd2cbcfd150b> | Underlying FSCTL backing `PeekNamedPipe` (`ReadDataAvailable` vs. `MessageLength`) |
| **`[MS-FSCC]`** | `FSCTL_PIPE_WAIT` Request (`0x00110018`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1ad1a76c-7e6e-41d7-897d-fb9fca4d4ecf> | Underlying FSCTL backing `WaitNamedPipeW` |
| **`[MS-SMB2]`** | *Server Message Block (SMB) Protocol Versions 2 and 3* (Overview) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5617a2a0-958a-4be7-87d7-d779d71c88cf> | Remote/loopback `IPC$` pipe transport specification; blocked locally when `PIPE_REJECT_REMOTE_CLIENTS (0x00000008)` is set |
| **`[MS-SMB2]`** | *Handling a Pipe Transaction Request* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3f0bd8aa-c2f8-4447-b30f-b271d4323ac5> | Server-side SMB2 I/O Control (IOCTL) dispatch semantics for `FSCTL_PIPE_TRANSCEIVE` over `IPC$` |
| **`[MS-DTYP]`** | *Security Descriptor String Format* | <https://learn.microsoft.com/openspecs/windows_protocols/ms-dtyp/8cf1746c-86c3-4158-ab5c-ea426d9d4f28> | Formal Security Descriptor Definition Language (SDDL) grammar for Discretionary Access Control List (DACL) Access Control Entries (ACEs), hex access masks (`0x0012019B`), Security Identifiers (SIDs), and Mandatory Integrity Labels (`S:(ML;;NW;;;LW)`) |

> [!IMPORTANT]
> **Local `npfs.sys` vs. `[MS-SMB2]` Boundary:**
> Local `\\.\pipe\<Name>` handles go directly to `\Device\NamedPipe\` (`npfs.sys`) and never invoke the SMB redirector or server. Setting `PIPE_REJECT_REMOTE_CLIENTS (0x00000008)` on instance #1 blocks both remote network clients and SMB loopback (`\\127.0.0.1\pipe\...`, `\\localhost\pipe\...`) with `ERROR_ACCESS_DENIED (5)` while keeping local `\\.\pipe\...` unaffected.

---

### 1.4 Local Windows SDK `10.0.28000.0` Authoritative Headers (Ground-Truth Oracle)

Headerless Foreign Function Interface (FFI) bindings (Go, Rust, Zig, C#) and C/C++ implementations alike should treat the installed Windows SDK `10.0.28000.0` headers under `C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\` as the definitive ABI oracle:

| Relative SDK Path | File Size (SDK `10.0.28000.0`, `[SDK]`) | Runtime Dynamic-Link Library (DLL) / Import `.lib` | Authoritative Definitions |
|---|---:|---|---|
| `um\namedpipeapi.h` | `5,539 B` | `kernel32.dll` (`kernel32.lib`); **`ImpersonateNamedPipeClient` → `advapi32.dll` (`advapi32.lib`)** | `CreateNamedPipeW`, `ConnectNamedPipe`, `DisconnectNamedPipe`, `SetNamedPipeHandleState`, `PeekNamedPipe`, `TransactNamedPipe`, `WaitNamedPipeW`, `ImpersonateNamedPipeClient`, `GetNamedPipeInfo`, `CallNamedPipeW` |
| `um\winbase.h` | `274,491 B` | `kernel32.dll` (`kernel32.lib`) | `FILE_FLAG_FIRST_PIPE_INSTANCE (0x00080000)`, `PIPE_ACCESS_DUPLEX (0x00000003)`, `PIPE_READMODE_MESSAGE (0x00000002)`, `PIPE_TYPE_MESSAGE (0x00000004)`, `PIPE_REJECT_REMOTE_CLIENTS (0x00000008)`, `NMPWAIT_USE_DEFAULT_WAIT (0)`, `NMPWAIT_NOWAIT (1)`, `SECURITY_SQOS_PRESENT (0x00100000)`, `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (0x1)`, `SetFileCompletionNotificationModes`, `GetNamedPipeClientProcessId`, `GetNamedPipeServerProcessId`, `QueryFullProcessImageNameW` |
| `um\fileapi.h` | `40,460 B` | `kernel32.dll` (`kernel32.lib`) | `CreateFileW`, `ReadFile`, `WriteFile`, `FlushFileBuffers` |
| `um\ioapiset.h` | `4,791 B` | `kernel32.dll` (`kernel32.lib`) | `CreateIoCompletionPort`, `GetQueuedCompletionStatus`, `GetQueuedCompletionStatusEx`, `GetOverlappedResult`, `GetOverlappedResultEx`, `CancelIoEx`, `DeviceIoControl` |
| `um\threadpoolapiset.h` | `7,148 B` | `kernel32.dll` (`kernel32.lib`) | `CreateThreadpoolIo`, `StartThreadpoolIo`, `CancelThreadpoolIo`, `WaitForThreadpoolIoCallbacks`, `CloseThreadpoolIo` |
| `um\synchapi.h` | `15,696 B` | `kernel32.dll` (`kernel32.lib`) | `CreateEventW`, `SetEvent`, `ResetEvent`, `WaitForMultipleObjects` |
| `um\ioringapi.h` | `9,503 B` | `kernel32.lib` (runtime forward to `kernelbase.dll` / `api-ms-win-core-ioring-l1-1-{0,1,2}`) | `CreateIoRing`, `QueryIoRingCapabilities`, `BuildIoRingReadFile`, `BuildIoRingWriteFile`, `BuildIoRingReadFileScatter`, `BuildIoRingWriteFileGather`, `SubmitIoRing`, `PopIoRingCompletion`, `IORING_CAPABILITIES`, `IORING_CREATE_FLAGS`, `IORING_CQE`, `IORING_HANDLE_REF`, `IORING_BUFFER_REF`, `IORING_REF_KIND` |
| `um\ntioring_x.h` | `6,615 B` | Header-only IoRing enums & structs | `IORING_VERSION_4 (400)`, `IORING_OP_CODE`, `IORING_REGISTERED_BUFFER` |
| `um\minwinbase.h` | `13,973 B` | Header-only ABI structs | Exact C ABI layouts for `SECURITY_ATTRIBUTES` (`12 B` `x86` / `24 B` `x64`), `OVERLAPPED` (`20 B` `x86` / `32 B` `x64`), and `OVERLAPPED_ENTRY` (`16 B` `x86` / `32 B` `x64`) |
| `um\winnt.h` | `931,588 B` | Header-only constants & enums | `FILE_CREATE_PIPE_INSTANCE (0x0004)`, `FILE_GENERIC_READ (0x00120089)`, `FILE_GENERIC_WRITE (0x00120116)`, `PROCESS_QUERY_LIMITED_INFORMATION (0x00001000)`, `DACL_SECURITY_INFORMATION (0x00000004)`, `TokenSecurityAttributes` (`L12495`), `SECURITY_ISOLATION_CONFIGURATION` (`L13338`), `SECURITY_CONTAINMENT_CONFIGURATION` (`L13096`), `SECURITY_ANTI_TAMPER_AUTHORITY` (`L11210`), `TokenHasTamperProtection` / `TokenAppIdentitySid` / `TokenAppInstanceSid` (`L12509-12512`), `SYSTEM_MANDATORY_APP_ACCESS_ALLOWED_ACE_TYPE (0x16)` (`L11537`) |
| `shared\winerror.h` | `1,637,160 B` | Header-only error codes | Win32 Named Pipe, async, process-query, and SQOS status codes (`2`, `5`, `87`, `109`, `121` [`ERROR_SEM_TIMEOUT`], `122`, `230`, `231`, `232`, `233`, `234`, `258`, `299` [`ERROR_PARTIAL_COPY`], `535`, `536`, `995`, `997`, `1168`, `1346`, `1347`, `1368`) and `HRESULT_FROM_WIN32` mappings (`0x800700B7`, `0x800700EA`, `0x8007006D`, `0x80070218`) |
| `shared\ntstatus.h` | `717,545 B` | Header-only `NTSTATUS` constants | Kernel `NTSTATUS` values reflected in `OVERLAPPED.Internal`: `STATUS_BUFFER_OVERFLOW (0x80000005)`, `STATUS_PIPE_BROKEN (0xC000014B)` |
| `shared\sddl.h` | `17,988 B` | `advapi32.dll` (`advapi32.lib`) | `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `ConvertSidToStringSidW`, and `SDDL_REVISION_1` |
| `um\aclapi.h` | `21,344 B` | `advapi32.dll` (`advapi32.lib`) | `GetSecurityInfo`, `SetEntriesInAclW`, and `SetSecurityInfo` (process-object DACL adjustments) |
| `um\accctrl.h` | `28,225 B` | Header-only DACL enums & structs | `SE_KERNEL_OBJECT (6)`, `EXPLICIT_ACCESS_W`, and `TRUSTEE_W` |
| `um\userenv.h` | `61,101 B` | `userenv.dll` (`userenv.lib`) | `CreateAppContainerProfile`, `DeleteAppContainerProfile`, and `DeriveAppContainerSidFromAppContainerName` |
| `shared\bcrypt.h` | `80,843 B` | `bcrypt.dll` (`bcrypt.lib`) | `BCryptGenRandom` (cryptographically secure random bytes for unique private pipe names) |

> [!WARNING]
> **Three SDK `10.0.28000.0` Layout & Export Caveats:**
> 1. **Header locations:** `sddl.h` and `bcrypt.h` reside in `shared\` (not `um\`), whereas `minwinbase.h`, `aclapi.h`, `accctrl.h`, `userenv.h`, and `ntioring_x.h` reside in `um\` (not `shared\`).
> 2. **Dynamic FFI DLL boundaries:** Although `ImpersonateNamedPipeClient` is declared in `um\namedpipeapi.h` alongside `kernel32.dll` pipe functions, it is exported by **`advapi32.dll`** (`advapi32.lib`), as are `GetSecurityInfo`, `SetEntriesInAclW`, and `SetSecurityInfo` (`um\aclapi.h`). `CreateIoRing` APIs link via `kernel32.lib` and resolve at runtime through `kernelbase.dll` (`api-ms-win-core-ioring-l1-1-{0,1,2}`), while AppContainer profile APIs live in `userenv.dll` and `BCryptGenRandom` lives in `bcrypt.dll`.
> 3. **Windows Driver Kit (WDK)-only `TSA://ProcUnique` structs:** `um\winnt.h` declares the `TokenSecurityAttributes` enum constant (`[SDK]`), but omits `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` and `TOKEN_SECURITY_ATTRIBUTE_V1` (which live in WDK headers). Use the `[OBSERVED]` C99 ABI struct definitions in [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) §3.2 (which use `UNICODE_STRING Name`, not `CLAIM_SECURITY_ATTRIBUTE_V1`'s `PWSTR`).

---

## 2. Secondary Sources — Security Research, Internals, & Multi-Language Open-Source Oracles

### 2.1 James Forshaw (Google Project Zero / Tyranid's Lair) & `NtObjectManager`

James Forshaw's research and tooling form the premier security cross-verification reference for Windows Named Pipe access checks, PID spoofing, SQOS impersonation, and AppContainer namespaces:

| Resource / Article Title | Publication & Date | URL | Technical Coverage |
|---|---|---|---|
| *Windows Exploitation Tricks: Spoofing Named Pipe Client PID* | Google Project Zero (2019-09) | <https://googleprojectzero.blogspot.com/2019/09/windows-exploitation-tricks-spoofing.html> | Why `GetNamedPipeClientProcessId` returns the original opener PID and can be spoofed via handle duplication or PID recycling—motivating `ImpersonateNamedPipeClient` + `TSA://ProcUnique` |
| *Named Pipe Secure Prefixes* | Tyranid's Lair (2017-11) | <https://tiraniddo.dev/2017/11/named-pipe-secure-prefixes.html> | Kernel `npfs.sys` secure prefix reservations under `\Device\NamedPipe\` for anti-squatting namespace lockdown |
| *Sharing a Logon Session a Little Too Much* | Tyranid's Lair (2020-04-25) | <https://www.tiraniddo.dev/2020/04/sharing-logon-session-little-too-much.html> | Named pipe SMB loopback and client-impersonation primitives when `SECURITY_SQOS_PRESENT` or `PIPE_REJECT_REMOTE_CLIENTS` is omitted |
| *How to secure a Windows RPC Server, and how not to* | Tyranid's Lair (2021-08) | <https://tiraniddo.dev/2021/08/how-to-secure-windows-rpc-server-and.html> | Named pipe (`ncacn_np`, RPC over Named Pipes) endpoint security descriptors, `FILE_CREATE_PIPE_INSTANCE` squatting, and multi-client trust boundaries |
| **`sandbox-attacksurface-analysis-tools`** (`NtObjectManager` / `NtCoreLib`) | GitHub (`googleprojectzero`) | <https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools> | PowerShell & C# toolkit (`Get-NtFile`, `Get-NtSecurityDescriptor`, `Get-NtDirectoryEntry \Device\NamedPipe`) for inspecting live pipe DACLs, `0x0004` grants, and AppContainer namespaces |

---

### 2.2 Carsten Sandker (`csandker.io`) & Yarden Shafir (`windows-internals.com`)

| Author & Title | Publication | URL | Technical Coverage |
|---|---|---|---|
| Carsten Sandker: *Offensive Windows IPC Internals 1: Named Pipes* | `csandker.io` (2021-01-10) | <https://csandker.io/2021/01/10/Offensive-Windows-IPC-1-NamedPipes.html> | End-to-end walkthrough of `npfs.sys` internals, `FILE_CREATE_PIPE_INSTANCE` squatting, `ImpersonateNamedPipeClient` abuse, and DACL enumeration |
| Yarden Shafir: *I/O Rings – When One I/O Operation is Not Enough* | `windows-internals.com` | <https://windows-internals.com/i-o-rings-when-one-i-o-operation-is-not-enough/> | Kernel architecture of Windows 11 `CreateIoRing`, submission/completion queues, and handle/buffer registration |
| Yarden Shafir: *One Year to I/O Ring: What Changed?* | `windows-internals.com` | <https://windows-internals.com/one-year-to-i-o-ring-what-changed/> | Evolution of Windows 11 I/O Ring versions (write/flush/scatter-gather support, kernel completion event flags, and operation coverage limits) |
| Samuel Vespalec: *OutsideIn: Windows 11 Quietly Added a Way to Lock Admins Out of Your Process, and I Broke It* | `vespalec.com` (2026-12-01) | <https://vespalec.com/blog/outside-in/> | First public reverse-engineering analysis and PoC of `PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION`, IFEO `AntiTamperOptions`, MACL enforcement, UI/window blocks, and `PROCESS_SUSPEND_RESUME` debugger-attach caveats |
| Yarden Shafir: *Outside In Protection: Application Security in the AI Era* | `windows-internals.com` (2026-12-08) | <https://windows-internals.com/outside-in-protection-application-security-in-the-ai-era/> | Kernel internals of anti-tamper process isolation (`S-1-20-*` SID derivation from `WIN://SYSAPPID` vs. PE image hash, Process/Thread MACL `0x16`/`0x17`, `SeAccessCheckWithHint` order) and `PROC_THREAD_ATTRIBUTE_CONTAINMENT_CONFIGURATION` custom-IL AppContainers (see also [Windows SDK Release Notes](https://learn.microsoft.com/en-us/windows/apps/windows-sdk/release-notes)) |

---

### 2.3 Books & Microsoft Developer Blogs (*Windows Internals* & *The Old New Thing*)

| Type | Author, Title, & Publication Info | URL | Relevant Technical Scope |
|---|---|---|---|
| **Book** | Pavel Yosifovich, Alex Ionescu, Mark E. Russinovich, David A. Solomon: ***Windows Internals, Part 1, 7th Edition*** (Microsoft Press, Print ISBN `978-0735684188`) | <https://www.microsoftpressstore.com/store/windows-internals-part-1-system-architecture-processes-threads-memory-9780735684188> | Processes, threads, security tokens, Integrity Levels, AppContainer sandboxes, and Object Manager security checks |
| **Book** | Andrea Allievi, Mark E. Russinovich, Alex Ionescu, David A. Solomon: ***Windows Internals, Part 2, 7th Edition*** (Microsoft Press, Print ISBN `978-0135462331`) | <https://www.microsoftpressstore.com/store/windows-internals-part-2-7th-edition-9780135462331> | Windows I/O Manager, IRPs, IOCP internals, file system drivers (`npfs.sys`), and asynchronous completion architecture |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *Ready... cancel... wait for it! (part 1)* (2011-02-02) | <https://devblogs.microsoft.com/oldnewthing/20110202-00/?p=11833> | Why freeing an `OVERLAPPED` structure or I/O buffer immediately after `CancelIoEx` causes kernel-write Use-After-Free (UAF) corruption |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *Ready... cancel... wait for it! (part 2)* (2011-02-03) | <https://devblogs.microsoft.com/oldnewthing/20110203-00/?p=11823> | Safe wait-for-completion teardown patterns after asynchronous I/O cancellation |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *CancelIoEx can cancel synchronous I/O, which is kind of nice* (2017-09-28) | <https://devblogs.microsoft.com/oldnewthing/20170928-00/?p=97105> | Cross-thread cancellation of blocked synchronous pipe calls (such as `FlushFileBuffers` on a stalled reader) returning `ERROR_OPERATION_ABORTED (995)` |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *Providing a small amount of additional control over what happens when an asynchronous I/O completes synchronously* (2019-07-19) | <https://devblogs.microsoft.com/oldnewthing/20190719-00/?p=102713> | Exact runtime semantics of `SetFileCompletionNotificationModes` (`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` and `FILE_SKIP_SET_EVENT_ON_HANDLE`) |

---

### 2.4 Multi-Language Open-Source Software (OSS) Reference Implementations

Cross-checking against battle-tested production runtimes in multiple languages illuminates language-specific FFI pinning, IOCP integration, and cancel-safety patterns:

| Language | Project & Component | URL | What to Cross-Verify |
|---|---|---|---|
| **Go** | **`microsoft/go-winio`** (`pipe.go`, `file.go`) | [pipe.go](https://github.com/microsoft/go-winio/blob/main/pipe.go) · [file.go](https://github.com/microsoft/go-winio/blob/main/file.go) | Production Go Named Pipe server/client using dedicated IOCP + `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, `OVERLAPPED` pinning, `ERROR_PIPE_CONNECTED (535)` handling, and avoiding Go runtime `netpoll` IOCP conflicts |
| **Rust** | **`tokio-rs/tokio`** (`named_pipe.rs`) | <https://github.com/tokio-rs/tokio/blob/master/tokio/src/net/windows/named_pipe.rs> | Async Rust `NamedPipeServer` / `NamedPipeClient` builder flags (`first_pipe_instance`, `reject_remote_clients`, `pipe_mode`), readiness abstraction, and drop-safety around overlapped I/O |
| **Rust** | **`tokio-rs/mio`** (`named_pipe.rs`) | <https://github.com/tokio-rs/mio/blob/master/src/sys/windows/named_pipe.rs> | Low-level IOCP registration, `FILE_FLAG_OVERLAPPED` state machine, and owned buffer management when async futures are dropped before kernel completion |
| **C# / .NET** | **`dotnet/runtime`** (`System.IO.Pipes`) | [NamedPipeServerStream.Windows.cs](https://github.com/dotnet/runtime/blob/main/src/libraries/System.IO.Pipes/src/System/IO/Pipes/NamedPipeServerStream.Windows.cs) · [NamedPipeClientStream.Windows.cs](https://github.com/dotnet/runtime/blob/main/src/libraries/System.IO.Pipes/src/System/IO/Pipes/NamedPipeClientStream.Windows.cs) | Garbage-Collected (GC) `ThreadPoolBoundHandle` / `NativeOverlapped` pinning, `PipeOptions.FirstPipeInstance`, `PIPE_READMODE_MESSAGE`, `SECURITY_SQOS_PRESENT` impersonation levels, and `ERROR_MORE_DATA (234)` tracking |
| **C** | **`libuv`** (`src/win/pipe.c`) | <https://github.com/libuv/libuv/blob/v1.x/src/win/pipe.c> | Cross-platform C event-loop IOCP pipe state machine, pending `ConnectNamedPipe` accept queues, and `CancelIoEx` / handle-close teardown |
| **C++** | **Chromium Mojo** (`named_platform_channel_win.cc`) | <https://github.com/chromium/chromium/blob/main/mojo/public/cpp/platform/named_platform_channel_win.cc> | Hardened multi-process browser IPC pipe creation (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, explicit SDDL, and sandboxed child handle passing) |
| **C (OS Kernel)** | **ReactOS** (`drivers/filesystems/npfs`) | <https://github.com/reactos/reactos/tree/master/drivers/filesystems/npfs> | Open-source NT kernel `npfs.sys` architecture reference (data queues, `NP_DATA_QUEUE_ENTRY`, `FSCTL_PIPE_*`, and client/server create paths) |
| **C (User-Mode)** | **Wine** (`server/named_pipe.c`) | <https://gitlab.winehq.org/wine/wine/-/blob/master/server/named_pipe.c> | Clean-room implementation of message-mode framing, `ERROR_MORE_DATA`, `ERROR_PIPE_CONNECTED`, and `DisconnectNamedPipe` error codes |

> [!WARNING]
> **Limitations of Wine / ReactOS as an Oracle:**
> While ReactOS `npfs` and Wine `named_pipe.c` clarify classic NT Named Pipe state machines, they do **not** serve as ground truth for Windows 11 `CreateIoRing` (`IORING_VERSION_4`), `npfs!NpCreateClientEnd` `0x0004` access-mask stripping, `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` interaction with `STATUS_BUFFER_OVERFLOW (0x80000005)`, or AppContainer `\Sessions\<N>\AppContainerNamedObjects\` routing. Always verify those behaviors directly on Windows 11 `npfs.sys`.

---

## 3. Practical Cross-Verification Matrix & Verification Playbooks

### 3.1 Topic-by-Topic Cross-Verification Matrix

| Technical Area | (a) Official Specification / Microsoft Learn | (b) Local SDK `10.0.28000.0` Oracle | (c) External Research / OSS Oracle | (d) Companion Specification |
|---|---|---|---|---|
| **Message vs. Byte Framing, `PIPE_READMODE_MESSAGE`, 0-Byte Messages, & `ERROR_MORE_DATA (234)`** | Learn *Named Pipes*, `CreateNamedPipeW`, `SetNamedPipeHandleState`, `PeekNamedPipe`, `TransactNamedPipe`; `[MS-FSCC]` `FSCTL_PIPE_PEEK` / `FSCTL_PIPE_TRANSCEIVE` | `um\namedpipeapi.h`, `um\winbase.h`, `shared\winerror.h` (`109`, `230`, `234`) | `dotnet/runtime` `System.IO.Pipes`, `libuv` `pipe.c`, Wine `named_pipe.c` | [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §1 |
| **Buffer Quotas, `FlushFileBuffers`, `CancelIoEx` First-In, First-Out (FIFO) Desync, & Crash Latency** | Learn `CancelIoEx`, `DisconnectNamedPipe`; Raymond Chen *CancelIoEx can cancel synchronous I/O* & *Ready... cancel... wait for it! (1 & 2)* | `um\fileapi.h`, `um\ioapiset.h`, `um\synchapi.h`, `shared\winerror.h` (`109`, `121`, `232`, `233`, `995`, `997`) | `microsoft/go-winio`, `tokio` / `mio`, `libuv` | [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §2 |
| **Overlapped `ConnectNamedPipe` Races, IOCP, `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, & `PTP_IO`** | Learn `ConnectNamedPipe`, `SetFileCompletionNotificationModes`, `CreateIoCompletionPort`, `GetQueuedCompletionStatusEx`, `CreateThreadpoolIo` / `StartThreadpoolIo` / `CancelThreadpoolIo`; Raymond Chen *additional control* | `um\winbase.h`, `um\ioapiset.h`, `um\threadpoolapiset.h`, `shared\ntstatus.h` (`0x80000005`, `0xC000014B`) | `microsoft/go-winio` (`file.go`), `tokio` / `mio`, `dotnet/runtime`, *Windows Internals, Part 2* | [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §3.1–§3.3 |
| **Windows 11 `CreateIoRing` (`IORING_VERSION_4`) on Named Pipes** | Learn `CreateIoRing`, `BuildIoRingReadFile` | `um\ioringapi.h`, `um\ntioring_x.h`, `shared\winerror.h` (`0x800700EA`, `0x8007006D`, `0x80070218`) | Yarden Shafir (`windows-internals.com` I/O Ring articles) | [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §3.4 |
| **Cross-Language C99 ABI Structs, DLL Exports, FFI Pinning, & Error Codes** | Learn *Synchronous and Overlapped Input and Output* | `um\minwinbase.h`, `um\ioringapi.h`, `um\ntioring_x.h`, `shared\winerror.h` | `microsoft/go-winio`, `tokio` / `mio`, `dotnet/runtime` (`NativeOverlapped`) | [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §4.1–§4.3 (ABI/DLL/FFI), §4.4 (errors) |
| **Pipe Squatting, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `GRGW` (`0x0004`) Hardening (`0x0012019B`), & `PIPE_REJECT_REMOTE_CLIENTS`** | Learn *Named Pipe Security and Access Rights*, `CreateNamedPipeW`, `GetNamedPipeInfo`; `[MS-DTYP]` SDDL; `[MS-SMB2]` | `um\winbase.h`, `um\winnt.h` (`FILE_CREATE_PIPE_INSTANCE = 0x0004`), `shared\sddl.h` | Forshaw (*Named Pipe Secure Prefixes*, *How to secure...*, `NtObjectManager`), csandker (*IPC 1*), Chromium `named_platform_channel_win.cc` | [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) §1, §2 |
| **Client SQOS Protection, `OpenThreadToken(..., TRUE)`, `TSA://ProcUnique`, & Server Path Verification** | Learn `CreateFileW`, `ImpersonateNamedPipeClient`, `GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId` | `um\winbase.h` (`SECURITY_SQOS_PRESENT`, `QueryFullProcessImageNameW`), `um\winnt.h:12495` (`TokenSecurityAttributes`), `um\aclapi.h`, `um\accctrl.h`, `shared\winerror.h` (`299`, `1346`, `1347`, `1368`) | Forshaw (*Spoofing Named Pipe Client PID*, *Sharing a Logon Session*), csandker (*IPC 1*) | [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) §3 |
| **AppContainer Namespaces (`\\.\pipe\LOCAL\`) & Pre-Connected Handle Handoff** | Learn *Pipe Names*, *AppContainer for Legacy Applications*, `CreateAppContainerProfile` | `um\namedpipeapi.h`, `um\winbase.h`, `shared\winerror.h` (`2`, `5`) | Forshaw (`NtObjectManager`), Chromium Mojo, *Windows Internals, Part 1* | [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) §4 |

---

### 3.2 Verification Playbook A: Security, Squatting, SQOS, & AppContainer Audit

Execute these live checks in Continuous Integration (CI) or pre-release security validation on Windows 11 before shipping any Named Pipe server or client:

1. **Live Pipe DACL Inspection (`NtObjectManager`):**
   ```powershell
   # Prerequisite: Install-Module NtObjectManager
   Import-Module NtObjectManager

   # Inspect the live kernel Security Descriptor of your running pipe
   $sd = Get-NtSecurityDescriptor -Path "\Device\NamedPipe\MyAppPipe"
   $sd.ToSddl()

   # Confirm NO untrusted principal (AU, AC, RC, WD) holds FILE_CREATE_PIPE_INSTANCE (0x0004)
   $sd.Dacl | Format-Table Sid, Type, Mask
   ```
   Verify that non-owner client ACEs carry `0x0012019B` (omitting `0x0004`) rather than `GRGW` (`0x0012019F`), and that `GetNamedPipeInfo` reports `PIPE_REJECT_REMOTE_CLIENTS (0x00000008)`.
2. **Active Squatting & Man-in-the-Middle (MITM) Negative Tests:**
   - Attempt a second `CreateNamedPipeW` with `FILE_FLAG_FIRST_PIPE_INSTANCE` while the server is running → must fail with `ERROR_ACCESS_DENIED (5)`.
   - Spawn a zero-capability AppContainer test child (`CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, cleaned up via `DeleteAppContainerProfile`; statically link the C/language runtime library or grant New Technology File System (NTFS) `S-1-15-2-1:(RX)` permission on the test binary and any non-system DLLs) and verify:
     - With server instance #1 created using `nMaxInstances > 1` (and matching `nMaxInstances` on the rogue call so rejection isolates the `0x0012019B` DACL rather than triggering `ERROR_PIPE_BUSY = 231` or `ERROR_INVALID_PARAMETER = 87`), rogue `CreateNamedPipeW` on your server's pipe name fails with `ERROR_ACCESS_DENIED (5)`.
     - Standard client `CreateFileW(GENERIC_READ | GENERIC_WRITE, ..., SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)` + `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)` succeeds (`0`) and completes round-trip I/O.
   - Spawn a restricted-token test child (`CreateRestrictedToken` with restricting SID `S-1-5-12`, Restricted Code [`RC`], at Low-IL) against a pipe carrying `(A;;0x0012019B;;;RC)` and verify that standard client `CreateFileW(GENERIC_READ | GENERIC_WRITE)` connects with `0` while rogue `CreateNamedPipeW` fails with `ERROR_ACCESS_DENIED (5)`.
   - Attempt SMB loopback connection via `\\127.0.0.1\pipe\<Name>` → must fail with `ERROR_ACCESS_DENIED (5)` when `PIPE_REJECT_REMOTE_CLIENTS` is set.
3. **SQOS & Identity Enforcement Tests:**
   - Connect with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and confirm server-side `ImpersonateNamedPipeClient` + `OpenThreadToken(TOKEN_QUERY, TRUE)` succeeds (`SecurityIdentification = 1`), `TSA://ProcUnique` remains constant across multiple connections from the same client PID (even as `TokenStatistics.TokenId` rotates), and any server attempt to open a securable file while impersonating fails with `ERROR_BAD_IMPERSONATION_LEVEL (1346)`.
   - Connect with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` and verify the server rejects the unidentifiable client cleanly (`OpenThreadToken` returns `ERROR_CANT_OPEN_ANONYMOUS = 1347`).
   - Run a zero-capability AppContainer client (both `x64` and `x86` WoW64) calling `GetNamedPipeServerProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION /* 0x1000 */, FALSE, server_pid)` + `QueryFullProcessImageNameW`: verify it succeeds (`0`) against a Medium-IL server whose process DACL grants `S-1-15-2-1:0x1000` (`GetSecurityInfo` / `SetEntriesInAclW` / `SetSecurityInfo`) and aborts before `WriteFile` when pointed at a decoy executable.

---

### 3.3 Verification Playbook B: Overlapped, IOCP, `ERROR_MORE_DATA`, & `PTP_IO` Stress Matrix

Validate every asynchronous I/O engine (raw IOCP, `PTP_IO`, or `CreateIoRing`) against the following eight fault-injection scenarios:

1. **Message-Mode Framing & 0-Byte Message Discrimination:**
   - Verify the client explicitly switches to `PIPE_READMODE_MESSAGE` so back-to-back `100 B` server writes never coalesce into `200 B`.
   - Send a 0-byte write on a message-mode pipe and assert the reader receives `ok=TRUE, bytes=0` (IOCP `Internal = 0x0`) and keeps the connection open, whereas peer `CloseHandle` / `TerminateProcess` yields `ERROR_BROKEN_PIPE (109)` (`Internal = 0xC000014B`, typically `< 1 ms`).
2. **Pre-Queued `ERROR_MORE_DATA (234)` Under `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`:**
   - Enable `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE` on an IOCP-bound or `PTP_IO`-bound pipe handle.
   - Create the pipe with `nInBufferSize >= 12288` (for example, `65536`) so the client write buffers without blocking, then pre-queue a `12,000 B` message before calling overlapped `ReadFile` with a `4,096 B` buffer.
   - Assert: `ReadFile` returns `FALSE, err = ERROR_IO_PENDING (997)`, IOCP / `PTP_IO` **still fires** with `err = ERROR_MORE_DATA (234), bytes = 4096`, the handler does **not** call `CancelThreadpoolIo`, and the final `3,808 B` chunk completes synchronously (`TRUE`) without queuing a duplicate completion packet.
3. **Overlapped `ConnectNamedPipe` 3-Way Race:**
   - Force (a) client connects after `ConnectNamedPipe` (`997` → IOCP fires), (b) client connects before `ConnectNamedPipe` (`535 ERROR_PIPE_CONNECTED` → no IOCP packet, handle immediately ready), and (c) client connects, writes `16 B`, and closes before `ConnectNamedPipe` (`232 ERROR_NO_DATA` → no IOCP packet, queued `16 B` still readable before EOF).
4. **Backpressure & `FlushFileBuffers` Abort:**
   - Fill a `4,096 B` output buffer with `16 × 256 B` messages and verify write #17 returns `997` (overlapped) rather than deadlocking, then resumes once the reader drains.
   - Verify a stalled `FlushFileBuffers` is aborted cross-thread by `CancelIoEx` with `ERROR_OPERATION_ABORTED (995)`.
5. **`CancelIoEx` Lifetime & FIFO Wire-Desync Check:**
   - Under Application Verifier + PageHeap (Windows heap-guard and UAF diagnostic tools) or AddressSanitizer, cancel an in-flight overlapped `ReadFile`, assert the buffer and `OVERLAPPED` remain allocated until the `995` completion packet arrives (zero UAF), and confirm the connection is closed/reopened rather than reused (preventing stale `seq=1` responses from poisoning `seq=2` reads).
6. **Clean `PTP_IO` Drain (`WaitForThreadpoolIoCallbacks`):**
   - Run 1,000 mixed sync-success, `ERROR_MORE_DATA`, pending, and immediate-EOF operations under `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, then assert `WaitForThreadpoolIoCallbacks(tp_io, FALSE)` returns immediately with zero leaked reference counts.
7. **`WaitNamedPipeW` Sentinel-Safe Retry Clamping:**
   - Under burst contention triggering `ERROR_PIPE_BUSY (231)`, verify the client's `WaitNamedPipeW` retry loop clamps every computed deadline to `[2, 0xFFFFFFFE]` (never passing `0 = NMPWAIT_USE_DEFAULT_WAIT` or `1 = NMPWAIT_NOWAIT`) and exits cleanly on `ERROR_SEM_TIMEOUT (121)` when the wait expires.
8. **Bounded-Timeout Overlapped EOF-Acknowledgment Drain vs. Transactional Commit:**
   - Enforce a bounded deadline (covering both overlapped `WriteFile` when replies exceed `nOutBufferSize` and the post-write overlapped `ReadFile`) before calling `DisconnectNamedPipe`: for one-shot transport-layer drain, verify normal clients receive the complete response and close cleanly (`ERROR_BROKEN_PIPE = 109`) without `FlushFileBuffers` or `ERROR_PIPE_NOT_CONNECTED (233)` truncation while an adversarial non-closing client is evicted within the deadline via `CancelIoEx` + `GetOverlappedResult(..., TRUE)` + `DisconnectNamedPipe`. For transactional commit servers, additionally verify that `TerminateProcess` or early `CloseHandle` (`109`) rolls back state rather than committing, and only a valid explicit application-level ACK commits.

---

### 3.4 Verification Playbook C: Cross-Language `x86` / `x64` C99 ABI & Foreign Function Interface (FFI) Pinning Checks

When authoring bindings outside C/C++ (Go, Rust, Zig, C#):

1. **Compile-Time Struct Size & Offset Oracle:**
   Compile a minimal C11 `_Static_assert` probe against Windows SDK `10.0.28000.0` (`um\minwinbase.h`, `um\ioringapi.h`, `um\ntioring_x.h`, `um\winnt.h`) on both `x86` and `x64` (and `ARM64` when targeted) and assert exact parity in your language's unit test suite:
   - `OVERLAPPED`: `20 B` (`align 4`) on `x86`; `32 B` (`align 8`) on `x64`/`ARM64`
   - `OVERLAPPED_ENTRY`: `16 B` (`align 4`) on `x86`; `32 B` (`align 8`) on `x64`/`ARM64`
   - `SECURITY_ATTRIBUTES`: `12 B` (`align 4`) on `x86`; `24 B` (`align 8`) on `x64`/`ARM64`
   - `IORING_CAPABILITIES`: `16 B` (`x86` & `x64`/`ARM64`); `IORING_CREATE_FLAGS`: `8 B` (`x86` & `x64`/`ARM64`)
   - `IORING_CQE`: `12 B` (`x86`); `24 B` (`x64`/`ARM64`)
   - `IORING_HANDLE_REF`: `8 B` (`x86`); `16 B` (`x64`/`ARM64`)
   - `IORING_BUFFER_REF`: `12 B` (`x86`); `16 B` (`x64`/`ARM64`)
   - `SECURITY_CAPABILITIES`: `16 B` (`x86`); `24 B` (`x64`/`ARM64`)
   - `TOKEN_UNICODE_STRING` / `TOKEN_SECURITY_ATTRIBUTE_V1` / `TOKEN_SECURITY_ATTRIBUTES_INFORMATION`: `(8, 24, 12)` bytes on `x86`; `(16, 40, 16)` bytes on `x64`/`ARM64` (see [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) §3.2).
2. **GC / Moving-Heap & Async-Drop Pinning Verification:**
   - **Go:** Verify every `OVERLAPPED` and I/O slice passed to `ReadFile`/`WriteFile` stays pinned (`runtime.Pinner` or unmanaged `VirtualAlloc` / `HeapAlloc`) until IOCP completion, and verify handles registered with a custom IOCP are never simultaneously registered with Go's runtime `netpoll` IOCP.
   - **C# / .NET:** Verify overlapped I/O binds through `ThreadPoolBoundHandle` / `PreAllocatedOverlapped` (`NativeOverlapped*`) and pinned buffers, releasing `NativeOverlapped` only inside the completion callback or after a confirmed non-pending/skipped synchronous completion.
   - **Rust:** Verify dropping a pending async read/write `Future` never frees the `OVERLAPPED` or byte buffer before `CancelIoEx` completion is observed (completion-based ownership transfer rather than borrowed stack buffers).
3. **Cross-Bitness `x86` WoW64 ↔ `x64` Interoperability Test:**
   - Run an `x86` client against an `x64` server (and vice versa) across message-mode `ERROR_MORE_DATA` chunking, 0-byte messages, `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, and `TSA://ProcUnique` identity extraction to confirm zero bitness assumptions in framing or Win32 handle calls.
