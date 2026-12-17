[← Windows Local IPC Atlas](../README.md)

# Windows Named Pipe (`npfs.sys`) IPC Engineering Reference

> *Many constraints discovered late in a software project were already present before the first line of code was written.*

A **language-agnostic, Application Binary Interface (ABI)-first engineering reference** for building secure, high-throughput Windows Named Pipe Inter-Process Communication (IPC) servers and clients in **any programming language** (C, C++, Rust, Go, Zig, C#, etc.) using strictly documented public Win32 Application Programming Interfaces (APIs) and kernel Named Pipe File System (`npfs.sys`) contracts.

Instead of freezing one opinionated library, this suite documents the OS/ABI contracts, failure modes, and architectural questions that determine whether a Windows Named Pipe design survives contact with real framing, backpressure, concurrency, and cross-sandbox security constraints—see [`MOTIVATION.md`](../MOTIVATION.md) for the full background and [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) for the 17-question pre-design verification catalog.

| Property | Details |
|---|---|
| **Status** | Working Engineering Reference (`v0.1`) — ongoing investigation combining Microsoft Open Specifications, Microsoft Learn docs, Windows Software Development Kit (SDK) headers, and live `npfs.sys` runtime probes |
| **Target Audience** | Systems engineers building local Named Pipe servers/clients, non-C/C++ Foreign Function Interface (FFI) bindings, high-throughput IOCP/`PTP_IO`/`CreateIoRing` engines, or cross-sandbox security audits |
| **Baseline** | Windows 11 Build `26300` / Windows SDK `10.0.28000.0` |
| **Architectures** | `x64`, `x86` Windows 32-bit on Windows 64-bit (WoW64), and `ARM64` |
| **Scope** | Local `\\.\pipe\<Name>` and AppContainer (`AC`) `\\.\pipe\LOCAL\<Name>` Named Pipes over `npfs.sys`, pre-connected private handle handoff, overlapped I/O, IOCP, `PTP_IO`, Windows 11 `CreateIoRing` (`IORING_VERSION_4`), and cross-sandbox hardening |
| **Agent Prompting** | Feed [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) + `01`–`03` directly to coding agents without meta-discussion overhead |

---

## Scope and Verification Status

> [!IMPORTANT]
> **Disclaimer & Internal-Behavior Boundary:** This reference is an independent project **unaffiliated with Microsoft** and is provided **as-is, without warranty of any kind**. While Named Pipe APIs (`CreateNamedPipeW`, `ConnectNamedPipe`, `ReadFile`, `WriteFile`, `CreateIoCompletionPort`, `CreateThreadpoolIo`, `CreateIoRing`, etc.) are supported public Win32 APIs, certain documented observations—such as `TokenSecurityAttributes` (`TSA://ProcUnique`, marked `Reserved` on Microsoft Learn), internal `npfs!NpCreateClientEnd` `0x0004` access-mask stripping, and `kernelbase!ReadFile` `STATUS_BUFFER_OVERFLOW` translation—describe observed kernel/runtime behavior rather than formal compatibility guarantees across future Windows releases.

- **Part of the Windows Local IPC Atlas:** See [`../MOTIVATION.md`](../MOTIVATION.md) for the design philosophy (*knowing what to verify* vs. freezing one library) and [`../README.md`](../README.md) for cross-transport comparisons with sibling modules such as `winrpc_ncalrpc/`.
- **Ongoing investigation & AI usage disclosure:** AI coding agents were used extensively in the investigation, empirical probing, blind cross-language validation, and drafting of these documents.
- **Varying verification depth:** Individual claims carry provenance tags (below) separating formal specifications and public Win32 API contracts from build-specific observations. Some observations may be specific to Windows 11 Build `26300`, SDK `10.0.28000.0`, or the tested experimental conditions, and some conclusions may still be incomplete or require correction.
- **Independent verification & reuse:** Readers should independently verify assumptions critical to their own implementations using Playbooks A–C in [`03_specifications_and_references.md`](03_specifications_and_references.md#3-practical-cross-verification-matrix--verification-playbooks), and are welcome to fork and publish independent corrections or adaptations, or share observations in GitHub Discussions (see the [atlas root](../README.md)).

---

## Document Index

### Entry & Decision Guides

| Document | Role |
|---|---|
| [`MOTIVATION.md`](../MOTIVATION.md) | **Why This Reference Exists** — Late-discovered constraints, *knowing what to verify*, preserving design freedom vs. libraries, and coding agents as readers. |
| [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) | **17 Pre-Design Verification Questions** — Architectural questions (`Q1–Q17`), late-discovery impact, current tagged findings, and independent verification paths. |
| [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) | **Coding Agent & Implementer Checklist** — Self-contained invariant checklist (security, framing, cancellation, overlapped/IOCP/`PTP_IO`/IoRing, FFI pinning) for direct prompt injection. |

### Core Technical Reference (`01`–`03`)

| # | Document | Scope & Contents |
|---|---|---|
| **01** | [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) | **Named Pipe Protocol, Framing, & Asynchronous I/O Specification** — `\Device\NamedPipe\` paths, message vs. byte framing (`PIPE_READMODE_MESSAGE`, 0-byte messages vs. EOF, `ERROR_MORE_DATA`, `PeekNamedPipe`); payload-byte buffer quotas, `FlushFileBuffers`, `CancelIoEx` FIFO desync, EOF-ACK vs. App ACK, and `OVERLAPPED` lifetime; overlapped `ConnectNamedPipe` 3-way races (`997`/`535`/`232`), IOCP + `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` (`STATUS_BUFFER_OVERFLOW` trap), `PTP_IO` (`CancelThreadpoolIo`), and Windows 11 `CreateIoRing` (`IORING_VERSION_4`); `x86`/`x64`/`ARM64` C99 ABI structs, DLL export map, FFI pinning, and Win32/`NTSTATUS`/`HRESULT` error codes. |
| **02** | [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) | **Security, Namespaces, & Hardening Specification** — `FILE_FLAG_FIRST_PIPE_INSTANCE` anti-squatting, second-instance DACL inheritance, and pipe-wide `PIPE_REJECT_REMOTE_CLIENTS` blocking SMB loopback; the `GRGW` (`0x0012019F`) `FILE_CREATE_PIPE_INSTANCE (0x0004)` rogue-instance MITM vulnerability, hardened client mask `0x0012019B`, `CreateRestrictedToken` (`RC` `S-1-5-12`) two-pass checks, and same-user Low-IL / Deny-ACE pitfalls; client SQOS (`SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION`), `OpenThreadToken(..., OpenAsSelf = TRUE)`, `TSA://ProcUnique` C99 ABI, and unbrokered server path verification (`0x1000` + `QueryFullProcessImageNameW`); AppContainer `\\.\pipe\LOCAL\` namespaces and pre-connected private handle handoff. |
| **03** | [`03_specifications_and_references.md`](03_specifications_and_references.md) | **Primary Specifications, External Analyses, & Cross-Verification Guide** — [Evidence Classification](03_specifications_and_references.md#evidence-classification), Microsoft Learn APIs, `[MS-FSCC]` (`FSCTL_PIPE_*`), `[MS-SMB2]`, `[MS-DTYP]` SDDL, and local SDK `10.0.28000.0` header/DLL oracle; external security and kernel research (Forshaw, Sandker, Shafir, *Windows Internals 7th Ed.*, Raymond Chen); multi-language OSS oracles (Go `go-winio`, Rust `tokio`/`mio`, C# `dotnet/runtime`, C/C++ `libuv`/Chromium/ReactOS/Wine); Cross-Verification Matrix and Playbooks A–C. |

---

## Evidence Classification

Claims across `01`–`03`, [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md), and [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) use the shared six-tier Atlas provenance taxonomy separating formal specifications and Win32 API contracts from build-specific runtime observations (full definitions in [`03_specifications_and_references.md`](03_specifications_and_references.md#evidence-classification)):

| Tag | Authoritative Source | What It Covers |
|---|---|---|
| **`[SPEC]`** | Microsoft `[MS-FSCC]`, `[MS-SMB2]`, `[MS-DTYP]` | Normative `FSCTL_PIPE_*` request/response structures, SMB2 `IPC$` pipe transport, and formal SDDL grammar |
| **`[API]`** | Public Microsoft Learn Win32 Named Pipe, Overlapped I/O, IOCP, `PTP_IO`, `CreateIoRing`, Security, & AppContainer docs | Supported Win32 API semantics, error codes, and documented caveats (`PIPE_READMODE_BYTE` default, `WaitNamedPipeW` sentinels, `CancelIoEx` async lifetime) |
| **`[SDK]`** | Windows SDK `10.0.28000.0` headers (`namedpipeapi.h`, `winbase.h`, `ioringapi.h`, `minwinbase.h`, `winnt.h`, `winerror.h`, `ntstatus.h`, `sddl.h`, etc.) | Exact C struct definitions, field names, enum values, sizes, byte offsets, numeric constants, and DLL export boundaries |
| **`[MIDL]`** | *Used in the sibling [`winrpc_ncalrpc/`](../winrpc_ncalrpc/README.md) module* (`midl.exe 8.01.0628`) | Kept in the shared Atlas taxonomy for cross-module parity; not emitted by Win32 Named Pipe APIs |
| **`[OBSERVED]`** | Live empirical probes on Windows 11 Build `26300` (`npfs.sys`, `kernelbase.dll`, Security Reference Monitor, `CreateIoRing` v400) | Reproducible runtime behavior, SDDL / AppContainer / Restricted-Token enforcement, skip-mode `ERROR_MORE_DATA` delivery, `TSA://ProcUnique` stability, and crash latencies (not a formal ABI contract) |
| **`[RECOMMENDED]`** | Engineering patterns synthesized from the sources above | Defensive defaults and architectural guidance (`0x0012019B` hardened SDDL, `[2, 0xFFFFFFFE]` wait clamping, bounded EOF-ACK vs. explicit App ACK, pre-connected private handle handoff) |

---

## Reading Paths by Goal & Implementation Language

1. **Building a Native Systems Named Pipe Engine (C, C++, Rust, Zig):**
   [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) → [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) → [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) (§1–§2 framing & cancellation, §3.1–§3.5 overlapped IOCP / `PTP_IO` / `CreateIoRing`, & §4.1–§4.4 C99 ABI, DLLs, & FFI) → [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) (anti-squatting SDDL, SQOS, `TSA://ProcUnique`, & handle handoff) → [`03_specifications_and_references.md`](03_specifications_and_references.md) (Playbooks A, B, & C)
2. **Building a Named Pipe Client or Server in Garbage-Collected (GC) / Managed Languages (Go, C# / Native Ahead-of-Time [AOT]):**
   [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) → [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) (§3.1–§3.5 IOCP/`PTP_IO` skip-mode traps & IoRing; §4.1–§4.4 C99 ABI tables, Go `netpoll` / `runtime.Pinner`, & C# `NativeOverlapped` pinning) → [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) (hardened SDDL, client SQOS, & Windows Driver Kit [WDK]-free `TSA://ProcUnique` ABI) → [`03_specifications_and_references.md`](03_specifications_and_references.md) (`microsoft/go-winio` & `dotnet/runtime` oracles, Playbook C)
3. **Hardening Existing Pipes, Sandboxed Workers, & AppContainer Boundaries:**
   [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) (§B & §D) → [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md) (full) → [`03_specifications_and_references.md`](03_specifications_and_references.md) (Forshaw / `csandker` research & Playbook A)
4. **Protocol Cross-Verification, Security Auditing, & Continuous Integration (CI) Harness Setup:**
   [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) → [`03_specifications_and_references.md`](03_specifications_and_references.md) (full) → targeted sections of [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) & [`02_security_namespaces_and_hardening.md`](02_security_namespaces_and_hardening.md)

---

## Glossary

| Term | Expansion & Role in This Reference |
|---|---|
| **NPFS (`npfs.sys`)** | *Named Pipe File System* — Windows kernel file system driver implementing `\Device\NamedPipe\` local pipe queues, framing, and access checks. |
| **IOCP** | *I/O Completion Port* — Windows kernel asynchronous I/O completion queue (`CreateIoCompletionPort`, `GetQueuedCompletionStatus` / `GetQueuedCompletionStatusEx`). |
| **`PTP_IO`** | *Windows Thread Pool I/O Object* — thread-pool-managed IOCP handle wrapper (`CreateThreadpoolIo`, `StartThreadpoolIo`, `CancelThreadpoolIo`, `WaitForThreadpoolIoCallbacks`). |
| **IoRing** | *Windows 11 I/O Ring API* (`CreateIoRing`, `IORING_VERSION_4 = 400`) — batched submission/completion ring queue for asynchronous reads and writes on connected handles. |
| **`OVERLAPPED`** | Win32 asynchronous I/O control block (`20 B` `x86` / `32 B` `x64`/`ARM64`) storing kernel status (`Internal`), transferred byte count (`InternalHigh`), and optional event handle; must stay pinned until kernel completion. |
| **`NTSTATUS` / `HRESULT`** | 32-bit Windows kernel status codes (in `OVERLAPPED.Internal`, e.g., `STATUS_BUFFER_OVERFLOW = 0x80000005`, `STATUS_PIPE_BROKEN = 0xC000014B`) and Win32-mapped IoRing/API error wrappers (`HRESULT_FROM_WIN32`, e.g., `0x800700EA`). |
| **SQOS** | *Security Quality of Service* — client `CreateFileW` flags (`SECURITY_SQOS_PRESENT`, `SECURITY_IDENTIFICATION`, `SECURITY_ANONYMOUS`, `SECURITY_CONTEXT_TRACKING`) bounding server impersonation rights. |
| **`TSA://ProcUnique`** | Kernel Token Security Attribute (`TokenSecurityAttributes = 39`, `UINT64[2]`) providing a constant 128-bit per-process-instance identifier immune to PID reuse and `TokenId` rotation. |
| **AppContainer (`AC`)** | Windows 8+ low-privilege sandbox (`S-1-15-2-1`, `ALL APPLICATION PACKAGES`) with an isolated `\Sessions\<N>\AppContainerNamedObjects\<AC-SID>\` namespace (`\\.\pipe\LOCAL\`). |
| **LPAC** | *Less Privileged AppContainer* (`S-1-15-2-2`, `ALL RESTRICTED APPLICATION PACKAGES`) — stricter Windows 10+ sandbox used by headless workers such as browser renderers. |
| **Restricted Token (`RC` / `S-1-5-12`)** | *Restricted Code* sandbox token created by `CreateRestrictedToken` with restricting SID `S-1-5-12`; Windows evaluates access via a two-pass intersection requiring `(A;;0x0012019B;;;RC)` on the pipe DACL. |
| **SDDL / SD / DACL / SACL / ACE** | *Security Descriptor Definition Language*, *Security Descriptor*, *Discretionary Access Control List*, *System Access Control List*, and *Access Control Entry* (`ConvertStringSecurityDescriptorToSecurityDescriptorW`). |
| **SID** | *Security Identifier* — kernel principal identifier (user `TokenUser`, `S-1-5-80-...` Service SID, `S-1-15-2-1` AppContainer). |
| **IL** | *Integrity Level* — Windows mandatory integrity label (`Low-IL`, `Medium-IL`, `High-IL`; e.g., `S:(ML;;NW;;;LW)`). |
| **WoW64** | *Windows 32-bit on Windows 64-bit* — subsystem hosting 32-bit `x86` processes (`OVERLAPPED = 20 B`, `SECURITY_ATTRIBUTES = 12 B`) alongside 64-bit `x64` servers. |
| **SMB** | *Server Message Block* (`[MS-SMB2]`) — Windows network file/pipe protocol (`\\<Host>\pipe\...` and `\\127.0.0.1\pipe\...`), blocked by `PIPE_REJECT_REMOTE_CLIENTS`. |
| **FSCTL** | *File System Control* code (`FSCTL_PIPE_PEEK`, `FSCTL_PIPE_TRANSCEIVE`, `FSCTL_PIPE_WAIT` in `[MS-FSCC]`) underlying `PeekNamedPipe`, `TransactNamedPipe`, and `WaitNamedPipeW`. |
| **IRP** | *I/O Request Packet* — Windows kernel I/O Manager request object dispatched to `npfs.sys` (`IRP_MJ_CREATE`, `IRP_MJ_READ`, `IRP_MJ_WRITE`, `IRP_MJ_FILE_SYSTEM_CONTROL`). |
| **TOCTOU** | *Time-of-Check to Time-of-Use* — race condition (such as PID recycling between `GetNamedPipeClientProcessId` and `OpenProcess`) mitigated by `TSA://ProcUnique`. |
