# Windows Named Pipe Protocol and Asynchronous Input/Output

## Normative Baseline

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** in this specification are to be interpreted as normative requirements as described in Request for Comments (RFC) 2119.

This specification defines the language-agnostic Input/Output (I/O) protocol, framing semantics, kernel buffer backpressure model, asynchronous completion state machines, C99 Application Binary Interface (ABI) layouts, and Foreign Function Interface (FFI) Dynamic-Link Library (DLL) contracts for local Windows Named Pipe Inter-Process Communication (IPC), targeting **Windows 11 Build `26300`** and **Windows Software Development Kit (SDK) `10.0.28000.0`**.

- **Evidence Classification:** Provenance tags throughout this document (`[SPEC]`, `[API]`, `[SDK]`, `[OBSERVED]`, and `[RECOMMENDED]`; `[MIDL]` is unused in Named Pipes) follow the 6-tier Evidence Classification in [Specifications and References](03_specifications_and_references.md#evidence-classification) and the [Atlas Overview](../README.md#evidence-classification).
- Terminology and acronyms: [Glossary](README.md#glossary)
- Access control, pipe squatting, impersonation, and sandbox namespaces: [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md)
- Official Microsoft Learn documentation, SDK headers, and cross-language reference implementations: [Specifications and References](03_specifications_and_references.md)

### Core Named Pipe Primitives and I/O Actors

| Primitive / Actor | Layer | Role in Named Pipe I/O |
|---|---|---|
| `npfs.sys` | Kernel driver | Named Pipe File System (NPFS) kernel driver implementing `\Device\NamedPipe\`, per-instance duplex data queues, message framing, and handle state transitions. |
| `CreateNamedPipeW` / `ConnectNamedPipe` | Win32 server Application Programming Interface (API) | Creates a server pipe instance with immutable pipe-wide mode/quota settings and transitions a listening instance to connected when a client opens it. |
| `PeekNamedPipe` / `TransactNamedPipe` | Win32 framing API | Non-destructively inspects queued byte counts and message boundaries (`PeekNamedPipe`), or executes a single message-mode write-and-read exchange (`TransactNamedPipe`). |
| `FILE_FLAG_OVERLAPPED` / `OVERLAPPED` | Win32 asynchronous I/O contract | Enables non-blocking concurrent I/O on a pipe handle (`FILE_FLAG_OVERLAPPED`) and carries kernel-written NT Status (`NTSTATUS`) completion codes and byte counts (`OVERLAPPED`). |
| I/O Completion Port (IOCP) / `PTP_IO` | Scalable completion dispatch | Queues asynchronous I/O completions across worker threads via `CreateIoCompletionPort` / `GetQueuedCompletionStatus`, or integrates directly into the Windows thread pool (`PTP_IO`). |
| `CreateIoRing` | Windows 11 batched I/O ring | Submits and reaps batched reads, writes, flushes, and cancellations through shared kernel ring buffers (`IORING_VERSION_4 = 400`, reporting `HRESULT` completion codes) on already-connected pipe handles. |

## Table of Contents

- [1. Object Manager Namespace, Creation Modes, and Message vs. Byte Framing](#1-object-manager-namespace-creation-modes-and-message-vs-byte-framing)
  - [1.1 Contract](#11-contract) | [1.2 Normative Rules](#12-normative-rules) | [1.3 Failure Modes and Traps](#13-failure-modes-and-traps)
- [2. Buffer Quotas, Backpressure, Disconnection, and Cancellation Hazards](#2-buffer-quotas-backpressure-disconnection-and-cancellation-hazards)
  - [2.1 Contract](#21-contract) | [2.2 Normative Rules](#22-normative-rules) | [2.3 Failure Modes and Traps](#23-failure-modes-and-traps)
- [3. Overlapped I/O, IOCP, Thread Pool (`PTP_IO`), and `CreateIoRing` (v400)](#3-overlapped-io-iocp-thread-pool-ptp_io-and-createioring-v400)
  - [3.1 Overlapped `ConnectNamedPipe` and Three-Way Race State Machine](#31-overlapped-connectnamedpipe-and-three-way-race-state-machine)
  - [3.2 IOCP, Batch Reaping, and the `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` (`ERROR_MORE_DATA`) Trap](#32-iocp-batch-reaping-and-the-file_skip_completion_port_on_success-error_more_data-trap)
  - [3.3 Windows Thread Pool I/O (`PTP_IO`) and Unified `CancelThreadpoolIo` State Machine](#33-windows-thread-pool-io-ptp_io-and-unified-cancelthreadpoolio-state-machine)
  - [3.4 Windows 11 I/O Rings (`CreateIoRing`, `IORING_VERSION_4`) on Named Pipes](#34-windows-11-io-rings-createioring-ioring_version_4-on-named-pipes)
  - [3.5 Cross-Engine Trade-Offs, Normative Rules, and Failure Modes](#35-cross-engine-trade-offs-normative-rules-and-failure-modes)
- [4. Cross-Language C99 ABI Structs, FFI Pinning, and Error-Code Quick Reference](#4-cross-language-c99-abi-structs-ffi-pinning-and-error-code-quick-reference)
  - [4.1 C99 and C11 ABI Struct Layouts (`x86` vs. `x64` and `ARM64`)](#41-c99-and-c11-abi-struct-layouts-x86-vs-x64-and-arm64)
  - [4.2 DLL Export Map, Helper Signatures, and SDK Numeric Flag Constants](#42-dll-export-map-helper-signatures-and-sdk-numeric-flag-constants)
  - [4.3 Cross-Language FFI Pinning, Ownership, and Cancellation Rules](#43-cross-language-ffi-pinning-ownership-and-cancellation-rules)
  - [4.4 Win32, `NTSTATUS`, and IoRing `HRESULT` Error-Code Quick Reference](#44-win32-ntstatus-and-ioring-hresult-error-code-quick-reference)

---

## 1. Object Manager Namespace, Creation Modes, and Message vs. Byte Framing

### 1.1 Contract

#### Object Manager Namespace and Path Resolution

Every Win32 named pipe path resolves through the Windows Object Manager into the virtual filesystem device `\Device\NamedPipe\`, implemented in kernel mode by `npfs.sys` (`[API]`). Pipe names are case-insensitive, at most 256 characters long (including the `\\.\pipe\` prefix in Win32 APIs), and may contain embedded backslashes; `npfs.sys` treats embedded backslashes as flat name characters rather than filesystem subdirectories (`[API]` / `[OBSERVED]`).

| Win32 Path Form | Kernel / Transport Target | Scope and Constraints |
|---|---|---|
| `\\.\pipe\<name>` | `\Device\NamedPipe\<name>` | Local machine only (direct `npfs.sys` open, zero network stack traversal; `[API]`). Preferred form for local IPC (`[RECOMMENDED]`). |
| `\\<host>\pipe\<name>` | Remote Universal Naming Convention (UNC) via Server Message Block (SMB) | Traverses SMB (`[SPEC]` `[MS-SMB2]`; `\\127.0.0.1\pipe\...` and `\\localhost\pipe\...` also use SMB loopback). Blocked with `ERROR_ACCESS_DENIED (5)` when `PIPE_REJECT_REMOTE_CLIENTS` is set (`[API]` / `[OBSERVED]`). |
| `\\.\pipe\LOCAL\<name>` | `\Device\NamedPipe\Sessions\<N>\AppContainerNamedObjects\<ac-sid>\<name>` | AppContainer-scoped pipe namespace (`[API]` / `[OBSERVED]`, keyed by session and Security Identifier (SID)); see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md) for cross-boundary connection paths. |

#### Core Lifecycle and Transaction APIs

Server instances are created with `CreateNamedPipeW` (`[API]` / `[SDK]` `um\namedpipeapi.h`):

```c
HANDLE WINAPI CreateNamedPipeW(
    LPCWSTR               lpName,
    DWORD                 dwOpenMode,       /* PIPE_ACCESS_* | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE */
    DWORD                 dwPipeMode,       /* PIPE_TYPE_* | PIPE_READMODE_* | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS */
    DWORD                 nMaxInstances,    /* 1..254 or PIPE_UNLIMITED_INSTANCES (255) */
    DWORD                 nOutBufferSize,   /* Server-to-client kernel queue quota (bytes) */
    DWORD                 nInBufferSize,    /* Client-to-server kernel queue quota (bytes) */
    DWORD                 nDefaultTimeOut,  /* Default WaitNamedPipeW timeout (ms; 0 -> 50 ms) */
    LPSECURITY_ATTRIBUTES lpSecurityAttributes);
```

| API | Side | Purpose and Key Semantic Constraint |
|---|---|---|
| `CreateNamedPipeW` | Server | Creates instance #1 (locking pipe-wide type, `nMaxInstances`, Security Descriptor (SD), and remote-client policy) or adds another server instance to an existing pipe name. |
| `CreateFileW` | Client | Opens an existing listening server instance using creation disposition `OPEN_EXISTING` (open an existing pipe object without creating a new file). Always initializes the client handle in `PIPE_READMODE_BYTE`, even on a `PIPE_TYPE_MESSAGE` pipe. |
| `WaitNamedPipeW` | Client | Blocks until any server instance enters the listening state or `nTimeOut` expires (`[SPEC]` `[MS-FSCC]` `FSCTL_PIPE_WAIT` / `[API]`). Does **not** reserve that instance for the woken caller. |
| `TransactNamedPipe` | Client / Server | Combines one write and one read on an already-open `PIPE_READMODE_MESSAGE` handle (`[SPEC]` `[MS-FSCC]` `FSCTL_PIPE_TRANSCEIVE` / `[API]`; supports `OVERLAPPED`). Fails with `ERROR_BAD_PIPE (230)` if the handle is in byte read mode. |
| `CallNamedPipeW` | Client | Synchronous one-shot helper (`[API]`): opens, transacts, and closes a message-mode pipe. Cannot pass `SECURITY_SQOS_PRESENT` (Security Quality of Service (SQOS) flag capping server impersonation; see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md)), cannot use `FILE_FLAG_OVERLAPPED`, and cannot drain multi-chunk replies. |

#### Byte Mode vs. Message Mode Framing

`npfs.sys` separates **write framing** (pipe-wide, locked by instance #1: `PIPE_TYPE_BYTE` or `PIPE_TYPE_MESSAGE`) from **read framing** (per-handle: `PIPE_READMODE_BYTE` or `PIPE_READMODE_MESSAGE`) (`[API]`). A `PIPE_TYPE_BYTE` pipe supports only `PIPE_READMODE_BYTE`. A `PIPE_TYPE_MESSAGE` pipe supports either read mode independently on each endpoint handle.

| Property | Byte Mode (`PIPE_TYPE_BYTE \| PIPE_READMODE_BYTE`) | Message Mode (`PIPE_TYPE_MESSAGE \| PIPE_READMODE_MESSAGE`) |
|---|---|---|
| Message boundaries | None; `npfs.sys` treats data as an unframed byte stream and coalesces adjacent writes (`[API]`). | Preserved per `WriteFile` call; each write is queued as a discrete message record (`[API]`). |
| Client default after `CreateFileW` | `PIPE_READMODE_BYTE` (`0x00000000`, `[SDK]`). | **`PIPE_READMODE_BYTE` (`0x00000000`)** — client MUST call `SetNamedPipeHandleState` to switch to `PIPE_READMODE_MESSAGE` (`0x00000002`) (`[API]` / `[OBSERVED]`). |
| Undersized `ReadFile` buffer | Returns `TRUE` with as many bytes as fit; unread remainder stays in stream (`[API]`). | Fills buffer and fails with `ERROR_MORE_DATA (234)` (or delivers `234` via IOCP; see [Section 3.2](#32-iocp-batch-reaping-and-the-file_skip_completion_port_on_success-error_more_data-trap)) (`[API]` / `[OBSERVED]`). |
| 0-byte `WriteFile(h, ptr, 0)` | Returns `TRUE, written=0`, queues **no** record, and does **not** wake a blocked or overlapped reader (`WAIT_TIMEOUT = 258` until nonzero data or End of File (EOF)) (`[OBSERVED]`). | Returns `TRUE, written=0` and queues a distinct **0-byte message**; reader completes with `TRUE, err=0, bytesRead=0` (IOCP: `ok=TRUE, bytes=0, OVERLAPPED.Internal=0x0`) (`[OBSERVED]` / `[API]`). |
| Peer handle close (EOF) | `ReadFile` / IOCP fails with `FALSE, ERROR_BROKEN_PIPE (109), bytes=0` (`STATUS_PIPE_BROKEN = 0xC000014B`, `[SDK]`) (`[API]` / `[OBSERVED]`). | `ReadFile` / IOCP fails with `FALSE, ERROR_BROKEN_PIPE (109), bytes=0` (`STATUS_PIPE_BROKEN = 0xC000014B`, `[SDK]`). **0-byte message is NOT EOF** (`[API]` / `[OBSERVED]`). |
| `TransactNamedPipe` | Unsupported (`ERROR_BAD_PIPE = 230`, `[API]`). | Supported once handle state is `PIPE_READMODE_MESSAGE` (`[SPEC]` `[MS-FSCC]` / `[API]`). |

#### `ERROR_MORE_DATA (234)` Chunked Reads and `PeekNamedPipe`

When a queued message exceeds the caller's read buffer, `npfs.sys` fills the buffer with the leading slice and preserves the unread remainder of that message for subsequent `ReadFile` calls (`[API]`). `PeekNamedPipe` (`[SPEC]` `[MS-FSCC]` `FSCTL_PIPE_PEEK` / `[API]`) inspects the inbound queue without consuming bytes and distinguishes two independent counters:

- `lpTotalBytesAvail`: total unread bytes across **all** messages currently queued on the handle.
- `lpBytesLeftThisMessage`: unread bytes remaining in the **head message only** (always `0` in byte mode).

Observed chunked-drain progression (`[OBSERVED]` on Windows 11 Build `26300` / `[API]`) for a `12,000`-byte message followed by a queued `500`-byte message read with `4,096`-byte buffers (non-IOCP synchronous handle):

| Step | Operation | Return / Error | Bytes Read | Post-Step `PeekNamedPipe` (`lpTotalBytesAvail` / `lpBytesLeftThisMessage`) |
|---|---|---|---|---|
| Initial | Two messages queued (`12,000` bytes + `500` bytes) | — | — | `12,500` / `12,000` |
| Chunk 1 | `ReadFile(4096)` | `FALSE` / `ERROR_MORE_DATA (234)` | `4,096` | `8,404` / `7,904` |
| Chunk 2 | `ReadFile(4096)` | `FALSE` / `ERROR_MORE_DATA (234)` | `4,096` | `4,308` / `3,808` |
| Chunk 3 | `ReadFile(4096)` | `TRUE` / `ERROR_SUCCESS (0)` | `3,808` | `500` / `500` |

`TransactNamedPipe` (`[SPEC]` `[MS-FSCC]` `FSCTL_PIPE_TRANSCEIVE` / `[API]`) obeys the identical continuation rule when the server's reply exceeds the caller's reply buffer capacity (`TransactNamedPipe`'s `nOutBufferSize` parameter, which is distinct from `CreateNamedPipeW`'s server-to-client kernel queue quota): for a `1,000`-byte reply into a `256`-byte reply buffer (`[OBSERVED]` on Build `26300`), `TransactNamedPipe` returns `FALSE` with `ERROR_MORE_DATA (234)` and `256` bytes, and three follow-up `ReadFile(256)` calls return `256 (234)`, `256 (234)`, and `232 (TRUE, 0)`.

#### Instance Limits (`nMaxInstances`) and `ERROR_PIPE_BUSY (231)`

`nMaxInstances` accepts `1` through `254`, or `PIPE_UNLIMITED_INSTANCES (255)` (`[API]` / `[SDK]`), which removes the fixed instance cap and bounds creation solely by system pool quota. Every subsequent `CreateNamedPipeW` on the same pipe name **MUST** pass the identical `nMaxInstances` value (mismatches fail with `ERROR_INVALID_PARAMETER = 87`, `[OBSERVED]` / `[API]`). When all server instances are connected and none are in the listening state, client `CreateFileW` fails immediately with `ERROR_PIPE_BUSY (231)` (`[API]`).

#### Reference Client Connect and Bounded Message-Read Flow (C99)

```c
/* Client connect with bounded retry on ERROR_PIPE_BUSY + mandatory message-mode switch. */
HANDLE connect_message_pipe(const wchar_t *pipe_name, DWORD deadline_ms) {
    ULONGLONG start = GetTickCount64();
    for (;;) {
        HANDLE h = CreateFileW(
            pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0, NULL, OPEN_EXISTING,
            /* SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION caps server impersonation; see 02. */
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            if (!SetNamedPipeHandleState(h, &mode, NULL, NULL)) {
                CloseHandle(h);
                return INVALID_HANDLE_VALUE;
            }
            return h;
        }
        DWORD err = GetLastError();
        if (err != ERROR_PIPE_BUSY) {
            return INVALID_HANDLE_VALUE;
        }
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= deadline_ms) {
            SetLastError(WAIT_TIMEOUT);
            return INVALID_HANDLE_VALUE;
        }
        ULONGLONG diff = (ULONGLONG)deadline_ms - elapsed;
        /* Clamp WaitNamedPipeW timeout to [2, 0xFFFFFFFE]: 0 = NMPWAIT_USE_DEFAULT_WAIT,
         * 1 = NMPWAIT_NOWAIT (0-ms poll), and 0xFFFFFFFF = NMPWAIT_WAIT_FOREVER. */
        DWORD remaining = (diff < 2) ? 2u : (diff > 0xFFFFFFFEu ? 0xFFFFFFFEu : (DWORD)diff);
        DWORD wait_ms = remaining < 50u ? remaining : 50u;
        WaitNamedPipeW(pipe_name, wait_ms);
    }
}

/* Bounded message-mode read loop (synchronous or non-IOCP handle): handles 234, 0-byte message, and 109 EOF. */
DWORD read_framed_message(HANDLE h_pipe, unsigned char *out, DWORD max_bytes, DWORD *out_len) {
    DWORD total = 0;
    for (;;) {
        DWORD chunk = 0;
        DWORD space = max_bytes - total;
        if (space == 0) {
            return ERROR_INSUFFICIENT_BUFFER; /* Cap exceeded; caller must tear down handle. */
        }
        BOOL ok = ReadFile(h_pipe, out + total, space, &chunk, NULL);
        if (ok) {
            /* Note: total == 0 && chunk == 0 is a valid 0-byte message in message mode, NOT EOF. */
            *out_len = total + chunk;
            return ERROR_SUCCESS;
        }
        DWORD err = GetLastError();
        if (err == ERROR_MORE_DATA) {
            total += chunk;
            continue;
        }
        *out_len = 0;
        return err; /* ERROR_BROKEN_PIPE (109) = peer EOF; ERROR_PIPE_NOT_CONNECTED (233) = reset. */
    }
}
```

### 1.2 Normative Rules

1. **Client Message-Mode Switch (`[API]` / `[RECOMMENDED]`):** Every client connecting to a `PIPE_TYPE_MESSAGE` pipe that relies on message boundaries or `TransactNamedPipe` **MUST** invoke `SetNamedPipeHandleState(hPipe, &mode, NULL, NULL)` with `mode = PIPE_READMODE_MESSAGE` immediately after `CreateFileW` succeeds, before issuing any `ReadFile` or `TransactNamedPipe`.
2. **Distinguish 0-Byte Messages from EOF (`[API]` / `[OBSERVED]`):** In message mode, readers **MUST** treat `ReadFile` / IOCP returning `TRUE` with `bytesTransferred == 0` as a valid zero-length message (not EOF), and **MUST** treat `FALSE` with `ERROR_BROKEN_PIPE (109)` as EOF. Protocols that forbid empty frames **SHOULD** reject 0-byte messages at the application framing layer rather than silently closing or misinterpreting them (`[RECOMMENDED]`).
3. **Bounded `ERROR_MORE_DATA` Accumulation & Mid-Message Abort Teardown (`[API]` / `[RECOMMENDED]`):** Message-mode readers **MUST** loop on `ERROR_MORE_DATA (234)`, appending each chunk until a final `TRUE` / `ERROR_SUCCESS (0)` completes the message, and **MUST** enforce an explicit maximum message size cap to prevent unbounded memory growth from a hostile or buggy peer. If a reader aborts mid-message after receiving `234` (for example, after exceeding its size cap or detecting a header/body mismatch), it **MUST** either drain the remaining chunks until `TRUE` or close/disconnect the pipe handle immediately—otherwise the unread tail remains at the head of `npfs.sys`'s queue and silently corrupts the next `ReadFile`.
4. **Short-Write Checking & `DWORD` Length Bounds (`[API]` / `[RECOMMENDED]`):** On blocking/overlapped `PIPE_TYPE_MESSAGE | PIPE_WAIT` pipes, `npfs.sys` writes each message atomically once accepted, whereas `PIPE_TYPE_BYTE`, `PIPE_NOWAIT`, filter drivers, or caller `size_t → DWORD` truncation can produce short writes. Callers **MUST** validate buffer length fits in `DWORD` (and the protocol's message cap) before calling `WriteFile`, and **MUST** verify `bytesWritten == requestedBytes`; on a message-mode pipe, treat any unexpected short write as a fatal framing error (tear down the handle rather than retrying mid-message).
4. **Avoid `PeekNamedPipe` Polling Loops (`[RECOMMENDED]`):** Implementations **MUST NOT** busy-poll `PeekNamedPipe` to wait for incoming data. Use `PeekNamedPipe` only for bounded diagnostics or to size an allocation when data is already known to be present, and always handle `ERROR_MORE_DATA (234)` defensively.
5. **Bounded Retry Around `ERROR_PIPE_BUSY (231)` (`[API]` / `[SDK]` / `[RECOMMENDED]`):** Clients encountering `ERROR_PIPE_BUSY (231)` **MUST** combine `WaitNamedPipeW` with a deadline-bounded retry loop and jittered backoff, clamping computed `WaitNamedPipeW` millisecond timeouts strictly to `[2, 0xFFFFFFFE]` (never passing sentinel `0`, `1`, or `0xFFFFFFFF`) and re-calling `CreateFileW` after each wakeup. Servers **SHOULD** maintain a pool of pre-created listening instances (and create or recycle a replacement before processing long-running requests) rather than running a single serial accept-and-process loop.
6. **Avoid `CallNamedPipeW` for Security-Sensitive or Variable-Size IPC (`[API]` / `[RECOMMENDED]`):** Clients **MUST NOT** use `CallNamedPipeW` when connecting to untrusted servers (because it cannot pass `SECURITY_SQOS_PRESENT`; see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md)) or when responses may exceed the caller's fixed buffer.

### 1.3 Failure Modes and Traps

- **Silent Message Merging Without `SetNamedPipeHandleState` (`[API]` / `[OBSERVED]`):** On a `PIPE_TYPE_MESSAGE` pipe, omitting `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)` leaves the client in `PIPE_READMODE_BYTE (0x0)`. Two separate `100`-byte server writes coalesce into a single `200`-byte client `ReadFile`, corrupting message parsers, and any `TransactNamedPipe` call fails immediately with `ERROR_BAD_PIPE (230)`. In addition, `SetNamedPipeHandleState` requires `FILE_WRITE_ATTRIBUTES (0x0100)` on the client handle; omitting that right in a custom Discretionary Access Control List (DACL) causes `ERROR_ACCESS_DENIED (5)`.
- **0-Byte Write Non-Wakeup in Byte Mode (`[OBSERVED]`):** In byte mode, `WriteFile` with length `0` succeeds locally (`TRUE, written=0`) without waking a blocked or overlapped reader (`WAIT_TIMEOUT = 258`). Protocols attempting to use a 0-byte byte-mode write as a wakeup or heartbeat stall indefinitely.
- **`WaitNamedPipeW` Thundering Herd (`[API]` / `[OBSERVED]`):** When one server instance becomes available, `npfs.sys` wakes **every** client blocked in `WaitNamedPipeW` simultaneously. Only one client wins `CreateFileW`; every remaining client immediately receives `ERROR_PIPE_BUSY (231)`. Code that calls `WaitNamedPipeW` once and assumes the next `CreateFileW` will succeed fails sporadically under concurrent client bursts.
- **`WaitNamedPipeW` `0` / `1` Sentinel-Overloading Trap (`[API]` / `[SDK]`):** `WaitNamedPipeW`'s `nTimeOut` parameter overloads three numeric values as control sentinels: `0` (`NMPWAIT_USE_DEFAULT_WAIT`, blocking for the server's `nDefaultTimeOut`, which defaults to `50 ms`), `1` (`NMPWAIT_NOWAIT`, collapsing into an immediate `0 ms` non-blocking poll), and `0xFFFFFFFF` (`NMPWAIT_WAIT_FOREVER`). Passing an unclamped deadline remainder (`deadline_ms - elapsed`) that lands on `0` or `1` silently causes either an unintended server-default stall or a tight spin loop returning `ERROR_SEM_TIMEOUT (121)`. Always clamp computed millisecond timeouts strictly to `[2, 0xFFFFFFFE]` before invoking `WaitNamedPipeW` (`[RECOMMENDED]`).
- **Truncated `CallNamedPipeW` Replies (`[API]`):** If a server reply exceeds `CallNamedPipeW`'s `nOutBufferSize` reply buffer parameter, `CallNamedPipeW` returns `FALSE` with `ERROR_MORE_DATA (234)` and **closes the pipe handle**, permanently discarding the remainder of the reply.

---

## 2. Buffer Quotas, Backpressure, Disconnection, and Cancellation Hazards

### 2.1 Contract

#### Exact Kernel Buffer Quota Accounting

`CreateNamedPipeW` accepts advisory queue sizes `nOutBufferSize` (server-to-client) and `nInBufferSize` (client-to-server) (`[API]`). Inside `npfs.sys`, each direction maintains an independent First-In, First-Out (FIFO) kernel data queue (`NP_DATA_QUEUE`) whose quota is charged in **exact payload bytes**, excluding internal kernel entry headers (`NP_DATA_QUEUE_ENTRY`) (`[OBSERVED]` on Windows 11 Build `26300`).

Observed backpressure behavior (`[OBSERVED]` on Windows 11 Build `26300`) with `nOutBufferSize = 4096` and `nInBufferSize = 4096` against a stalled reader (identical across byte mode, message mode client-to-server, and message mode server-to-client):

| Write Pattern | Synchronous `WriteFile` Result | Overlapped `WriteFile` (`FILE_FLAG_OVERLAPPED`) Result |
|---|---|---|
| `256`-byte writes | Writes #1–#16 succeed immediately (`4,096` bytes total buffered); write #17 **blocks** until reader drains or `CancelIoEx` aborts it (`995`). | Writes #1–#16 complete synchronously (`TRUE`); write #17 returns `FALSE, ERROR_IO_PENDING (997)` without blocking and completes on IOCP (`256` bytes) once reader drains. |
| `16`-byte writes | Writes #1–#256 succeed immediately (`4,096` bytes total buffered); write #257 **blocks**. | Writes #1–#256 complete synchronously (`TRUE`); write #257 returns `FALSE, ERROR_IO_PENDING (997)`. |
| Single `8,192`-byte write | Buffers `0` bytes and **blocks immediately** until a reader posts a matching read. | Returns `FALSE, ERROR_IO_PENDING (997)` immediately; completes when the reader consumes the full `8,192`-byte write. |

`nOutBufferSize` and `nInBufferSize` are **backpressure watermarks**, not hard maximum message sizes (`[API]` / `[OBSERVED]`). Messages larger than the configured buffer size succeed whenever a reader actively drains them, but they cannot be buffered asynchronously in the kernel queue while the reader is idle. Recommended starting queue profiles (`[RECOMMENDED]`):

| Workload Profile | Recommended `nOutBufferSize` / `nInBufferSize` | Rationale |
|---|---|---|
| High-instance-count small request/response | `4,096`–`16,384` bytes | Bounds per-instance kernel pool footprint while absorbing typical control frames without stalling. |
| Bulk streaming or large framed payloads | `65,536` bytes | Amortizes kernel transitions and absorbs transient reader scheduling jitter without excessive pool pressure. |
| Strict flow-controlled single instance | `4,096` bytes + `FILE_FLAG_OVERLAPPED` | Forces early backpressure (`ERROR_IO_PENDING = 997`) when the consumer lags, capping in-flight memory. |

#### `FlushFileBuffers` Semantics

On a named pipe handle, `FlushFileBuffers` does **not** flush a local disk cache; it submits a flush I/O Request Packet (IRP) to `npfs.sys` that blocks the calling thread until the remote peer has read **every byte** already written to the outbound queue (or closed its handle) (`[API]`). `FlushFileBuffers` accepts neither a timeout nor an `OVERLAPPED` pointer. Against a stalled reader after a `256`-byte write, `FlushFileBuffers` blocks indefinitely; only cross-thread `CancelIoEx(hPipe, NULL)` or `CancelSynchronousIo(hThread)` (Win32 API that cancels pending synchronous I/O issued by a target thread, `[API]`) unblocks it, aborting in `~0.10 ms` (`0.099 ms` measured, `[OBSERVED]` on Windows 11 Build `26300`) with `FALSE` and `ERROR_OPERATION_ABORTED (995)`.

#### `CancelIoEx` FIFO Wire Desynchronization

`CancelIoEx` cancels only the **local** kernel IRP and emits no wire signal to the peer (`[API]` / `[OBSERVED]`). Reusing a stateful request/response pipe handle after canceling an in-flight read shifts all future replies out of alignment:

```mermaid
sequenceDiagram
    participant Client
    participant Pipe as npfs.sys FIFO Queue
    participant Server
    Client->>Pipe: WriteFile req.seq=1
    Pipe->>Server: ReadFile req.seq=1 (slow 60 ms handler)
    Client->>Pipe: Overlapped ReadFile (t=0 ms)
    Client->>Pipe: CancelIoEx at t=20 ms
    Pipe-->>Client: Local IRP completes 995 (aborted)
    Server->>Pipe: WriteFile resp.seq=1 at t=60 ms (queued)
    Note over Client,Pipe: Unsafe handle reuse at t=80 ms
    Client->>Pipe: WriteFile req.seq=2
    Client->>Pipe: ReadFile (expecting resp.seq=2)
    Pipe-->>Client: STALE resp.seq=1 (FIFO desync!)
    Server->>Pipe: WriteFile resp.seq=2 (shifted behind)
```

#### Safe Cancellation and Buffer-Lifetime Sequence (Non-IOCP Overlapped C99)

```c
/* Safe timeout cancellation on a non-IOCP overlapped pipe handle without use-after-free or FIFO desynchronization. */
DWORD wait_or_cancel_and_close(HANDLE *ph_pipe, OVERLAPPED *ov, DWORD timeout_ms, DWORD *bytes) {
    DWORD w = WaitForSingleObject(ov->hEvent, timeout_ms);
    if (w == WAIT_TIMEOUT) {
        CancelIoEx(*ph_pipe, ov); /* Asynchronous: kernel may still touch ov and buffer! */
        /* MUST wait for actual IRP completion before freeing ov or its data buffer. */
        BOOL ok = GetOverlappedResult(*ph_pipe, ov, bytes, TRUE);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        /* Tear down handle after cancellation to prevent FIFO wire desynchronization. */
        CloseHandle(*ph_pipe);
        *ph_pipe = INVALID_HANDLE_VALUE;
        return (err == ERROR_OPERATION_ABORTED) ? WAIT_TIMEOUT : err;
    }
    return GetOverlappedResult(*ph_pipe, ov, bytes, FALSE) ? ERROR_SUCCESS : GetLastError();
}
```

#### Non-IOCP Event-Driven Multiplexing (`WaitForMultipleObjects` + `quit_event`)

Lightweight clients and injected DLLs that cannot own an IOCP thread pool (or must cancel cleanly on an external shutdown signal) **MAY** pair `FILE_FLAG_OVERLAPPED` handles with a manual-reset `OVERLAPPED.hEvent` allocated via `CreateEventW(NULL, TRUE, FALSE, NULL)` and multiplexed alongside a shutdown `quit_event` via `WaitForMultipleObjects(2, handles, FALSE, timeout_ms)` (`[API]` / `[RECOMMENDED]`):

- **Explicit `ResetEvent` Before Reuse:** Before every overlapped `ReadFile` or `WriteFile` — especially when reusing `OVERLAPPED` across synchronous completions or `ERROR_MORE_DATA (234)` chunk loops — re-zero the `OVERLAPPED` fields (`Internal`, `InternalHigh`, `Offset = 0`, `OffsetHigh = 0`), preserve `ov.hEvent`, and explicitly call `ResetEvent(ov.hEvent)`.
- **Multiplexing Return Codes:** Pass `HANDLE handles[2] = { ov.hEvent, quit_event }` with `bWaitAll = FALSE`. `WAIT_OBJECT_0` (`0`) indicates I/O completion (reap with `GetOverlappedResult(..., FALSE)`); `WAIT_OBJECT_0 + 1` (`1`) indicates `quit_event` was signaled; `WAIT_TIMEOUT` (`258`) indicates deadline expiration.
- **Cancel-and-Reap Lifetime Rule:** On `WAIT_OBJECT_0 + 1`, `WAIT_TIMEOUT`, or `WAIT_FAILED`, invoke `CancelIoEx(h_pipe, &ov)` followed by `GetOverlappedResult(h_pipe, &ov, &bytes, TRUE)` **before** closing the pipe handle or releasing `OVERLAPPED` and its I/O buffer.

```c
/* Re-arm manual-reset OVERLAPPED before each ReadFile/WriteFile (including ERROR_MORE_DATA chunks). */
static void reset_overlapped_event(OVERLAPPED *ov) {
    HANDLE ev = ov->hEvent; /* Allocated once via CreateEventW(NULL, TRUE, FALSE, NULL). */
    memset(ov, 0, sizeof(*ov));
    ov->hEvent = ev;
    ResetEvent(ov->hEvent);
}

/* Multiplex {ov->hEvent, quit_event} without IOCP; cancels and reaps IRP on quit or timeout. */
DWORD wait_io_or_quit(HANDLE *ph_pipe, OVERLAPPED *ov, HANDLE quit_event, DWORD timeout_ms, DWORD *bytes) {
    HANDLE handles[2] = { ov->hEvent, quit_event };
    DWORD w = WaitForMultipleObjects(2, handles, FALSE, timeout_ms);
    if (w == WAIT_OBJECT_0) {
        return GetOverlappedResult(*ph_pipe, ov, bytes, FALSE) ? ERROR_SUCCESS : GetLastError();
    }
    /* quit_event (WAIT_OBJECT_0 + 1), WAIT_TIMEOUT (258), or WAIT_FAILED: cancel and wait for IRP. */
    CancelIoEx(*ph_pipe, ov);
    BOOL ok = GetOverlappedResult(*ph_pipe, ov, bytes, TRUE);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(*ph_pipe);
    *ph_pipe = INVALID_HANDLE_VALUE;
    if (w == WAIT_OBJECT_0 + 1) {
        return ERROR_OPERATION_ABORTED;
    }
    return (w == WAIT_TIMEOUT && err == ERROR_OPERATION_ABORTED) ? WAIT_TIMEOUT : err;
}
```

#### Disconnection, EOF, and Crash Notification Matrix

State-transition outcomes below reflect Win32 contracts (`[API]` / `[SDK]`) and Windows 11 Build `26300` `npfs.sys` behavior (`[OBSERVED]`):

| Peer / Local Event | Local `ReadFile` Result | Local `WriteFile` Result | Queued Unread Data |
|---|---|---|---|
| Remote peer calls `CloseHandle` (graceful close) | Drains all already-queued bytes first; next read fails `ERROR_BROKEN_PIPE (109)` (`STATUS_PIPE_BROKEN = 0xC000014B`). | Fails `ERROR_NO_DATA (232)` (`STATUS_PIPE_CLOSING = 0xC00000B1`). | Preserved for reader until drained. |
| Server calls `DisconnectNamedPipe` (abrupt reset) | Client read fails immediately with `ERROR_PIPE_NOT_CONNECTED (233)` (`STATUS_PIPE_DISCONNECTED = 0xC00000B0`). | Client write fails immediately with `ERROR_PIPE_NOT_CONNECTED (233)`. | **Discarded immediately** — even bytes written by the server prior to `DisconnectNamedPipe` are lost. |
| Remote peer crashes / `TerminateProcess` | Pending overlapped `ReadFile` on IOCP completes `FALSE, ERROR_BROKEN_PIPE (109), bytes=0`. | Fails `ERROR_NO_DATA (232)` (or `ERROR_BROKEN_PIPE (109)` depending on race window). | Kernel closes dead process handles automatically. |

Measured cross-process crash detection latency (`[OBSERVED]` on Windows 11 Build `26300`, 10 trials of `TerminateProcess` observed by a pending overlapped `ReadFile` on IOCP): **10/10** delivered `ERROR_BROKEN_PIPE (109)` with `min = 0.158 ms`, `median = 0.188 ms`, `mean = 0.191 ms`, `max = 0.237 ms`.

#### Final-Response Recycling Trade-Off Matrix

Recycling a server pipe instance after writing a final response involves two distinct guarantees (`[RECOMMENDED]` design patterns grounded in `[API]` / `[OBSERVED]` `npfs.sys` semantics): **transport-layer drain** (safe handle recycling via `DisconnectNamedPipe` without `ERROR_PIPE_NOT_CONNECTED (233)` truncation) and **application-layer commit confirmation** (proving committed receipt distinct from a client crash or abort, or confirming receipt on a persistent connection).

| Strategy | Extra Wire / Client RTT Cost | Bounded Against Stalled Peer? | Distinguishes Committed Read from Crash? | Verdict / Use Case |
|---|---|---|---|---|
| Immediate `DisconnectNamedPipe` | `0` writes / `0` RTT | Yes (immediate) | No | **Broken** (`[API]` / `[OBSERVED]`) — discards unread outbound bytes; client fails with `ERROR_PIPE_NOT_CONNECTED (233)`. |
| `FlushFileBuffers` | `0` writes / blocking | **No** (unbounded Denial of Service [DoS] hang; no timeout or `OVERLAPPED`) | No (peer close also unblocks) | **Avoid** (`[API]` / `[OBSERVED]`) without a cross-thread `CancelIoEx` watchdog. |
| **One-Shot Ack-less EOF-ACK** (client `CloseHandle` → bounded `100–200 ms` server overlapped `ReadFile` expecting `109`) | `0` extra writes / `0` extra RTT | **Yes** (`100–200 ms` deadline + `CancelIoEx` fallback) | **No** (normal close and crash both yield `ERROR_BROKEN_PIPE (109)`) | **Recommended for one-shot transport-layer drain (`[RECOMMENDED]`)** — safe handle recycling without `233` truncation, including `nMaxInstances = 1`. |
| **One-Shot Async Explicit ACK (Fire-and-Close + Duplex Pre-Posted Read + Pool)** (client writes `<= nInBufferSize` ACK + immediate `CloseHandle`; server pre-posts overlapped `ReadFile(ACK)` concurrent with `WriteFile(Resp > nOutBufferSize)` across a pre-armed pool) | `1` small write / **`0` extra client RTT** (`npfs.sys` preserves queued ACK ahead of `109`) | **Yes** (shared `100–200 ms` deadline across both IRPs + `CancelIoEx` fallback) | **Yes** (`write_ok && ack_ok` vs. early `109` or timeout) | **Recommended for one-shot application-layer commit (`[RECOMMENDED]`)** — eliminates server Head-of-Line (HoL) blocking when `nMaxInstances > 1` is permitted (see [`02` §2.4](02_security_namespaces_and_hardening.md#24-failure-modes--traps-same-user-low-il--deny-ace-ordering)). |
| **Persistent Duplex Piggybacked / Batched Explicit ACK** (`last_committed_seq` carried on `Req(N+1)` + short idle coalescing timer, optionally via `CreateIoRing`) | Amortized `0` standalone ACKs / `0` extra RTT | **Yes** (bounded timeout + correlation-ID drain or teardown per Rule 3) | **Yes** (explicit sequence commit) | **Recommended for high-rate or `nMaxInstances = 1` application-layer commit (`[RECOMMENDED]`)** — avoids per-call `CreateFileW`/`CloseHandle` and pool limits. |

Observed one-shot maximally asynchronous explicit ACK verification (`[OBSERVED]` on Windows 11 Build `26300`, `16` pre-armed IOCP instances with `FILE_FLAG_OVERLAPPED | FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, `nOutBufferSize = nInBufferSize = 4,096`, `16` concurrent client threads sending `1,000` × `12 KB` requests/replies where `950` clients issued a fire-and-close `8`-byte `WriteFile(ACK)` + immediate `CloseHandle` and `50` clients closed early without ACK while the server pre-posted overlapped `ReadFile(ACK)` concurrently with overlapped `WriteFile(12 KB)`): **`950/950` commits, `50/50` rollbacks, `0` errors** in **`20.16 ms`** wall time (`p50 = 233.9 us`, `p95 = 748.2 us` client latency).

**`CloseHandle(hServer)` vs. `DisconnectNamedPipe` (`[API]` / `[OBSERVED]`):** Closing the sole server handle (`CloseHandle(hServer)`) on an `nMaxInstances = 1` pipe destroys the `\Device\NamedPipe\<name>` object, opening an `ERROR_FILE_NOT_FOUND (2)` gap and a pipe-squatting race window until the server recreates the pipe. Calling `CloseHandle(hServer)` preserves unread outbound bytes **only** when `nMaxInstances >= 2` with a continuously listening standby instance, at the cost of a full `CreateNamedPipeW` per request.

### 2.2 Normative Rules

1. **Prevent Duplex Backpressure Deadlocks (`[API]` / `[RECOMMENDED]`):** Full-duplex endpoints that send messages larger than `nOutBufferSize` / `nInBufferSize` (or send unsolicited bursts) **MUST** open the handle with `FILE_FLAG_OVERLAPPED` (or split traffic across two separate unidirectional pipe handles) so neither side blocks in `WriteFile` while failing to drain its own inbound queue. Do **not** rely on separate reader and writer threads sharing a single synchronous (non-overlapped) handle: the Windows I/O Manager serializes all operations on a synchronous `FILE_OBJECT` (`FO_SYNCHRONOUS_IO`), causing a concurrent `WriteFile` to block behind an active `ReadFile` on the same handle (`[API]`).
2. **Do Not Call `FlushFileBuffers` Unbounded (`[API]` / `[RECOMMENDED]`):** Servers and clients **MUST NOT** call `FlushFileBuffers` on a pipe connected to an untrusted or asynchronous peer without a cross-thread cancellation watchdog (`CancelIoEx`). Replace `FlushFileBuffers` according to the required guarantee tier: use **transport-layer drain** (Rule 5) for safe one-shot instance recycling without `ERROR_PIPE_NOT_CONNECTED (233)` truncation, or **application-layer commit confirmation** (an explicit application-level ACK message) whenever the server must distinguish committed receipt from a client crash/abort or maintain a persistent connection.
3. **Teardown After `CancelIoEx` on Stateful Pipes (`[OBSERVED]` / `[RECOMMENDED]`):** When a caller cancels a pending read or write with `CancelIoEx` on a persistent duplex request/response pipe, the caller **MUST** either:
   - Tear down and reopen the connection (`CloseHandle` on the client; server's delayed write fails with `ERROR_NO_DATA (232)`, server calls `DisconnectNamedPipe` and re-arms `ConnectNamedPipe`, client reconnects cleanly — pairing this with a multi-instance pre-created listening pool [`nMaxInstances >= 2`, §1.2 Rule 5] avoids `ERROR_PIPE_BUSY (231)` during immediate reconnects while a slow server handler is still exiting), **or**
   - Tag every frame with an explicit protocol correlation identifier and continuously drain and discard late replies on a dedicated reader loop.
4. **Mandatory `OVERLAPPED` and Buffer Lifetime Rule (`[API]`):** Calling `CancelIoEx` (or `CancelIo`) is **asynchronous**. Callers **MUST** keep both the `OVERLAPPED` structure and the associated I/O data buffer allocated, valid, and unmutated until the final completion notification is observed (`GetQueuedCompletionStatus`, `GetQueuedCompletionStatusEx`, `PTP_IO` callback, `GetOverlappedResult(..., TRUE)`, or `PopIoRingCompletion`), even after `CancelIoEx` returns `TRUE` or fails with `ERROR_NOT_FOUND (1168)`.
5. **Separate Transport-Layer Drain from Application-Layer Commit Confirmation Before `DisconnectNamedPipe` (`[RECOMMENDED]`):** Before recycling a server pipe instance after writing a final response, the server **MUST** enforce a **bounded deadline** (for example, `100–200 ms` covering both an overlapped response `WriteFile` — which remains `ERROR_IO_PENDING (997)` when a stalled peer ignores a reply larger than `nOutBufferSize` — and the subsequent overlapped `ReadFile`) rather than calling `DisconnectNamedPipe` immediately or blocking in `FlushFileBuffers`:
   - **Transport-Layer Drain (one-shot request/response):** Expect the client to call `CloseHandle` immediately after `ReadFile` completes, acting as a zero-extra-write implicit EOF-ACK delivered as `ERROR_BROKEN_PIPE (109)`. This eliminates `ERROR_PIPE_NOT_CONNECTED (233)` reply truncation for normal clients, but does **not** distinguish normal receipt from a client crash or abort (which also delivers `109`).
   - **Application-Layer Commit Confirmation (transactional or persistent pipes):** Require explicit application-level ACK bytes whenever the server must distinguish committed receipt from a client crash/abort or maintain a persistent connection. Do **not** assume explicit ACK requires a blocking `+1` client round-trip:
     - *One-shot pipes:* have the client issue a small `WriteFile(ACK)` (`<= nInBufferSize`) and call `CloseHandle` immediately (`0` extra client RTT; `npfs.sys` preserves queued inbound bytes ahead of `109`), while the server pre-posts overlapped `ReadFile(ACK)` concurrently with overlapped `WriteFile(Resp > nOutBufferSize)` under a shared deadline (`100–200 ms`, committing only once both IRPs succeed) across a pre-armed multi-instance pool (`nMaxInstances > 1` where permitted by [`02` §2.4](02_security_namespaces_and_hardening.md#24-failure-modes--traps-same-user-low-il--deny-ace-ordering)).
     - *Persistent duplex pipes (high call rate or `nMaxInstances`-constrained environments):* piggyback cumulative `last_committed_seq` ACKs onto `Req(N+1)` with a short idle coalescing timer (optionally batched via `CreateIoRing`, §3.4), honoring the Rule 3 `CancelIoEx` correlation-ID/teardown contract.
   - **Client→Server Reconnect-and-Retry Non-Idempotency Boundary (`[RECOMMENDED]`):** Before reconnecting and replaying a failed request, classify the failure point: connect-time or pre-write failures (`ERROR_PIPE_BUSY = 231`, `ERROR_FILE_NOT_FOUND = 2`, or `WriteFile` failing immediately on an already-broken handle before queuing bytes) guarantee the server never processed the request and are retry-safe; by contrast, a timeout (`WAIT_TIMEOUT`), `CancelIoEx`, or disconnect (`109` / `233`) occurring *after* `WriteFile` succeeded is outcome-ambiguous (the server may already have executed a side-effecting mutation). Do **not** blindly replay non-idempotent requests across a reconnect without application-level idempotency keys or sequence deduplication.
   - **Stalled or Adversarial Client Fallback:** If the client neither drains the response nor closes/acknowledges before the shared deadline expires, the server **MUST** fall back to `CancelIoEx`, wait for the final completion (`GetOverlappedResult(..., TRUE)` or the IOCP / `PTP_IO` completion path) before releasing `OVERLAPPED` and buffers, and then call `DisconnectNamedPipe` to reclaim the instance.
6. **Ordered Shutdown Sequence (`[API]` / `[RECOMMENDED]`):** When tearing down an overlapped pipe handle, callers **MUST** execute in strict order: (1) issue `CancelIoEx(hPipe, NULL)` (or close the handle if no further `DisconnectNamedPipe` reuse is needed), (2) wait until **every** outstanding `OVERLAPPED` completion has been reaped (`WaitForThreadpoolIoCallbacks` for `PTP_IO`, or IOCP reference count reaches zero), (3) call `CloseThreadpoolIo` / `CloseHandle`, and (4) only then release `OVERLAPPED` structures and I/O buffers.

### 2.3 Failure Modes and Traps

- **`CancelIoEx` FIFO Wire Desynchronization (`[OBSERVED]`):** Canceling a slow read (`20 ms`) while the server writes `resp.seq=1` at `60 ms` leaves `resp.seq=1` at the head of the kernel FIFO. Reusing the handle at `80 ms` for `req.seq=2` reads stale `resp.seq=1`, with `resp.seq=2` queued behind it. Close-and-reopen teardown guarantees the server's stale write fails with `ERROR_NO_DATA (232)` and eliminates desynchronization.
- **Kernel-Write Use-After-Free (UAF) After `CancelIoEx` (`[API]`):** `CancelIoEx` returning `TRUE` only marks the IRP cancelable; `npfs.sys` may complete the IRP concurrently on another processor core and write into the caller's `OVERLAPPED` (`Internal`, `InternalHigh`) and read buffer microseconds later. Even when `CancelIoEx` returns `FALSE` with `ERROR_NOT_FOUND (1168)`, the IRP may already be in transit to the completion port. Freeing stack or heap memory before observing completion causes silent heap corruption or access violations.
- **Silent Data Loss on `DisconnectNamedPipe`, Unbounded EOF Wait, and Sole-Handle `CloseHandle` Races (`[API]` / `[OBSERVED]` / `[RECOMMENDED]`):** Calling `DisconnectNamedPipe` immediately after `WriteFile` returns `TRUE` discards buffered outbound bytes before the client reads them, causing the client's `ReadFile` to fail with `ERROR_PIPE_NOT_CONNECTED (233)` instead of receiving the final payload. Conversely, calling `FlushFileBuffers` or waiting indefinitely for `ERROR_BROKEN_PIPE (109)` lets an adversarial or stalled client pin a server pipe instance forever, while calling `CloseHandle(hServer)` on an `nMaxInstances = 1` pipe destroys `\Device\NamedPipe\<name>` and opens `ERROR_FILE_NOT_FOUND (2)` and pipe-squatting race windows. Issuing a bounded-timeout overlapped `ReadFile` (`100–200 ms`) expecting `ERROR_BROKEN_PIPE (109)` for one-shot transport-layer drain (or an explicit application-level ACK when distinguishing committed receipt from a client crash), with a `CancelIoEx` + `GetOverlappedResult(..., TRUE)` + `DisconnectNamedPipe` fallback on timeout, eliminates these hazards.
- **Mid-Message `ERROR_MORE_DATA (234)` Tail Corruption & `DisconnectNamedPipe`+`CloseHandle` Anti-Patterns (`[API]` / `[OBSERVED]`):** Returning early after `ERROR_MORE_DATA (234)` without draining until `TRUE` or closing the handle leaves the remaining bytes of that message in `npfs.sys`, causing the next `ReadFile` to read a truncated tail as a new message header. Separately, calling `DisconnectNamedPipe(h); CloseHandle(h);` back-to-back on a server handle discards unread outbound bytes (`233`) that `CloseHandle` alone preserves when a standby instance exists, and calling `DisconnectNamedPipe` on a client handle is invalid (`ERROR_INVALID_FUNCTION = 1`).
- **Synchronous Duplex Deadlock & Single-Handle `FO_SYNCHRONOUS_IO` Serialization (`[OBSERVED]` / `[API]`):** Two synchronous peers that both write `8,192` bytes into `4,096`-byte pipe buffers before calling `ReadFile` block simultaneously forever because neither write fits in kernel buffer quota. Splitting `ReadFile` and `WriteFile` across two threads on the **same synchronous (non-`FILE_FLAG_OVERLAPPED`) handle** does **not** avoid this deadlock: Windows serializes all I/O on a synchronous `FILE_OBJECT`, blocking the writer thread until the reader thread's `ReadFile` returns. Use `FILE_FLAG_OVERLAPPED` (with independent `OVERLAPPED` instances for reads and writes) or two separate unidirectional pipes.

---

## 3. Overlapped I/O, IOCP, Thread Pool (`PTP_IO`), and `CreateIoRing` (v400)

### 3.1 Overlapped `ConnectNamedPipe` and Three-Way Race State Machine

A freshly created pipe handle returned by `CreateNamedPipeW` begins immediately in the **`LISTENING`** state (`[API]` / `[OBSERVED]`): a client can connect before `ConnectNamedPipe` runs, causing `ConnectNamedPipe` to return `ERROR_PIPE_CONNECTED (535)`. By contrast, calling `DisconnectNamedPipe` transitions a server instance into the **`DISCONNECTED`** state — any client `CreateFileW` fails with `ERROR_PIPE_BUSY (231)` (if no other listening instances exist) until the server calls `ConnectNamedPipe` to re-arm the instance back into `LISTENING`.

On a server handle created with `FILE_FLAG_OVERLAPPED` and bound to an IOCP or `PTP_IO`, `ConnectNamedPipe(hPipe, &ov)` returns `FALSE` in all normal asynchronous cases, and the caller **MUST** branch on three distinct `GetLastError()` outcomes (`[API]` / `[OBSERVED]`):

| Race Condition | `ConnectNamedPipe` Return | `GetLastError()` | IOCP / `PTP_IO` Packet Queued? | Required Server Action |
|---|---|---|---|---|
| (a) Client connects **after** `ConnectNamedPipe` | `FALSE` | `ERROR_IO_PENDING (997)` | **Yes** (`ok=TRUE, bytes=0, Internal=0x0` on connect; `995` on cancel) | Wait for IOCP / `PTP_IO` completion; do **not** call `CancelThreadpoolIo`. |
| (b) Client connected **before** `ConnectNamedPipe` | `FALSE` | `ERROR_PIPE_CONNECTED (535)` | **No** (`WAIT_TIMEOUT` on IOCP) | Connection is live immediately; call `CancelThreadpoolIo` (if using `PTP_IO`) and start I/O. |
| (c) Client connected **and closed** before `ConnectNamedPipe` | `FALSE` | `ERROR_NO_DATA (232)` | **No** (`WAIT_TIMEOUT` on IOCP) | Call `CancelThreadpoolIo` (if using `PTP_IO`). Note: any bytes the client wrote before closing remain readable via `ReadFile` until `ERROR_BROKEN_PIPE (109)`, after which the server calls `DisconnectNamedPipe` and recycles the instance. |

```mermaid
flowchart TD
    A["CreateNamedPipeW (FILE_FLAG_OVERLAPPED, starts LISTENING)"] --> B["Bind IOCP or CreateThreadpoolIo"]
    B --> C["StartThreadpoolIo (if PTP_IO) and ConnectNamedPipe"]
    C -->|"FALSE, 997 (ERROR_IO_PENDING)"| D["Wait for IOCP or PTP_IO callback"]
    C -->|"FALSE, 535 (ERROR_PIPE_CONNECTED)"| E["CancelThreadpoolIo (if PTP_IO): Connected"]
    C -->|"FALSE, 232 (ERROR_NO_DATA)"| F["CancelThreadpoolIo (if PTP_IO): Drain optional pre-close data"]
    D -->|"Callback ok=TRUE"| G["Connected: issue overlapped ReadFile or WriteFile"]
    D -->|"Callback err=995 (aborted)"| H["Shutdown or recycle instance"]
    E --> G
    F -->|"Drain until 109 (EOF)"| I["DisconnectNamedPipe (now DISCONNECTED)"]
    G -->|"Peer EOF (109) or write error (232)"| I
    I -->|"Re-arm instance"| C
```

### 3.2 IOCP, Batch Reaping, and the `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` (`ERROR_MORE_DATA`) Trap

`SetFileCompletionNotificationModes(hPipe, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE)` returns `TRUE` on `npfs.sys` for **both server and client** `FILE_FLAG_OVERLAPPED` handles (`[API]` / `[OBSERVED]` on Windows 11 Build `26300`). Note that the second parameter (`Flags`) is **`UCHAR` (a 1-byte unsigned integer)**, not `DWORD` (`[SDK]` `um\winbase.h`). `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (0x01)` suppresses IOCP queuing on synchronous `STATUS_SUCCESS (0x00000000)` completions, eliminating unnecessary kernel-to-worker dispatches on hot paths; `FILE_SKIP_SET_EVENT_ON_HANDLE (0x02)` skips signaling the file handle's built-in event object on completion (safe whenever callers never wait directly on `hPipe`) (`[API]`).

However, the Windows I/O Manager suppresses the IOCP packet **only** when the underlying `NTSTATUS` has binary severity bits `0b00` (`0x0xxxxxxx`, `STATUS_SEVERITY_SUCCESS`) (`[API]` / `[SDK]`). On a pre-queued oversized message read, `npfs.sys` completes synchronously with `STATUS_BUFFER_OVERFLOW (0x80000005)`, which has binary severity bits `0b10` (`0x8xxxxxxx`, `STATUS_SEVERITY_WARNING`) — **not** `STATUS_SEVERITY_SUCCESS` (`[OBSERVED]` on Windows 11 Build `26300`):

| Operation on IOCP-Bound Overlapped Pipe | Skip-Mode OFF | Skip-Mode ON (`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`) |
|---|---|---|
| Synchronous `WriteFile(64)` or full-fit `ReadFile(64)` (`STATUS_SUCCESS = 0x0`) | Returns `TRUE, immBytes=64`; IOCP **STILL fires** (`ok=TRUE, bytes=64`). | Returns `TRUE, immBytes=64, ov.Internal=0, ov.InternalHigh=64`; IOCP **suppressed** (`0` packets). |
| Pre-queued oversized message `ReadFile(4096)` on `12,000`-byte message (`STATUS_BUFFER_OVERFLOW = 0x80000005`) | Returns **`FALSE, err=997 (ERROR_IO_PENDING), immBytes=0`**; IOCP **ALWAYS fires** (`ok=FALSE, err=234, bytes=4096`). | Returns **`FALSE, err=997 (ERROR_IO_PENDING), immBytes=0`** (even though `ov.Internal=0x80000005, ov.InternalHigh=4096`); IOCP **STILL ALWAYS fires** (`ok=FALSE, err=234, bytes=4096`). |
| Final chunk `ReadFile(4096)` for last `3,808` bytes (`STATUS_SUCCESS = 0x0`) | Returns `TRUE, immBytes=3808`; IOCP **fires** (`ok=TRUE, bytes=3808`). | Returns `TRUE, immBytes=3808`; IOCP **suppressed** (`0` packets). |
| Immediate failure (for example, `109`, `232`, `535`) | Returns `FALSE, err != 997`; **no** IOCP packet. | Returns `FALSE, err != 997`; **no** IOCP packet. |

**Non-IOCP Contrast (`OVERLAPPED.hEvent` without IOCP; `[OBSERVED]` on Build `26300` / `[API]`):** When an overlapped pipe handle is **not** associated with an IOCP (or `PTP_IO`), a pre-queued oversized `ReadFile(4096)` returns `FALSE, ERROR_MORE_DATA (234)` directly (`immBytes=0`, `ov.Internal=0x80000005`, `ov.InternalHigh=4096`), and `GetOverlappedResult` returns `FALSE, ERROR_MORE_DATA (234), bytes=4096`. On IOCP-bound handles, the Win32 user-mode `ReadFile` implementation (`kernelbase!ReadFile` in `kernelbase.dll`) intentionally translates `STATUS_BUFFER_OVERFLOW` into `FALSE, ERROR_IO_PENDING (997)` whenever a completion packet was queued so that callers observe the completion strictly through IOCP. Note that pre-queuing a large message before the server posts `ReadFile` requires configuring `nInBufferSize >= message_bytes` (for example, `65,536` bytes for a `12,000`-byte message) so the client's `WriteFile` buffers in kernel quota without blocking.

#### IOCP Creation, Shutdown Wakeup, and Batch Reaping (C99)

Create a standalone completion port with `CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, concurrent_threads)` (passing `0` defaults concurrency to the processor count; `[API]`). Unlike `CreateNamedPipeW` and `CreateFileW`, `CreateIoCompletionPort` returns **`NULL`** (not `INVALID_HANDLE_VALUE`) on failure (`[API]`). Associate each overlapped pipe handle once via `CreateIoCompletionPort(h_pipe, h_iocp, completion_key, 0)`. To wake worker threads cleanly during shutdown, post one sentinel packet per worker via `PostQueuedCompletionStatus(h_iocp, 0, SHUTDOWN_KEY, NULL)` (`[RECOMMENDED]`).

```c
/* Embedding OVERLAPPED at offset 0 makes casting (IoOp *)entries[i].lpOverlapped valid in C99. */
typedef struct IoOp {
    OVERLAPPED     ov;       /* MUST remain at offset 0 (or recover parent via CONTAINING_RECORD). */
    HANDLE         h_pipe;
    unsigned char *buf;
    DWORD          buf_cap;
} IoOp;

/* Submit overlapped read on an IOCP-bound handle with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS enabled. */
void submit_read(HANDLE h_pipe, IoOp *op, BOOL skip_mode_on) {
    memset(&op->ov, 0, sizeof(op->ov));
    DWORD imm_bytes = 0;
    BOOL ok = ReadFile(h_pipe, op->buf, op->buf_cap, &imm_bytes, &op->ov);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();

    if (ok && skip_mode_on) {
        /* Synchronous STATUS_SUCCESS: no IOCP packet will arrive; handle inline. */
        on_read_complete(op, ERROR_SUCCESS, imm_bytes);
        return;
    }
    if (!ok && err != ERROR_IO_PENDING) {
        /* Immediate error (for example, ERROR_BROKEN_PIPE=109): no IOCP packet will arrive. */
        on_read_complete(op, err, 0);
        return;
    }
    /* IOCP will deliver completion (including ERROR_MORE_DATA=234 for STATUS_BUFFER_OVERFLOW). */
}

/* Reap completions in batches via GetQueuedCompletionStatusEx. */
void poll_iocp_batch(HANDLE h_iocp, DWORD timeout_ms) {
    OVERLAPPED_ENTRY entries[32];
    ULONG count = 0;
    if (!GetQueuedCompletionStatusEx(h_iocp, entries, 32, &count, timeout_ms, FALSE)) {
        return;
    }
    for (ULONG i = 0; i < count; ++i) {
        IoOp *op = (IoOp *)entries[i].lpOverlapped;
        DWORD bytes = entries[i].dwNumberOfBytesTransferred;
        /* Convert NTSTATUS stored in OVERLAPPED.Internal via GetOverlappedResult(..., FALSE). */
        DWORD dummy = 0;
        DWORD win32_err = GetOverlappedResult(op->h_pipe, &op->ov, &dummy, FALSE)
                              ? ERROR_SUCCESS
                              : GetLastError();
        on_read_complete(op, win32_err, bytes);
    }
}
```

### 3.3 Windows Thread Pool I/O (`PTP_IO`) and Unified `CancelThreadpoolIo` State Machine

The Windows thread pool binds a `FILE_FLAG_OVERLAPPED` handle via `CreateThreadpoolIo(hPipe, pfnIoCallback, pvContext, pcbe)` (`[API]`), where `pcbe` is an optional `PTP_CALLBACK_ENVIRON` callback environment pointer (pass `NULL` to use the default process thread pool). The completion callback uses the `PTP_WIN32_IO_CALLBACK` C99 signature (`[SDK]` `um\threadpoolapiset.h`):

```c
VOID CALLBACK on_pipe_io(
    PTP_CALLBACK_INSTANCE Instance,
    PVOID                 Context,
    PVOID                 Overlapped,
    ULONG                 IoResult,
    ULONG_PTR             NumberOfBytesTransferred,
    PTP_IO                Io);
```

Unlike `OVERLAPPED.Internal` (which stores a raw kernel `NTSTATUS`), the thread pool pre-translates `IoResult` into a **Win32 error code** (`ERROR_SUCCESS = 0`, `ERROR_MORE_DATA = 234`, `ERROR_BROKEN_PIPE = 109`, `ERROR_OPERATION_ABORTED = 995`), so callbacks can branch directly on `IoResult` without calling `GetOverlappedResult`. Every I/O submission requires incrementing the thread pool's in-flight reference count with `StartThreadpoolIo(ptpIo)` **before** issuing the Win32 I/O call, and balancing it with `CancelThreadpoolIo(ptpIo)` **if and only if** no completion callback will fire:

```c
StartThreadpoolIo(ptp_io);
BOOL ok = ReadFile(h_pipe, buf, buf_len, &imm_bytes, &ctx->ov);
DWORD err = ok ? ERROR_SUCCESS : GetLastError();

if ((ok && skip_mode_on) || (!ok && err != ERROR_IO_PENDING)) {
    CancelThreadpoolIo(ptp_io);
    /* Handle inline completion (ok && skip_mode_on) or immediate error (!ok). */
}
/* Otherwise, PTP_WIN32_IO_CALLBACK is guaranteed to fire (including ERROR_MORE_DATA -> err == 997). */
```

Observed `PTP_IO` completion matrix (`[OBSERVED]` on Windows 11 Build `26300` / `[API]`) across all combinations (zero leaked references; `WaitForThreadpoolIoCallbacks(ptpIo, FALSE)` drains cleanly in `0.000 ms`):

| Submission Outcome | Skip-Mode OFF | Skip-Mode ON (`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`) |
|---|---|---|
| `ok == TRUE` (`STATUS_SUCCESS`, `64` bytes) | Callback **fires** (`IoResult=0, bytes=64`) → **do not** cancel. | Callback **suppressed** → **MUST** call `CancelThreadpoolIo`; process `imm_bytes` inline. |
| Pre-queued `ERROR_MORE_DATA` (`4,096` of `12,000` bytes) | `ReadFile` returns `ok=FALSE, err=997`; callback **fires** (`IoResult=234, bytes=4096`) → **do not** cancel. | `ReadFile` returns `ok=FALSE, err=997`; callback **STILL fires** (`IoResult=234, bytes=4096`) → **do not** cancel. |
| Pending async I/O (`ok=FALSE, err=997`) | Callback **fires** on completion → **do not** cancel. | Callback **fires** on completion → **do not** cancel. |
| Immediate failure (`ok=FALSE, err != 997`, for example `109`/`232`/`535`) | Callback does **not** fire → **MUST** call `CancelThreadpoolIo`. | Callback does **not** fire → **MUST** call `CancelThreadpoolIo`. |

Safe `PTP_IO` teardown order (guarantees zero leaked callbacks and zero UAF on pending `OVERLAPPED` buffers):

```c
/* Ordered PTP_IO teardown: cancel IRPs -> drain callbacks -> close thread pool object -> close pipe -> free. */
void shutdown_tp_pipe(HANDLE h_pipe, PTP_IO ptp_io, void *op_ctx) {
    CancelIoEx(h_pipe, NULL);                    /* 1. Abort all pending IRPs on this handle. */
    WaitForThreadpoolIoCallbacks(ptp_io, FALSE); /* 2. Wait for every in-flight callback to finish. */
    CloseThreadpoolIo(ptp_io);                   /* 3. Release thread pool I/O binding. */
    CloseHandle(h_pipe);                         /* 4. Close kernel pipe handle. */
    free(op_ctx);                                /* 5. Safe to free OVERLAPPED and I/O buffers. */
}
```

### 3.4 Windows 11 I/O Rings (`CreateIoRing`, `IORING_VERSION_4`) on Named Pipes

On Windows 11 Build `26300`, `QueryIoRingCapabilities(&caps)` (`[API]` / `[OBSERVED]`) reports native kernel support with `MaxVersion = 400` (`IORING_VERSION_4`, `[SDK]`), `MaxSubmissionQueueSize = 65536`, `MaxCompletionQueueSize = 131072`, and `FeatureFlags = 0x2` (`IORING_FEATURE_SET_COMPLETION_EVENT = 1`; `IORING_FEATURE_UM_EMULATION = 0`, confirming a native kernel ring rather than user-mode emulation). Create an opaque IoRing handle (`HIORING`) with `CreateIoRing(IORING_VERSION_4, flags, sqSize, cqSize, &ring)` (`[API]`), where `IORING_CREATE_FLAGS flags = { IORING_CREATE_REQUIRED_FLAGS_NONE, IORING_CREATE_ADVISORY_FLAGS_NONE }` (`{ 0, 0 }`). All nine `IORING_OP_CODE` operations (`0` through `8`; see [Section 4.2](#42-dll-export-map-helper-signatures-and-sdk-numeric-flag-constants)) return `TRUE` from `IsIoRingOpSupported(ring, op)` (`[OBSERVED]` on Build `26300`): `IORING_OP_NOP (0)`, `IORING_OP_READ (1)`, `IORING_OP_REGISTER_FILES (2)`, `IORING_OP_REGISTER_BUFFERS (3)`, `IORING_OP_CANCEL (4)`, `IORING_OP_WRITE (5)`, `IORING_OP_FLUSH (6)`, `IORING_OP_READ_SCATTER (7)`, and `IORING_OP_WRITE_GATHER (8)`.

- **No Connection-Acceptance Operation (`[API]` / `[OBSERVED]`):** IoRing defines no `ConnectNamedPipe` or File System Control (`FSCTL`) opcode. Submitting a Submission Queue Entry (SQE) via `BuildIoRingReadFile` on an unconnected listening pipe handle completes in the Completion Queue Entry (CQE) with `ResultCode = 0x80070218` (a `0x8007xxxx` Win32-mapped `HRESULT`, equal to `HRESULT_FROM_WIN32(ERROR_PIPE_LISTENING = 536)`). Servers **MUST** accept connections with `ConnectNamedPipe` first, then submit data-plane I/O on the connected `FILE_FLAG_OVERLAPPED` handle.
- **`BuildIoRingWriteFile` 8-Argument Signature and 0-Byte Write Rule (`[SDK]` `um\ioringapi.h` / `[OBSERVED]`):** Unlike `BuildIoRingReadFile` (7 arguments), `BuildIoRingWriteFile` takes 8 arguments including `FILE_WRITE_FLAGS writeFlags` (`FILE_WRITE_FLAGS_NONE = 0`), passing raw or pre-registered handle/buffer descriptors (`IORING_HANDLE_REF`, `IORING_BUFFER_REF`; exact ABI layouts in [Section 4.1](#41-c99-and-c11-abi-struct-layouts-x86-vs-x64-and-arm64)):
  ```c
  HRESULT BuildIoRingWriteFile(
      HIORING ioRing, IORING_HANDLE_REF fileRef, IORING_BUFFER_REF bufferRef,
      UINT32 numberOfBytesToWrite, UINT64 fileOffset, FILE_WRITE_FLAGS writeFlags,
      UINT_PTR userData, IORING_SQE_FLAGS sqeFlags);
  ```
  Pass `fileOffset = 0`, `writeFlags = FILE_WRITE_FLAGS_NONE (0)`, and `sqeFlags = IOSQE_FLAGS_NONE (0)` (or `IOSQE_FLAGS_DRAIN_PRECEDING_OPS`). For a 0-byte message write (`numberOfBytesToWrite = 0`), pass a valid non-null dummy buffer pointer rather than `NULL`.
- **C/C++ Windows SDK Header and Microsoft Visual C++ (MSVC) Compiler Notes (C/C++ Only; `[SDK]`):** In Windows SDK `10.0.28000.0`, `<ioringapi.h>` and `<ntioring_x.h>` gate version 3/4 write, flush, and drain declarations behind `NTDDI_VERSION >= NTDDI_WIN10_NI` (`0x0A00000C`, Windows 11 22H2); defining `_WIN32_WINNT = 0x0A00` alone hides `BuildIoRingWriteFile`, `FILE_WRITE_FLAGS`, and `IOSQE_FLAGS_DRAIN_PRECEDING_OPS`. Under `#ifdef __cplusplus`, `IoRingBufferRefFromPointer(p)` in `<ioringapi.h>` rejects `const void*` write buffers due to its non-const `void*` cast; pass a mutable `void*` or initialize `IORING_BUFFER_REF` directly. When including both `<windows.h>` and `<ntstatus.h>`, define `#define WIN32_NO_STATUS` before `<windows.h>` and `#undef WIN32_NO_STATUS` before `<ntstatus.h>` to prevent MSVC macro-redefinition warnings (`C4005`), and note that under `WIN32_LEAN_AND_MEAN` `<ntstatus.h>` does not declare the `NTSTATUS` typedef itself (include `<winternl.h>` or add `typedef LONG NTSTATUS;` when referencing `NTSTATUS`).
- **Observed Message-Mode CQE Behavior (`[OBSERVED]` on Windows 11 Build `26300`; connected `PIPE_TYPE_MESSAGE | FILE_FLAG_OVERLAPPED`, `fileOffset = 0`):**
  - Full-fit `BuildIoRingWriteFile` / `BuildIoRingReadFile` (`128` bytes): `ResultCode = S_OK (0x00000000)`, `Information = 128`.
  - Oversized chunked reads (`12,288` bytes or `12,000` bytes into `4,096`-byte buffers): intermediate chunks yield `ResultCode = 0x800700EA` (`HRESULT_FROM_WIN32(ERROR_MORE_DATA = 234)`), `Information = 4096`; final chunk yields `ResultCode = S_OK (0x00000000)`, `Information = 4096` (or `3808`).
  - 0-byte message: `ResultCode = S_OK (0x00000000)`, `Information = 0`.
  - Peer EOF: `ResultCode = 0x8007006D` (`HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE = 109)`), `Information = 0`.

```c
/* Minimal IoRing v400 message-mode read on an ALREADY-CONNECTED FILE_FLAG_OVERLAPPED pipe. */
/* Note: IoRingHandleRefFromHandle / IoRingBufferRefFromPointer are C/C++ header-only inline helpers. */
HRESULT ioring_read_chunk(HIORING ring, HANDLE h_connected_pipe, void *buf, UINT32 cap,
                          UINT_PTR tag, IORING_CQE *out_cqe) {
    IORING_HANDLE_REF file_ref = IoRingHandleRefFromHandle(h_connected_pipe);
    IORING_BUFFER_REF buf_ref  = IoRingBufferRefFromPointer(buf);
    HRESULT hr = BuildIoRingReadFile(ring, file_ref, buf_ref, cap, 0 /* fileOffset */,
                                     tag, IOSQE_FLAGS_NONE);
    if (FAILED(hr)) return hr;
    UINT32 submitted = 0;
    hr = SubmitIoRing(ring, 1 /* waitOperations */, INFINITE, &submitted);
    if (FAILED(hr)) return hr;
    return PopIoRingCompletion(ring, out_cqe);
    /* out_cqe->ResultCode: S_OK (complete or 0-byte message), 0x800700EA (MORE_DATA), 0x8007006D (EOF). */
}
```

### 3.5 Cross-Engine Trade-Offs, Normative Rules, and Failure Modes

#### Architectural Trade-Offs (IOCP / `PTP_IO` vs. `CreateIoRing`)

| Dimension | IOCP / `PTP_IO` | `CreateIoRing` (`IORING_VERSION_4`) |
|---|---|---|
| `ConnectNamedPipe` acceptance | Native (`FILE_FLAG_OVERLAPPED`). | Unsupported (`0x80070218`); requires hybrid accept path. |
| Multi-threaded worker scaling | Native kernel concurrency throttling across worker pools. | Ring queues are not internally synchronized; designed for single-producer / single-consumer loops (or sharded rings per core). |
| Syscall amortization | One syscall per `ReadFile`/`WriteFile` submission (batch reaping via `GetQueuedCompletionStatusEx`). | Amortizes both submission and completion across batched SQEs with pre-registered handles and buffers. |
| Operating System (OS) reach | All supported Windows versions (client and server). | Windows 11 (`IORING_VERSION_3`/`4` for write, flush, and scatter/gather). |

#### Normative Rules

1. **Handle All Three `ConnectNamedPipe` Races (`[API]` / `[OBSERVED]`):** Overlapped servers **MUST** handle `ERROR_IO_PENDING (997)`, `ERROR_PIPE_CONNECTED (535)`, and `ERROR_NO_DATA (232)` explicitly, and **MUST NOT** wait for an IOCP or `PTP_IO` packet after `535` or `232`.
2. **Never Suppress or Shortcut `ERROR_IO_PENDING` Under Skip-Mode (`[API]` / `[OBSERVED]`):** When `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` is enabled on an IOCP-bound or `PTP_IO`-bound handle, callers **MUST** treat `ok == FALSE && GetLastError() == ERROR_IO_PENDING (997)` as strictly asynchronous — including when `OVERLAPPED.Internal` already contains `STATUS_BUFFER_OVERFLOW (0x80000005)` — and **MUST** wait for the completion port or thread pool callback to deliver `ERROR_MORE_DATA (234)`.
3. **Always Call `StartThreadpoolIo` Before Issuing I/O (`[API]` / `[OBSERVED]`):** On `PTP_IO`-bound handles, callers **MUST** invoke `StartThreadpoolIo` before calling `ConnectNamedPipe`, `ReadFile`, `WriteFile`, or `TransactNamedPipe`, and **MUST** invoke `CancelThreadpoolIo` if and only if `(ok && skip_mode_on) || (!ok && err != ERROR_IO_PENDING)`.
4. **Zero-Initialize `OVERLAPPED` Before Every Submission (`[API]` / `[RECOMMENDED]`):** Callers **MUST** zero `OVERLAPPED` (`Internal`, `InternalHigh`, `Offset = 0`, `OffsetHigh = 0`, `hEvent`) before every overlapped pipe call. When using IOCP or `PTP_IO` with `FILE_SKIP_SET_EVENT_ON_HANDLE`, set `hEvent = NULL` (never pass a non-null event handle with bit `0` set — the `hEvent | 1` per-operation IOCP-suppression convention is unsupported on `PTP_IO`).
5. **IoRing Lifecycle Discipline (`[API]` / `[OBSERVED]`):** Callers using `CreateIoRing` on named pipes **MUST** probe capabilities via `QueryIoRingCapabilities` / `IsIoRingOpSupported`, accept server connections via `ConnectNamedPipe` prior to submitting IoRing operations, pass `fileOffset = 0`, keep raw buffers pinned until `PopIoRingCompletion` reaps the matching `UserData`, and release the ring with `CloseIoRing` (never `CloseHandle`).
6. **Default Engine Selection (`[RECOMMENDED]`):** Implementations **SHOULD** default to IOCP or `PTP_IO` for general named pipe servers and adopt `CreateIoRing` only for Windows 11-targeted, high-batching data planes where pre-registered buffers provide measurable syscall reduction. Lightweight clients and injected DLLs that cannot own an IOCP thread pool **MAY** use manual-reset `OVERLAPPED.hEvent` multiplexing with `WaitForMultipleObjects` and `ResetEvent` as specified in [Section 2.1](#21-contract).

#### Failure Modes and Traps

- **Hung Server Instance on `ERROR_PIPE_CONNECTED (535)` (`[API]` / `[OBSERVED]`):** Treating any `FALSE` return from `ConnectNamedPipe` as pending (or checking only `err == ERROR_IO_PENDING` while forgetting to kick off reads on `535`) leaves a connected client stranded forever because `npfs.sys` never queues an IOCP packet for `535`.
- **Double-Free or Premature Buffer Reuse on `ERROR_MORE_DATA (234)` with Skip-Mode (`[OBSERVED]`):** Inspecting `ov.Internal == 0x80000005` immediately after `ReadFile` returns `FALSE, 997` and treating the read as synchronously completed causes the subsequent IOCP / `PTP_IO` callback to fire onto freed or reused memory.
- **`WaitForThreadpoolIoCallbacks` Shutdown Hang (`[API]` / `[OBSERVED]`):** Omitting `CancelThreadpoolIo` on a synchronous `TRUE` completion with skip-mode ON (or on an immediate `535`/`232`/`109` error) leaks an internal pending-I/O reference count, causing `WaitForThreadpoolIoCallbacks(ptpIo, FALSE)` to block permanently at teardown. Conversely, calling `CancelThreadpoolIo` when `ReadFile` returned `FALSE, 997` (even for `ERROR_MORE_DATA`) underflows the reference count and triggers undefined thread pool behavior.
- **Submitting IoRing Reads Pre-Connect or Calling `CloseHandle` on `HIORING` (`[OBSERVED]` / `[API]`):** Calling `BuildIoRingReadFile` before `ConnectNamedPipe` fails every CQE with `0x80070218` (`ERROR_PIPE_LISTENING`). Calling `CloseHandle` instead of `CloseIoRing` on an `HIORING` leaks resources or raises an invalid-handle exception under strict handle checks.

---

## 4. Cross-Language C99 ABI Structs, FFI Pinning, and Error-Code Quick Reference

### 4.1 C99 and C11 ABI Struct Layouts (`x86` vs. `x64` and `ARM64`)

All sizes, alignments, and byte offsets below are derived from Windows SDK `10.0.28000.0` (`[SDK]`: `um\minwinbase.h`, `um\ioringapi.h`, and `um\ntioring_x.h`). Windows `x64` and `ARM64` share the identical 64-bit Windows data model (`DWORD`/`BOOL`/`HRESULT` = 4 bytes, `ULONG_PTR`/`UINT_PTR`/`HANDLE`/`LPVOID` = 8 bytes, natural alignment) for all listed structures. All multi-byte integer fields are little-endian. For security token and AppContainer structures (`TOKEN_SECURITY_ATTRIBUTES_INFORMATION`, `TOKEN_SECURITY_ATTRIBUTE_V1`, `TOKEN_UNICODE_STRING`, and `SECURITY_CAPABILITIES`), see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md) §3.2 and §4.1.

#### `OVERLAPPED` (`x86`: `sizeof = 20`, `alignof = 4`; `x64` / `ARM64`: `sizeof = 32`, `alignof = 8`)

| Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Notes |
|---|---|---|---|---|
| `Internal` | `ULONG_PTR` | `0` (`4`) | `0` (`8`) | Kernel-written `NTSTATUS` (`STATUS_PENDING` while in flight). |
| `InternalHigh` | `ULONG_PTR` | `4` (`4`) | `8` (`8`) | Kernel-written byte count transferred. |
| `Offset` | `DWORD` | `8` (`4`) | `16` (`4`) | Union with `Pointer`; **MUST** be `0` for named pipes. |
| `OffsetHigh` | `DWORD` | `12` (`4`) | `20` (`4`) | Union with `Pointer`; **MUST** be `0` for named pipes. |
| `Pointer` | `PVOID` | `8` (`4`) | `16` (`8`) | Overlaps `Offset` (`x86`) or `Offset`+`OffsetHigh` (`x64`/`ARM64`). |
| `hEvent` | `HANDLE` | `16` (`4`) | `24` (`8`) | Manual-reset event handle, or `NULL` for IOCP / `PTP_IO`. |

#### `OVERLAPPED_ENTRY` (`x86`: `sizeof = 16`, `alignof = 4`; `x64` / `ARM64`: `sizeof = 32`, `alignof = 8`)

| Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Notes |
|---|---|---|---|---|
| `lpCompletionKey` | `ULONG_PTR` | `0` (`4`) | `0` (`8`) | Handle-level key supplied to `CreateIoCompletionPort`. |
| `lpOverlapped` | `LPOVERLAPPED` | `4` (`4`) | `8` (`8`) | Pointer to caller's `OVERLAPPED` context. |
| `Internal` | `ULONG_PTR` | `8` (`4`) | `16` (`8`) | Reserved internal completion status; read `lpOverlapped->Internal` or call `GetOverlappedResult`. |
| `dwNumberOfBytesTransferred` | `DWORD` | `12` (`4`) | `24` (`4`) | Bytes transferred by the completed operation. |
| *(trailing padding)* | — | — | `28` (`4`) | Aligns struct array stride to `8` bytes (`sizeof = 32`). |

#### `SECURITY_ATTRIBUTES` (`x86`: `sizeof = 12`, `alignof = 4`; `x64` / `ARM64`: `sizeof = 24`, `alignof = 8`)

| Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Notes |
|---|---|---|---|---|
| `nLength` | `DWORD` | `0` (`4`) | `0` (`4`) | **MUST** equal `sizeof(SECURITY_ATTRIBUTES)` (`12` on `x86`, `24` on `x64`/`ARM64`). |
| *(interior padding)* | — | — | `4` (`4`) | Aligns `lpSecurityDescriptor` to 8-byte boundary on 64-bit targets. |
| `lpSecurityDescriptor` | `LPVOID` | `4` (`4`) | `8` (`8`) | Pointer to self-relative or absolute Security Descriptor (`PSECURITY_DESCRIPTOR`). |
| `bInheritHandle` | `BOOL` | `8` (`4`) | `16` (`4`) | `0` (`FALSE`) unless explicitly passing handle to child process. |
| *(trailing padding)* | — | — | `20` (`4`) | Aligns struct stride to `8` bytes (`sizeof = 24`). |

#### `IORING_CAPABILITIES` (`sizeof = 16`, `alignof = 4`) and `IORING_CREATE_FLAGS` (`sizeof = 8`, `alignof = 4`)

| Struct / Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Notes |
|---|---|---|---|---|
| `IORING_CAPABILITIES.MaxVersion` | `IORING_VERSION` (`int`) | `0` (`4`) | `0` (`4`) | Highest supported IoRing version (`400` `[OBSERVED]` on Windows 11 Build `26300`). |
| `IORING_CAPABILITIES.MaxSubmissionQueueSize` | `UINT32` | `4` (`4`) | `4` (`4`) | Maximum Submission Queue entries (`65536` `[OBSERVED]`). |
| `IORING_CAPABILITIES.MaxCompletionQueueSize` | `UINT32` | `8` (`4`) | `8` (`4`) | Maximum Completion Queue entries (`131072` `[OBSERVED]`). |
| `IORING_CAPABILITIES.FeatureFlags` | `IORING_FEATURE_FLAGS` (`int`) | `12` (`4`) | `12` (`4`) | Capability bitmask (`0x2` = native kernel + completion event, `[OBSERVED]`). |
| `IORING_CREATE_FLAGS.Required` | `IORING_CREATE_REQUIRED_FLAGS` (`int`) | `0` (`4`) | `0` (`4`) | Required flags (`IORING_CREATE_REQUIRED_FLAGS_NONE = 0`). |
| `IORING_CREATE_FLAGS.Advisory` | `IORING_CREATE_ADVISORY_FLAGS` (`int`) | `4` (`4`) | `4` (`4`) | Advisory flags (`IORING_CREATE_ADVISORY_FLAGS_NONE = 0`). |

#### `IORING_CQE` (`x86`: `sizeof = 12`, `alignof = 4`; `x64` / `ARM64`: `sizeof = 24`, `alignof = 8`)

| Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Notes |
|---|---|---|---|---|
| `UserData` | `UINT_PTR` | `0` (`4`) | `0` (`8`) | Caller-supplied correlation tag from `BuildIoRing*`. |
| `ResultCode` | `HRESULT` (`LONG`) | `4` (`4`) | `8` (`4`) | `S_OK`, `0x800700EA`, `0x8007006D`, or `0x80070218`. |
| *(interior padding)* | — | — | `12` (`4`) | Aligns `Information` to 8-byte boundary on 64-bit targets. |
| `Information` | `ULONG_PTR` | `8` (`4`) | `16` (`8`) | Bytes transferred by the completed operation. |

#### `IORING_HANDLE_REF` and `IORING_BUFFER_REF` (Header-Only Inline Helpers)

`IoRingHandleRefFromHandle` and `IoRingBufferRefFromPointer` are **C/C++ header-only inline helpers** in `um\ioringapi.h` (`[SDK]`), **not** DLL exports. Headerless FFI bindings **MUST** construct `IORING_HANDLE_REF` and `IORING_BUFFER_REF` directly by value according to the ABI layouts below (where `IORING_REGISTERED_BUFFER` is `{ UINT32 BufferIndex @ 0 (4); UINT32 Offset @ 4 (4); }`, `sizeof = 8`, `alignof = 4` on all architectures):

| Struct / Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Notes |
|---|---|---|---|---|
| `IORING_HANDLE_REF.Kind` | `IORING_REF_KIND` (`int`) | `0` (`4`) | `0` (`4`) | `IORING_REF_RAW = 0` or `IORING_REF_REGISTERED = 1`. |
| *(interior padding)* | — | — | `4` (`4`) | Aligns `Handle` union to 8-byte boundary on 64-bit targets. |
| `IORING_HANDLE_REF.Handle` | `union { HANDLE Handle; UINT32 Index; }` | `4` (`4`) | `8` (`8`) | Total `IORING_HANDLE_REF`: **`8` B (`alignof 4`) `x86`**, **`16` B (`alignof 8`) `x64`/`ARM64`**. |
| `IORING_BUFFER_REF.Kind` | `IORING_REF_KIND` (`int`) | `0` (`4`) | `0` (`4`) | `IORING_REF_RAW = 0` or `IORING_REF_REGISTERED = 1`. |
| *(interior padding)* | — | — | `4` (`4`) | Aligns `Buffer` union to 8-byte boundary on 64-bit targets. |
| `IORING_BUFFER_REF.Buffer` | `union { void* Address; IORING_REGISTERED_BUFFER IndexAndOffset; }` | `4` (`8`) | `8` (`8`) | Total `IORING_BUFFER_REF`: **`12` B (`alignof 4`) `x86`**, **`16` B (`alignof 8`) `x64`/`ARM64`**. |

```c
/* Portable C11 compile-time ABI assertions (define NTDDI_VERSION >= NTDDI_WIN10_NI for ioringapi.h). */
#include <stddef.h>
#include <windows.h>
#include <ioringapi.h>

#if defined(_WIN64)
_Static_assert(sizeof(OVERLAPPED)               == 32 && offsetof(OVERLAPPED, hEvent) == 24, "x64/ARM64 OVERLAPPED");
_Static_assert(sizeof(OVERLAPPED_ENTRY)         == 32 && offsetof(OVERLAPPED_ENTRY, dwNumberOfBytesTransferred) == 24, "x64/ARM64 OVERLAPPED_ENTRY");
_Static_assert(sizeof(SECURITY_ATTRIBUTES)      == 24 && offsetof(SECURITY_ATTRIBUTES, lpSecurityDescriptor) == 8, "x64/ARM64 SECURITY_ATTRIBUTES");
_Static_assert(sizeof(IORING_CAPABILITIES)      == 16 && offsetof(IORING_CAPABILITIES, FeatureFlags) == 12, "x64/ARM64 IORING_CAPABILITIES");
_Static_assert(sizeof(IORING_CREATE_FLAGS)      ==  8 && offsetof(IORING_CREATE_FLAGS, Advisory) == 4, "x64/ARM64 IORING_CREATE_FLAGS");
_Static_assert(sizeof(IORING_CQE)               == 24 && offsetof(IORING_CQE, Information) == 16, "x64/ARM64 IORING_CQE");
_Static_assert(sizeof(IORING_REGISTERED_BUFFER) ==  8 && offsetof(IORING_REGISTERED_BUFFER, Offset) == 4, "x64/ARM64 IORING_REGISTERED_BUFFER");
_Static_assert(sizeof(IORING_HANDLE_REF)        == 16 && offsetof(IORING_HANDLE_REF, Handle) == 8, "x64/ARM64 IORING_HANDLE_REF");
_Static_assert(sizeof(IORING_BUFFER_REF)        == 16 && offsetof(IORING_BUFFER_REF, Buffer) == 8, "x64/ARM64 IORING_BUFFER_REF");
#else
_Static_assert(sizeof(OVERLAPPED)               == 20 && offsetof(OVERLAPPED, hEvent) == 16, "x86 OVERLAPPED");
_Static_assert(sizeof(OVERLAPPED_ENTRY)         == 16 && offsetof(OVERLAPPED_ENTRY, dwNumberOfBytesTransferred) == 12, "x86 OVERLAPPED_ENTRY");
_Static_assert(sizeof(SECURITY_ATTRIBUTES)      == 12 && offsetof(SECURITY_ATTRIBUTES, lpSecurityDescriptor) == 4, "x86 SECURITY_ATTRIBUTES");
_Static_assert(sizeof(IORING_CAPABILITIES)      == 16 && offsetof(IORING_CAPABILITIES, FeatureFlags) == 12, "x86 IORING_CAPABILITIES");
_Static_assert(sizeof(IORING_CREATE_FLAGS)      ==  8 && offsetof(IORING_CREATE_FLAGS, Advisory) == 4, "x86 IORING_CREATE_FLAGS");
_Static_assert(sizeof(IORING_CQE)               == 12 && offsetof(IORING_CQE, Information) == 8, "x86 IORING_CQE");
_Static_assert(sizeof(IORING_REGISTERED_BUFFER) ==  8 && offsetof(IORING_REGISTERED_BUFFER, Offset) == 4, "x86 IORING_REGISTERED_BUFFER");
_Static_assert(sizeof(IORING_HANDLE_REF)        ==  8 && offsetof(IORING_HANDLE_REF, Handle) == 4, "x86 IORING_HANDLE_REF");
_Static_assert(sizeof(IORING_BUFFER_REF)        == 12 && offsetof(IORING_BUFFER_REF, Buffer) == 4, "x86 IORING_BUFFER_REF");
#endif
```

### 4.2 DLL Export Map, Helper Signatures, and SDK Numeric Flag Constants

Headerless FFI bindings (Go, Rust, Zig, C#) loading Win32 functions dynamically **MUST** resolve symbols from the correct DLL (`[SDK]` / `[API]` / `[OBSERVED]` on Windows 11 Build `26300`). Note the common trap that `ImpersonateNamedPipeClient` is declared in `um\namedpipeapi.h` alongside `kernel32.dll` pipe functions, yet is exported by **`advapi32.dll`**:

| Dynamic-Link Library / Import Library | Exported Named Pipe, IOCP, Thread Pool, AppContainer, and Security Symbols |
|---|---|
| `kernel32.dll` (`kernel32.lib`) | `CreateNamedPipeW`, `ConnectNamedPipe`, `DisconnectNamedPipe`, `CreateFileW`, `ReadFile`, `WriteFile`, `FlushFileBuffers`, `CloseHandle`, `LocalFree`, `SetNamedPipeHandleState`, `GetNamedPipeHandleStateW`, `PeekNamedPipe`, `TransactNamedPipe`, `WaitNamedPipeW`, `GetNamedPipeInfo`, `GetNamedPipeClientProcessId`, `GetNamedPipeServerProcessId`, `CreateEventW`, `SetEvent`, `ResetEvent`, `WaitForSingleObject`, `WaitForMultipleObjects`, `CreateIoCompletionPort`, `GetQueuedCompletionStatus`, `GetQueuedCompletionStatusEx`, `PostQueuedCompletionStatus`, `GetOverlappedResult`, `SetFileCompletionNotificationModes`, `CancelIoEx`, `CancelSynchronousIo`, `CreateThreadpoolIo`, `StartThreadpoolIo`, `CancelThreadpoolIo`, `WaitForThreadpoolIoCallbacks`, `CloseThreadpoolIo`, `VirtualAlloc`, `VirtualFree`, `GetCurrentThread`, `GetCurrentProcess`, `QueryFullProcessImageNameW`, `TerminateProcess`, `ProcessIdToSessionId`, `InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute`, `DeleteProcThreadAttributeList` |
| **`advapi32.dll`** (`advapi32.lib`) | **`ImpersonateNamedPipeClient`** *(declared in `namedpipeapi.h` but exported by `advapi32.dll`!)*, `RevertToSelf`, `OpenThreadToken`, `GetTokenInformation`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `ConvertSidToStringSidW`, `FreeSid`, `GetSecurityInfo`, `SetEntriesInAclW`, `SetSecurityInfo` |
| `kernelbase.dll` (`kernel32.lib` static link; `api-ms-win-core-ioring-l1-1-{0,1,2}`) | `QueryIoRingCapabilities`, `IsIoRingOpSupported`, `CreateIoRing`, `GetIoRingInfo`, `SubmitIoRing`, `PopIoRingCompletion`, `SetIoRingCompletionEvent`, `CloseIoRing`, `BuildIoRingReadFile`, `BuildIoRingWriteFile`, `BuildIoRingFlushFile`, `BuildIoRingCancelRequest`, `BuildIoRingRegisterFileHandles`, `BuildIoRingRegisterBuffers`, `BuildIoRingReadFileScatter`, `BuildIoRingWriteFileGather` |
| `userenv.dll` (`userenv.lib`) | `CreateAppContainerProfile`, `DeriveAppContainerSidFromAppContainerName`, `DeleteAppContainerProfile` (see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md) §4.1) |
| `bcrypt.dll` (`bcrypt.lib`) | `BCryptGenRandom` (cryptographically secure random pipe-name generation; see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md) §4.2) |

Compact C99 helper signatures frequently called from headerless FFI bindings:
- `BOOL SetFileCompletionNotificationModes(HANDLE FileHandle, UCHAR Flags)` *(second parameter is 1-byte `UCHAR`, not `DWORD`)*
- `BOOL PeekNamedPipe(HANDLE hNamedPipe, LPVOID lpBuffer, DWORD nBufferSize, LPDWORD lpBytesRead, LPDWORD lpTotalBytesAvail, LPDWORD lpBytesLeftThisMessage)`
- `LPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect)` *(pass `NULL`, byte count, `MEM_COMMIT | MEM_RESERVE`, `PAGE_READWRITE`)*
- `BOOL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType)` *(pass base pointer, `0`, `MEM_RELEASE`)*

#### Pipe Creation, Framing, and Overlapped Constants (Windows SDK `10.0.28000.0`)

All constant names and numeric values below are from Windows SDK `10.0.28000.0` (`[SDK]`). For security access masks (`0x0012019B`, `FILE_CREATE_PIPE_INSTANCE = 0x0004`, `SECURITY_SQOS_PRESENT = 0x00100000`), see [Security, Namespaces, and Hardening](02_security_namespaces_and_hardening.md) §5.1.

| Constant | Hex / Decimal Value | Parameter / API | Purpose |
|---|---|---|---|
| `INVALID_HANDLE_VALUE` | `(uintptr_t)-1` (`0xFFFFFFFF` `x86` / `0xFFFFFFFFFFFFFFFF` `x64`/`ARM64`) | `CreateNamedPipeW` / `CreateFileW` / `CreateIoCompletionPort` | Error sentinel for pipe/file creation (and standalone IOCP `FileHandle`). |
| `OPEN_EXISTING` | `3` (`0x00000003`) | `CreateFileW` (`dwCreationDisposition`) | Required disposition when opening an existing named pipe. |
| `GENERIC_READ` / `GENERIC_WRITE` | `0x80000000` / `0x40000000` | `CreateFileW` (`dwDesiredAccess`) | Standard duplex client access rights (succeeds under hardened `0x0012019B` DACL). |
| `INFINITE` | `0xFFFFFFFF` | `GetQueuedCompletionStatus*` / `WaitForSingleObject` / `WaitForMultipleObjects` / `SubmitIoRing` | Unbounded wait timeout sentinel. |
| `WAIT_OBJECT_0` | `0` (`0x00000000`) | `WaitForSingleObject` / `WaitForMultipleObjects` | Base return code when wait handle index `i` is signaled (`WAIT_OBJECT_0 + i`; `um\winbase.h:110`). |
| `WAIT_TIMEOUT` | `258` (`0x00000102`) | `WaitForSingleObject` / `WaitForMultipleObjects` / `GetQueuedCompletionStatus*` | Wait interval expired before any handle signaled or completion arrived (`shared\winerror.h:1918`). |
| `PIPE_SERVER_END` | `0x00000001` | `GetNamedPipeInfo` (`lpFlags`) | Bit set when handle refers to the server end (`PIPE_CLIENT_END = 0x0`). |
| `PIPE_ACCESS_INBOUND` | `0x00000001` | `CreateNamedPipeW` (`dwOpenMode`) | Client-to-server unidirectional pipe. |
| `PIPE_ACCESS_OUTBOUND` | `0x00000002` | `CreateNamedPipeW` (`dwOpenMode`) | Server-to-client unidirectional pipe. |
| `PIPE_ACCESS_DUPLEX` | `0x00000003` | `CreateNamedPipeW` (`dwOpenMode`) | Bidirectional read/write pipe. |
| `FILE_FLAG_FIRST_PIPE_INSTANCE` | `0x00080000` | `CreateNamedPipeW` (`dwOpenMode`) | Fails with `ERROR_ACCESS_DENIED (5)` if pipe name already exists. |
| `FILE_FLAG_OVERLAPPED` | `0x40000000` | `CreateNamedPipeW` / `CreateFileW` | Enables asynchronous overlapped I/O on the handle. |
| `FILE_FLAG_WRITE_THROUGH` | `0x80000000` | `CreateNamedPipeW` / `CreateFileW` | Disables delayed write-coalescing across remote SMB pipes. |
| `PIPE_WAIT` | `0x00000000` | `CreateNamedPipeW` / `SetNamedPipeHandleState` | Blocking mode (required for standard overlapped and synchronous I/O). |
| `PIPE_NOWAIT` | `0x00000001` | `CreateNamedPipeW` / `SetNamedPipeHandleState` | Legacy non-blocking mode; **MUST NOT** be used instead of `FILE_FLAG_OVERLAPPED`. |
| `PIPE_READMODE_BYTE` | `0x00000000` | `CreateNamedPipeW` / `SetNamedPipeHandleState` | Read data as an unframed byte stream (default on `CreateFileW`). |
| `PIPE_READMODE_MESSAGE` | `0x00000002` | `CreateNamedPipeW` / `SetNamedPipeHandleState` | Read data preserving discrete message boundaries. |
| `PIPE_TYPE_BYTE` | `0x00000000` | `CreateNamedPipeW` (`dwPipeMode`) | Write data as an unframed byte stream (pipe-wide). |
| `PIPE_TYPE_MESSAGE` | `0x00000004` | `CreateNamedPipeW` (`dwPipeMode`) | Write data as framed message records (pipe-wide). |
| `PIPE_ACCEPT_REMOTE_CLIENTS` | `0x00000000` | `CreateNamedPipeW` (`dwPipeMode`) | Permits remote SMB connections (default). |
| `PIPE_REJECT_REMOTE_CLIENTS` | `0x00000008` | `CreateNamedPipeW` (`dwPipeMode`) | Blocks all remote and SMB loopback connections (pipe-wide). |
| `PIPE_UNLIMITED_INSTANCES` | `255` (`0x000000FF`) | `CreateNamedPipeW` (`nMaxInstances`) | Removes fixed instance count cap (bounded by system pool). |
| `NMPWAIT_USE_DEFAULT_WAIT` | `0x00000000` | `WaitNamedPipeW` / `CallNamedPipeW` | Uses server's `nDefaultTimeOut`. |
| `NMPWAIT_NOWAIT` | `0x00000001` | `WaitNamedPipeW` / `CallNamedPipeW` | Returns immediately if no listening instance is available. |
| `NMPWAIT_WAIT_FOREVER` | `0xFFFFFFFF` | `WaitNamedPipeW` / `CallNamedPipeW` | Waits indefinitely for a listening instance. |

#### Skip-Mode, Unmanaged Memory, and IoRing Constants (Windows SDK `10.0.28000.0`)

All constant names and numeric values below are from Windows SDK `10.0.28000.0` (`[SDK]`).

| Constant | Hex / Decimal Value | Parameter / API | Purpose |
|---|---|---|---|
| `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` | `0x01` (`UCHAR`) | `SetFileCompletionNotificationModes` | Suppresses IOCP / `PTP_IO` packet on synchronous `STATUS_SUCCESS` only. |
| `FILE_SKIP_SET_EVENT_ON_HANDLE` | `0x02` (`UCHAR`) | `SetFileCompletionNotificationModes` | Skips signaling the file handle object on I/O completion. |
| `MEM_COMMIT` / `MEM_RESERVE` / `MEM_RELEASE` | `0x00001000` / `0x00002000` / `0x00008000` | `VirtualAlloc` / `VirtualFree` | Unmanaged allocation/release flags for Garbage Collector (GC)-immune `OVERLAPPED` and I/O buffers. |
| `PAGE_READWRITE` | `0x04` | `VirtualAlloc` (`flProtect`) | Read/write page protection for unmanaged I/O buffers. |
| `IORING_VERSION_4` | `400` (`0x00000190`) | `CreateIoRing` | Windows 11 IoRing version supporting read, write, flush, drain, and scatter/gather. |
| `IORING_CREATE_REQUIRED_FLAGS_NONE` / `IORING_CREATE_ADVISORY_FLAGS_NONE` | `0` / `0` | `CreateIoRing` (`IORING_CREATE_FLAGS`) | Default zero-flag create configuration (`{ 0, 0 }`). |
| `IORING_FEATURE_UM_EMULATION` | `0x00000001` | `IORING_CAPABILITIES.FeatureFlags` | User-mode emulation bit (`0` on native Windows 11 kernel IoRing). |
| `IORING_FEATURE_SET_COMPLETION_EVENT` | `0x00000002` | `IORING_CAPABILITIES.FeatureFlags` | Indicates `SetIoRingCompletionEvent` is supported. |
| `IORING_REF_RAW` / `IORING_REF_REGISTERED` | `0` / `1` | `IORING_HANDLE_REF.Kind` / `IORING_BUFFER_REF.Kind` | `IORING_REF_KIND` discriminator (`0` = raw handle/pointer, `1` = pre-registered index). |
| `IORING_OP_NOP` .. `IORING_OP_WRITE_GATHER` | `0` (`NOP`), `1` (`READ`), `2` (`REGISTER_FILES`), `3` (`REGISTER_BUFFERS`), `4` (`CANCEL`), `5` (`WRITE`), `6` (`FLUSH`), `7` (`READ_SCATTER`), `8` (`WRITE_GATHER`) | `IsIoRingOpSupported` (`IORING_OP_CODE`) | `IORING_OP_CODE` enum values from `um\ntioring_x.h:83-148` (`[SDK]`). |
| `FILE_WRITE_FLAGS_NONE` | `0` (`0x00000000`) | `BuildIoRingWriteFile` (`writeFlags`) | Standard buffered write flag (`FILE_WRITE_FLAGS_WRITE_THROUGH = 0x1`). |
| `IOSQE_FLAGS_NONE` | `0` (`0x00000000`) | `BuildIoRing*` (`sqeFlags`) | Default submission queue entry flag without drain ordering. |
| `IOSQE_FLAGS_DRAIN_PRECEDING_OPS` | `0x00000001` | `BuildIoRing*` (`sqeFlags`) | Forces preceding SQEs to complete before starting this SQE. |

### 4.3 Cross-Language FFI Pinning, Ownership, and Cancellation Rules

Language-specific FFI pinning, ownership, and cancellation patterns below synthesize engineering defenses (`[RECOMMENDED]`) against the Windows kernel overlapped-I/O lifetime contract (`[API]`):

#### Ownership and Cancellation Matrix

| Language | Required Pinning / Allocation | `OVERLAPPED` Ownership | Cancel / Drop Discipline | Primary Runtime Hazard |
|---|---|---|---|---|
| **C / Zig** | Heap-allocated per-operation context (`malloc` / arena / `VirtualAlloc`). | First struct field (or parent-pointer recovery). | Free context only after completion packet returns. | Stack-allocated `OVERLAPPED` outlived by canceled IRP. |
| **Go** | `runtime.Pinner` or unmanaged `VirtualAlloc` / `HeapAlloc`. | Pinned or unmanaged block retained in active operation map. | Unpin or free only after IOCP completion arrives. | Go stack relocation; `os.NewFile` `netpoll` single-IOCP conflict (`87`). |
| **C# / .NET** | `ThreadPoolBoundHandle` + `pinData` / `Memory<byte>.Pin()` / pinned array. | `NativeOverlapped*` via `AllocateNativeOverlapped` / `PreAllocatedOverlapped`. | Call `FreeNativeOverlapped` once in callback or inline skip/error path. | Compacting GC relocating unpinned `byte[]` mid-IRP. |
| **Rust** | Completion-based heap-owned buffer transferred to IOCP reactor. | Reactor-owned `Box` / `Arc` wrapping `OVERLAPPED` + buffer. | Never free borrowed `&mut [u8]` in `Future::drop` after `CancelIoEx`. | `select!` / timeout `Future::drop` causing kernel-write UAF. |

#### Normative FFI Rules

1. **C and Zig (`[RECOMMENDED]`):** Allocate a per-operation context struct containing `OVERLAPPED` (at offset `0` or recovered via parent-pointer offset arithmetic) together with ownership of the I/O buffer. Zero `OVERLAPPED` before each call, and release the context only when ownership returns from the completion path (inline on `ok && skip_mode_on`, immediate error `!ok && err != 997`, or the IOCP / `PTP_IO` completion handler).
2. **Go (`[RECOMMENDED]` / `[API]`):** Never pass Go stack variables or unpinned heap slices to overlapped Win32 calls. Callers **MUST** pin every `OVERLAPPED` and data buffer with `runtime.Pinner` (or allocate them in unmanaged Win32 memory via `VirtualAlloc` / `HeapAlloc`) and **MUST** retain the pin or allocation until the IOCP completion arrives (never unpin immediately after `CancelIoEx`). Use the `errno` value returned atomically by `syscall.LazyProc.Call` rather than invoking `kernel32!GetLastError` in a separate call (which risks OS-thread migration before reading thread-local error state). Do **not** wrap a handle in `os.NewFile` if you also bind it to a custom IOCP or `PTP_IO` (see the `netpoll` conflict below).
3. **C# / .NET (`[API]` / `[RECOMMENDED]`):** Bind raw overlapped pipe handles with `ThreadPoolBoundHandle.BindHandle` and allocate `NativeOverlapped*` via `AllocateNativeOverlapped` (or `PreAllocatedOverlapped`), pinning I/O buffers via `pinData`, `Memory<byte>.Pin()`, or `GC.AllocateArray<byte>(..., pinned: true)`. Call `FreeNativeOverlapped` strictly once per allocation: either in the `IOCompletionCallback` or immediately upon synchronous completion with skip-mode ON / immediate non-pending failure.
4. **Rust (`[RECOMMENDED]`):** Do **not** bind borrowed `&mut [u8]` slices directly to overlapped Win32 I/O inside a cancelable `Future` whose `Drop` implementation frees the slice after calling `CancelIoEx`. Use completion-based owned buffers (transferring heap-owned buffer + `OVERLAPPED` ownership to the IOCP reactor so the reactor drops them only when the completion packet is reaped), or issue synchronous `GetOverlappedResult(..., TRUE)` after `CancelIoEx` strictly outside async executor worker threads.
5. **Architecture-Exact ABI Assertions (`[SDK]` / `[RECOMMENDED]`):** Any language that declares `OVERLAPPED`, `OVERLAPPED_ENTRY`, `SECURITY_ATTRIBUTES`, `IORING_CAPABILITIES`, `IORING_CQE`, `IORING_HANDLE_REF`, or `IORING_BUFFER_REF` manually **MUST** enforce compile-time size and alignment assertions matching the `x86` (`20`/`16`/`12`/`16`/`12`/`8`/`12` bytes) and `x64`/`ARM64` (`32`/`32`/`24`/`16`/`24`/`16`/`16` bytes) tables in [Section 4.1](#41-c99-and-c11-abi-struct-layouts-x86-vs-x64-and-arm64), and **MUST** set `SECURITY_ATTRIBUTES.nLength` to the exact target-architecture byte size (`12` on `x86`, `24` on `x64`/`ARM64`).

#### Runtime FFI Failure Modes and Traps

- **Go `netpoll` Single-IOCP Conflict:** Windows allows each kernel file/pipe handle to be bound to **at most one** IOCP for its entire lifetime; a second `CreateIoCompletionPort` association fails with `ERROR_INVALID_PARAMETER (87)`. Wrapping a `FILE_FLAG_OVERLAPPED` pipe handle with Go's `os.NewFile` binds it to Go's internal runtime `netpoll` IOCP, preventing any custom IOCP or `PTP_IO` binding. Keep custom-IOCP handles as raw `syscall.Handle` (as done in `go-winio`; see [Specifications and References](03_specifications_and_references.md)).
- **GC Buffer Relocation in C# and Go:** Passing a raw managed `byte[]` across Platform Invoke (P/Invoke) without pinning lets a compacting GC move the array while `npfs.sys` still holds the original virtual address, corrupting arbitrary managed heap objects when the peer writes.
- **Rust `Future::drop` Kernel-Write UAF:** Canceling a Rust async read (`select!` branch loss or timeout) invokes `Future::drop`. If `Drop` calls `CancelIoEx` and returns immediately without transferring ownership of the `OVERLAPPED` and buffer to the completion reactor, the still-running kernel IRP writes into freed stack or heap memory.
- **Struct Padding Mismatch on `x64` / `ARM64`:** Packing `SECURITY_ATTRIBUTES`, `IORING_HANDLE_REF`, or `IORING_BUFFER_REF` without the 4-byte interior alignment pad after the leading 4-byte field, or hardcoding `nLength = 12` on 64-bit targets, causes Win32 calls to misread pointers or fail with `ERROR_INVALID_PARAMETER (87)`.

### 4.4 Win32, `NTSTATUS`, and IoRing `HRESULT` Error-Code Quick Reference

Numeric codes and symbolic names below are from Windows SDK `10.0.28000.0` (`[SDK]`: `shared\winerror.h`, `shared\ntstatus.h`), with named pipe runtime trigger semantics from `[API]` and Windows 11 Build `26300` probes (`[OBSERVED]`).

| Win32 Decimal | Win32 Name | Underlying `NTSTATUS` | IoRing `HRESULT` | Named Pipe Meaning and Handling |
|---|---|---|---|---|
| `0` | `ERROR_SUCCESS` | `STATUS_SUCCESS` (`0x00000000`) | `S_OK` (`0x00000000`) | Operation completed cleanly (in message mode, `bytes == 0` is a valid 0-byte message, not EOF). |
| `2` | `ERROR_FILE_NOT_FOUND` | `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) | `0x80070002` | No server pipe exists at the specified path (or wrong AppContainer session path). |
| `5` | `ERROR_ACCESS_DENIED` | `STATUS_ACCESS_DENIED` (`0xC0000022`) | `0x80070005` | DACL rejected access, `FILE_FLAG_FIRST_PIPE_INSTANCE` collided, or `PIPE_REJECT_REMOTE_CLIENTS` blocked SMB. |
| `87` | `ERROR_INVALID_PARAMETER` | `STATUS_INVALID_PARAMETER` (`0xC000000D`) | `0x80070057` | Mismatched `nMaxInstances`, second IOCP binding on same handle, or malformed struct `nLength`/alignment. |
| `109` | `ERROR_BROKEN_PIPE` | `STATUS_PIPE_BROKEN` (`0xC000014B`) | `0x8007006D` | Peer closed handle or process terminated; canonical EOF on `ReadFile` / IOCP / IoRing. |
| `121` | `ERROR_SEM_TIMEOUT` | `STATUS_IO_TIMEOUT` (`0xC00000B5`) | `0x80070079` | `WaitNamedPipeW` wait expired before any server instance entered `LISTENING` (`shared\winerror.h:1036`). |
| `122` | `ERROR_INSUFFICIENT_BUFFER` | `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) | `0x8007007A` | Caller-supplied query buffer is too small (for example, `GetTokenInformation` size probe) or message cap exceeded. |
| `230` | `ERROR_BAD_PIPE` | `STATUS_INVALID_PIPE_STATE` (`0xC00000AD`) / `STATUS_INVALID_READ_MODE` (`0xC00000B4`) | `0x800700E6` | Invalid pipe state or `TransactNamedPipe` called while handle is in `PIPE_READMODE_BYTE`. |
| `231` | `ERROR_PIPE_BUSY` | `STATUS_PIPE_NOT_AVAILABLE` (`0xC00000AC`) | `0x800700E7` | All server instances are busy (or `DISCONNECTED`); client must wait (`WaitNamedPipeW`) and retry `CreateFileW`. |
| `232` | `ERROR_NO_DATA` | `STATUS_PIPE_CLOSING` (`0xC00000B1`) / `STATUS_PIPE_EMPTY` (`0xC00000D9`) | `0x800700E8` | Peer closed handle (`WriteFile`), or client connected and closed before `ConnectNamedPipe` (no IOCP packet). |
| `233` | `ERROR_PIPE_NOT_CONNECTED` | `STATUS_PIPE_DISCONNECTED` (`0xC00000B0`) | `0x800700E9` | Server called `DisconnectNamedPipe`; unread server data was discarded. |
| `234` | `ERROR_MORE_DATA` | `STATUS_BUFFER_OVERFLOW` (`0x80000005`) | `0x800700EA` | Message exceeded read buffer; loop `ReadFile` until `ERROR_SUCCESS`. Never suppressed by skip-mode on IOCP. |
| `258` | `WAIT_TIMEOUT` | `STATUS_TIMEOUT` (`0x00000102`) | `0x80070102` | Wait or `GetQueuedCompletionStatus` timeout expired without completion. |
| `535` | `ERROR_PIPE_CONNECTED` | `STATUS_PIPE_CONNECTED` (`0xC00000B2`) | `0x80070217` | Client connected prior to `ConnectNamedPipe`; connection is live with **no** IOCP packet. |
| `536` | `ERROR_PIPE_LISTENING` | `STATUS_PIPE_LISTENING` (`0xC00000B3`) | `0x80070218` | Data I/O (including `BuildIoRingReadFile`) submitted on a server handle before `ConnectNamedPipe` completed. |
| `995` | `ERROR_OPERATION_ABORTED` | `STATUS_CANCELLED` (`0xC0000120`) | `0x800703E3` | IRP canceled by `CancelIoEx`, `CancelIo`, `BuildIoRingCancelRequest`, or handle closure. |
| `997` | `ERROR_IO_PENDING` | `STATUS_PENDING` (`0x00000103`) | — | Overlapped operation queued asynchronously (or IOCP `ERROR_MORE_DATA` completion in flight); keep buffers pinned until completion. |
| `1168` | `ERROR_NOT_FOUND` | `STATUS_NOT_FOUND` (`0xC0000225`) | `0x80070490` | `CancelIoEx` found no matching pending IRP (operation already completed or in flight to IOCP — still wait for completion before freeing). |
