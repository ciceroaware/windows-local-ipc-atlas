# Windows Local IPC Atlas

> *Many constraints discovered late in a software project were already present before the first line of code was written.*

An **experimental, language-agnostic, Application Binary Interface (ABI)-first engineering atlas** mapping Windows OS constraints, failure modes, security boundaries, and pre-design verification questions across local Inter-Process Communication (IPC) transports. It currently covers **Windows Local RPC (`ncalrpc` / ALPC)** and **Windows Named Pipes (`npfs.sys`)** side by side so engineers and coding agents can evaluate trade-offs and implement either transport cleanly in any language (C, C++, Rust, Zig, Go, C#, etc.).

| Property | Details |
|---|---|
| **Status** | Experimental Engineering Atlas (`v0.1`) |
| **Baseline** | Windows 11 Pro Build `26300` (`UBR 10251`) / Windows SDK `10.0.28000.0` / MIDL `8.01.0628` |
| **Modules** | [`winrpc_ncalrpc/`](winrpc_ncalrpc/README.md) (`ncalrpc` / ALPC & MIDL-free DCE NDR / NDR64) & [`named_pipe/`](named_pipe/README.md) (Named Pipes / `npfs.sys`) |
| **Coding Agent Usage** | Feed `IMPLEMENTATION_CHECKLIST.md` + `01`–`0x` from either module directly without meta-discussion overhead |

---

## Scope and Verification Status

> [!IMPORTANT]
> **Disclaimer & Internal-Interface Boundary:** This atlas is an independent project **unaffiliated with Microsoft** and is provided **as-is, without warranty of any kind**. While [`named_pipe/`](named_pipe/README.md) targets documented public Win32 APIs and `npfs.sys` contracts, [`winrpc_ncalrpc/`](winrpc_ncalrpc/README.md) also documents RPC NDR format strings, `NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrServerCallAll`, and their async/`x86` interpreter counterparts, which Microsoft classifies as **internal compiler-to-engine interfaces** not supported for direct application use; compatibility with future Windows releases is not guaranteed.

- **Transparent AI coding agent disclosure:** AI coding agents were used extensively in the investigation, empirical probing, blind cross-language validation, and drafting of these documents.
- **Varying verification depth:** Claims carry explicit provenance tags (see [Evidence Classification](#evidence-classification)) distinguishing formal wire specifications and public Win32 APIs from build-specific runtime probes. Some observations may be specific to Windows 11 Build `26300`, SDK `10.0.28000.0`, or the tested experimental conditions, and some conclusions may still be incomplete or require correction.
- **Independent verification, forks, & Discussions:** Readers should independently test assumptions critical to their deployments using each module's verification playbooks, and are encouraged to **fork and publish independent improvements, corrections, or derivative references**, or share counterexamples and observations informally in **GitHub Discussions**.

---

## Atlas Map (Modules)

| Module / Document | Scope & Direct Entry Points |
|---|---|
| [`MOTIVATION.md`](MOTIVATION.md) | **Why This Atlas Exists** — Late-discovered constraints, *knowing what to verify* across both transports, preserving design freedom without freezing library choices, and coding agents as readers. |
| [`winrpc_ncalrpc/`](winrpc_ncalrpc/README.md) | **Windows Local RPC (`ncalrpc` / ALPC) & MIDL-Free DCE NDR / NDR64** — [`DESIGN_QUESTIONS.md`](winrpc_ncalrpc/DESIGN_QUESTIONS.md) (18 questions) · [`IMPLEMENTATION_CHECKLIST.md`](winrpc_ncalrpc/IMPLEMENTATION_CHECKLIST.md) · [`01`](winrpc_ncalrpc/01_dce_ndr_protocol.md) (DCE NDR) · [`02`](winrpc_ncalrpc/02_ndr64_dual_syntax.md) (NDR64 / Dual-Syntax) · [`03`](winrpc_ncalrpc/03_ncalrpc_runtime_and_design.md) (`ncalrpc` Runtime & Design) · [`04`](winrpc_ncalrpc/04_specifications_and_references.md) (Specs & Playbooks) |
| [`named_pipe/`](named_pipe/README.md) | **Windows Named Pipes (`npfs.sys`)** — [`DESIGN_QUESTIONS.md`](named_pipe/DESIGN_QUESTIONS.md) (17 questions) · [`IMPLEMENTATION_CHECKLIST.md`](named_pipe/IMPLEMENTATION_CHECKLIST.md) · [`01`](named_pipe/01_named_pipe_protocol_and_async_io.md) (Protocol & Async I/O) · [`02`](named_pipe/02_security_namespaces_and_hardening.md) (Security, Namespaces, & Hardening) · [`03`](named_pipe/03_specifications_and_references.md) (Specs & Playbooks) |

---

## Cross-Transport Constraint Map (`ncalrpc` vs. Named Pipes)

| Constraint Dimension | [`winrpc_ncalrpc/`](winrpc_ncalrpc/README.md) (`ncalrpc` / ALPC) | [`named_pipe/`](named_pipe/README.md) (Named Pipes / `npfs.sys`) |
|---|---|---|
| **1. Kernel Transport & Framing** | ALPC port messages paired with typed DCE NDR / NDR64 marshaling inside `rpcrt4.dll` (dual-syntax `/protocol all` needed for NDR64 + `x86` WoW64 interop). | `\Device\NamedPipe\` streams/messages in `npfs.sys`; `CreateFileW` always opens in `PIPE_READMODE_BYTE` (client must switch to `PIPE_READMODE_MESSAGE`); 0-byte message (`TRUE, 0`) ≠ EOF (`ERROR_BROKEN_PIPE = 109`). |
| **2. Endpoint Squatting & Namespace Isolation** | Static/dynamic `\RPC Control\<ep>` ports (dynamic `epmapper` UUIDs are squattable; boot-claimed `NT SERVICE` static endpoints retain a `~35 ms` restart window unless SID-pinned); AppContainer ports silently bind inside `\Sessions\<N>\AppContainerNamedObjects\<AC-SID>\RPC Control\...` (unreachable from external Medium/High-IL callers). | `\\.\pipe\<Name>` locked on instance #1 via `FILE_FLAG_FIRST_PIPE_INSTANCE` + `PIPE_REJECT_REMOTE_CLIENTS` (subsequent instances inherit SD/policy); zero-capability AppContainers cannot create global pipes and use `\\.\pipe\LOCAL\<Name>` → `\Device\NamedPipe\Sessions\<N>\AppContainerNamedObjects\<AC-SID>\<Name>`. |
| **3. Client/Server Identity & Impersonation** | Client pins server SID via `RPC_SECURITY_QOS_V3_W.Sid` + `MUTUAL_AUTH` (closing hijack window to `0 ms`); server inspects clients via `IfCallback` (`PER_PROC` / `NO_CACHE`), `RpcImpersonateClient`, and PID-reuse-immune `TSA://ProcUnique`. | Client sets `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` (blocking default `SecurityImpersonation`), checks unbrokered servers via server process DACL `SetSecurityInfo(0x1000)` + WoW64-safe `QueryFullProcessImageNameW`; server uses `ImpersonateNamedPipeClient` + `OpenThreadToken(..., OpenAsSelf = TRUE)` + `TSA://ProcUnique`. |
| **4. Restricted Token (`S-1-5-12`), AppContainer, & LPAC Policy** | Requires **Dual-SD**: explicit SDDL (including `AC`, `RC` as needed, and `S:(ML;;NW;;;LW)`) on **both** `RpcServerUseProtseqEpW` and every `RpcServerRegisterIf3` interface. Treat wildcard `LPAC` (`S-1-15-2-2`) as a last resort (exposes the port to *all* third-party LPAC sandboxes; prefer pre-connected private handle handoff or specific package/capability SIDs). | Grant clients hardened mask **`0x0012019B`** (never `GRGW = 0x0012019F`, which includes `FILE_CREATE_PIPE_INSTANCE = 0x0004` rogue-instance MITM) to `AC` and `(A;;0x0012019B;;;RC)` for Restricted Token two-pass checks; avoid same-user Low-IL `Owner GA` traps; prefer pre-connected private handle handoff (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) or specific package/capability SIDs over granting wildcard `LPAC` (`S-1-15-2-2`). |
| **5. Native OS Handle Transfer** | First-class kernel marshaling via `[system_handle]` (`sh_section`, `sh_event`, `sh_process`, `sh_pipe`); `rpcrt4.dll` **auto-closes** `[out]` handles after marshaling (always `DuplicateHandle` a narrowed per-call handle). Kernel ALPC marshaling works across **anti-tamper process isolation** boundaries without `PROCESS_DUP_HANDLE` (`[OBSERVED]`). | No built-in wire handle marshaling; pass handles at launch via **`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`** (pre-connected private pipe pair, `nMaxInstances = 1`, self-only DACL). Under **anti-tamper** isolation (`ShareInstanceWithChildren = 0`), `DuplicateHandle(..., pi.hProcess, ...)` fails (`5`) because the kernel MACL strips `PROCESS_DUP_HANDLE` (`[OBSERVED]`). |
| **5a. Outside-In vs. Inside-Out Isolation** | **Orthogonal axes:** Inside-Out (AppContainer / LPAC / `CONTAINMENT_CONFIGURATION`) restricts *outbound* access; Outside-In (**anti-tamper process isolation**, `PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION`, `[SDK]`) attaches a kernel Mandatory Access Control List (MACL, `0x16`/`0x17`) to **Process & Thread objects only** (not tokens, pipes, ports, or sections; `S-1-20-*` fails in DACLs `5`; impersonation strips anti-tamper fields → correlate `TSA://ProcUnique` with `OpenProcess(0x1000)` → `OpenProcessToken` + `RPC_IF_SEC_NO_CACHE`; never call `RpcServerRegisterAuthInfoW`, `1747`). | Composes unprivileged in one `CreateProcessW` call (`ISOLATION_CONFIGURATION` + LPAC / `CONTAINMENT_CONFIGURATION` + `HANDLE_LIST`, `[OBSERVED]`). Because anti-tamper does **not** isolate `\Device\NamedPipe\` (manual MACL ACEs fail `1314`), prefer spawn-time `HANDLE_LIST` for owned workers; for independent anti-tamper clients, correlate `TSA://ProcUnique` across `OpenThreadToken` and `OpenProcess(0x1000)` → `OpenProcessToken`. Medium-IL AppContainers (`0x2000`) still fail `OpenProcess(0x1000)` (`5`) against default server DACLs. |
| **6. Timeout, Cancellation, & Crash Recovery** | `RPC_C_OPT_CALL_TIMEOUT` is ignored on `ncalrpc`; enforce deadlines with `[async]` RPC + atomic cancel/complete state machine; parked `[async]` calls block `[context_handle]` rundown (use disconnect/cancel events + 2-stage `PTP_WAIT` → `PTP_WORK` teardown). | Clamp `WaitNamedPipeW` to `[2, 0xFFFFFFFE]`; `CancelIoEx` requires waiting for completion before freeing `OVERLAPPED`/buffers and tearing down duplex pipes (FIFO desync); IOCP / `PTP_IO` (`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` + `234` trap) / `CreateIoRing`; drain replies via bounded overlapped `ReadFile` expecting client `CloseHandle` as implicit EOF-ACK (`109`) or explicit app ACK. |
| **7. Large Payloads** | **`4,096 B`** ALPC inline-copy cliff (`4.1–5.0 µs` flat below `~3.9 KB`, `4×`–`6×` jump above; `MaxRpcSize` ignored on `ncalrpc`, `2 GB` NDR64 array cap); combine `[range]` with `sh_section` shared memory hardened via `"D:(A;;0x0;;;OW)"` to strip owner `WRITE_DAC` escalation. | Payload-byte buffer watermarks and streaming / `ERROR_MORE_DATA (234)` chunked `ReadFile` loops (with `PeekNamedPipe` / `TransactNamedPipe` framing), avoiding the `4 KB` ALPC inline cliff while managing backpressure explicitly. |
| **8. Non-C/C++ FFI & Headerless Ergonomics** | Hand-crafted `MIDL_SYNTAX_INFO` / `pack(8)` NDR descriptors, `COMM_FAULT_OFFSETS` for SEH-free fault returns (`CGO_ENABLED=0` Go, Rust, C#), `x86` `NdrClientCall4`, and an **ARM64EC** variadic C shim for `NdrClientCall3` / `Ndr64AsyncClientCall`. | Strictly documented Win32 FFI (`OVERLAPPED`, IOCP, `PTP_IO`, `CreateIoRing`, `advapi32!ImpersonateNamedPipeClient`, `UCHAR` skip-mode flags), requiring fixed-address GC/async pinning (`runtime.Pinner` + `runtime.LockOSThread()`, `ThreadPoolBoundHandle`, completion-owned Rust buffers). |

---

## Evidence Classification

Claims across both modules carry six provenance tags separating formal specifications from compiler-internal layouts and build-specific runtime probes (full scope boundaries in [`winrpc_ncalrpc/04_specifications_and_references.md`](winrpc_ncalrpc/04_specifications_and_references.md#evidence-classification) and [`named_pipe/03_specifications_and_references.md`](named_pipe/03_specifications_and_references.md#evidence-classification)):

| Tag | Authoritative Source | What It Covers |
|---|---|---|
| **`[SPEC]`** | Open Group DCE 1.1 (`C706`), Microsoft `[MS-RPCE]`, `[MS-FSCC]`, `[MS-SMB2]`, `[MS-DTYP]`, `[MS-DCOM]` | Normative wire/PDU encoding, `FSCTL_PIPE_*` control codes, alignment, transfer-syntax UUIDs, and documented OS protocol limits |
| **`[API]`** | Public Microsoft Learn Win32 RPC, Named Pipe, I/O, Security, SCM, and ABI documentation | Supported Win32 API semantics, error codes, and documented caveats (`MaxRpcSize`, `RPC_C_OPT_CALL_TIMEOUT`, `ARM64EC` varargs, `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`) |
| **`[SDK]`** | Windows SDK `10.0.28000.0` headers (`rpcndr.h`, `ndr64types.h`, `rpcdce.h`, `namedpipeapi.h`, `winbase.h`, `ioringapi.h`, `winnt.h`) | Exact C struct definitions, field names, enum values, constants, sizes, and byte offsets for SDK `10.0.28000.0` |
| **`[MIDL]`** | Reference C stub output from `midl.exe 8.01.0628` (`/Oicf /robust /target NT100`) — *applies to [`winrpc_ncalrpc/`](winrpc_ncalrpc/README.md)* | Compiler-emitted DCE NDR bytecodes, NDR64 descriptor trees, flag bitmasks, and `Constant*BufferSize` values (internal compiler-to-engine interface) |
| **`[OBSERVED]`** | Live empirical probes on Windows 11 Build `26300` (`rpcrt4.dll`, ALPC, `npfs.sys`, Security Reference Monitor) | Reproducible runtime behavior, security enforcement, async teardown/IOCP races, and latency measurements on Build `26300` (not a formal ABI contract) |
| **`[RECOMMENDED]`** | Engineering patterns synthesized from the sources above | Defensive defaults and architectural guidance (Dual-SD, `0x0012019B`, `"D:(A;;0x0;;;OW)"`, two-stage teardown, implicit EOF-ACK / explicit app ACK) |

---

## Reading Paths

1. **First-Time Reader & Architecture Selection:**
   Read [`MOTIVATION.md`](MOTIVATION.md) → review the [Cross-Transport Constraint Map](#cross-transport-constraint-map-ncalrpc-vs-named-pipes) above → compare [`winrpc_ncalrpc/DESIGN_QUESTIONS.md`](winrpc_ncalrpc/DESIGN_QUESTIONS.md) (18 questions) and [`named_pipe/DESIGN_QUESTIONS.md`](named_pipe/DESIGN_QUESTIONS.md) (18 questions) before locking in a transport.
2. **Implementing Windows Local RPC (`ncalrpc` / ALPC) or NDR Codecs:**
   Start at [`winrpc_ncalrpc/README.md`](winrpc_ncalrpc/README.md) → feed [`winrpc_ncalrpc/IMPLEMENTATION_CHECKLIST.md`](winrpc_ncalrpc/IMPLEMENTATION_CHECKLIST.md) + [`01`](winrpc_ncalrpc/01_dce_ndr_protocol.md)–[`04`](winrpc_ncalrpc/04_specifications_and_references.md) to engineers or coding agents.
3. **Implementing Hardened Windows Named Pipes (`npfs.sys`):**
   Start at [`named_pipe/README.md`](named_pipe/README.md) → feed [`named_pipe/IMPLEMENTATION_CHECKLIST.md`](named_pipe/IMPLEMENTATION_CHECKLIST.md) + [`01`](named_pipe/01_named_pipe_protocol_and_async_io.md)–[`03`](named_pipe/03_specifications_and_references.md) to engineers or coding agents.
4. **Independent Verification & Security Audits:**
   Cross-check build-specific `[OBSERVED]` and `[MIDL]` entries against your own Windows release and SDK using the executable CI playbooks in [`winrpc_ncalrpc/04_specifications_and_references.md`](winrpc_ncalrpc/04_specifications_and_references.md) and [`named_pipe/03_specifications_and_references.md`](named_pipe/03_specifications_and_references.md).

---

## License

- **Documentation (prose, tables, and diagrams):** [Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE)
- **Code snippets & reference examples:** [BSD Zero Clause License (0BSD)](LICENSE)

See [`LICENSE`](LICENSE) for full legal texts.
