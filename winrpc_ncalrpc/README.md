[← Windows Local IPC Atlas](../README.md)

# MIDL-Free Windows Local RPC (`ncalrpc`) & DCE NDR / NDR64 Engineering Reference

> *Many constraints discovered late in a software project were already present before the first line of code was written.*

A **language-agnostic, ABI-first engineering reference** for implementing Windows Remote Procedure Call (RPC) over `ncalrpc` (Advanced Local Procedure Call [ALPC]) and Distributed Computing Environment (DCE) Network Data Representation (NDR) / NDR64 wire codecs in **any programming language** (C, C++, Rust, Zig, Go, C#, etc.) without invoking the Microsoft Interface Definition Language (MIDL) compiler (`midl.exe`).

Instead of freezing one opinionated library, this suite documents the OS/ABI contracts, failure modes, and architectural questions that determine whether a Windows local RPC design survives contact with real security, concurrency, and lifecycle constraints—see [`MOTIVATION.md`](../MOTIVATION.md) for the full background and [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) for the 18-question pre-design verification catalog.

| Property | Details |
|---|---|
| **Status** | Working Engineering Reference (`v0.1`) — ongoing investigation combining public specifications, Windows Software Development Kit (SDK) headers, `midl.exe` reference output, and live runtime probes |
| **Target Audience** | Systems engineers building MIDL-free `ncalrpc` clients/servers, non-C/C++ Foreign Function Interface (FFI) bindings, custom IDL/stub generators, pure-language NDR codecs, or RPC security audits |
| **Baseline** | Windows 11 Pro Build `26300` (`UBR 10251`) / Windows SDK `10.0.28000.0` / MIDL Compiler `8.01.0628` |
| **Architectures** | `x64` & `ARM64` (dual-syntax server & client), `x86` Windows 32-bit on Windows 64-bit (WoW64) DCE NDR client, `ARM64EC` (reuses `x64` stub metadata with a distinct variadic calling convention) |
| **Transfer Syntaxes** | **DCE NDR v2.0** (`{8a885d04-1ceb-11c9-9fe8-08002b104860}`, required for `x86` WoW64 interop and classic codecs) & **NDR64 v1.0** (`{71710533-beba-4937-8319-b5dbef9ccc36}`, native 64-bit `pack(8)` fast path) |
| **Agent Prompting** | Feed [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) + `01`–`04` directly to coding agents without meta-discussion overhead |

---

## Scope and Verification Status

> [!IMPORTANT]
> **Disclaimer & Internal-Interface Boundary:** This reference is an independent project **unaffiliated with Microsoft** and is provided **as-is, without warranty of any kind**. Microsoft classifies RPC NDR format strings, `NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrServerCallAll`, and their async/`x86` interpreter counterparts as **internal compiler-to-engine interfaces** not supported for direct application use; compatibility with future Windows releases is not guaranteed.

- **Ongoing investigation & AI usage disclosure:** AI coding agents were used extensively in the investigation, empirical probing, blind cross-language validation, and drafting of these documents.
- **Varying verification depth:** Individual claims carry provenance tags (below) separating formal wire specifications from build-specific observations. Some observations may be specific to Windows 11 Build `26300`, SDK `10.0.28000.0`, or the tested experimental conditions, and some conclusions may still be incomplete or require correction.
- **Independent verification & reuse:** Readers should independently verify assumptions critical to their own implementations using the playbooks in [`04_specifications_and_references.md`](04_specifications_and_references.md), and are welcome to fork and publish independent corrections or adaptations, or share observations in GitHub Discussions (see the [atlas root](../README.md)).

### Why MIDL-Free?

- **Non-C/C++ language bindings:** Drive `rpcrt4.dll` directly from Rust, Go, Zig, C#, or other FFI-capable languages without wrapping generated C stubs.
- **Zero build-time MIDL / SDK coupling:** Eliminate `midl.exe` and Windows SDK header dependencies at build time for hermetic builds, headerless FFI, and cross-compilation.
- **Custom IDL compilers & wire codecs:** Build domain-specific IDL/stub generators or pure-language DCE NDR / NDR64 wire codecs (`ncacn_ip_tcp`, `ncacn_np`, `ncacn_http`) directly from byte-offset, bitmask, and wire-layout specifications.
- **No black-box RPC runtime behavior:** Keep explicit control over dual-syntax negotiation, descriptor placement, isolated custom allocators, `[comm_status]`/`[fault_status]` non-SEH error paths, Dual-SD / SID-pinned security boundaries, and race-free async teardown.

---

## Document Index

### Entry & Decision Guides

| Document | Role |
|---|---|
| [`MOTIVATION.md`](../MOTIVATION.md) | **Why This Reference Exists** — Late-discovered constraints, *knowing what to verify*, preserving design freedom vs. libraries, and coding agents as readers. |
| [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) | **18 Pre-Design Verification Questions** — Architectural questions, late-discovery impact, current tagged findings, and independent verification paths. |
| [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) | **Coding Agent & Implementer Checklist** — Self-contained invariant checklist (descriptors, FFI, security, handles, async teardown) for direct prompt injection. |

### Core Technical Reference (`01`–`04`)

| # | Document | Scope & Contents |
|---|---|---|
| **01** | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) | **DCE NDR v2.0 ABI & Wire Codec** — C-ABI tables, `x86` `NdrClientCall4` / `COMM_FAULT_OFFSETS` non-SEH ABI, `-Oicf` format strings, and `midl.exe` byte dumps (`win32`, `amd64`, `arm64`). |
| **02** | [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) | **NDR64 v1.0 & Dual-Syntax (`-protocol all`)** — `MIDL_SYNTAX_INFO`, `pack(8)` descriptors, cross-language FFI (`ARM64EC` varargs & non-SEH), NDR64 wire rules, and [`midl.exe` C99 excerpts](02_ndr64_dual_syntax.md#6-midlexe-protocol-all-env-amd64-descriptor-and-c99-wiring-excerpts). |
| **03** | [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) | **`ncalrpc` Runtime & Systems Design** — ALPC namespaces & `4 KB` inline cliff, Dual-SD / `QOS_V3` / `IfCallback` security, `[system_handle]` & shared memory, custom allocators, and race-free `[async]` teardown. |
| **04** | [`04_specifications_and_references.md`](04_specifications_and_references.md) | **Specifications, External Analyses, & Verification** — [Evidence Classification](04_specifications_and_references.md#evidence-classification), `C706`/`[MS-RPCE]`/Learn/SDK `10.0.28000.0` maps, OSS oracles, and 3 CI verification playbooks. |

---

## Evidence Classification

Claims across `01`–`04`, [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md), and [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) carry six provenance tags separating formal wire contracts from compiler-internal layouts and build-specific observations (full definitions in [`04_specifications_and_references.md`](04_specifications_and_references.md#evidence-classification)):

| Tag | Authoritative Source | What It Covers |
|---|---|---|
| **`[SPEC]`** | Open Group DCE 1.1 (`C706`), Microsoft `[MS-RPCE]`, `[MS-DTYP]`, `[MS-DCOM]` | Normative wire/PDU encoding, alignment, transfer-syntax UUIDs, and documented OS protocol limits |
| **`[API]`** | Public Microsoft Learn Win32 RPC, MIDL, Security, SCM, and ABI docs | Supported Win32 API semantics, error codes, and documented caveats (`MaxRpcSize`, `RPC_C_OPT_CALL_TIMEOUT`, `ARM64EC` varargs) |
| **`[SDK]`** | Windows SDK `10.0.28000.0` headers (`rpcndr.h`, `ndr64types.h`, `rpcdce.h`, `rpcasync.h`) | Exact C struct definitions, field names, enum values, sizes, and byte offsets for SDK `10.0.28000.0` |
| **`[MIDL]`** | Reference C stub output from `midl.exe 8.01.0628` (`/Oicf /robust /target NT100`) | Compiler-emitted DCE NDR bytecodes, NDR64 descriptor trees, flag bitmasks, and `Constant*BufferSize` values (internal interface) |
| **`[OBSERVED]`** | Live empirical probes on Windows 11 Build `26300` (`rpcrt4.dll`, ALPC, Security Reference Monitor) | Reproducible runtime behavior, security enforcement, async teardown races, and latency measurements on Build `26300` (not a formal ABI contract) |
| **`[RECOMMENDED]`** | Engineering patterns synthesized from the sources above | Defensive defaults and architectural guidance (Dual-SD, `D:(A;;0x0;;;OW)`, two-stage teardown, conservative buffer-size upper bounds) |

---

## Reading Paths by Goal & Implementation Language

1. **Architectural Review / First-Time Reader:**
   [`MOTIVATION.md`](../MOTIVATION.md) → [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) → [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md)
2. **Building a MIDL-Free `ncalrpc` Library, Daemon, Service, or Plugin (C, C++, Rust, Zig):**
   [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) → [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) → [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) → [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) (`x86` WoW64) → [`04_specifications_and_references.md`](04_specifications_and_references.md) (Playbooks A & B)
3. **Calling `rpcrt4.dll` from Garbage-Collected / Managed Languages (Go, C# / Native AOT):**
   [`IMPLEMENTATION_CHECKLIST.md`](IMPLEMENTATION_CHECKLIST.md) → [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) (FFI contracts, `pack(8)` tables, `COMM_FAULT_OFFSETS` non-SEH fault handling) → [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) (companion Win32 C-ABI signatures/constants, security, handles, async) → [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) (if targeting `x86` WoW64)
4. **Implementing a Pure-Language DCE NDR / NDR64 Wire Codec (`ncacn_ip_tcp`, `ncacn_np`):**
   [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) → [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) → [`04_specifications_and_references.md`](04_specifications_and_references.md) (`C706` Ch.12/Ch.14, `[MS-RPCE]` §2.2.5, `go-msrpc`, Samba, Impacket)
5. **Security Auditing, Protocol Cross-Verification, & CI Oracle Setup:**
   [`DESIGN_QUESTIONS.md`](DESIGN_QUESTIONS.md) → [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) → [`04_specifications_and_references.md`](04_specifications_and_references.md)

---

## Glossary

| Term | Expansion & Role in This Reference |
|---|---|
| **ALPC** | *Advanced Local Procedure Call* — Windows kernel local IPC transport backing `ncalrpc`. |
| **AppContainer (`AC`)** | Windows 8+ low-privilege sandbox (`S-1-15-2-1`, `ALL APPLICATION PACKAGES`) with an isolated `\Sessions\<SessionId>\AppContainerNamedObjects\` kernel object namespace. |
| **LPAC** | *Less Privileged AppContainer* (`S-1-15-2-2`, `ALL RESTRICTED APPLICATION PACKAGES`) — Windows 10+ stricter sandbox used by headless workers such as browser renderers. |
| **ARM64EC** | *ARM64 Emulation Compatible* — Windows 11 ARM64 ABI interoperable with `x64` (reuses `x64` RPC stub metadata, but uses a distinct `x0`–`x3` + `x4`/`x5` variadic calling convention). |
| **UWP / WinRT** | *Universal Windows Platform* and *Windows Runtime* — Windows 8+/10+ application model and ABI frequently hosted inside AppContainer processes. |
| **WoW64** | *Windows 32-bit on Windows 64-bit* — subsystem hosting 32-bit `x86` processes on 64-bit Windows (`rpcrt4.dll` lacks NDR64, requiring DCE NDR). |
| **DCE NDR (NDR32)** | *Distributed Computing Environment Network Data Representation* v2.0 (`{8a885d04-...}`) — classic 32-bit transfer syntax specified in Open Group `C706`. |
| **NDR64** | *64-Bit Network Data Representation* v1.0 (`{71710533-...}`) — Microsoft `[MS-RPCE]` native 64-bit transfer syntax using `pack(8)` C-ABI descriptor trees. |
| **MIDL / IDL / ACF** | *Microsoft Interface Definition Language* (`midl.exe`), *Interface Definition Language* (`.idl`), and *Application Configuration File* (`.acf`, carrying `[async]`, `[comm_status]`, `[fault_status]`). |
| **SCM** | *Service Control Manager* — Windows service host and activation controller (`SERVICE_AUTO_START`, `SERVICE_DEMAND_START`, `RPC_INTERFACE_EVENT`). |
| **SDDL / SD / DACL / ACE** | *Security Descriptor Definition Language*, *Security Descriptor*, *Discretionary Access Control List*, and *Access Control Entry*. |
| **SID** | *Security Identifier* — kernel security principal identifier (user `TokenUser`, `S-1-5-80-...` Service SID, `S-1-15-2-1` AppContainer). |
| **IL** | *Integrity Level* — Windows mandatory integrity label (`Low-IL`, `Medium-IL`, `High-IL`; e.g., `S:(ML;;NW;;;LW)`). |
| **SEH / VCH** | *Structured Exception Handling* (Windows frame-based exceptions raised by `rpcrt4.dll`) and *Vectored Continue Handler* (runtime handler such as Go's that terminates unhandled Win32 SEH with exit code `2`). |
| **SRW Lock** | *Slim Reader/Writer Lock* (`SRWLOCK`) — lightweight Windows user-mode synchronization primitive. |
| **IOCP** | *I/O Completion Port* — Windows asynchronous I/O completion queue (`RpcNotificationTypeIoc`). |
| **ETW / WFP** | *Event Tracing for Windows* (`Microsoft-Windows-RPC` telemetry) and *Windows Filtering Platform* (RPC firewall filter layers). |
