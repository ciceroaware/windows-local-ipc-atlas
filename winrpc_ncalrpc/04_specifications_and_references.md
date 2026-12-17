# Primary Specifications, External Analyses, and Cross-Verification Guide

This document is a language-agnostic engineering reference for designing, building, and auditing **any Microsoft Interface Definition Language (MIDL)-free Windows local Remote Procedure Call (RPC, `ncalrpc`) library, daemon, Windows service, plugin, or CLI tool via the `rpcrt4.dll` C ABI**, as well as **pure-language Distributed Computing Environment (DCE) Network Data Representation (NDR) and NDR64 wire codecs** over network transports (`ncacn_ip_tcp`, `ncacn_np`). It combines **authoritative primary specifications**, the **local Windows SDK `10.0.28000.0` / `midl.exe` ground-truth oracle**, and **external analyses and open-source reference implementations across C, Go, Rust, C#, and Python**, classified by explicit provenance tier (see [Evidence Classification](#evidence-classification)).

- **Verification Baseline:** Windows 11 Build `26300` / Windows SDK `10.0.28000.0` / MIDL Compiler `8.01.0628` (external URLs and SDK paths checked `2026-12-17`)
- **Companion Specifications:**
  - Document Index, Implementation Checklist, & [Glossary](README.md#glossary) → [`README.md`](README.md)
  - DCE NDR (Transfer Syntax `{8a885d04-1ceb-11c9-9fe8-08002b104860}` v2.0) → [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md)
  - NDR64 (Transfer Syntax `{71710533-beba-4937-8319-b5dbef9ccc36}` v1.0) & Dual-Syntax → [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md)
  - `ncalrpc` / Advanced Local Procedure Call (ALPC) Runtime, Security, & Systems Design → [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md)

> [!NOTE]
> **Citation Policy (Checked `2026-12-17`):** Every external URL, specification section number, and Windows SDK file path in this document was checked on `2026-12-17` against its published source or local Windows SDK `10.0.28000.0` installation. Four Akamai Security Intelligence blog URLs (§2.3 A) return HTTP `403` to automated bot user agents due to Akamai Web Application Firewall (WAF) filtering while remaining valid browser URLs; Alex Ionescu's SyScan 2014 slide deck (§2.5) is hosted over plain `http://`. Where individual internal sub-section numbers (such as internal sections of `[MS-DTYP]`, `[MS-RPCL]`, `[MS-DCOM]`, or edition-dependent book chapter/page numbers) are not directly enumerated, only the root publication is cited.

---

## Table of Contents

- [Evidence Classification](#evidence-classification)
1. [Primary Sources (Official Specifications, Microsoft Learn, and Local Windows SDK Oracle)](#1-primary-sources-official-specifications-microsoft-learn-and-local-windows-sdk-oracle)
   - [1.1 The Open Group DCE 1.1: Remote Procedure Call (`C706`)](#11-the-open-group-dce-11-remote-procedure-call-c706)
   - [1.2 Microsoft `[MS-RPCE]` (Remote Procedure Call Protocol Extensions)](#12-microsoft-ms-rpce-remote-procedure-call-protocol-extensions)
   - [1.3 Related Microsoft Open Specifications (`[MS-DTYP]`, `[MS-RPCL]`, `[MS-DCOM]`)](#13-related-microsoft-open-specifications-ms-dtyp-ms-rpcl-ms-dcom)
   - [1.4 Microsoft Learn Official Win32 RPC, MIDL, ABI, and Service Control Manager (SCM) Documentation](#14-microsoft-learn-official-win32-rpc-midl-abi-and-service-control-manager-scm-documentation)
   - [1.5 Local Windows SDK `10.0.28000.0` Headers & `midl.exe` (Ground-Truth Oracle)](#15-local-windows-sdk-100280000-headers--midlexe-ground-truth-oracle)
2. [Secondary Sources (External Analyses, Tooling, and Open-Source Implementations by Language)](#2-secondary-sources-external-analyses-tooling-and-open-source-implementations-by-language)
   - [2.1 James Forshaw (Google Project Zero / Tyranid's Lair) & `NtObjectManager` / `NtCoreLib`](#21-james-forshaw-google-project-zero--tyranids-lair--ntobjectmanager--ntcorelib)
   - [2.2 Christoph Sandker (`0xcsandker` / `csandker.io`)](#22-christoph-sandker-0xcsandker--csandkerio)
   - [2.3 Akamai Security Research and Binary RPC / NDR Analysis Tooling](#23-akamai-security-research-and-binary-rpc--ndr-analysis-tooling)
   - [2.4 Open-Source Wire-Level and Runtime Reference Implementations (Organized by Language)](#24-open-source-wire-level-and-runtime-reference-implementations-organized-by-language)
   - [2.5 Books, Deep-Internals Presentations, and Microsoft Developer Blogs](#25-books-deep-internals-presentations-and-microsoft-developer-blogs)
3. [Practical Cross-Verification Matrix & Verification Playbooks](#3-practical-cross-verification-matrix--verification-playbooks)
   - [3.1 Topic-by-Topic Cross-Verification Matrix](#31-topic-by-topic-cross-verification-matrix)
   - [3.2 Verification Playbook A: Automated Binary Diff Against `midl.exe /protocol all` Golden Output](#32-verification-playbook-a-automated-binary-diff-against-midlexe-protocol-all-golden-output)
   - [3.3 Verification Playbook B: Independent Portable Executable (PE) Binary Decompilation via `NtObjectManager` (`NtCoreLib/Ndr`)](#33-verification-playbook-b-independent-portable-executable-pe-binary-decompilation-via-ntobjectmanager-ntcorelibndr)
   - [3.4 Verification Playbook C: Live `ncalrpc` Runtime, Cross-Bitness, Security, and Teardown Verification](#34-verification-playbook-c-live-ncalrpc-runtime-cross-bitness-security-and-teardown-verification)

---

## Evidence Classification

Throughout this documentation suite ([`README.md`](README.md), [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md), [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md), [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md), and this reference), claims are categorized into six provenance tiers so implementers can distinguish formal protocol guarantees from compiler-internal layouts and build-specific runtime observations:

| Tag | Authoritative Source | What It Guarantees | What It Does **Not** Guarantee (Scope Boundary) |
|---|---|---|---|
| **`[SPEC]`** | Formal wire and protocol specifications: The Open Group DCE 1.1 (`C706`), Microsoft `[MS-RPCE]`, `[MS-DTYP]`, `[MS-DCOM]`. | Normative on-the-wire PDU/NDR/NDR64 encoding rules, alignment, transfer-syntax UUIDs, and documented OS protocol extensions. | Does **not** specify `rpcrt4.dll` internal format-string bytecodes (`FC_*` / `FC64_*`), local `ncalrpc`/ALPC transport internals, or `[system_handle]` kernel duplication; `[MS-RPCE]` Appendix B documents OS limits (such as the $2^{31}-1$ array element cap). |
| **`[API]`** | Public Microsoft Learn Win32 RPC, MIDL, Security, SCM, and ABI documentation (`rpcdce.h`, `rpcasync.h`, `winsvc.h`, `securitybaseapi.h`, Arm64EC ABI). | Supported public Win32 API contracts, parameter semantics, documented error codes, and documented caveats (e.g., `MaxRpcSize` and `RPC_C_OPT_CALL_TIMEOUT` ignored on `ncalrpc`, `RpcExceptionFilter` semantics). | Does **not** grant stability guarantees to interfaces Microsoft Learn explicitly classifies as internal/unsupported (`NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrServerCallAll`, RPC NDR Format Strings) or `Reserved` (`TokenSecurityAttributes`). |
| **`[SDK]`** | Installed Windows SDK `10.0.28000.0` C headers (`shared\rpcndr.h`, `um\ndr64types.h`, `shared\rpcdce.h`, `shared\rpcdcep.h`, `shared\rpcasync.h`, `shared\rpcnterr.h`). | Exact C struct definitions, field names, enum values, sizes, and byte offsets for Windows SDK `10.0.28000.0` (e.g., `MIDL_SYNTAX_INFO`, `NDR64_PROC_FORMAT`, `enum _system_handle_t`). | Does **not** ship private DCE `FC_*` opcode definitions (`ndrtypes.h` is absent from the public SDK), private `winnt.h` structs for `Reserved` token classes, or runtime behavior omitted from header declarations. |
| **`[MIDL]`** | Golden C stub output emitted by `midl.exe 8.01.0628` (Windows SDK `10.0.28000.0`) under `/Oicf /robust /target NT100` for `/env win32`, `amd64`, and `arm64`. | Exact compiler-emitted DCE NDR bytecode sequences, NDR64 descriptor trees, flag bitmasks, correlation descriptors, and `Constant*BufferSize` values for the tested IDL inputs and compiler version. | Reflects a compiler-to-engine internal interface for MIDL `8.01.0628`; Microsoft does not guarantee binary stability of internal format strings across future Windows/MIDL releases, nor that alternative semantically equivalent descriptor layouts are rejected. |
| **`[OBSERVED]`** | Live empirical tests and probes executed against Windows 11 Build `26300` (`rpcrt4.dll`, kernel ALPC, Security Reference Monitor). | Reproducible runtime behavior, security enforcement, async teardown race outcomes, and latency distributions on Windows 11 Build `26300` under the stated test configuration. | Not a formal OS ABI contract; undocumented details (such as `rpcrt4.dll` rollback trailer overhead, ALPC inline-copy thresholds, `TokenSecurityAttributes` `TSA://ProcUnique`, or micro-benchmark timings) may change across Windows updates, hardware, or build settings. |
| **`[RECOMMENDED]`** | Engineering patterns, defensive defaults, and architectural guidance synthesized from the sources above (e.g., Dual-SD, `D:(A;;0x0;;;OW)`, two-stage `PTP_WAIT` → `PTP_WORK` teardown, conservative buffer-size upper bounds). | Defensive best practices that satisfy known OS invariants and mitigate documented security, race, and reliability hazards. | Not the only valid implementation strategy; applications with different threat models or exact-parity goals may adapt them while preserving the underlying `[SPEC]` / `[API]` / `[SDK]` / `[MIDL]` invariants. |

---

## 1. Primary Sources (Official Specifications, Microsoft Learn, and Local Windows SDK Oracle)

### 1.1 The Open Group DCE 1.1: Remote Procedure Call (`C706`)

The foundational international specification for Windows MSRPC and the DCE NDR transfer syntax (`{8a885d04-1ceb-11c9-9fe8-08002b104860}` v2.0). Use `C706` as the authoritative reference for DCE NDR wire encoding, natural alignment, array conformance/variance, and pointer referent deferral — both when driving `rpcrt4.dll` locally and when implementing standalone wire codecs in any programming language.

| Document / Chapter | Official Title | URL | Cross-Verification Scope |
|---|---|---|---|
| **C706 TOC** | *DCE 1.1: Remote Procedure Call — Contents* | <https://pubs.opengroup.org/onlinepubs/9629399/toc.htm> | Master index covering Interface Definition Language (IDL) grammar, context handles (§5.1.6), Protocol Data Unit (PDU) encoding, and NDR |
| **Chapter 12** | *RPC PDU Encodings* | <https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm> | Generic PDU structure, alignment, common fields, connection-oriented PDUs (`bind`, `bind_ack`, `bind_nak`, `alter_context`, `request`, `response`, `fault`, `cancel`, `orphaned`, `shutdown`, `assoc_group_id`, `alloc_hint`) |
| **Chapter 14** | *Transfer Syntax NDR* | <https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm> | Canonical DCE NDR wire serialization rules (subsections below) |

**Chapter 14 (*Transfer Syntax NDR*) Structure (`[SPEC]`):**
- **Data Representation Format Label (`14.1`):** 4-octet vector encoding integer/floating-point endianness, character encoding, and floating-point format (Windows little-endian / ASCII / IEEE baseline).
- **NDR Primitive Types (`14.2`):** Alignment of primitive types, booleans, characters, integers and enumerated types, floating-point numbers (IEEE/VAX/Cray/IBM), and uninterpreted octets.
- **NDR Constructed Types (`14.3`):** Alignment of constructed types, **Arrays** (fixed, conformant, varying, conformant-varying, multi-dimensional), **Strings** (varying, conformant-varying, arrays of strings), **Structures** (including structures containing conformant or conformant-varying arrays), **Unions**, **Pipes**, and **Pointers** (top-level and embedded reference/full pointers, and the **Algorithm for Deferral of Referents**).
- **NDR Input and Output Streams (`14.4`):** Parameter stream concatenation and alignment boundaries.

> [!IMPORTANT]
> `C706` defines **wire encodings** and **IDL semantics** only; it does not specify Microsoft's `midl.exe` bytecode format strings (`__MIDL_ProcFormatString`, `__MIDL_TypeFormatString`, or `FC_*` opcodes). Always cross-verify `rpcrt4.dll` descriptor layouts against local `midl.exe` output (§1.5) and `NtCoreLib/Ndr` (§2.1).

---

### 1.2 Microsoft `[MS-RPCE]` (Remote Procedure Call Protocol Extensions)

Microsoft's formal extension to DCE 1.1 (`C706`), serving as the primary `[SPEC]` reference for **NDR64**, **strict/type-strict context handles**, **`[range]` consistency checks**, and **presentation-context / transfer-syntax negotiation**. Section numbers and URLs below correspond to the published Microsoft Learn `[MS-RPCE]` table of contents (checked `2026-12-17`).

| Section | Official Title | URL | Primary Verification Scope |
|---|---|---|---|
| **Overview** | *[MS-RPCE]: Overview* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/fb1ee8ad-3d98-4a17-a4d6-3d1693626410> | Specification overview and delta relative to `C706` |
| **1** | *Introduction* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/10441881-0a7c-403b-8360-5ac961a254fe> | Protocol scope and normative prerequisites |
| **2.1** | *Transport* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/472083a9-56f1-4d81-a208-d18aef68c101> | Network transports (`ncacn_ip_tcp`, `ncacn_np`, `ncacn_http`, etc.) — see scope boundary note below regarding `ncalrpc` |
| **2.2.2** | *Connection-Oriented RPC Messages* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/c3e0b88e-a41c-45a5-8a9e-ec8d6ae4dd44> | `2.2.2.7 RPC_SYNTAX_IDENTIFIER`, `2.2.2.13 Verification Trailer`, `2.2.2.14 BindTimeFeatureNegotiationBitmask` |
| **2.2.2.13** | *Verification Trailer* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/0e9fea61-1bff-4478-9bfe-a3b6d8b64ac3> | `rpc_sec_verification_trailer` (`rpc_sec_vt_pcontext`, `rpc_sec_vt_header2`, etc.) |
| **2.2.4** | *IDL Syntax Extensions* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/5e8b6109-5122-450c-8c00-4b98f3cdb435> | `2.2.4.1.2 __int3264`, `2.2.4.12 NDR Transfer Syntax Identifier`, `2.2.4.14 range`, `2.2.4.15 strict_context_handle`, `2.2.4.16 type_strict_context_handle` |
| **2.2.5** | *64-Bit Network Data Representation* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b1af93c7-f988-4a1a-ac74-063179942f32> | **Core NDR64 specification** (format label fixed at `0x10`) |
| **2.2.5.1** | *NDR64 Transfer Syntax Identifier* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/dca648a5-42d3-432c-9927-2f22e50fa266> | UUID `71710533-BEBA-4937-8319-B5DBEF9CCC36`, Version `1.0` |
| **2.2.5.2** | *NDR64 Simple Data Types* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/dfede1de-8e72-4a56-b1fa-1cdbc3a0cb6c> | Simple types and alignment (enumerated types are always 4-octet signed integers) |
| **2.2.5.3** | *NDR64 Constructed Data Types* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/d24059fb-a185-494e-ab6a-22794f4150d3> | Composite types overview (includes `2.2.5.3.1 Representation Conventions`) |
| **2.2.5.3.2** | *Arrays* (`2.2.5.3.2.1`–`2.2.5.3.2.4`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/0ee942a9-19f8-477c-9ee6-093984d9bc97> | Conformant, varying, conformant-varying, and multi-dimensional arrays (64-bit counters) |
| **2.2.5.3.3** | *Strings* (`2.2.5.3.3.1`–`2.2.5.3.3.2`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ed96db0d-830e-42ed-a36b-af589a1c33fd> | Varying strings (`2.2.5.3.3.1`) and conformant-varying strings (`2.2.5.3.3.2`) |
| **2.2.5.3.4** | *Structures* (`2.2.5.3.4.1`–`2.2.5.3.4.5`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/09b8d357-abac-42a4-9651-ae03e1f050f5> | `2.2.5.3.4.1 Structure with Trailing Gap`, `2.2.5.3.4.2`–`2.2.5.3.4.3` array-bearing structures, `2.2.5.3.4.4 Unions`, `2.2.5.3.4.5 Pipes` |
| **2.2.5.3.5** | *Pointers* (`2.2.5.3.5.1`) | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/d240b7a9-5ebc-4e46-b649-77a9ae3121e9> | 8-octet referent IDs, 8-byte alignment, `2.2.5.3.5.1 Embedded Reference Pointers` |
| **2.2.6 / 2.2.7** | *Type Serialization Version 1 / Version 2* | [v1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/9a1d0f97-eac0-49ab-a197-f1a581c2d6a0) / [v2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/d0d94cf5-003c-4b2c-82b7-12cc3b6d4abb) | Standalone pickling streams (v1: DCE NDR; v2: DCE NDR or NDR64) |
| **3.3.1.4.1** | *Context Handle Scope* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/feaac9d7-b305-4df6-b726-a5fcb7f6b3ba> | Context-handle scoping, association binding, and rundown semantics |
| **3.3.1.5.6** | *Presentation Context and Transfer Syntax Negotiation* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ca4d3552-4647-4f40-830b-fd2090adec8f> | Dual-syntax (DCE NDR + NDR64) negotiation rules |
| **3.3.3** | *Server Details* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/03914e99-d07d-46da-af48-eea3642a2628> | `3.3.3.1.3` Preferred Transfer Syntax, `3.3.3.1.4` Supported Transfer Syntaxes, `3.3.3.3.1` Server-Side Initialization, `3.3.3.4.3` `RpcImpersonateClient` / `RpcRevertToSelf` |
| **7 (Appendix B)** | *Product Behavior* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/9039a59f-3075-4680-9517-19239bebf155> | OS-version-specific implementation limits (including Windows' $2^{31}-1$ element / 2 GB cap on conformant/varying arrays despite NDR64's 64-bit wire counters) |

> [!WARNING]
> **Scope Boundaries of `[MS-RPCE]` for Local RPC (`ncalrpc`) and `[system_handle]`:**
> Because `[MS-RPCE]` specifies network RPC protocols, Section 2.1 **omits `ncalrpc` (ALPC)**, and the document does **not** specify Windows 10+ local **`[system_handle]` kernel handle duplication** (ALPC handle-attribute marshaling), `FC_SYSTEM_HANDLE` (`0x3c`), or `NDR64_SYSTEM_HANDLE_FORMAT`. Furthermore, `[system_handle]` works on Windows 10+ over **both NDR64 (`x64`/`ARM64`) and DCE NDR (`x86` Windows 32-bit on Windows 64-bit [WoW64] ↔ `x64`/`ARM64`)**. Treat **Windows SDK `10.0.28000.0` headers, `midl.exe` golden output, and live Windows `rpcrt4.dll` tests** as the authoritative oracle for local-only extensions.

---

### 1.3 Related Microsoft Open Specifications (`[MS-DTYP]`, `[MS-RPCL]`, `[MS-DCOM]`)

| Document ID | Official Title | URL | Relevance & Scope |
|---|---|---|---|
| **`[MS-DTYP]`** | *Windows Data Types* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/cca27429-5689-4a16-b2b4-9325d93e4ba2> | Normative definitions of `GUID`, `HRESULT`, `DWORD`, `ACCESS_MASK`, Security Identifier (`SID`), `SECURITY_DESCRIPTOR`, and Security Descriptor Definition Language (SDDL) grammar (e.g., `D:(A;;...)S:(ML;;NW;;;LW)`). *(Internal section numbers omitted; see root specification.)* |
| **`[MS-RPCL]`** | *Remote Procedure Call Location Services Extensions* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpcl/55b51644-6e90-4833-9243-ed900ffca081> | Microsoft extensions to the DCE Name Service Interface. **Deprecated legacy protocol** (Windows NT/2000/XP/Server 2003); not used by modern Windows local `ncalrpc` services (listed to prevent confusion with `[MS-RPCE]` or `epmapper`). *(Internal section numbers omitted.)* |
| **`[MS-DCOM]`** | *Distributed Component Object Model (DCOM) Remote Protocol* | <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/4a893f3d-bd29-48cd-9f43-d9777a4415b0> | Object RPC (ORPC) layered atop `[MS-RPCE]` (Object Exporter Identifier [OXID] Resolver, `OBJREF`, `ORPCTHIS`/`ORPCTHAT`, `IsObject` NDR extensions). Useful for distinguishing ORPC from pure non-COM raw RPC (`NDR64_PROC_FLAGS::IsObject == 0`). *(Internal section numbers omitted.)* |

---

### 1.4 Microsoft Learn Official Win32 RPC, MIDL, ABI, and Service Control Manager (SCM) Documentation

#### A. MIDL Attributes, Compiler Switches, Correlation Descriptors, & Platform ABI

| Topic | Official Page Title | URL | Key Engineering Notes |
|---|---|---|---|
| `[system_handle]` | *system_handle attribute* | <https://learn.microsoft.com/en-us/windows/win32/midl/system-handle> | Windows 10+ (`-target NT100` required) OS kernel handle duplication attribute (`sh_file`, `sh_event`, `sh_mutex`, `sh_pipe`, `sh_process`, `sh_reg_key`, `sh_section`, etc.) and optional access mask (`[API]`) |
| `[context_handle]` | *context_handle attribute* | <https://learn.microsoft.com/en-us/windows/win32/midl/context-handle> | Server-side stateful session handles, `NDR_RUNDOWN` cleanup, and `context_handle_serialize` / `context_handle_noserialize` (`[API]`) |
| `[async]` | *async attribute* | <https://learn.microsoft.com/en-us/windows/win32/midl/async> | Application Configuration File (ACF) attribute marking asynchronous RPC procedures (injects leading `PRPC_ASYNC_STATE`; non-COM RPC) (`[API]`) |
| `/protocol` | */protocol switch* | <https://learn.microsoft.com/en-us/windows/win32/midl/-protocol> | Selects `dce`, `ndr64`, or `all`. 32-bit targets support `dce` only; 64-bit `/protocol dce` also interoperates with `x86` WoW64, `/protocol ndr64` rejects `dce` (`RPC_S_UNSUPPORTED_TRANS_SYN`), and `/protocol all` emits dual-syntax tables (NDR64 for 64-bit + DCE NDR for `x86` WoW64) (`[API]`) |
| `/Oi` / `/Oicf` | */Oi switch* | <https://learn.microsoft.com/en-us/windows/win32/midl/-oi> | Fully interpreted stub modes (`/Oicf` = fast format strings) (`[API]`) |
| `/robust` | */robust switch* | <https://learn.microsoft.com/en-us/windows/win32/midl/-robust> | Generates extended correlation descriptors and `[range]` validation metadata (default since MIDL `6.0.359`) (`[API]`) |
| Correlation Descriptors | *Correlation Descriptors* | <https://learn.microsoft.com/en-us/windows/win32/rpc/correlation-descriptors> | Documents `FC_NORMAL_CONFORMANCE` offset measured from the **end of the nonconformant fixed part of the struct** (negative offset), late correlation (`Early == 0`), and `Split (0x02)` for DCOM `[async_uuid]` split calls (`[API]`) |
| ARM64EC Variadic ABI | *Understanding Arm64EC ABI and assembly code* | <https://learn.microsoft.com/en-us/windows/arm/arm64ec-abi> | Normal ARM64EC functions pass arguments in `x0–x7`, whereas **variadic (`...`)** functions pass only the first 4 arguments in `x0–x3` with `x4` = pointer to first in-stack parameter and `x5` = in-stack parameter byte size — fixed-arity FFI calls to variadic `NdrClientCall3` / `Ndr64AsyncClientCall` are **not** ABI-compatible on ARM64EC (`[API]`) |

#### B. NDR Runtime Entrypoints & Format Strings (`shared\rpcndr.h`)

| Symbol / Topic | Official Page Title | URL | Notes |
|---|---|---|---|
| `rpcndr.h` index | *Rpcndr.h header* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/> | Overview of NDR runtime C-ABI functions and metadata structures (header resides at `shared\rpcndr.h` in Windows SDK `10.0.28000.0`) |
| NDR Format Strings | *RPC NDR Format Strings* | <https://learn.microsoft.com/en-us/windows/win32/rpc/rpc-ndr-format-strings> | Explicitly documented by Microsoft as *"an internal interface between the compiler and the engine"* |
| `NdrClientCall2` | *NdrClientCall2 function (rpcndr.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/nf-rpcndr-ndrclientcall2> | DCE NDR `/Oicf` synchronous client entrypoint (on `x86`, use `NdrClientCall4` from `shared\rpcndr.h` to avoid frame-pointer/inlining stack-walk hazards) |
| `NdrClientCall3` | *NdrClientCall3 function (rpcndr.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/nf-rpcndr-ndrclientcall3> | 64-bit NDR64 / dual-syntax synchronous client entrypoint — explicitly marked: *"[NdrClientCall3 is not supported and may be altered or unavailable in the future.]"* |
| `NdrAsyncClientCall` | *NdrAsyncClientCall function (rpcndr.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/nf-rpcndr-ndrasyncclientcall> | DCE NDR asynchronous client entrypoint (on `x86`, use `NdrAsyncClientCall2` from `shared\rpcndr.h`) |
| `Ndr64AsyncClientCall` | *Ndr64AsyncClientCall function (rpcndr.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/nf-rpcndr-ndr64asyncclientcall> | 64-bit NDR64 / dual-syntax asynchronous client entrypoint — explicitly marked: *"is not intended to be directly called by applications"* |
| `NdrServerCall2` | *NdrServerCall2 function (rpcndr.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/nf-rpcndr-ndrservercall2> | DCE NDR synchronous server dispatcher |
| `NdrServerCallAll` | *NdrServerCallAll function (rpcndr.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcndr/nf-rpcndr-ndrservercallall> | Dual-syntax (DCE NDR + NDR64) synchronous server dispatcher — explicitly marked: *"is not intended to be directly called by applications"* |

> [!WARNING]
> **Internal-Interface & Documentation Scope Caveat (`[API]` / `[SDK]`):**
> 1. Microsoft Learn explicitly classifies **RPC NDR Format Strings** (*"have always been considered an internal interface between the compiler and the engine"*), **`NdrClientCall3`** (*"is not supported and may be altered or unavailable in the future"*), **`Ndr64AsyncClientCall`** (*"is not intended to be directly called by applications"*), and **`NdrServerCallAll`** (*"is not intended to be directly called by applications"*) as compiler-to-engine internal interfaces rather than stability-guaranteed public application APIs. Any MIDL-free implementation driving `rpcrt4.dll` directly must cross-validate emitted descriptors against `midl.exe` and live target Windows builds (`[MIDL]` / `[OBSERVED]`).
> 2. `NdrClientCall4`, `NdrAsyncClientCall2`, `Ndr64AsyncServerCallAll`, and `Ndr64AsyncServerCall64` do not have standalone Microsoft Learn API pages; use local Windows SDK `10.0.28000.0` `shared\rpcndr.h` (§1.5) as their authoritative `[SDK]` declaration source.

#### C. WinRPC Server, Security, Exception Filtering, Async, Timeout, Token, & SCM Trigger APIs

| Topic | Official Page Title | URL | Key Engineering Notes |
|---|---|---|---|
| `RpcServerRegisterIf3` | *RpcServerRegisterIf3 function (rpcdce.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterif3> | Per-interface `SecurityDescriptor` registration (evaluated before `IfCallbackFn` [`RPC_IF_CALLBACK_FN`]). Explicitly documents for `MaxRpcSize`: ***"This parameter has no effect on calls made over the ncalrpc protocol."*** Bound local `[in]` payloads via IDL `[range]` / explicit checks instead (`[API]`) |
| Interface Registration Flags | *Interface Registration Flags* | <https://learn.microsoft.com/en-us/windows/win32/rpc/interface-registration-flags> | `RPC_IF_ALLOW_SECURE_ONLY` rejects auth level `<= RPC_C_AUTHN_LEVEL_NONE` (satisfied on `ncalrpc` by the implicit kernel ALPC caller token); `RPC_IF_ALLOW_LOCAL_ONLY` rejects remote calls and `ncadg_*`/`ncacn_*` except local `ncacn_np` not originating from the Server service, while always allowing `ncalrpc` (`[API]`) |
| `RPC_SECURITY_QOS_V3_W` | *RPC_SECURITY_QOS_V3_W (rpcdce.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/ns-rpcdce-rpc_security_qos_v3_w> | `RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH` and server `Sid` pinning (user SID or `S-1-5-80-...` Service SID) (`[API]`) |
| `RpcExceptionFilter` | *RpcExceptionFilter function (rpcdce.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcexceptionfilter> | Recommended filter for `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))` (Vista+); returns `EXCEPTION_CONTINUE_SEARCH` for fatal faults (`STATUS_ACCESS_VIOLATION`, `STATUS_STACK_OVERFLOW`, `STATUS_IN_PAGE_ERROR`, etc.) and `EXCEPTION_EXECUTE_HANDLER` only for non-fatal RPC exceptions (`[API]`) |
| `RpcServerSubscribeForNotification` | *RpcServerSubscribeForNotification function (rpcasync.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcserversubscribefornotification> | Subscribing `RpcNotificationClientDisconnect (1)` and `RpcNotificationCallCancel (2)` (marked internal in header comments) via two separate `hEvent` handles for zero-polling disconnect and abortive-cancel capture (`[API]` / `[SDK]`) |
| `RpcServerUnsubscribeForNotification` | *RpcServerUnsubscribeForNotification function (rpcasync.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcserverunsubscribefornotification> | Caller must compare received notification count against `[out] NotificationsQueued` and defer state/handle cleanup until all queued notifications arrive (`[API]`) |
| `RpcAsyncInitializeHandle` | *RpcAsyncInitializeHandle function (rpcasync.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcasyncinitializehandle> | Initializes `RPC_ASYNC_STATE` and notification delivery mode (`[API]`) |
| `RpcAsyncCompleteCall` | *RpcAsyncCompleteCall function (rpcasync.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcasynccompletecall> | Frees all RPC runtime call resources on return; *"Subsequent calls to the RpcAsyncCompleteCall or RpcAsyncCancelCall functions have undefined results until a new call on the RPC_ASYNC_STATE structure is initiated"* (`[API]`) |
| `RpcBindingSetOption` (`RPC_C_OPT_CALL_TIMEOUT`) | *RpcBindingSetOption function (rpcdce.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingsetoption> | Explicitly documents for `RPC_C_OPT_CALL_TIMEOUT` (ms): *"For datagram, asynchronous, or local RPC calls, this option is ignored by the RPC run-time."* (`[API]`) |
| RPC Timeout Design | *Preventing Client-side Hangs* | <https://learn.microsoft.com/en-us/windows/win32/rpc/preventing-client-side-hangs> | Explains that `RPC_C_OPT_CALL_TIMEOUT` aborts the client side with `RPC_S_CALL_CANCELLED (1818)` without notifying the server, and that `ncalrpc` does not use keep-alives (`[API]`) |
| `RpcMgmtSetComTimeout` | *RpcMgmtSetComTimeout function (rpcdce.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtsetcomtimeout> | Relative `0`–`10` communication timeout scale; explicitly documents: *"This option is ignored for `ncalrpc` and `ncadg_*` protocol sequences."* (`[API]`) |
| `RpcMgmtSetCancelTimeout` | *RpcMgmtSetCancelTimeout function (rpcdce.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtsetcanceltimeout> | Per-thread lower bound (in seconds; default `RPC_C_CANCEL_INFINITE_TIMEOUT`) to wait for server acknowledgment after an explicit thread cancel; distinct from `RPC_C_OPT_CALL_TIMEOUT` (`[API]`) |
| `TOKEN_INFORMATION_CLASS` | *TOKEN_INFORMATION_CLASS enumeration (winnt.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class> | Documents `TokenSecurityAttributes (39)` as **`Reserved`** (underlying security-attribute structures are omitted from public user-mode `winnt.h`) (`[API]`) |
| `GetTokenInformation` | *GetTokenInformation function (securitybaseapi.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation> | Callers checking `TokenIsAppContainer` and observing `0` must also verify the token is not an identification-level impersonation token (otherwise deny access) (`[API]`) |
| Anti-Tamper Process Isolation | *Windows SDK Release Notes* (`10.0.28000` / `10.0.26100`) | <https://learn.microsoft.com/en-us/windows/apps/windows-sdk/release-notes> | Introduces `PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION`, `SECURITY_ISOLATION_CONFIGURATION`, `SECURITY_ANTI_TAMPER_AUTHORITY` (`S-1-20-*`), `TokenHasTamperProtection` / `TokenAppIdentitySid` / `TokenAppInstanceSid`, and `PROC_THREAD_ATTRIBUTE_CONTAINMENT_CONFIGURATION` (`[API]` / `[SDK]`; external analyses by Samuel Vespalec [*OutsideIn*, 2026-12-01](https://vespalec.com/blog/outside-in/) and Yarden Shafir [*Outside In Protection*, 2026-12-08](https://windows-internals.com/outside-in-protection-application-security-in-the-ai-era/)) |
| `ncalrpc` Transport | *Selecting a Protocol Sequence* | <https://learn.microsoft.com/en-us/windows/win32/rpc/selecting-a-protocol-sequence> | Recommended protocol sequence for same-machine Windows IPC (`[API]`) |
| SCM Service Trigger Events | *Service Trigger Events* | <https://learn.microsoft.com/en-us/windows/win32/services/service-trigger-events> | On-demand Windows service start/stop trigger framework (`[API]`) |
| `SERVICE_TRIGGER` | *SERVICE_TRIGGER (winsvc.h)* | <https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_trigger> | `SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT` with `RPC_INTERFACE_EVENT_GUID` (`BC90D167-9470-4139-A9BA-BE0BBBF5B74D`) (`[API]`) |

---

### 1.5 Local Windows SDK `10.0.28000.0` Headers & `midl.exe` (Ground-Truth Oracle)

Whenever prose documentation or external analyses disagree with `rpcrt4.dll` ABI details, the **installed Windows SDK `10.0.28000.0` C headers and `midl.exe` compiler output** are the final ground-truth oracle for every programming language targeting Windows RPC.

| SDK File (under `%ProgramFiles(x86)%\Windows Kits\10\`) | Size | Key Symbols & Verification Role |
|---|---:|---|
| `Include\10.0.28000.0\shared\rpcndr.h` | 82,121 B | `MIDL_STUB_DESC`, `COMM_FAULT_OFFSETS`, `MIDL_SERVER_INFO`, `MIDL_STUBLESS_PROXY_INFO`, `MIDL_SYNTAX_INFO` (`L1188`–`L1198`: `pMethodProperties`, `pReserved2`; x86 `48 B` / x64 `80 B`), `enum _system_handle_t` (`SYSTEM_HANDLE_*`), `NdrClientCall2/3/4` (`L2597`, `L3185`), `NdrAsyncClientCall/2` (`L2604`), `Ndr64AsyncClientCall`, `NdrServerCall2`, `NdrServerCallAll` (`L3289`), `Ndr64AsyncServerCallAll` |
| `Include\10.0.28000.0\um\ndr64types.h` | 22,160 B | `NDR64_PROC_FORMAT` (`L120`), `NDR64_PROC_FLAGS`, `NDR64_BIND_AND_NOTIFY_EXTENSION`, `NDR64_PARAM_FORMAT` (`L152`, field `Attributes` of type `NDR64_PARAM_FLAGS`), `NDR64_POINTER_FORMAT`, `NDR64_CONF_ARRAY_HEADER_FORMAT` (`L499`), `NDR64_BOGUS_ARRAY_HEADER_FORMAT` (`L531`), `NDR64_CONTEXT_HANDLE_FORMAT` (`L190`), `NDR64_SYSTEM_HANDLE_FORMAT` (`L241`, field `DesiredAccess`), `NDR64_RANGE_FORMAT` (`L165`), `NDR64_EXPR_*` |
| `Include\10.0.28000.0\shared\rpcdce.h` | 89,430 B | `RpcServerUseProtseqEpW`, `RpcServerRegisterIf3`, `RpcExceptionFilter`, `RPC_SECURITY_QOS_V3_W`, `RPC_IF_ALLOW_LOCAL_ONLY` / `ALLOW_SECURE_ONLY` / `AUTOLISTEN` / `SEC_NO_CACHE` / `SEC_CACHE_PER_PROC`, `RPC_C_OPT_CALL_TIMEOUT` (`L199`) |
| `Include\10.0.28000.0\shared\rpcdcep.h` | 32,196 B | `RPC_SERVER_INTERFACE`, `RPC_CLIENT_INTERFACE`, `RPC_DISPATCH_TABLE`, `RPC_SYNTAX_IDENTIFIER`, `I_RpcNegotiateTransferSyntax`, `I_RpcBindingInqLocalClientPID` |
| `Include\10.0.28000.0\shared\rpcasync.h` | 19,693 B | `RPC_ASYNC_STATE`, `RPC_ASYNC_NOTIFICATION_INFO`, `RPC_CALL_ATTRIBUTES_V2_W` (`L522`), `RpcAsyncInitializeHandle`, `RpcAsyncCompleteCall`, `RpcAsyncCancelCall`, `RpcServerSubscribeForNotification` (`L676`), `RpcServerUnsubscribeForNotification` (`L686`), `RPC_NOTIFICATIONS` (`L664`) |
| `Include\10.0.28000.0\shared\rpcnterr.h` | 17,723 B | `RPC_S_*` / `RPC_X_*` / `EPT_S_*` status-code aliases |
| `Include\10.0.28000.0\um\RpcProxy.h` | 32,086 B | COM/ORPC proxy-stub helpers (useful for contrasting COM vs. raw RPC layouts) |
| `bin\10.0.28000.0\x64\midl.exe` | Version `8.01.0628` | Authoritative `[MIDL]` code-generation oracle for `/protocol dce`, `/protocol ndr64`, `/protocol all`, and `/env win32\|amd64\|arm64` |

> [!CAUTION]
> **Two Critical Windows SDK `10.0.28000.0` Layout Facts (`[SDK]`):**
> 1. **`ndrtypes.h` is not shipped in the public Windows SDK:** The internal DCE NDR `FC_*` opcode header referenced in reverse-engineering literature is absent from `Include\10.0.28000.0\`. Always cross-check DCE NDR `FC_*` byte values (such as `FC_SYSTEM_HANDLE = 0x3c`) and NDR64 correlation operator bytecodes (`OP_UNARY_INDIRECTION = 0x05`, `OP_PLUS = 0x0e`, `OP_STAR = 0x10`) directly against commented `*_c.c` / `*_s.c` output emitted by `midl.exe 8.01.0628`, supplemented by `NtCoreLib/Ndr` (§2.1) and Wine/ReactOS (§2.4).
> 2. **`shared\` vs. `um\` header locations:** `rpcndr.h` (including `MIDL_SYNTAX_INFO` and NDR runtime entrypoints), `rpcdce.h`, `rpcdcep.h`, `rpcasync.h`, and `rpcnterr.h` all reside under **`shared\`** — **not** `um\` — whereas `ndr64types.h` and `RpcProxy.h` reside under `um\`.

---

## 2. Secondary Sources (External Analyses, Tooling, and Open-Source Implementations by Language)

Primary wire specifications (`C706` and `[MS-RPCE]`) do not document **`rpcrt4.dll` internal format-string bytecode interpretation**, **ALPC Object Manager namespace isolation / AppContainer boundaries**, or **real-world server hardening hazards**. The external analyses and multi-language open-source implementations below provide independent cross-checking for those layers (treat them as secondary research and reference implementations rather than formal OS ABI guarantees).

### 2.1 James Forshaw (Google Project Zero / Tyranid's Lair) & `NtObjectManager` / `NtCoreLib`

James Forshaw (`@tiraniddo`) is the leading external researcher on Windows RPC, ALPC, AppContainer security boundaries, and binary NDR/NDR64 format-string decompilation.

#### Key Technical Articles

| Title | Publication / Date | URL | Technical Coverage |
|---|---|---|---|
| *How to secure a Windows RPC Server, and how not to.* | Tyranid's Lair (2021-08-14) | <https://www.tiraniddo.dev/2021/08/how-to-secure-windows-rpc-server-and.html> | Three-layer RPC server security comparison (endpoint security descriptor [SD] vs. interface `RpcServerRegisterIf3` SD / callback vs. ad-hoc checks) and the **in-process RPC interface-multiplexing hazard** |
| *Calling Local Windows RPC Servers from .NET* | Google Project Zero (2019-12) | <https://projectzero.google/2019/12/calling-local-windows-rpc-servers-from.html> | Independent managed-code ALPC (`ncalrpc`) + NDR marshaling client implementation |
| *Generating NDR Type Serializers for C#* | Tyranid's Lair (2020-07-01) | <https://www.tiraniddo.dev/2020/07/generating-ndr-type-serializers-for-c.html> | Binary NDR format-string parsing and standalone type serialization (`[MS-RPCE]` §2.2.6/§2.2.7) |
| *How the Windows Firewall RPC Filter Works* | Tyranid's Lair (2021-08-21) | <https://www.tiraniddo.dev/2021/08/how-windows-firewall-rpc-filter-works.html> | Windows Filtering Platform (WFP) RPC filter layers (`FWPM_LAYER_RPC_UM`, etc.) and applicability boundaries for ALPC |
| *Finding Running RPC Server Information with NtObjectManager* | Tyranid's Lair (2022-06-26) | <https://www.tiraniddo.dev/2022/06/finding-running-rpc-server-information.html> | Live inspection of registered RPC server structures, `epmapper`, and ALPC ports using `NtObjectManager` |
| *UWP Localhost Network Isolation and Edge* | Tyranid's Lair (2018-07) | <https://www.tiraniddo.dev/2018/07/uwp-localhost-network-isolation-and-edge.html> | Universal Windows Platform (UWP) AppContainer isolation, ALPC port Discretionary Access Control Lists (DACLs), and dynamic `epmapper` resolution (`LRPC-XXXXX`) |
| *Windows Tooling Updates: OleView.NET* | Project Zero Blog (2024-12) | <https://googleprojectzero.blogspot.com/2024/12/windows-tooling-updates-oleviewnet.html> | COM/RPC proxy NDR parsing and pluggable RPC transport tooling |

#### Premier Open-Source Binary NDR/NDR64 Parser: `NtObjectManager` / `NtCoreLib`

- **Repository:** <https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools>
- **NDR / NDR64 Parser Source:** <https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools/tree/main/NtCoreLib/Ndr>
- **Engineering Value:**
  - Located under `NtCoreLib/Ndr` on the `main` branch (also widely referenced under its earlier library name `NtApiDotNet`, and exposed in PowerShell via `NtObjectManager` cmdlets such as `New-NdrParser`, `Get-RpcServer`, and `Format-RpcServer`).
  - Independently parses `RPC_SERVER_INTERFACE` → `MIDL_SERVER_INFO` → `MIDL_SYNTAX_INFO` directly out of compiled Portable Executable (PE) binaries (`.exe`/`.dll`, regardless of source language) for **both DCE NDR format-string bytecode and NDR64 struct trees**, decompiling them back into pseudo-IDL.
  - Serves as the primary `midl.exe`-independent verification oracle for hand-authored or code-generated binary stub metadata (see Playbook B, §3.3).

---

### 2.2 Christoph Sandker (`0xcsandker` / `csandker.io`)

Systematic offensive and defensive deep dives into Windows RPC and ALPC internals, paired with native reference samples.

| Resource | URL | Technical Coverage |
|---|---|---|
| *Offensive Windows IPC Internals 2: RPC* (2021-02-21) | <https://csandker.io/2021/02/21/Offensive-Windows-IPC-2-RPC.html> | MSRPC architecture, `RPC_SERVER_INTERFACE` / `MIDL_STUB_DESC`, Endpoint Mapper, authentication levels, security callbacks, and local RPC enumeration |
| *Offensive Windows IPC Internals 3: ALPC* (2022-05-24) | <https://csandker.io/2022/05/24/Offensive-Windows-IPC-3-ALPC.html> | ALPC port objects, `NtAlpcCreatePort` / `NtAlpcConnectPort` / `NtAlpcSendWaitReceivePort`, message attributes, section views, and security descriptors |
| Companion Samples (`InterProcessCommunication-Samples`) | <https://github.com/csandker/InterProcessCommunication-Samples> | Native client/server proof-of-concept implementations for RPC and ALPC |

---

### 2.3 Akamai Security Research and Binary RPC / NDR Analysis Tooling

#### A. Akamai Security Intelligence (Ben Barnea et al.)

*Note: These four Akamai URLs return HTTP `403` to automated bot/CLI user agents due to Akamai WAF filtering while remaining valid browser URLs (checked `2026-12-17`).*

| Title | URL | Technical Coverage |
|---|---|---|
| *An Overview of MS-RPC and Its Security Mechanisms* | <https://www.akamai.com/blog/security-research/msrpc-security-mechanisms> | Layered MS-RPC security model (transport auth, binding auth, endpoint SD, interface SD, and procedure-level checks) |
| *Exploring Three Remote Code Execution Vulnerabilities in RPC Runtime* | <https://www.akamai.com/blog/security-research/rpc-runtime-exploring-three-vulnerabilities> | Integer overflows in internal `rpcrt4.dll` containers (`SIMPLE_DICT`, `SIMPLE_DICT2`, `Queue`; CVE-2023-24869 / 24908 / 23405) |
| *Give Me an E, Give Me a T, Give Me a W. What Do You Get? RPC!* | <https://www.akamai.com/blog/security-research/msrpc-defense-measures-in-windows-etw> | Server-side `Microsoft-Windows-RPC` Event Tracing for Windows (ETW) provider tracing and telemetry |
| *A Definitive Guide to the Remote Procedure Call (RPC) Filter* | <https://www.akamai.com/blog/security/guide-rpc-filter> | WFP-based RPC filtering for endpoint and interface access control |

#### B. Binary RPC / NDR Inspection and Monitoring Tools

| Tool | Author / Org | URL | Cross-Verification Utility |
|---|---|---|---|
| **RpcInvestigator** | Trail of Bits | [GitHub](https://github.com/trailofbits/RpcInvestigator) / [Blog (2023-01-17)](https://blog.trailofbits.com/2023/01/17/rpc-investigator-microsoft-windows-remote-procedure-call/) | GUI built atop `NtCoreLib` / `NtApiDotNet` for enumerating PE and live RPC/ALPC endpoints, loading symbols, and exercising interfaces via a Client Workbench |
| **RpcView** | `silverf0x` | <https://github.com/silverf0x/RpcView> | Live inspection of running RPC servers, ALPC endpoints, interface UUIDs, registration flags, and NDR-to-IDL decompilation |
| **RPCMon** | CyberArk | <https://github.com/cyberark/RPCMon> | Real-time ETW (`Microsoft-Windows-RPC`) RPC call monitor with NDR symbol/parameter resolution |
| **mIDA** | Tenable | <https://github.com/tenable/mida> | IDA Pro plugin extracting binary RPC interfaces and NDR format strings back to IDL |

---

### 2.4 Open-Source Wire-Level and Runtime Reference Implementations (Organized by Language)

Use these open-source implementations as independent cross-verification oracles matched to your target language and layer (wire codec vs. `rpcrt4.dll` descriptor interpreter):

| Language | Project | URL | DCE NDR | NDR64 | Cross-Verification Role |
|---|---|---|---|---|---|
| **C** | **Wireshark** (`packet-dcerpc.c`) | [packet-dcerpc.c](https://gitlab.com/wireshark/wireshark/-/blob/master/epan/dissectors/packet-dcerpc.c) / [Perl IDL (PIDL) Wiki](https://wiki.wireshark.org/pidl) | Complete | Partial (core syntax/PDUs) | Connection-oriented DCE/RPC v5 PDUs, transfer-syntax negotiation, and NDR wire dissection |
| **C / Perl** | **Samba / PIDL** (`librpc/ndr/`, `pidl/`) | [librpc/ndr](https://gitlab.com/samba-team/samba/-/tree/master/librpc/ndr) / [pidl](https://gitlab.com/samba-team/samba/-/tree/master/pidl) | Complete | Partial | Authoritative open-source NDR push/pull engine for complex arrays, strings, structure padding, and pointer deferral |
| **C** | **Wine (`rpcrt4`)** | [dlls/rpcrt4](https://github.com/wine-mirror/wine/tree/master/dlls/rpcrt4) / [ndr_stubless.c](https://github.com/wine-mirror/wine/blob/master/dlls/rpcrt4/ndr_stubless.c) | High (`-Oi`/`-Oif`/`-Oicf`) | Partial (`_WIN64` `NdrClientCall3` / `ndr64_client_call`) | Clean reference model for `rpcrt4.dll` DCE NDR format-string interpretation (`ndr_stubless.c`, `ndr_marshall.c`) |
| **C** | **ReactOS (`rpcrt4`)** | <https://github.com/reactos/reactos/tree/master/dll/win32/rpcrt4> | High (Wine-synced) | Partial (sync-dependent) | Windows-tree layout of `rpcrt4` (`ndr_stubless.c`, `ndr_marshall.c`, `ndr_clientserver.c`) |
| **Go** | **`go-msrpc`** (`oiweiwei`) | <https://github.com/oiweiwei/go-msrpc> | Complete | **Complete** | Pure-Go MS-RPC/DCOM wire implementation supporting **both DCE NDR and NDR64**; premier reference for NDR64 8-byte alignment, trailing gaps, and 64-bit counters |
| **Rust** | **`windows-rpc-rs`** (`gadol21`) | <https://github.com/gadol21/windows-rpc-rs> | Partial | Partial | Rust trait/macro approach to defining Windows RPC / NDR interfaces without `midl.exe` (compile-time descriptor emission reference) |
| **C# (.NET)** | **`NtCoreLib/Ndr`** (Google Project Zero) | <https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools/tree/main/NtCoreLib/Ndr> | Complete | High | Full DCE NDR & NDR64 binary format-string parser, PE extractor, and IDL decompiler |
| **Python** | **Impacket** (`ndr.py`) | <https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/ndr.py> | High | Limited | Compact, readable Python DCE NDR wire encoder/decoder for verifying 4-byte alignment, conformance/variance, and referent IDs |

> [!WARNING]
> **Limitations of Wine / ReactOS as an Oracle:**
> While Wine and ReactOS `rpcrt4` accurately illuminate DCE NDR interpreter mechanics and classic `FC_*` opcodes, they do **not** serve as ground truth for Windows 10+ ALPC `[system_handle]` kernel duplication (`FC_SYSTEM_HANDLE = 0x3c` / `NDR64_SYSTEM_HANDLE_FORMAT`), modern NDR64 correlation expressions, or Windows 11 dual-syntax async cancellation semantics. Always validate those behaviors directly against Windows `rpcrt4.dll` and Windows SDK `10.0.28000.0`.

---

### 2.5 Books, Deep-Internals Presentations, and Microsoft Developer Blogs

| Type | Author, Title, & Publication Info | URL | Relevant Technical Scope |
|---|---|---|---|
| **Book** | Pavel Yosifovich, Alex Ionescu, Mark E. Russinovich, David A. Solomon: ***Windows Internals, Part 1, 7th Edition*** (Microsoft Press, Print ISBN `978-0735684188`) | [Microsoft Press Store](https://www.microsoftpressstore.com/store/windows-internals-part-1-system-architecture-processes-9780735684188) / [Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/resources/windows-internals) | Processes, threads, security tokens, Integrity Levels, and AppContainer / Silo internals *(edition-specific chapter/page numbers omitted)* |
| **Book** | Andrea Allievi, Mark E. Russinovich, Alex Ionescu, David A. Solomon: ***Windows Internals, Part 2, 7th Edition*** (Microsoft Press, Print ISBN `978-0135462409`) | [Microsoft Press Store](https://www.microsoftpressstore.com/store/windows-internals-part-2-9780135462409) | System mechanisms including **ALPC (Advanced Local Procedure Call)**, Object Manager namespaces, and ETW *(edition-specific chapter/page numbers omitted)* |
| **Conference Slides** | Alex Ionescu: *All about the ALPC, RPC, LPC, LRPC in your PC* (SyScan 2014) | <http://publications.alex-ionescu.com/SyScan/SyScan%202014%20-%20All%20about%20the%20ALPC,%20RPC,%20LPC,%20LRPC%20in%20your%20PC.pdf> *(plain HTTP)* | Kernel ALPC port structures, asynchronous/cancelable messaging, section views, and LRPC (`ncalrpc`) attack surface |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *On proper handling of buffers in COM and RPC methods* (2021-07-15) | <https://devblogs.microsoft.com/oldnewthing/20210715-00/?p=105446> | `[in]`/`[out]` buffer validation, allocator ownership, and trust boundaries across RPC/COM |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *Two related questions about keeping track of PIDs of IPC clients* (2025-08-01) | <https://devblogs.microsoft.com/oldnewthing/20250801-00/?p=111427> | Querying client PIDs via `RpcServerInqCallAttributes` and mitigating PID reuse races |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *I marked my parameter as [optional], so why do I get an RPC error when I pass NULL?* (2014-09-19) | <https://devblogs.microsoft.com/oldnewthing/20140919-00/?p=44333> | Semantic differences between IDL pointer attributes (`[ref]`, `[unique]`, `[optional]`) and native pointer nullability |
| **Developer Blog** | Raymond Chen (*The Old New Thing*): *A graphical depiction of the steps in building a C++ executable, enhanced for classic Win32* (2024-05-30) | <https://devblogs.microsoft.com/oldnewthing/20240530-00/?p=109817> | Role of `midl.exe` in a conventional Win32 build pipeline (illustrating the codegen stage bypassed by MIDL-free descriptors) |

---

## 3. Practical Cross-Verification Matrix & Verification Playbooks

### 3.1 Topic-by-Topic Cross-Verification Matrix

| Technical Area | (a) Official Specification / Microsoft Learn | (b) Local SDK `10.0.28000.0` / `midl.exe` Oracle | (c) External Parser / Open-Source / Analysis | (d) Companion Specification |
|---|---|---|---|---|
| **DCE NDR Proc / Type Format Strings** (`-Oicf` / `-Oi2`, `FC_*`, `/robust` correlation) | Microsoft Learn `/Oi`, `/robust`, *RPC NDR Format Strings*, *Correlation Descriptors*, `NdrClientCall2`, `NdrServerCall2` | `shared\rpcndr.h` + `midl.exe /protocol dce /Oicf /robust /env win32\|amd64\|arm64` (`ndrtypes.h` not shipped) | `NtCoreLib/Ndr` (C#), Wine `ndr_stubless.c` / `ndr_marshall.c` (C), Tenable `mIDA` | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) |
| **NDR64 Structs, `FC64_*`, Correlation Expressions, & ARM64EC Variadic ABI** | `[MS-RPCE]` §2.2.5 (`2.2.5.1`–`2.2.5.3.5`), Appendix B ($2^{31}-1$ / 2 GB cap); Learn `/protocol`, *Arm64EC ABI*, `NdrClientCall3`, `NdrServerCallAll` | `um\ndr64types.h` (`NDR64_PROC_FORMAT`, `NDR64_PARAM_FORMAT::Attributes`, `NDR64_CONF_ARRAY_HEADER_FORMAT`) + `shared\rpcndr.h` (`MIDL_SYNTAX_INFO`) + `midl.exe /protocol all /env amd64\|arm64` | `NtCoreLib/Ndr` (C#), `go-msrpc` (Go), `windows-rpc-rs` (Rust) | [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) |
| **Transfer Syntax Negotiation & Dual-Syntax Wiring** | `[MS-RPCE]` §2.2.2.7, §2.2.4.12, §2.2.5.1, §3.3.1.5.6, §3.3.3.1.3–3.3.3.1.4 | `shared\rpcndr.h` (`MIDL_SYNTAX_INFO`, `NdrServerCallAll`), `shared\rpcdcep.h` (`I_RpcNegotiateTransferSyntax`) | Wireshark `packet-dcerpc.c` (C), `NtCoreLib/Ndr` (C#), `RpcView` | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) & [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) |
| **Wire Encoding (DCE NDR vs. NDR64)** | `C706` Ch.14 (`14.1`–`14.4`) + `[MS-RPCE]` §2.2.5.2, §2.2.5.3.1–2.2.5.3.5 | `midl.exe` golden output + cross-bitness `x86` ↔ `x64` live loopback tests | `go-msrpc` (Go, both syntaxes), Samba `librpc/ndr` (C), Impacket `ndr.py` (Python), Wireshark (C) | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) & [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) |
| **`[system_handle]` (`FC_SYSTEM_HANDLE = 0x3c`, `FC64_SYSTEM_HANDLE`, `[out]` auto-close)** | Microsoft Learn `system_handle` attribute (outside `[MS-RPCE]`) | `shared\rpcndr.h` (`enum _system_handle_t`), `um\ndr64types.h` (`NDR64_SYSTEM_HANDLE_FORMAT::DesiredAccess`), `midl.exe /target NT100` | `NtCoreLib/Ndr` (C#) system-handle definitions | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md), [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md), [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) |
| **`[context_handle]`, `NoSerialize (0x04)`, & Rundown** | `C706` (§5.1.6), `[MS-RPCE]` §2.2.4.15–2.2.4.16, §3.3.1.4.1; Learn `context_handle` | `shared\rpcndr.h` (`NDR_RUNDOWN`), `um\ndr64types.h` (`NDR64_CONTEXT_HANDLE_FORMAT`), `midl.exe` | `NtCoreLib/Ndr` (C#), csandker *IPC Internals 2: RPC* | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md), [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md), [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) |
| **SEH (`RpcExceptionFilter`) & Non-SEH `[comm_status]` / `[fault_status]` (`COMM_FAULT_OFFSETS`)** | `C706` ACF error-status attributes; Microsoft Learn `RpcExceptionFilter`, `Rpcndr.h` (`MIDL_STUB_DESC`) | `shared\rpcdce.h` (`RpcExceptionFilter`), `shared\rpcndr.h` (`COMM_FAULT_OFFSETS`, `MIDL_STUB_DESC::CommFaultOffsets`), `um\ndr64types.h` (`NDR64_PROC_FLAGS::HandlesExceptions`), `midl.exe` + `.acf` | `NtCoreLib/Ndr` (C#); pure non-SEH FFI path for `CGO_ENABLED=0` Go, Rust, Zig, and C# | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) & [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) |
| **`[async]` RPC, Timeouts, Cancellation, & Two-Event Notification** | Microsoft Learn `async`, `RpcAsyncInitializeHandle`, `RpcAsyncCompleteCall`, `RpcServerSubscribeForNotification`, `RpcServerUnsubscribeForNotification`, `RpcBindingSetOption` (`RPC_C_OPT_CALL_TIMEOUT`), *Preventing Client-side Hangs*, `RpcMgmtSetComTimeout`, `RpcMgmtSetCancelTimeout`, `NdrAsyncClientCall`, `Ndr64AsyncClientCall` | `shared\rpcasync.h`, `shared\rpcdce.h`, `shared\rpcndr.h` (`NdrAsyncClientCall2`, `Ndr64AsyncServerCallAll`), `midl.exe` + `.acf` | Live Windows `rpcrt4.dll` runtime tests & Application Verifier / PageHeap | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md), [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md), [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) |
| **Custom Allocators (`pfnAllocate` / `pfnFree`) & Buffer Ownership** | Microsoft Learn `Rpcndr.h` (`MIDL_STUB_DESC`); Raymond Chen *On proper handling of buffers in COM and RPC methods* | `shared\rpcndr.h` (`MIDL_STUB_DESC::pfnAllocate`, `pfnFree`), `shared\rpcnterr.h` (`RPC_S_OUT_OF_MEMORY = 14`) | `[OBSERVED]` Build `26300` `rpcrt4.dll` allocator tests (`+24/+16 B` active rollback trailer, `8/16 B` alignment, cross-thread `[async]` `pfnFree`) | [`01_dce_ndr_protocol.md`](01_dce_ndr_protocol.md) §2.3, [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) §2.5, [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) §3.4 |
| **`ncalrpc` ALPC, `QOS_V3`, Dual-SD, AppContainer, & Service Triggers** | `[MS-DTYP]` (SDDL/SID); Learn `RpcServerRegisterIf3` (`MaxRpcSize` no-op on `ncalrpc`), *Interface Registration Flags*, `RPC_SECURITY_QOS_V3_W`, `GetTokenInformation` (`TokenIsAppContainer` identification-level check), *Selecting a Protocol Sequence*, *Service Trigger Events*, `SERVICE_TRIGGER` | `shared\rpcdce.h`, `shared\rpcdcep.h`, `um\winsvc.h` (`RPC_INTERFACE_EVENT_GUID`) | Forshaw (*How to secure...*, *UWP/ALPC*, *Calling Local RPC*, *Finding Running RPC*), csandker (*IPC 2 & 3*), Akamai (*MS-RPC Security*, *ETW*), *Windows Internals, 7th Ed., Parts 1 & 2*, Ionescu (SyScan 2014), `RpcInvestigator`, `RpcView`, `RPCMon` | [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) |
| **Custom Admission Control (`RPC_IF_CALLBACK_FN`) & Per-Process Quotas** | Microsoft Learn `RpcServerRegisterIf3`, `TOKEN_INFORMATION_CLASS` (`TokenSecurityAttributes` documented as `Reserved`); Raymond Chen *Two related questions about keeping track of PIDs of IPC clients* | `shared\rpcdce.h` (`RPC_IF_CALLBACK_FN`, `RPC_IF_SEC_NO_CACHE = 0x0040`, `RPC_IF_SEC_CACHE_PER_PROC = 0x0080`), `shared\rpcasync.h` (`RpcServerInqCallAttributesW`) | Forshaw (*How to secure a Windows RPC Server*); `[OBSERVED]` Build `26300` `rpcrt4.dll` callback-cache & reserved `TokenSecurityAttributes` (`TSA://ProcUnique`) probes | [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md) §2.3, §2.4 |

---

### 3.2 Verification Playbook A: Automated Binary Diff Against `midl.exe /protocol all` Golden Output

Even though production builds eliminate `midl.exe` entirely, **development and CI test suites in any language should run `midl.exe` from Windows SDK `10.0.28000.0` as a `[MIDL]` golden oracle** and validate the library's emitted DCE NDR byte arrays and `pack(8)` NDR64 descriptor structs against compiler-emitted output to prevent silent runtime faults (`0xC0000005` or `RPC_X_BAD_STUB_DATA`).

#### Step 1: Generate Golden Stubs for All Three Architectures

```powershell
$midl = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.28000.0\x64\midl.exe"
$out  = "$env:TEMP\midl_oracle"
New-Item -ItemType Directory -Force -Path "$out\amd64", "$out\win32", "$out\arm64" | Out-Null

# 1) x64 Dual-Syntax (DCE NDR x64-env + NDR64)
& $midl /env amd64 /protocol all /Oicf /robust /target NT100 /out "$out\amd64" Interface.idl

# 2) x86 WoW64 Client (DCE NDR win32-env only)
& $midl /env win32 /protocol dce /Oicf /robust /target NT100 /out "$out\win32" Interface.idl

# 3) ARM64 Dual-Syntax (DCE NDR arm64-env + NDR64; verifies HasArmParamLayout deltas)
& $midl /env arm64 /protocol all /Oicf /robust /target NT100 /out "$out\arm64" Interface.idl
```

#### Step 2: Apply 3-Tier Cross-Validation Criteria

In a test-only harness (compiled in C or parsed by a test script in Go/Rust/Python/Zig), compare your library's generated binary tables against the MIDL-generated `*_s.c` / `*_c.c` golden structures using three distinct verification tiers:

1. **Criterion 1 — Exact Match (`[MIDL]` / `[SDK]`):**
   - **Opcodes & flags:** Exact parity of DCE NDR opcodes (`FC_*`, including `FC_SYSTEM_HANDLE = 0x3c` subtype and 32-bit `AccessMask`, `FC_BIND_CONTEXT` flags including `NoSerialize = 0x04` and rundown index), `Oi2Flags`, `NDR_PROC_HEADER_EXTS` / `EXTS64` `Flags2`, per-parameter `ParamAttr`, `NDR64_PROC_FORMAT` (`Flags` 32-bit bitmask, `StackSize`, `RpcFlags`, `FloatDoubleMask`, `NumberOfParams`, `ExtensionSize`), `NDR64_PARAM_FORMAT` (`Attributes` 16-bit bitmask, `StackOffset`), and `FC64_*` opcodes (including `FC64_FORCED_CONF_BOGUS_STRUCT = 0x37` and `NDR64_SYSTEM_HANDLE_FORMAT::DesiredAccess`).
   - **Correlation descriptors & expressions:** Exact parity of DCE `/robust` 6-byte / `[range]` 16-byte correlation descriptors (including `FC_NORMAL_CONFORMANCE` negative offset from the end of the fixed struct and `Early` vs. `Split` flags) and NDR64 `NDR64_EXPR_*` trees.
   - **ABI struct layouts & runtime wiring:** Exact struct sizes and field offsets against Windows SDK `10.0.28000.0` (`shared\rpcndr.h` `MIDL_SYNTAX_INFO` x86 `48 B` / x64 `80 B` with `pMethodProperties` and `pReserved2`; `um\ndr64types.h` `pack(8)` structs including trailing `NDR64_ARRAY_ELEMENT_INFO` on `NDR64_CONF_ARRAY_HEADER_FORMAT`), `MIDL_SYNTAX_INFO[2]` ordering (`[0]` = DCE NDR `{8a885d04-...}` v2.0, `[1]` = NDR64 `{71710533-...}` v1.0), `nCount == 2`, client `ProxyInfo.pTransferSyntax` (DCE NDR under `/protocol all`) vs. server `ServerInfo.pTransferSyntax` (NDR64 under `/protocol all`), `MIDL_STUB_DESC::CommFaultOffsets` (`COMM_FAULT_OFFSETS` when `[comm_status]`/`[fault_status]` is enabled), and dispatch entrypoints (`NdrServerCallAll` for sync, `Ndr64AsyncServerCallAll` for async).
2. **Criterion 2 — Semantic Equivalence (`[MIDL]` / `[SPEC]`):**
   - **Pointer-graph & auxiliary fragment layout:** Validate graph isomorphism across `NDR64_BIND_AND_NOTIFY_EXTENSION`, `NDR64_PARAM_FORMAT` type pointers, and all reachable `pack(8)` descriptors (`NDR64_POINTER_FORMAT`, `NDR64_CONF_ARRAY_HEADER_FORMAT`, `NDR64_BOGUS_ARRAY_HEADER_FORMAT`, `NDR64_CONTEXT_HANDLE_FORMAT`, `NDR64_SYSTEM_HANDLE_FORMAT`), as well as resolved relative-offset targets inside `__MIDL_TypeFormatString`. Differences in fragment numbering, deduplication vs. inlining of shared type fragments, or auxiliary table ordering pass if they encode identical wire semantics and pass graph-isomorphism verification.
3. **Criterion 3 — Safety Invariant (`[RECOMMENDED]` / `[MIDL]`):**
   - **Conservative buffer-size upper bounds:** Verify that `ClientBufferSize` / `ServerBufferSize` (DCE NDR) and `ConstantClientBufferSize` / `ConstantServerBufferSize` (NDR64) satisfy `emitted >= midl_exact` so `rpcrt4.dll` never under-sizes a fixed marshal buffer. For example, [`02_ndr64_dual_syntax.md`](02_ndr64_dual_syntax.md) §3.1's conservative `ConstantClientBufferSize` formula yields **`92 B` (`>=` `midl.exe`'s exact `52 B`)** on `AsyncWork` (§6.1). Implementations targeting compiler-identical emission may still assert strict equality, while generic or hand-authored descriptor emitters enforce the `>=` safety invariant.

---

### 3.3 Verification Playbook B: Independent Portable Executable (PE) Binary Decompilation via `NtObjectManager` (`NtCoreLib/Ndr`)

In addition to `midl.exe` diffing, parse the **compiled and linked server PE binary (`.exe` / `.dll`)** using James Forshaw's `NtObjectManager` (`NtCoreLib/Ndr`). Because this operates on the final PE image, it works identically for servers built in C, C++, Rust, Zig, Go, or Native AOT C#, catching PE section placement issues, unmanaged pointer relocations, and `pack(8)` struct padding errors.

```powershell
# Prerequisite: Install-Module NtObjectManager
Import-Module NtObjectManager

# 1. Extract RPC interfaces and DCE NDR / NDR64 metadata from the compiled server binary
$servers = Get-RpcServer -Path ".\build\x64\Release\rpc_server.exe"

# 2. Verify interface UUID, version, procedure count, and advertised transfer syntaxes
$servers | Select-Object InterfaceId, InterfaceVersion, ProcedureCount, TransferSyntaxId

# 3. Decompile to pseudo-IDL and diff against the intended interface contract
$servers | Format-RpcServer -FormatFlags RemoveComments

# 4. Inspect live ALPC endpoint ports and their Security Descriptors (covers unregistered static endpoints)
Get-NtAlpcPort "\RPC Control\*" |
    Where-Object { $_.Name -like "*MyServiceEndpoint*" } |
    Select-Object FullPath, @{ Name = "SDDL"; Expression = { $_.SecurityDescriptor.ToSddl() } }

# 5. Enumerate live ALPC RPC servers and registered interfaces (static + dynamic)
Get-RpcAlpcServer | Where-Object { $_.Name -like "*MyServiceEndpoint*" }
```

> [!NOTE]
> Plain `Get-RpcEndpoint` queries the Endpoint Mapper (`epmapper`) (or process handles only when `-ProcessId` / `-ServiceName` is specified) and neither displays unregistered static ALPC endpoints nor returns ALPC port Security Descriptors. Use `Get-NtAlpcPort "\RPC Control\*"` (inspecting `.SecurityDescriptor`) and `Get-RpcAlpcServer` to audit live ALPC endpoint DACLs, alongside `Get-RpcServer` for PE static metadata inspection.

**Pass Criteria:**
- `Get-RpcServer` discovers `RPC_SERVER_INTERFACE` and every procedure cleanly without parser errors or exceptions.
- `Format-RpcServer` reconstructs exact `[in]` / `[out]` directions, `[size_is]` correlations, `[context_handle]` attributes, `[system_handle(sh_*)]` subtypes (`HandleType`) and access masks (DCE `AccessMask` / NDR64 `DesiredAccess`), and `[async]` handle presence matching the intended contract.
- `Get-NtAlpcPort "\RPC Control\*"` confirms the live ALPC port exists under the expected namespace with the exact intended SDDL DACL and mandatory integrity label, and `Get-RpcAlpcServer` lists the registered interface UUID and version.

---

### 3.4 Verification Playbook C: Live `ncalrpc` Runtime, Cross-Bitness, Security, and Teardown Verification

After passing static format verification, execute the following live runtime checks (corresponding to [`03_ncalrpc_runtime_and_design.md`](03_ncalrpc_runtime_and_design.md)):

1. **Cross-Bitness & Dual-Syntax End-to-End Tests:**
   - Connect simultaneously to a 64-bit dual-syntax server from both a **64-bit client (`NdrClientCall3` / `Ndr64AsyncClientCall`, negotiating NDR64)** and an **optimized `x86` WoW64 client (`NdrClientCall4` / `NdrAsyncClientCall2`, falling back to DCE NDR)**.
   - Verify bidirectional transfer of every enabled `[system_handle]` type (`sh_file`, `sh_event`, `sh_mutex`, `sh_process`, `sh_reg_key`, `sh_pipe`, `sh_section`) — including verifying that server-side master handles remain valid across repeated single `[out, system_handle]` calls via per-call `DuplicateHandle` under `rpcrt4.dll`'s automatic `*out_handle` close contract.
   - Verify concurrent `[async]` calls on the same `[context_handle]` complete without head-of-line blocking (`NoSerialize = 0x04`).
   - **ETW / `RPCMon` Check:** Capture `Microsoft-Windows-RPC` events via CyberArk `RPCMon` (or `logman`) to confirm negotiated transfer syntaxes, status codes, and clean call completion.
2. **Security Boundary Tests:**
   - Inspect live ALPC endpoint DACLs (`Get-NtAlpcPort "\RPC Control\*"`, `Get-RpcAlpcServer`) and registered interface flags (`RPC_IF_ALLOW_LOCAL_ONLY`, `RPC_IF_ALLOW_SECURE_ONLY`) using `NtObjectManager`, `RpcView`, or `RpcInvestigator`.
   - Confirm `RPC_SECURITY_QOS_V3_W` server-SID pinning (e.g., user SID for same-user daemons or `S-1-5-80-...` Service SID for Windows services) rejects mismatched server identities before any stub payload executes (noting that on local `ncalrpc`, `RPC_IF_ALLOW_SECURE_ONLY` alone is satisfied by the implicit kernel ALPC caller token).
   - Confirm AppContainer clients succeed when Dual-SD is applied to both `RpcServerUseProtseqEpW` and `RpcServerRegisterIf3`, and fail with `ERROR_ACCESS_DENIED (5)` when interface SD is omitted or when an excluded Less Privileged AppContainer (LPAC, `S-1-15-2-2`) attempts access. When checking `GetTokenInformation(TokenIsAppContainer)` and observing `0`, verify that identification-level impersonation tokens are rejected.
   - When testing restricted per-interface SDs or read-only shared-memory sections in a same-user non-service server, include `(A;;0x0;;;OW)` (e.g., `"D:(A;;0x0;;;OW)"` rather than bare `"D:"`) so Windows does not grant implicit `OWNER_RIGHTS` (`READ_CONTROL | WRITE_DAC`) to the process owner, which would otherwise permit `DuplicateHandle(WRITE_DAC)` DACL escalation even on unnamed sections.
   - Confirm oversized `[in]` payloads on `ncalrpc` are rejected via IDL `[range]` / explicit bounds checks (do **not** rely on `RpcServerRegisterIf3::MaxRpcSize`, which has no effect on `ncalrpc`).
3. **Fault, Cancellation, & Lifecycle Teardown Tests:**
   - Confirm native SEH wrappers use `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))` so fatal hardware/memory faults (`STATUS_ACCESS_VIOLATION`, `STATUS_STACK_OVERFLOW`) propagate instead of being swallowed.
   - With pending `[async]` calls active on a `[context_handle]`, exercise both abrupt client termination (`TerminateProcess`) and live abortive cancellation (`RpcAsyncCancelCall(TRUE)`). Confirm that separate-event `RpcServerSubscribeForNotification` subscriptions for `RpcNotificationClientDisconnect (1)` and `RpcNotificationCallCancel (2)` both fire with zero polling, and that the **`PTP_WAIT` → dedicated `PTP_WORK` two-stage teardown** checks `NotificationsQueued` from `RpcServerUnsubscribeForNotification` before closing handles and freeing context (disarm/drain all `PTP_WAIT`s → unsubscribe all notifications and drain any remaining queued notifications → `CloseHandle` → `RpcAsyncCompleteCall` with `LONG_PTR` reply), completing with zero self-deadlock, zero `[context_handle]` rundown hang, and zero `rpcrt4.dll` use-after-free under PageHeap / Application Verifier.
   - Confirm client-side bounded timeouts trigger reliably within the configured deadline via `[async]` cancellation/promotion or server-side bounded wait-or-ticket (without relying on `RPC_C_OPT_CALL_TIMEOUT`), using mutually exclusive atomic cancel-vs-complete ownership so `RpcAsyncCancelCall` is never invoked after `RpcAsyncCompleteCall`.
