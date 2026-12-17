# NDR64 and Dual-Syntax (`-protocol all`) Binary ABI & Wire Specification

> **Scope**: Language-agnostic, ABI-first technical specification for **64-Bit Network Data Representation (`NDR64` v1.0)** and **Dual-Syntax** (**Distributed Computing Environment Network Data Representation, `DCE NDR`** + `NDR64`) on Windows. Designed for engineers implementing either:
> 1. **Microsoft Interface Definition Language (MIDL)-free Windows local Remote Procedure Call (RPC, `ncalrpc`) clients or servers** against `rpcrt4.dll` in any language (C, C++, Go, Rust, Zig, C#, etc.) across `x64`, `x86` (Windows 32-bit on Windows 64-bit, WoW64), `ARM64`, and ARM64 Emulation Compatible (`ARM64EC`), or
> 2. **Pure-language NDR64 wire encoders and decoders** over network or local transports (`ncacn_ip_tcp`, `ncacn_np`, `ncalrpc`).
>
> **Transfer Syntaxes Covered**:
> - **NDR64**: `{71710533-beba-4937-8319-b5dbef9ccc36}` version `1.0`
> - **DCE NDR (NDR32)**: `{8a885d04-1ceb-11c9-9fe8-08002b104860}` version `2.0`
>
> **Internal Compiler-to-Engine Interface Notice (`[API]`)**: NDR64 format descriptors, `NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrServerCallAll`, and `Ndr64AsyncServerCallAll` are Microsoft compiler-to-engine internal interfaces between `midl.exe` and `rpcrt4.dll`—Microsoft documents them as not supported or not intended for direct application use, and future compatibility across Windows releases is not guaranteed. Implementations invoking these interfaces directly must pin and cross-validate descriptors against the target Windows SDK and `midl.exe` toolchain (see [04_specifications_and_references.md](04_specifications_and_references.md)).
>
> **Reference Baseline**:
> - `[SDK]` Windows SDK `10.0.28000.0` (`um\ndr64types.h`, `shared\rpcndr.h`, `shared\rpcdcep.h`, `shared\rpcasync.h`), with struct sizes, alignments, and field offsets measured on 64-bit Windows (`pack(8)` ABI; `x86` layouts noted where applicable).
> - `[MIDL]` Microsoft MIDL Compiler `8.01.0628` (`midl.exe /protocol all`, `/protocol ndr64`, `/env amd64`, `/env arm64`, `/env win32`).
> - `[SPEC]` Microsoft `[MS-RPCE]` (Remote Procedure Call Protocol Extensions).
>
> **Evidence Classification**: Provenance tags—`[SPEC]` (protocol specifications), `[API]` (Microsoft Learn Win32/ABI docs), `[SDK]` (SDK `10.0.28000.0` headers/layouts), `[MIDL]` (`midl.exe 8.01.0628` output), `[OBSERVED]` (Build `26300` `rpcrt4.dll` runtime behavior), and `[RECOMMENDED]` (engineering guidelines)—follow the 6-tier legend in [04_specifications_and_references.md](04_specifications_and_references.md).
>
> **Companion Documents**:
> - [README.md](README.md) — Documentation index, reading paths, [Glossary](README.md#glossary), and language-agnostic implementation checklist
> - [01_dce_ndr_protocol.md](01_dce_ndr_protocol.md) — DCE NDR (NDR32) binary format strings, opcodes, and `x86` WoW64 ABI
> - [03_ncalrpc_runtime_and_design.md](03_ncalrpc_runtime_and_design.md) — `ncalrpc` / Advanced Local Procedure Call (ALPC) runtime, security, `[context_handle]`, `[system_handle]`, and `[async]` lifecycle
> - [04_specifications_and_references.md](04_specifications_and_references.md) — Official specifications, cross-verification tooling, and multi-language open-source references

---

## Table of Contents

1. [NDR64 Design Rationale and `ncalrpc` Transfer-Syntax Negotiation](#1-ndr64-design-rationale-and-ncalrpc-transfer-syntax-negotiation)
2. [Dual-Syntax & NDR64 Runtime Wiring ABI, Entrypoints, and Cross-Language FFI Contract](#2-dual-syntax--ndr64-runtime-wiring-abi-entrypoints-and-cross-language-ffi-contract)
3. [NDR64 Procedure Descriptor Binary Layouts and Bitmasks](#3-ndr64-procedure-descriptor-binary-layouts-and-bitmasks)
4. [NDR64 Type Descriptors, `FC64_*` Opcodes, and Correlation Expressions](#4-ndr64-type-descriptors-fc64_-opcodes-and-correlation-expressions)
5. [NDR64 vs. DCE NDR Wire Encoding Rules](#5-ndr64-vs-dce-ndr-wire-encoding-rules)
6. [`midl.exe /protocol all /env amd64` Descriptor and C99 Wiring Excerpts](#6-midlexe-protocol-all-env-amd64-descriptor-and-c99-wiring-excerpts)
7. [Language-Agnostic Dual-Syntax Generator Architecture and Pitfalls Checklist](#7-language-agnostic-dual-syntax-generator-architecture-and-pitfalls-checklist)

---

## 1. NDR64 Design Rationale and `ncalrpc` Transfer-Syntax Negotiation

### 1.1 Why NDR64 Exists Alongside DCE NDR

Classic **Distributed Computing Environment Network Data Representation (DCE NDR / NDR32)**, defined by Open Group DCE 1.1 (`C706`), assumes a 32-bit world (4-byte pointer referent IDs, 4-byte array counts, and 4-byte maximum pointer/count alignment). Microsoft introduced **NDR64** (`{71710533-beba-4937-8319-b5dbef9ccc36}` version `1.0`) in `[MS-RPCE]` for 64-bit Windows:

1. **64-Bit Natural Alignment**: 64-bit integers, pointers, and array conformance/variance counts align on 8-byte boundaries (structures align up to 1/2/4/8/16 bytes according to their strictest member). Little-endian integer encoding and IEEE 754 floating-point representation are unconditional.
2. **64-Bit Wire Counts and Referent IDs (`[SPEC]`)**: Array conformance (`max_count`) and variance (`offset`, `actual_count`) are `uint64_t` (8 bytes) on the wire (note: per `[MS-RPCE]` Appendix B, Windows `rpcrt4.dll` still caps conformant/varying arrays at $2^{31}-1$ elements / 2 GB; see Section 5). Pointer referent IDs on 64-bit targets are `int64_t` (8 bytes), eliminating 32-bit truncation.
3. **Structured Pointer-Linked Metadata**: Whereas DCE NDR metadata is a flat byte array linked by fragile signed 16-bit relative offsets, `rpcrt4.dll`'s NDR64 metadata is a **pointer-linked directed acyclic graph (DAG) of `pack(8)` C-ABI structs** (`NDR64_*`). Any generator—whether written in C, C++, Rust, Go, Zig, or a standalone codegen script—can emit NDR64 descriptors cleanly with explicit struct layouts and native pointers.
4. **Native 64-Bit `rpcrt4.dll` Interpreter**: On 64-bit Windows, `NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrServerCallAll`, and `Ndr64AsyncServerCallAll` drive the native 64-bit marshaling engine directly.

### 1.2 Transfer-Syntax Negotiation on `ncalrpc` and Architecture Matrix

During `ncalrpc` bind, `rpcrt4.dll` calls `I_RpcNegotiateTransferSyntax` (`shared\rpcdcep.h:242`) to intersect the client's supported syntaxes (`NdrClientGetSupportedSyntaxes`, `shared\rpcndr.h:1287`) with the server's registered syntaxes (`NdrServerGetSupportedSyntaxes`, `shared\rpcndr.h:1294`).

```
[Client]                                         [64-bit Dual-Syntax Server]
  Offered syntaxes:                                Registered syntaxes (MIDL_SYNTAX_INFO[2]):
  - x64 (/protocol ndr64): [NDR64]                  [0] DCE NDR (8A885D04... v2.0)
  - x64 (/protocol all)  : [DCE, NDR64]             [1] NDR64   (71710533... v1.0) <- pTransferSyntax (preferred)
  - x86 (WoW64)          : [DCE]
        |                                                       |
        +--- ALPC Bind (proposed transfer syntax list) -------->|
        |                                                       | Select common syntax, preferring server's
        |                                                       | pPreferSyntaxIndex (NDR64)
        |<-- Bind Ack (negotiated transfer syntax) -------------+
```

| Client Architecture | Server Configuration | Negotiated Syntax | Runtime Behavior & Constraints |
|---|---|---|---|
| **x64** (`NdrClientCall3`) | **x64 Dual-Syntax** | **NDR64** | Server sets `MIDL_SERVER_INFO.pTransferSyntax = &NDR64`, so `pPreferSyntaxIndex` selects NDR64. |
| **x64** (Dual client, `nCount = 2`) | **x64 DCE-only** server | **DCE NDR** | Client automatically falls back to `[0]` DCE NDR when the server does not advertise NDR64. |
| **x86 (WoW64)** (`NdrClientCall4` / `NdrAsyncClientCall2`) | **x64 Dual-Syntax** or **x64 DCE-only** | **DCE NDR** | `[API]` **32-bit `rpcrt4.dll` contains no NDR64 engine** (`NdrClientCall3` and `Ndr64AsyncClientCall` do not exist in 32-bit `rpcrt4.dll`). An x86 client proposes only DCE NDR and binds to a 64-bit DCE-only (`/protocol dce`) server or a Dual-Syntax server's `[0]` DCE lane (`NdrServerCall2` / `NdrAsyncServerCall`). |
| **x86 (WoW64)** | **x64 NDR64-only** server | **Bind failure** (`RPC_S_UNSUPPORTED_TRANS_SYN` / `1730`) | `[API]`/`[OBSERVED]` No common transfer syntax exists. A 64-bit **DCE-only (`/protocol dce`)** server also interoperates with x86 WoW64 clients; **Dual-Syntax (`/protocol all`)** is required specifically to provide **NDR64** to 64-bit clients while retaining x86 WoW64 compatibility. |
| **x64 / x86** | **x86 server** | **DCE NDR only** | `[API]` A 32-bit process cannot register NDR64; a 32-bit dual-syntax server is impossible. |
| **ARM64 native** (`_M_ARM64`) | **ARM64 / x64 Dual-Syntax** | **NDR64** | `[SPEC]`/`[MIDL]` Wire format is architecture-independent (identical little-endian 64-bit encoding). Native ARM64 stub metadata requires `NDR64_PROC_FLAGS.HasArmParamLayout` (`0x04000000`) plus a trailing ARM register placement block (Section 1.3 & Section 6.4). |
| **ARM64EC** (`_M_ARM64EC`) | **x64 / ARM64 / ARM64EC Dual-Syntax** | **NDR64** | `[API]` ARM64EC reuses x64 NDR64 metadata directly without `HasArmParamLayout` (note: variadic FFI calls to `NdrClientCall3` / `Ndr64AsyncClientCall` follow distinct ARM64EC variadic register rules; see Section 2.8). |

> **Cross-Bitness `[system_handle]` Duplication**: Windows 10+ `rpcrt4.dll` supports `FC_SYSTEM_HANDLE` (`0x3c`) on x86 DCE NDR as well as `FC64_SYSTEM_HANDLE` (`0x3c`) on 64-bit NDR64. Kernel handles duplicate transparently across the 32↔64-bit boundary between an x86 WoW64 DCE client and an x64 Dual-Syntax server's DCE lane.

### 1.3 Native ARM64 (`_M_ARM64`) vs. ARM64EC (`_M_ARM64EC`) ABI Differences

On Windows x64, the ABI reserves a 32-byte shadow home area on the stack for the first 4 register arguments (`RCX`, `RDX`, `R8`, `R9`), allowing `rpcrt4.dll` to index variadic arguments as a flat array of 8-byte stack slots.

On **native ARM64 (ARM 64-bit Procedure Call Standard, AAPCS64)**, the first 8 general-purpose arguments (`x0`–`x7`) and first 8 floating-point / Homogeneous Floating-point Aggregate (HFA) arguments (`v0`–`v7`) live in separate register banks with no x64 home space. Windows 8+ (`[SDK]` `shared\rpcdcep.h:163`, `RPCFLG_NDR64_CONTAINS_ARM_LAYOUT = 0x04000000UL`) requires native ARM64 stubs to embed register placement metadata (`[MIDL]`, Section 6.4):
- **NDR64 lane**: Set bit 26 (`HasArmParamLayout`, `0x04000000`) in `NDR64_PROC_FORMAT.Flags` and append an ARM register placement trailer (`uint16_t NumberOfEntries`, `uint8_t SlotsUsed`, `uint8_t PlacementData[]`, where `0x80`–`0x87` denote `x0`–`x7`) immediately after `NDR64_PARAM_FORMAT[]`.
- **DCE NDR lane**: Expand the Oi2 extension from x64's 10 bytes (`0x0a`) to a variable-length header carrying the placement octets.
- **ARM64EC**: `[API]` Reuses x64 NDR64 descriptors directly without `HasArmParamLayout`, but **variadic (`...`)** ARM64EC functions use a distinct register protocol (`x0`–`x3` + `x4`/`x5` stack-area descriptor)—never invoke `NdrClientCall3` or `Ndr64AsyncClientCall` through fixed-arity FFI on ARM64EC (see Section 2.8).

---

## 2. Dual-Syntax & NDR64 Runtime Wiring ABI, Entrypoints, and Cross-Language FFI Contract

`[SDK]` All struct sizes, alignments, and byte offsets below are measured on **64-bit Windows (`x64` / `ARM64`, `pack(8)` ABI)** against **Windows SDK `10.0.28000.0`** (with `x86` layouts noted where relevant). Every multi-byte integer is little-endian. Explicit padding bytes are noted wherever natural alignment creates gaps so implementations in any language can reproduce the exact byte layout.

### 2.0 Transfer Syntax Constants, C Headers, and UTF-16LE Strings

- **Transfer Syntax Identifiers (Self-Defined)**: Neither the Windows SDK headers nor `rpcrt4.lib` export the transfer syntax struct constants (`_NDR64_RpcTransferSyntax_1_0` / `_RpcTransferSyntax_2_0` are `static const` locals emitted by `midl.exe`). Every MIDL-free implementation must define these two 20-byte `RPC_SYNTAX_IDENTIFIER` values itself:

| Field | Offset | Size | DCE NDR v2.0 Bytes / Value | NDR64 v1.0 Bytes / Value |
|---|---|---|---|---|
| `SyntaxGUID.Data1` | `+0x00` | 4 | `0x8A885D04` | `0x71710533` |
| `SyntaxGUID.Data2` | `+0x04` | 2 | `0x1CEB` | `0xBEBA` |
| `SyntaxGUID.Data3` | `+0x06` | 2 | `0x11C9` | `0x4937` |
| `SyntaxGUID.Data4[8]` | `+0x08` | 8 | `{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}` | `{0x83,0x19,0xB5,0xDB,0xEF,0x9C,0xCC,0x36}` |
| `SyntaxVersion.MajorVersion` | `+0x10` | 2 | `2` | `1` |
| `SyntaxVersion.MinorVersion` | `+0x12` | 2 | `0` | `0` |

  *(Total `sizeof(RPC_SYNTAX_IDENTIFIER) == 20`, `align == 4`.)*

- **SDK Header Order & Link Libraries (for C / C++ callers)**: Include `<windows.h>` → `<rpc.h>` → `<rpcndr.h>` → `<ndr64types.h>` (plus `<sddl.h>` if using Security Descriptor Definition Language (SDDL) APIs), and link `rpcrt4.lib` (plus `advapi32.lib` for SDDL / Security Identifier (SID) APIs). `FormatInfoRef` (`typedef const void* FormatInfoRef;`) is SDK-defined in `um\ndr64types.h:33`.
- **`RPC_WSTR` String ABI**: Wide WinRPC APIs (`RpcServerUseProtseqEpW`, `RpcStringBindingComposeW`, etc.) take NUL-terminated **UTF-16LE** strings (`uint16_t*`). In `shared\rpcdce.h:65–71`, `RPC_WSTR` defaults to `unsigned short*` unless native `wchar_t` mode (`RPC_USE_NATIVE_WCHAR`) is enabled.

### 2.1 `MIDL_SYNTAX_INFO` (`[SDK]` `shared\rpcndr.h:1188–1198`) — `sizeof == 80`, `align == 8` (x64) / `sizeof == 48`, `align == 4` (x86)

| Offset | Size | Align | C99 / Win32 Type | Field | DCE Entry Value | NDR64 Entry Value |
|---:|---:|---:|---|---|---|---|
| `+0x00` | 20 | 4 | `RPC_SYNTAX_IDENTIFIER` | `TransferSyntax` | DCE v2.0 | NDR64 v1.0 |
| `+0x14` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` | `0` |
| `+0x18` | 8 | 8 | `RPC_DISPATCH_TABLE*` | `DispatchTable` | Server: `&DceDispTbl` / Client: `NULL` | Server: `&Ndr64DispTbl` / Client: `NULL` |
| `+0x20` | 8 | 8 | `const uint8_t*` | `ProcString` | DCE `ProcFormatString` | `NULL` |
| `+0x28` | 8 | 8 | `const uint16_t*` | `FmtStringOffset` | DCE `offset[]` (`uint16_t[]`) | **`(const uint16_t*)Ndr64ProcTable`** (`const void*[]`!) |
| `+0x30` | 8 | 8 | `const uint8_t*` | `TypeString` | DCE `TypeFormatString` | `NULL` |
| `+0x38` | 8 | 8 | `const void*` | `aUserMarshalQuadruple` | `NULL` (if unused) | `NULL` (if unused) |
| `+0x40` | 8 | 8 | `const MIDL_INTERFACE_METHOD_PROPERTIES*` | `pMethodProperties` | `NULL` | `NULL` |
| `+0x48` | 8 | 8 | `uintptr_t` | `pReserved2` | `0` | `0` |

*(On `x86` [`align == 4`, `sizeof == 48`], the 8 fields sit at offsets `0`, `20`, `24`, `28`, `32`, `36`, `40` [`pMethodProperties`], and `44` [`pReserved2`].)*

> **Critical NDR64 Field Repurposing**: When `TransferSyntax` is NDR64, `ProcString` and `TypeString` are `NULL`, and **`FmtStringOffset` holds the address of an array of pointers (`const void*[]`, one pointer per procedure pointing to its `NDR64_PROC_FORMAT` block)**. `rpcrt4.dll` checks `TransferSyntax` and dereferences `FmtStringOffset` as `const void**`.

### 2.2 `MIDL_SERVER_INFO` (`shared\rpcndr.h:1156–1166`) — `sizeof == 64`, `align == 8`

| Offset | Size | Align | C99 / Win32 Type | Field | Dual-Syntax Value | NDR64-Only Value |
|---:|---:|---:|---|---|---|---|
| `+0x00` | 8 | 8 | `const MIDL_STUB_DESC*` | `pStubDesc` | `&StubDesc` | `&StubDesc` |
| `+0x08` | 8 | 8 | `const SERVER_ROUTINE*` | `DispatchTable` | Manager function pointer array (shared!) | Manager function pointer array |
| `+0x10` | 8 | 8 | `const uint8_t*` | `ProcString` | x64-env DCE `ProcFormatString` | `NULL` |
| `+0x18` | 8 | 8 | `const uint16_t*` | `FmtStringOffset` | x64-env DCE `offset[]` | `(const uint16_t*)Ndr64ProcTable` |
| `+0x20` | 8 | 8 | `const void*` | `ThunkTable` | `NULL` | `NULL` |
| `+0x28` | 8 | 8 | `RPC_SYNTAX_IDENTIFIER*` | `pTransferSyntax` | `&Ndr64Syntax` *(preferred syntax)* | `&Ndr64Syntax` |
| `+0x30` | 8 | 8 | `uintptr_t` | `nCount` | `2` | `1` |
| `+0x38` | 8 | 8 | `MIDL_SYNTAX_INFO*` | `pSyntaxInfo` | `&SyntaxInfo[0]` (`{[0]=DCE, [1]=NDR64}`) | `&SyntaxInfo[0]` (`{[0]=NDR64}`) |

> **Do not confuse the two `DispatchTable` fields**: `MIDL_SERVER_INFO.DispatchTable` (`SERVER_ROUTINE[]`) lists your **application manager callbacks** (shared identically by both DCE and NDR64 lanes). `RPC_SERVER_INTERFACE.DispatchTable` and `MIDL_SYNTAX_INFO.DispatchTable` (`RPC_DISPATCH_TABLE*`) point to `rpcrt4.dll` interpreter entrypoints (`NdrServerCall2`, `NdrServerCallAll`, etc.).

### 2.3 `MIDL_STUBLESS_PROXY_INFO` (`shared\rpcndr.h:1173–1181`) — `sizeof == 48`, `align == 8`

Passed as parameter 1 to `NdrClientCall3` / `Ndr64AsyncClientCall` and referenced by `RPC_CLIENT_INTERFACE.InterpreterInfo`:

| Offset | Size | Align | C99 / Win32 Type | Field | Dual Client Value | NDR64-Only Client Value |
|---:|---:|---:|---|---|---|---|
| `+0x00` | 8 | 8 | `const MIDL_STUB_DESC*` | `pStubDesc` | `&StubDesc` | `&StubDesc` |
| `+0x08` | 8 | 8 | `const uint8_t*` | `ProcFormatString` | DCE `ProcFormatString` | `NULL` |
| `+0x10` | 8 | 8 | `const uint16_t*` | `FormatStringOffset` | DCE `offset[]` | `(const uint16_t*)Ndr64ProcTable` |
| `+0x18` | 8 | 8 | `RPC_SYNTAX_IDENTIFIER*` | `pTransferSyntax` | `&DceSyntax` | `&Ndr64Syntax` |
| `+0x20` | 8 | 8 | `uintptr_t` | `nCount` | `2` | `1` |
| `+0x28` | 8 | 8 | `MIDL_SYNTAX_INFO*` | `pSyntaxInfo` | `&SyntaxInfo[0]` (`{[0]=DCE, [1]=NDR64}`) | `&SyntaxInfo[0]` (`{[0]=NDR64}`) |

### 2.4 `RPC_DISPATCH_TABLE`, `RPC_SERVER_INTERFACE`, and `RPC_CLIENT_INTERFACE` (`shared\rpcdcep.h:187–230`)

Constants:
- `RPC_INTERFACE_HAS_PIPES = 0x00000001`
- `RPCFLG_HAS_MULTI_SYNTAXES = 0x02000000`
- `RPCFLG_HAS_CALLBACK = 0x04000000`
- `RPCFLG_NDR64_CONTAINS_ARM_LAYOUT = 0x04000000`

#### `RPC_DISPATCH_TABLE` (`sizeof == 24`, `align == 8`)

| Offset | Size | Align | C99 / Win32 Type | Field | Value |
|---:|---:|---:|---|---|---|
| `+0x00` | 4 | 4 | `uint32_t` | `DispatchTableCount` | Number of procedures |
| `+0x04` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` |
| `+0x08` | 8 | 8 | `RPC_DISPATCH_FUNCTION*` | `DispatchTable` | `NULL`-terminated array of `void (__stdcall*)(PRPC_MESSAGE)` |
| `+0x10` | 8 | 8 | `intptr_t` | `Reserved` | `0` |

#### `RPC_SERVER_INTERFACE` & `RPC_CLIENT_INTERFACE` (`sizeof == 96`, `align == 8`)

Both structs share the identical 96-byte layout (only the field at `+0x48` differs in name: `DefaultManagerEpv` on server vs. `Reserved` on client):

| Offset | Size | Align | C99 / Win32 Type | Field | Notes |
|---:|---:|---:|---|---|---|
| `+0x00` | 4 | 4 | `uint32_t` | `Length` | `96` (`sizeof(RPC_SERVER_INTERFACE)` / `sizeof(RPC_CLIENT_INTERFACE)`) |
| `+0x04` | 20 | 4 | `RPC_SYNTAX_IDENTIFIER` | `InterfaceId` | Interface UUID + `{Major, Minor}` |
| `+0x18` | 20 | 4 | `RPC_SYNTAX_IDENTIFIER` | `TransferSyntax` | Dual: DCE v2.0 / NDR64-only: NDR64 v1.0 |
| `+0x2C` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` |
| `+0x30` | 8 | 8 | `RPC_DISPATCH_TABLE*` | `DispatchTable` | Server: `&DceDispTbl` (Dual) or `&Ndr64DispTbl` (NDR64-only) / Client: `NULL` |
| `+0x38` | 4 | 4 | `uint32_t` | `RpcProtseqEndpointCount` | `0` |
| `+0x3C` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` |
| `+0x40` | 8 | 8 | `void*` | `RpcProtseqEndpoint` | `NULL` |
| `+0x48` | 8 | 8 | `void*` / `uintptr_t` | `DefaultManagerEpv` / `Reserved` | `NULL` / `0` |
| `+0x50` | 8 | 8 | `const void*` | `InterpreterInfo` | Server: `&MIDL_SERVER_INFO` / x64 Client: `&MIDL_STUBLESS_PROXY_INFO` / x86 Client: `NULL` |
| `+0x58` | 4 | 4 | `uint32_t` | `Flags` | See table below |
| `+0x5C` | 4 | — | `uint8_t[4]` | *(trailing padding)* | `0` |

#### `[MIDL]` `Flags` Values (`midl.exe 8.01.0628`)

| Configuration | `TransferSyntax` | `InterpreterInfo` | `Flags` | Meaning |
|---|---|---|---|---|
| Server non-interpreted (`/Os`) | DCE v2.0 | `NULL` | `0x00000000` | Legacy compiled stub |
| Server single DCE (`/Oicf /protocol dce`) | DCE v2.0 | `&ServerInfo` | `0x04000000` | Interpreted single syntax |
| Server single NDR64 (`/Oicf /protocol ndr64`) | NDR64 v1.0 | `&ServerInfo` | `0x04000000` | Interpreted single syntax (`0x02000000` unset) |
| **Server Dual-Syntax (`/Oicf /protocol all`)** | **DCE v2.0** | **`&ServerInfo`** | **`0x06000000`** | `0x04000000 \| RPCFLG_HAS_MULTI_SYNTAXES(0x02000000)` (`\| 0x0001` if pipes exist) |
| Client Dual-Syntax (x64 `/protocol all`) | DCE v2.0 | `&ProxyInfo` | **`0x02000000`** | `RPCFLG_HAS_MULTI_SYNTAXES` |
| Client NDR64-only (x64 `/protocol ndr64`) | NDR64 v1.0 | `&ProxyInfo` | `0x00000000` | Single-syntax NDR64 client |
| Client DCE (x86 `/protocol dce`) | DCE v2.0 | `NULL` | `0x00000000` | Passes `&StubDesc` directly to `NdrClientCall4` / `NdrAsyncClientCall2` |

### 2.5 `MIDL_STUB_DESC` (`shared\rpcndr.h:1038–1090`) — `sizeof == 152`, `align == 8`

| Offset | Size | Align | C99 / Win32 Type | Field | Recommended Value |
|---:|---:|---:|---|---|---|
| `+0x00` | 8 | 8 | `void*` | `RpcInterfaceInformation` | `&RpcServerInterface` or `&RpcClientInterface` |
| `+0x08` | 8 | 8 | `void* (__stdcall*)(size_t)` | `pfnAllocate` | Allocator callback (`__RPC_API` / C ABI) |
| `+0x10` | 8 | 8 | `void (__stdcall*)(void*)` | `pfnFree` | Deallocator callback (`__RPC_API` / C ABI) |
| `+0x18` | 8 | 8 | `void*` (union) | `IMPLICIT_HANDLE_INFO` | Server: `NULL` / Client: pointer to a dummy `RPC_BINDING_HANDLE` slot (`&auto_bind_handle`) |
| `+0x20` | 8 | 8 | `const NDR_RUNDOWN*` | `apfnNdrRundownRoutines` | Server `[context_handle]` rundown callback table (or `NULL`) |
| `+0x28` | 8 | 8 | `const void*` | `aGenericBindingRoutinePairs` | `NULL` |
| `+0x30` | 8 | 8 | `const void*` | `apfnExprEval` | `NULL` |
| `+0x38` | 8 | 8 | `const void*` | `aXmitQuintuple` | `NULL` |
| `+0x40` | 8 | 8 | `const uint8_t*` | `pFormatTypes` | Dual/DCE: `TypeFormatString` / NDR64-only: `NULL` |
| `+0x48` | 4 | 4 | `int32_t` | `fCheckBounds` | `1` (`-error bounds_check`) |
| `+0x4C` | 4 | 4 | `uint32_t` | `Version` | **`0x000a0000`** (Windows 10 / NT 10.0; mandatory for `[system_handle]`) |
| `+0x50` | 8 | 8 | `void*` | `pMallocFreeStruct` | `NULL` |
| `+0x58` | 4 | 4 | `int32_t` | `MIDLVersion` | `0x08010274` (MIDL 8.1.628) |
| `+0x5C` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` |
| `+0x60` | 8 | 8 | `const COMM_FAULT_OFFSETS*` | `CommFaultOffsets` | Server: `NULL` / Client: `NULL` or per-proc `[comm_status]`/`[fault_status]` table (Section 3.6) |
| `+0x68` | 8 | 8 | `const void*` | `aUserMarshalQuadruple` | `NULL` |
| `+0x70` | 8 | 8 | `const void*` | `NotifyRoutineTable` | `NULL` |
| `+0x78` | 8 | 8 | `uintptr_t` | `mFlags` | **`0x02000001`** (NDR64 / Dual) or `0x00000001` (x86 DCE) |
| `+0x80` | 8 | 8 | `const void*` | `CsRoutineTables` | `NULL` |
| `+0x88` | 8 | 8 | `void*` | `ProxyServerInfo` | `&MIDL_SERVER_INFO` or `&MIDL_STUBLESS_PROXY_INFO` (`NULL` on x86 DCE) |
| `+0x90` | 8 | 8 | `const void*` | `pExprInfo` | `NULL` |

- **`Version = 0xa0000`**: Mandatory whenever `[system_handle]` is present (older values like `0x50002` or `0x60000` fail with `RPC_X_WRONG_STUB_VERSION` / `1829`). Standardizing on `0xa0000` for Windows 10+ targets is recommended.
- **`mFlags = 0x2000001`**: Bit 0 (`0x1`) enables `-robust` extended descriptors; bit 25 (`0x02000000`) marks `ProxyServerInfo` valid for NDR64/Dual dispatch.
- **Buffer Ownership**: Server-allocated `[out]` buffers (`MustFree = 1`) are automatically freed via `pfnFree` after response marshaling completes; server managers must allocate them using the same allocator registered in `pfnAllocate`. Clients receive `[out]` buffers allocated via `pfnAllocate` and must free them via `pfnFree`.
- **Custom Allocator Contract (`pfnAllocate` / `pfnFree`)**: Each `MIDL_STUB_DESC` maintains isolated `pfnAllocate`/`pfnFree` callbacks without requiring global `MIDL_user_*` symbols; on 64-bit Windows, `NdrAllocate` requests `ALIGN_UP(n, 8) + 24` bytes and actively writes the 24-byte rollback trailer, never re-aligns returned pointers (requiring `>= 16 B` alignment), and invokes `pfnFree` synchronously on the worker thread calling `RpcAsyncCompleteCall` for both `[in]` and `[out]` buffers (see [03_ncalrpc_runtime_and_design.md](03_ncalrpc_runtime_and_design.md) §3.4).

### 2.6 Dual-Syntax Server Wiring Topology

```mermaid
flowchart LR
    IfSpec["RPC_SERVER_INTERFACE (96 B)\nTransferSyntax=DCE v2.0\nFlags=0x06000000"]
    IfSpec -->|DispatchTable| DceDisp["RPC_DISPATCH_TABLE (DCE)\nSync: NdrServerCall2\nAsync: NdrAsyncServerCall"]
    IfSpec -->|InterpreterInfo| SrvInfo["MIDL_SERVER_INFO (64 B)\npTransferSyntax=NDR64 v1.0\nnCount=2"]
    SrvInfo -->|pStubDesc| StubDesc["MIDL_STUB_DESC (152 B)\nVersion=0xa0000\nmFlags=0x2000001\nRundownRoutines"]
    SrvInfo -->|DispatchTable| MgrTbl["SERVER_ROUTINE[]\nShared Manager Callbacks"]
    SrvInfo -->|pSyntaxInfo| Syn0["MIDL_SYNTAX_INFO[0] (DCE)\nDispatchTable=DceDisp\nProcString / Offset / TypeString"]
    SrvInfo -->|pSyntaxInfo| Syn1["MIDL_SYNTAX_INFO[1] (NDR64)\nDispatchTable=Ndr64Disp\nFmtStringOffset=(uint16_t*)Ndr64ProcTable"]
    Syn1 -->|DispatchTable| Ndr64Disp["RPC_DISPATCH_TABLE (NDR64)\nSync: NdrServerCallAll\nAsync: Ndr64AsyncServerCallAll"]
    Syn1 -->|Ndr64ProcTable| ProcTree["NDR64_PROC_FORMAT Struct Tree\npack(8)"]
```

### 2.7 Complete `rpcrt4.dll` Entrypoint Matrix (`[SDK]` `shared\rpcndr.h` + `[MIDL]`)

| Role | Call Mode | Syntax Mode / Target Arch | Required Entrypoint | C ABI Signature (`shared\rpcndr.h`) |
|---|---|---|---|---|
| **Server** | Sync | **Dual-Syntax** (`nCount >= 2`) — NDR64 lane | **`NdrServerCallAll`** | `void __stdcall NdrServerCallAll(PRPC_MESSAGE pRpcMsg)` (L3289) |
| **Server** | Sync | **NDR64-Only** (`nCount == 1`) | **`NdrServerCallNdr64`** | `void __stdcall NdrServerCallNdr64(PRPC_MESSAGE pRpcMsg)` (L3296) |
| **Server** | Sync | **DCE NDR** (Dual server DCE lane or x86 server) | **`NdrServerCall2`** | `void __stdcall NdrServerCall2(PRPC_MESSAGE pRpcMsg)` (L2724) |
| **Server** | `[async]` | **Dual-Syntax** (`nCount >= 2`) — NDR64 lane | **`Ndr64AsyncServerCallAll`** | `void __stdcall Ndr64AsyncServerCallAll(PRPC_MESSAGE pRpcMsg)` (L3239) |
| **Server** | `[async]` | **NDR64-Only** (`nCount == 1`) | **`Ndr64AsyncServerCall64`** | `void __stdcall Ndr64AsyncServerCall64(PRPC_MESSAGE pRpcMsg)` (L3232) |
| **Server** | `[async]` | **DCE NDR** (Dual server DCE lane or x86 server) | **`NdrAsyncServerCall`** | `void __stdcall NdrAsyncServerCall(PRPC_MESSAGE pRpcMsg)` (L2673) |
| **Client** | Sync | **x64 / ARM64 / ARM64EC** (Dual or NDR64-only) | **`NdrClientCall3`** | `CLIENT_CALL_RETURN __cdecl NdrClientCall3(MIDL_STUBLESS_PROXY_INFO *pProxyInfo, uint32_t nProcNum, void *pReturnValue, ...)` (L3185) |
| **Client** | `[async]` | **x64 / ARM64 / ARM64EC** (Dual or NDR64-only) | **`Ndr64AsyncClientCall`** | `CLIENT_CALL_RETURN __cdecl Ndr64AsyncClientCall(MIDL_STUBLESS_PROXY_INFO *pProxyInfo, uint32_t nProcNum, void *pReturnValue, ...)` (L3193) |
| **Client** | Sync | **x86 (32-bit / WoW64)** DCE NDR | **`NdrClientCall4`** (**mandatory**; avoid `NdrClientCall2`) | `CLIENT_CALL_RETURN __cdecl NdrClientCall4(const MIDL_STUB_DESC *pStubDesc, const uint8_t *pFormat, ...)` (L2597) |
| **Client** | `[async]` | **x86 (32-bit / WoW64)** DCE NDR | **`NdrAsyncClientCall2`** (**mandatory**; avoid `NdrAsyncClientCall`) | `CLIENT_CALL_RETURN __cdecl NdrAsyncClientCall2(const MIDL_STUB_DESC *pStubDesc, const uint8_t *pFormat, ...)` (L2604) |

- **`*All` vs. `*Ndr64` / `*64`**: Dual-Syntax (`nCount >= 2`) servers must use `NdrServerCallAll` and `Ndr64AsyncServerCallAll`; single-syntax NDR64 (`nCount == 1`) servers use `NdrServerCallNdr64` and `Ndr64AsyncServerCall64`. (`Ndr64AsyncServerCall` L3217 and `NdrServerCall3` L3304 are not emitted by MIDL 8.x for raw RPC stubs.)
- **Mandatory `NdrClientCall4` / `NdrAsyncClientCall2` on `x86`**: Legacy `NdrClientCall2` / `NdrAsyncClientCall` inspect the caller's stack frame directly and break under optimizing compilers that omit frame pointers or inline call sites (see [01_dce_ndr_protocol.md](01_dce_ndr_protocol.md)). Always use `NdrClientCall4` / `NdrAsyncClientCall2` on `x86` regardless of whether `[system_handle]` is used.
- **`LONG_PTR` reply slot for `RpcAsyncCompleteCall`**: Even when an `[async]` procedure returns a 32-bit `HRESULT` (`int32_t`), pass the address of a pointer-sized signed integer (`intptr_t` / `LONG_PTR`: 8 bytes on 64-bit, 4 bytes on 32-bit) as `pReply` to `RpcAsyncCompleteCall(pAsync, &reply)`.
- **`MIDL2440`**: Compiling an `[async]` interface with `/protocol ndr64` produces `warning MIDL2440 : async interface supports NDR64 only...`; Dual-Syntax servers avoid this restriction.

### 2.8 Cross-Language FFI & Runtime-Binding Contract

Targeting Windows `rpcrt4.dll` from C, C++, Go, Rust, Zig, C#, or any other systems/managed language requires honoring five OS-level ABI contracts:

1. **Static or Unmanaged Pinned Descriptor Graphs**:
   - The wiring structs (`RPC_SERVER_INTERFACE` ↔ `MIDL_SERVER_INFO` ↔ `MIDL_STUB_DESC` ↔ `MIDL_SYNTAX_INFO[]`) and the entire NDR64 descriptor DAG (`NDR64_PROC_FORMAT` → `NDR64_PARAM_FORMAT` → `NDR64_POINTER_FORMAT` → arrays/expressions) are linked by raw native pointers (`void*`) that `rpcrt4.dll` reads directly during calls and interface registration.
   - These structs **must never live on a moving or garbage-collected heap** (such as a Go GC heap or .NET managed heap) and must never be copied/moved in memory after cross-pointers are initialized. Place them either in static read-only data (`.rdata` / `static const` in C/C++/Rust/Zig) or inside a single OS-allocated unmanaged buffer (`HeapAlloc` / `VirtualAlloc`) with `pack(8)` layout and manual internal pointer relocation.
2. **Variadic Entrypoint ABI (`NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrClientCall4`, `NdrAsyncClientCall2`)**:
   - **Windows `x64` only (`[API]`)**: The first 4 arguments pass in `RCX`, `RDX`, `R8`, `R9` (with a 32-byte home area on the stack) and subsequent arguments pass in 8-byte stack slots. Therefore, on `x64`, **whenever every variadic RPC argument is an integer or pointer**, calling `NdrClientCall3` / `Ndr64AsyncClientCall` through a fixed-arity FFI declaration (e.g., Go `syscall.SyscallN`, C# `[LibraryImport]`, Rust `extern "C"` fixed-arity shim) is ABI-compatible.
   - **Windows `ARM64EC` — Fixed-Arity FFI Prohibited (`[API]`)**: Although ARM64EC reuses x64 NDR64 descriptors, its calling convention diverges sharply between normal and variadic functions. Normal ARM64EC functions pass up to 8 arguments in `x0`–`x7`, whereas **variadic (`...`)** ARM64EC functions pass only the first 4 arguments in `x0`–`x3` (including FP/SIMD arguments in GP registers), place argument 5+ on the stack, and pass **`x4` = pointer to the first in-stack argument** and **`x5` = byte size of the in-stack argument area**. Fixed-arity FFI declarations omit this `x4`/`x5` variadic protocol, corrupt calls to `NdrClientCall3` / `Ndr64AsyncClientCall`, and **MUST NOT** be used on ARM64EC—call through a true C variadic declaration or compiled C shim instead.
   - **Floating-point & `x86` caveats (`[API]`)**: On Windows `x64`, passing `float` or `double` to a C variadic (`...`) function requires duplicating the value into both the corresponding XMM register and GP register; fixed-arity FFI declarations will **not** do this and will corrupt floating-point arguments. On `x86`, `NdrClientCall4` / `NdrAsyncClientCall2` use `__cdecl` stack slots (4 bytes per slot; `int64_t` takes 8 bytes; single-precision IEEE-754 `float` must be passed as its raw 32-bit unsigned integer bit pattern so C varargs default promotion to `double` does not widen it to 8 bytes). When floating-point variadic parameters, ARM64EC targets, or strict varargs portability are needed from non-C languages, call through a tiny C varargs shim.
3. **Win32 Structured Exception Handling (SEH) Fault Reporting**:
   - By default, `rpcrt4.dll` reports transport, timeout, security, and stub errors (`RPC_S_SERVER_UNAVAILABLE = 1722`, `ERROR_ACCESS_DENIED = 5`, `RPC_X_NULL_REF_POINTER = 1780`, `RPC_X_BAD_STUB_DATA = 1783`) by raising a **Win32 Structured Exception (SEH)** out of `NdrClientCall3` / `Ndr64AsyncClientCall` / `NdrClientCall4`.
   - **C (`[API]`)**: Wrap the call in `RpcTryExcept { ... } RpcExcept(RpcExceptionFilter(RpcExceptionCode())) { status = RpcExceptionCode(); } RpcEndExcept` (equivalently `__try { ... } __except (RpcExceptionFilter(RpcExceptionCode())) { status = RpcExceptionCode(); }`). `RpcExceptionFilter` returns `EXCEPTION_CONTINUE_SEARCH` for fatal faults (`STATUS_ACCESS_VIOLATION`, `STATUS_STACK_OVERFLOW`, `STATUS_IN_PAGE_ERROR`, etc.) so fatal process crashes are never swallowed while non-fatal RPC exceptions are caught cleanly.
   - **C++ (`[RECOMMENDED]`)**: Isolate the `RpcTryExcept` / `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))` block inside a plain C / trivially-destructible wrapper function that contains no C++ locals or parameters with non-trivial destructors.
   - **Non-SEH languages (Go, Rust, Zig, C#)**: `[OBSERVED]` Managed `try/catch` or Go `defer recover()` cannot safely catch Win32 SEH faults from `rpcrt4.dll`. In **Go**, `RaiseException` inside `rpcrt4.dll` bypasses both `defer recover()` and `debug.SetPanicOnFault(true)`—Go's runtime vectored continue handler (VCH) prints the exception code and stack trace and terminates the process with **exit code `2`**—and Go's Plan 9 assembler cannot emit custom Windows `x64` `.xdata` SEH scopes. Consequently, pure `CGO_ENABLED=0` Go (and other languages without native `.xdata` SEH frames) must encode **`[comm_status, fault_status]`** (`HandlesExceptions = 1` + `MIDL_STUB_DESC.CommFaultOffsets`, Section 3.6) as the pure in-process fault-handling path; otherwise, callers must invoke `NdrClientCall3` through a tiny C (`RpcTryExcept` / `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))`) trampoline (`cgo`, helper DLL, or static C shim) that returns `RPC_STATUS` as a plain integer.
4. **C-ABI Callbacks & Allocators**:
   - `MIDL_STUB_DESC.pfnAllocate`, `pfnFree`, `SERVER_ROUTINE`, and `NDR_RUNDOWN` all use the standard Windows C API calling convention (`__RPC_API` = `__stdcall` on `x86`, standard Windows x64/ARM64 ABI on 64-bit). Avoid defining global `extern "C" MIDL_user_allocate` / `MIDL_user_free` symbols in shared libraries; pass private function pointers directly in `MIDL_STUB_DESC`.
   - Foreign languages bind these via their native C-ABI callback mechanism (e.g., C function pointer, Rust `extern "system" fn`, Zig `callconv(.winapi)`, Go `syscall.NewCallback`, C# `[UnmanagedCallersOnly]`).
   - **Go `syscall.NewCallback` constraints**: Every Go callback passed to `syscall.NewCallback` must return `uintptr` (even for C `void` signatures such as `pfnFree` or `NDR_RUNDOWN`), the Go runtime enforces a fixed process-wide limit of **2,000** callbacks (allocate once per allocator/interface rather than per call), and a `pfnAllocate` callback invoked re-entrantly during `NdrClientCall3` must return OS unmanaged memory (e.g., `HeapAlloc`) rather than Go GC-managed pointers.
5. **Scope Boundary: `rpcrt4.dll` Local Descriptor ABI vs. Pure-Language Wire Codecs**:
   - **Sections 2, 3, and 6** specify the Windows **`rpcrt4.dll` runtime descriptor ABI** required for MIDL-free `ncalrpc` (local ALPC, kernel `[system_handle]` duplication, ALPC `[context_handle]` rundown).
   - **Sections 4 and 5** specify the **NDR64 type system, `FC64_*` semantics, and wire serialization rules** (`[MS-RPCE]`), which apply directly to pure-language NDR64 wire codecs (such as Go, Rust, or Python RPC clients/servers communicating over `ncacn_ip_tcp` or `ncacn_np` without calling `rpcrt4.dll`).

---

## 3. NDR64 Procedure Descriptor Binary Layouts and Bitmasks

**Every NDR64 descriptor struct uses `pack(8)` (`#pragma pack(push, 8)` / 8-byte maximum member alignment).** A procedure descriptor is one contiguous memory block:

```
+---------------------------------------------------+ offset 0
| NDR64_PROC_FORMAT                   (24 bytes)    |
+---------------------------------------------------+ offset 24
| NDR64_BIND_AND_NOTIFY_EXTENSION     (8 bytes)     | <-- present when HasOtherExtensions=1, ExtensionSize=8
+---------------------------------------------------+ offset 32
| NDR64_PARAM_FORMAT[0]               (16 bytes)    |
| NDR64_PARAM_FORMAT[1]               (16 bytes)    |
| ...                                               |
| NDR64_PARAM_FORMAT[NumberOfParams-1](16 bytes)    |
+---------------------------------------------------+
| [Native ARM64 only]                               | <-- present when HasArmParamLayout=1
| ARM Register Placement Data         (variable)    |
+---------------------------------------------------+
```

### 3.1 `NDR64_PROC_FORMAT` (`um\ndr64types.h:120–130`) — `sizeof == 24`, `align == 4`

| Offset | Size | Align | C99 Type | Field | Description |
|---:|---:|---:|---|---|---|
| `+0x00` | 4 | 4 | `uint32_t` | `Flags` | Bitmask built from `NDR64_PROC_FLAGS` (Section 3.2) |
| `+0x04` | 4 | 4 | `uint32_t` | `StackSize` | Total argument + return stack frame size (multiple of 8 on 64-bit) |
| `+0x08` | 4 | 4 | `uint32_t` | `ConstantClientBufferSize` | Precomputed client-to-server constant buffer size (bytes) |
| `+0x0C` | 4 | 4 | `uint32_t` | `ConstantServerBufferSize` | Precomputed server-to-client constant buffer size (bytes) |
| `+0x10` | 2 | 2 | `uint16_t` | `RpcFlags` | `NDR64_RPC_FLAGS` bitmask (Section 3.3; usually `0`) |
| `+0x12` | 2 | 2 | `uint16_t` | `FloatDoubleMask` | Floating-point argument mask (usually `0`) |
| `+0x14` | 2 | 2 | `uint16_t` | `NumberOfParams` | Number of `NDR64_PARAM_FORMAT` entries (excludes explicit `handle_t` & `PRPC_ASYNC_STATE`; includes return value & `[context_handle]`) |
| `+0x16` | 2 | 2 | `uint16_t` | `ExtensionSize` | Byte size of extension following header (`8` with bind/notify extension; `0` if none) |

#### `[RECOMMENDED]` Conservative Upper-Bound Invariant for `ConstantClientBufferSize` / `ConstantServerBufferSize`

`ConstantClientBufferSize` covers `[in]` / `[in,out]` parameters; `ConstantServerBufferSize` covers `[out]` / `[in,out]` parameters plus the return value. When `ClientMustSize = 0` or `ServerMustSize = 0`, `rpcrt4.dll` skips dynamic sizing and allocates the marshaling buffer directly using this value; underestimating causes heap corruption, whereas overestimating slightly does not affect the transmitted `BufferLength`.

This formula defines a **safe upper-bound invariant** ($\text{Generated} \ge \text{MIDL exact}$) rather than exact byte parity with `midl.exe`'s tighter internal alignment packing:

$$\text{ConstBuf} = \sum_{p \in \text{FixedParams}} \text{UpperBound}(p)$$

| Fixed Parameter Category | Conservative $\text{UpperBound}(p)$ | Rationale (NDR64 wire size + worst-case alignment padding) |
|---|---|---|
| Scalar base type (`[in]` value, `[out]` simple ref, or return: `byte`–`uint64`/`double`/`HRESULT`) | **`16` bytes** (min `8` B/param + `8` B margin for contiguous scalars) | Up to 8 B value + up to 8 B alignment padding |
| Fixed referent-ID slot of a top-level `[unique]` / `[ptr]` pointer to variable data | **`16` bytes** | 8 B referent ID + up to 8 B alignment padding |
| `[context_handle]` (`[in]`, `[out]`, or `[in,out]`) | **`60` bytes** | 20 B wire handle + alignment & runtime headroom (matches MIDL's `60` B output) |
| Fixed-size structure or fixed-size array | **`AlignUp(wire_size, 8) + 8` bytes** | Wire size + up to 8 B leading alignment padding |
| Variable portion of `MustSize = 1` parameters (`[size_is]` array, `[string]`, `[system_handle]`) | **`0` bytes** *(must set `ClientMustSize = 1` / `ServerMustSize = 1`)* | Dynamic sizing pass adds the exact runtime byte count |

> **Safety Invariant vs. `midl.exe` Exact Output**: On Section 6.1's `AsyncWork` (`[in] PIPC_CTX` + two `[in] uint32_t` + conformant `[in]` buffer), this conservative bound yields **`92` bytes** (`60 + 16 + 16 + 0`), whereas `midl.exe 8.01.0628` emits **`52` bytes** (`[MIDL]`, Section 6.2 `__midl_frag21`). Under the three-tier verification criteria in [04_specifications_and_references.md](04_specifications_and_references.md) (Playbook A: *Exact Match* / *Semantic Equivalence* / *Safety Invariant*), `ConstantClientBufferSize` and `ConstantServerBufferSize` are validated as **safety invariants** ($\ge$ `midl.exe`'s exact value) rather than exact byte equality.

### 3.2 `NDR64_PROC_FLAGS` Bit-Position & Hex-Mask Table (`uint32_t`, `um\ndr64types.h:78–102`)

Construct `NDR64_PROC_FORMAT.Flags` in any language by bitwise-ORing these exact masks (no C bitfield compiler dependency required):

`HandleType` enum values (bits 0..2): `0` = `NDR64_FC_EXPLICIT_HANDLE`, `1` = `NDR64_FC_BIND_GENERIC`, `2` = `NDR64_FC_BIND_PRIMITIVE`, `3` = `NDR64_FC_AUTO_HANDLE`, `4` = `NDR64_FC_CALLBACK_HANDLE`, `5` = `NDR64_FC_NO_HANDLE`.

| Bit(s) | Width | Hex Mask | Shift | SDK Field Name | Semantics |
|---:|---:|---|---:|---|---|
| 0..2 | 3 | `0x00000007` | `<< 0` | `HandleType` | Binding handle kind (`0` for explicit `handle_t` or `[context_handle]`) |
| 3..5 | 3 | `0x00000038` | `<< 3` | `ProcType` | Procedure category (`0` for standard RPC) |
| 6..7 | 2 | `0x000000C0` | `<< 6` | `IsInterpreted` | Must be **`1`** (value **`0x00000040`**) for NDR64 interpreted stubs |
| 8 | 1 | `0x00000100` | `<< 8` | `IsObject` | `1` for Component Object Model / Distributed Component Object Model (COM/DCOM) `[object]`; `0` for raw RPC |
| 9 | 1 | `0x00000200` | `<< 9` | `IsAsync` | **DCOM `[async_uuid]` only.** For raw RPC `[async]`, **MUST be `0`** |
| 10 | 1 | `0x00000400` | `<< 10` | `IsEncode` | Type serialization `[encode]` (`0` for standard RPC) |
| 11 | 1 | `0x00000800` | `<< 11` | `IsDecode` | Type serialization `[decode]` (`0` for standard RPC) |
| 12 | 1 | `0x00001000` | `<< 12` | `UsesFullPtrPackage` | `1` if `[ptr]` full pointers are present |
| 13 | 1 | `0x00002000` | `<< 13` | `UsesRpcSmPackage` | `1` if `[enable_allocate]` / `RpcSmAllocate` is used |
| 14 | 1 | `0x00004000` | `<< 14` | `UsesPipes` | `1` if RPC `pipe` parameters are present |
| 15..16 | 2 | `0x00018000` | `<< 15` | `HandlesExceptions` | `0` = SEH propagates to caller; **`1` (`0x00008000`)** = `[comm_status]` and/or `[fault_status]` active via `MIDL_STUB_DESC.CommFaultOffsets` (Section 3.6) |
| 17 | 1 | `0x00020000` | `<< 17` | `ServerMustSize` | `1` if any `[out]` parameter has `MustSize = 1` |
| 18 | 1 | `0x00040000` | `<< 18` | `ClientMustSize` | `1` if any `[in]` parameter has `MustSize = 1` |
| 19 | 1 | `0x00080000` | `<< 19` | `HasReturn` | `1` for non-`void` return value |
| 20 | 1 | `0x00100000` | `<< 20` | `HasComplexReturn` | `1` for non-scalar return value |
| 21 | 1 | `0x00200000` | `<< 21` | `ServerHasCorrelation` | `1` if `[in]` unmarshaling performs correlation checks (`[size_is]`/`[length_is]`/`[switch_is]`) |
| 22 | 1 | `0x00400000` | `<< 22` | `ClientHasCorrelation` | `1` if `[out]` unmarshaling performs correlation checks |
| 23 | 1 | `0x00800000` | `<< 23` | `HasNotify` | `1` if `[notify]` / `[notify_flag]` is used |
| 24 | 1 | `0x01000000` | `<< 24` | `HasOtherExtensions` | `1` when `NDR64_BIND_AND_NOTIFY_EXTENSION` (`ExtensionSize = 8`) follows header |
| 25 | 1 | `0x02000000` | `<< 25` | `HasBigByValueParam` | `1` if any by-value parameter exceeds 8 bytes |
| 26 | 1 | `0x04000000` | `<< 26` | `HasArmParamLayout` | `1` on native ARM64 (`_M_ARM64`) when ARM register placement trailer is present |
| 27..31 | 5 | `0xF8000000` | `<< 27` | `Reserved` | Must be `0` |

- **Common values**: `0x016e0040` = `IsInterpreted | ServerMustSize | ClientMustSize | HasReturn | ServerHasCorrelation | ClientHasCorrelation | HasOtherExtensions`; `0x01000040` = `IsInterpreted | HasOtherExtensions`.

### 3.3 `NDR64_RPC_FLAGS` Bitmask (`uint16_t`, `um\ndr64types.h:104–117`)

| Bit(s) | Mask | SDK Field Name | Notes |
|---:|---|---|---|
| 0 | `0x0001` | `Idempotent` | Datagram RPC |
| 1 | `0x0002` | `Broadcast` | Datagram RPC |
| 2 | `0x0004` | `Maybe` | Datagram RPC |
| 4 | `0x0010` | `HasGuarantee` | Guarantee flag |
| 8 | `0x0100` | `Message` | Message call |
| 13 | `0x2000` | `InputSynchronous` | Input-synchronous |
| 14 | `0x4000` | `Asynchronous` | RPC message async flag |
| 15 | `0x8000` | `WinrtRemoteAsync` | Windows Runtime (WinRT) remote async |

*(Unused bits are reserved `0`. Standard `ncalrpc` sync and raw `[async]` calls set `RpcFlags = 0x0000`.)*

### 3.4 `NDR64_BIND_AND_NOTIFY_EXTENSION` (`um\ndr64types.h:198–239`) — `sizeof == 8`, `align == 2`

| Offset | Size | Align | C99 Type | Field (`Primitive` / `Generic` / `Context`) | Notes |
|---:|---:|---:|---|---|---|
| `+0x00` | 1 | 1 | `uint8_t` | `HandleType` | `0x72` (`FC64_BIND_PRIMITIVE`), `0x71` (`FC64_BIND_GENERIC`), `0x70` (`FC64_BIND_CONTEXT`) |
| `+0x01` | 1 | 1 | `uint8_t` | `Flags` | Primitive: `0` (`0x80` if via ptr); Context: `NDR64_CONTEXT_HANDLE_FLAGS` (e.g., `[in]=0x40`, `[in]+NoSerialize=0x44` or `0x4c`) |
| `+0x02` | 2 | 2 | `uint16_t` | `StackOffset` | Sync: `0` / raw `[async]`: **`8`** (immediately after `PRPC_ASYNC_STATE` at offset `0`) |
| `+0x04` | 2 | 2 / 1+1 | `uint16_t` / `uint8_t[2]` | Primitive: `Reserved (0)` / Generic: `{RoutineIndex, Size}` / Context: `{RoutineIndex, Ordinal(0)}` | `RoutineIndex` indexes `apfnNdrRundownRoutines` for context handles |
| `+0x06` | 2 | 2 | `uint16_t` | `NotifyIndex` | Index into `NotifyRoutineTable` (`0` if unused) |

> **SDK Header Typing Note**: In `<ndr64types.h>`, `NDR64_BIND_AND_NOTIFY_EXTENSION.Binding` is declared using the 5-field `NDR64_BIND_CONTEXT` aggregate layout (`{ uint8_t HandleType; uint8_t Flags; uint16_t StackOffset; uint8_t RoutineIndex; uint8_t Ordinal; }`) regardless of whether the handle is primitive, generic, or context, followed by `uint16_t NotifyIndex`.
>
> **Raw RPC `[async]` Shift & `NoSerialize (0x04)`**:
> - In a raw `[async]` procedure, `PRPC_ASYNC_STATE` occupies stack offset `0`, so `Binding.StackOffset` is **`8`** and every subsequent parameter shifts by `+8` bytes.
> - Because `rpcrt4.dll` serializes calls on a `[context_handle]` by default, executing multiple `[async]` calls concurrently on the same context handle without head-of-line (HoL) blocking requires setting **`NoSerialize` (`0x04`)** in **both** `NDR64_BIND_CONTEXT.Flags` and `NDR64_CONTEXT_HANDLE_FORMAT.ContextFlags` (Section 4.6).

### 3.5 `NDR64_PARAM_FORMAT` (`sizeof == 16`, `align == 8`) & `NDR64_PARAM_FLAGS` (`uint16_t`, `um\ndr64types.h:132–158`)

#### `NDR64_PARAM_FORMAT` Binary Layout

| Offset | Size | Align | C99 Type | Field | Description |
|---:|---:|---:|---|---|---|
| `+0x00` | 8 | 8 | `const void*` | `Type` | Pointer to type descriptor |
| `+0x08` | 2 | 2 | `uint16_t` | `Attributes` | `NDR64_PARAM_FLAGS` bitmask (table below) |
| `+0x0A` | 2 | 2 | `uint16_t` | `Reserved` | `0` |
| `+0x0C` | 4 | 4 | `uint32_t` | `StackOffset` | Byte offset within parameter stack frame |

#### `NDR64_PARAM_FLAGS` Bit-Position & Hex-Mask Table (`uint16_t`)

| Bit(s) | Width | Hex Mask | SDK Field Name | Semantics |
|---:|---:|---|---|---|
| 0 | 1 | `0x0001` | `MustSize` | Requires dynamic sizing pass |
| 1 | 1 | `0x0002` | `MustFree` | Requires post-call server free pass |
| 2 | 1 | `0x0004` | `IsPipe` | RPC `pipe` parameter |
| 3 | 1 | `0x0008` | `IsIn` | `[in]` |
| 4 | 1 | `0x0010` | `IsOut` | `[out]` |
| 5 | 1 | `0x0020` | `IsReturn` | Return value slot |
| 6 | 1 | `0x0040` | `IsBasetype` | Scalar base type (`Type` points to 1-byte `FC64_*`) |
| 7 | 1 | `0x0080` | `IsByValue` | Passed by value (not via pointer) |
| 8 | 1 | `0x0100` | `IsSimpleRef` | Top-level `[ref]` optimization (`Type` points directly to pointee, omitting `FC64_RP`) |
| 9 | 1 | `0x0200` | `IsDontCallFreeInst` | Suppresses `free_inst` for `user_marshal` |
| 10 | 1 | `0x0400` | `SaveForAsyncFinish` | DCOM async finish save flag |
| 11 | 1 | `0x0800` | `IsPartialIgnore` | `[partial_ignore]` |
| 12 | 1 | `0x1000` | `IsForceAllocate` | `[force_allocate]` |
| 13..14 | 2 | `0x6000` | `Reserved` | Must be `0` |
| 15 | 1 | `0x8000` | `UseCache` | Allows server stack/cache allocation for small `[out]` slot |

#### Canonical `NDR64_PARAM_FLAGS` Hex Values

| Interface Definition Language (IDL) Parameter Pattern | Hex `Attributes` | Flag Breakdown | `Type` Target |
|---|---|---|---|
| `[in] uint32_t n` | `0x00C8` | `IsIn \| IsBasetype \| IsByValue` | `FC64_INT32` (1 B) |
| `[in, range(0,N)] uint32_t n` | `0x0088` | `IsIn \| IsByValue` (`IsBasetype = 0`!) | `NDR64_RANGE_FORMAT` |
| `[in, string] const uint16_t* s` (implicit `[ref]`) | `0x010B` | `MustSize \| MustFree \| IsIn \| IsSimpleRef` | `NDR64_CONFORMANT_STRING_FORMAT` (direct) |
| `[in, size_is(n)] const uint8_t* p` (implicit `[ref]`) | `0x010B` | `MustSize \| MustFree \| IsIn \| IsSimpleRef` | `NDR64_CONF_ARRAY_HEADER_FORMAT` (direct) |
| `[in, unique, size_is(n)] const uint8_t* p` | `0x000B` | `MustSize \| MustFree \| IsIn` (`IsSimpleRef = 0`) | `NDR64_POINTER_FORMAT(FC64_UP)` → array |
| `[in, system_handle(sh_event)] HANDLE h` | `0x008B` | `MustSize \| MustFree \| IsIn \| IsByValue` | `NDR64_SYSTEM_HANDLE_FORMAT` |
| `[out, system_handle(sh_*, access)] HANDLE* outH` | `0x8113` | `MustSize \| MustFree \| IsOut \| IsSimpleRef \| UseCache` *(proc `ServerMustSize = 1` required)* | `NDR64_SYSTEM_HANDLE_FORMAT` (direct) |
| `[out] uint32_t* outN` | `0x8150` | `IsOut \| IsBasetype \| IsSimpleRef \| UseCache` | `FC64_INT32` (1 B) |
| `[out, size_is(,*outN)] uint8_t** outP` | `0x8013` | `MustSize \| MustFree \| IsOut \| UseCache` | `NDR64_POINTER_FORMAT(FC64_RP, 0x14)` → `FC64_UP(0x20)` → array |
| `[out] PIPC_CTX* outCtx` | `0x0110` | `IsOut \| IsSimpleRef` | `NDR64_CONTEXT_HANDLE_FORMAT` |
| `[in] PIPC_CTX ctx` | `0x0008` | `IsIn` (`IsByValue = 0`!) | `NDR64_CONTEXT_HANDLE_FORMAT` |
| `[in, out] PIPC_CTX* ctx` | `0x0118` | `IsIn \| IsOut \| IsSimpleRef` | `NDR64_CONTEXT_HANDLE_FORMAT` |
| Return value `int32_t` / `HRESULT` | `0x00F0` | `IsOut \| IsReturn \| IsBasetype \| IsByValue` | `FC64_INT32` (1 B) |
| `[comm_status, fault_status]` return `error_status_t` | `0x00F0` | `IsOut \| IsReturn \| IsBasetype \| IsByValue` | `FC64_ERROR_STATUS_T` (`0x13`, 1 B) |
| `[out, comm_status, fault_status] error_status_t* pStatus` | `0x8150` | `IsOut \| IsBasetype \| IsSimpleRef \| UseCache` | `FC64_ERROR_STATUS_T` (`0x13`, 1 B) |

> **Empty (0-Byte) Array Contract for `[ref]` vs. `[unique]` Pointers**:  
> For an implicit `[ref]` array (`[in, size_is(n)]`, `IsSimpleRef = 1`), passing `NULL` raises `RPC_X_NULL_REF_POINTER (1780)` even when `n == 0`. Callers must pass the address of a static 1-byte non-null dummy sentinel (e.g., `static const uint8_t kEmpty = 0; &kEmpty`) when `n == 0`. Conversely, `[in, unique, size_is(n)]` and the inner pointer of `[out, size_is(,*outN)] uint8_t** outP` use `FC64_UP` (`Flags = 0x20: maybenull_sizeis`), so `NULL` is legal for 0 bytes; callers must still zero-initialize `*outP = NULL` before the call.

### 3.6 `[comm_status]` / `[fault_status]` Binary ABI (`COMM_FAULT_OFFSETS` & `FC64_ERROR_STATUS_T`)

For languages that cannot safely install Windows `x64` `.xdata` SEH frames (such as pure `CGO_ENABLED=0` Go, Rust, Zig, or C# without a C SEH shim), `[comm_status]` and `[fault_status]` instruct `rpcrt4.dll` to catch its own internal SEH exceptions inside `NdrClientCall3` / `Ndr64AsyncClientCall` and deliver the Win32/RPC status code by value.

#### `COMM_FAULT_OFFSETS` Binary Layout (`[SDK]` `shared\rpcndr.h:941–945`) — `sizeof == 4`, `align == 2`

| Offset | Size | Align | C99 Type | Field | Sentinel / Value Semantics (`[MIDL]` `midl.exe 8.01.0628`) |
|---:|---:|---:|---|---|---|
| `+0x00` | 2 | 2 | `int16_t` | `CommOffset` | **`-2` (`0xFFFE`)** = absent (comm SEH propagates); **`-1` (`0xFFFF`)** = write into `error_status_t` return value; **`>= 0`** = stack byte offset of `[out] error_status_t*` parameter |
| `+0x02` | 2 | 2 | `int16_t` | `FaultOffset` | **`-2` (`0xFFFE`)** = absent (fault SEH propagates); **`-1` (`0xFFFF`)** = write into `error_status_t` return value; **`>= 0`** = stack byte offset of `[out] error_status_t*` parameter |

#### Wiring Rules & `[MIDL]` `/protocol all /env amd64` Matrix

1. **Client-Side Wiring (`MIDL_STUB_DESC.CommFaultOffsets`)**:
   - Point `MIDL_STUB_DESC.CommFaultOffsets` (offset `+0x60` on 64-bit, `+0x34` on 32-bit) to a contiguous `COMM_FAULT_OFFSETS[ProcCount]` array indexed directly by `ProcNum` (`0..ProcCount-1`).
   - `[SDK]` `MIDL_SYNTAX_INFO` (`shared\rpcndr.h:1188–1198`; `sizeof == 48` on x86 / `80` on x64) carries **no** separate `CommFaultOffsets` pointer—its final two fields are `pMethodProperties` (offset `40` on x86 / `64` on x64, `NULL`) and `pReserved2` (offset `44` on x86 / `72` on x64, `0`); `rpcrt4.dll` reads `MIDL_STUB_DESC.CommFaultOffsets` for both DCE NDR and NDR64 lanes.
   - Procedures in the same interface that do not use `[comm_status]` or `[fault_status]` must still have an entry **`{ -2, -2 }`** at their `ProcNum` index (with `HandlesExceptions = 0`).
2. **Procedure Flags & Parameter Type**:
   - Set **`NDR64_PROC_FLAGS.HandlesExceptions = 1` (`0x00008000`, bit 15)** for every procedure that uses `[comm_status]`, `[fault_status]`, or both.
   - The target return value or `[out]` parameter has wire type **`FC64_ERROR_STATUS_T` (`0x13`)** (`uint32_t`, 4 bytes on wire): return value uses `Attributes = 0x00F0` (`IsOut | IsReturn | IsBasetype | IsByValue`); `[out] error_status_t*` uses `Attributes = 0x8150` (`IsOut | IsBasetype | IsSimpleRef | UseCache`).
   - Server stubs leave `MIDL_STUB_DESC.CommFaultOffsets = NULL`, match the wire parameter/return signature (returning `RPC_S_OK = 0` or writing `*pStatus = 0` on normal completion), and set `HandlesExceptions = 1` (`0x00008000`) in `NDR64_PROC_FORMAT.Flags`.
3. **`[OBSERVED]` Crash-Free Client Rule (Build `26300` `rpcrt4.dll`)**:
   - Always bind **both** `CommOffset` and `FaultOffset` to avoid uncaught SEH in either category (`[comm_status]` catches transport/binding/security/cancel errors such as `1722`, `5`, `1702`, `1818`; `[fault_status]` catches server/stub faults such as `1780`, `1783`, or server-side exceptions).
   - **Prefer return-value `{ -1, -1 }` over `[out] error_status_t*`**: with `{ -1, -1 }`, `NdrClientCall3` returns the caught status directly in `CLIENT_CALL_RETURN.Simple` even when the binding handle is `NULL` (`1702`) or the endpoint is stopped (`1722`). With an `[out] error_status_t*` parameter, passing a `NULL` status pointer prevents `rpcrt4.dll` from writing the error and causes SEH to re-raise.

| Procedure Pattern (`midl.exe /protocol all /env amd64`) | `NDR64_PROC_FORMAT.Flags` | `COMM_FAULT_OFFSETS` Entry | Target `NDR64_PARAM_FORMAT` (`FC64_ERROR_STATUS_T = 0x13`) |
|---|---|---|---|
| `long PlainCall(handle_t h, uint32_t x)` | `0x01080040` (`HandlesExceptions = 0`) | `{ -2, -2 }` | — |
| `[comm_status, fault_status] error_status_t RetBoth(h, x)` | `0x01088040` (`HandlesExceptions = 1`) | `{ -1, -1 }` | Return: `Attr = 0x00F0`, `StackOffset = 16` |
| `[comm_status] error_status_t RetCommOnly(h, x)` | `0x01088040` (`HandlesExceptions = 1`) | `{ -1, -2 }` | Return: `Attr = 0x00F0`, `StackOffset = 16` |
| `[fault_status] error_status_t RetFaultOnly(h, x)` | `0x01088040` (`HandlesExceptions = 1`) | `{ -2, -1 }` | Return: `Attr = 0x00F0`, `StackOffset = 16` |
| `void ParamBoth(h, x, [out, comm_status, fault_status] error_status_t* pSt)` | `0x01008040` (`HandlesExceptions = 1`) | `{ 16, 16 }` | `pSt`: `Attr = 0x8150`, `StackOffset = 16` |
| `void ParamSeparate(h, x, [out, comm_status] *pComm, [out, fault_status] *pFault)` | `0x01008040` (`HandlesExceptions = 1`) | `{ 16, 24 }` | `pComm`: `0x8150 @ 16`; `pFault`: `0x8150 @ 24` |
| `[async, comm_status, fault_status] error_status_t AsyncBoth(pAsync, h, x)` | `0x01088040` (`HandlesExceptions = 1`) | `{ -1, -1 }` | Return: `Attr = 0x00F0`, `StackOffset = 24` (`+8` shift) |
| `[async] void AsyncParam(pAsync, h, x, [out, comm_status, fault_status] *pSt)` | `0x01008040` (`HandlesExceptions = 1`) | `{ 24, 24 }` | `pSt`: `Attr = 0x8150`, `StackOffset = 24` (`+8` shift) |

---

## 4. NDR64 Type Descriptors, `FC64_*` Opcodes, and Correlation Expressions

> **Warning**: NDR64 format codes (`FC64_*`) use a **completely separate numbering space** from DCE NDR (`FC_*`) — for example, `FC_RP = 0x11` vs. `FC64_RP = 0x20`, `FC_CARRAY = 0x1b` vs. `FC64_CONF_ARRAY = 0x41`, and `FC_LONG = 0x08` vs. `FC64_INT32 = 0x05`. None of the `FC64_*` opcode names are predefined macros in `um\ndr64types.h`; generators define them as `uint8_t` constants.

### 4.1 `FC64_*` Format Code Table (`[MIDL]` `midl.exe 8.01.0628`)

| Category | Symbol | Hex | IDL / Wire Type or Descriptor Struct |
|---|---|---|---|
| **Base Types** | `FC64_ZERO` | `0x00` | No cast (`CastType = 0`) / sentinel |
| | `FC64_UINT8` | `0x01` | Unsigned 8-bit (`unsigned small`, `char`, `unsigned char`) in `NDR64_EXPR_VAR` |
| | `FC64_INT8` | `0x02` | `byte`, `small`, signed/standalone 8-bit integer |
| | `FC64_UINT16` | `0x03` | Unsigned 16-bit (`unsigned short`) in `NDR64_EXPR_VAR` |
| | `FC64_INT16` | `0x04` | `int16_t`, standalone `uint16_t` |
| | `FC64_INT32` | `0x05` | `int32_t`, standalone `uint32_t`, `HRESULT`, **all `enum` types** (`enum16` and `[v1_enum]` alike) |
| | `FC64_UINT32` | `0x06` | Unsigned 32-bit variable/cast in `NDR64_EXPR_VAR` / `NDR64_EXPR_OPERATOR` |
| | `FC64_INT64` | `0x07` | `int64_t`, standalone `uint64_t`, **`__int3264`**, **`unsigned __int3264`** |
| | `FC64_UINT64` | `0x08` | 64-bit pointer variable in `NDR64_EXPR_VAR` |
| | `FC64_FLOAT32` | `0x0b` | IEEE 754 `float` |
| | `FC64_FLOAT64` | `0x0c` | IEEE 754 `double` |
| | `FC64_CHAR` | `0x10` | ASCII character `char` |
| | `FC64_WCHAR` | `0x11` | UTF-16LE 2-byte character |
| | `FC64_ERROR_STATUS_T` | `0x13` | `error_status_t` |
| | `FC64_POINTER` | `0x14` | Embedded pointer slot marker inside structure member layout |
| **Pointers** | `FC64_RP` | `0x20` | `[ref]` pointer (`NDR64_POINTER_FORMAT`) |
| | `FC64_UP` | `0x21` | `[unique]` pointer (`NDR64_POINTER_FORMAT`) |
| | `FC64_OP` | `0x22` | COM object `[unique]` pointer (`NDR64_POINTER_FORMAT`) |
| | `FC64_FP` | `0x23` | `[ptr]` full pointer (`NDR64_POINTER_FORMAT`) |
| **Structures** | `FC64_STRUCT` | `0x30` | Simple structure without padding/pointers (`NDR64_STRUCTURE_HEADER_FORMAT`) |
| | `FC64_PSTRUCT` | `0x31` | Simple structure with pointers (`NDR64_STRUCTURE_HEADER_FORMAT`) |
| | `FC64_CONF_STRUCT` | `0x32` | Structure with trailing conformant array (`NDR64_CONF_STRUCTURE_HEADER_FORMAT`) |
| | `FC64_CONF_PSTRUCT` | `0x33` | Conformant structure with pointers (`NDR64_CONF_STRUCTURE_HEADER_FORMAT`) |
| | `FC64_BOGUS_STRUCT` | `0x34` | Complex structure (`NDR64_BOGUS_STRUCTURE_HEADER_FORMAT`) |
| | `FC64_FORCED_BOGUS_STRUCT` | `0x35` | Forced complex structure emitted when internal/trailing padding or pointers exist |
| | `FC64_CONF_BOGUS_STRUCT` | `0x36` | Conformant complex structure (`NDR64_CONF_BOGUS_STRUCTURE_HEADER_FORMAT`) |
| | `FC64_FORCED_CONF_BOGUS_STRUCT` | `0x37` | Forced conformant complex structure emitted for padded or pointer-bearing conformant structs (`NDR64_CONF_BOGUS_STRUCTURE_HEADER_FORMAT`) |
| **System Handle** | **`FC64_SYSTEM_HANDLE`** | **`0x3c`** | `[system_handle(sh_*, access)]` (`NDR64_SYSTEM_HANDLE_FORMAT`) — same hex `0x3c` as DCE |
| **Arrays** | `FC64_FIX_ARRAY` | `0x40` | Fixed-size array (`NDR64_FIX_ARRAY_HEADER_FORMAT`) |
| | `FC64_CONF_ARRAY` | `0x41` | `[size_is]` conformant array (`NDR64_CONF_ARRAY_HEADER_FORMAT` + `NDR64_ARRAY_ELEMENT_INFO`) |
| | `FC64_VAR_ARRAY` | `0x42` | Fixed-max `[length_is]` varying array (`NDR64_VAR_ARRAY_HEADER_FORMAT`) |
| | `FC64_CONFVAR_ARRAY` | `0x43` | `[size_is, length_is]` conformant-varying array (`NDR64_CONF_VAR_ARRAY_HEADER_FORMAT`) |
| | `FC64_BOGUS_ARRAY` | `0x47` | Complex-element array (**mandatory for `[system_handle]` arrays**) |
| **Unions** | `FC64_ENCAPSULATED_UNION` | `0x50` | Encapsulated union (`NDR64_ENCAPSULATED_UNION`) |
| | `FC64_NON_ENCAPSULATED_UNION` | `0x51` | Non-encapsulated union (`NDR64_NON_ENCAPSULATED_UNION`) |
| **Strings** | `FC64_CHAR_STRING` | `0x60` | Fixed `[string] char[N]` (`NDR64_NON_CONFORMANT_STRING_FORMAT`) |
| | `FC64_WCHAR_STRING` | `0x61` | Fixed `[string] wchar_t[N]` (`NDR64_NON_CONFORMANT_STRING_FORMAT`) |
| | `FC64_CONF_CHAR_STRING` | `0x63` | Conformant `[string] char*` (`NDR64_CONFORMANT_STRING_FORMAT` / `SIZED_*`) |
| | `FC64_CONF_WCHAR_STRING` | `0x64` | Conformant `[string] wchar_t*` (`NDR64_CONFORMANT_STRING_FORMAT` / `SIZED_*`) |
| **Handles** | `FC64_BIND_CONTEXT` | `0x70` | `[context_handle]` (`NDR64_CONTEXT_HANDLE_FORMAT` / `NDR64_BIND_CONTEXT`) |
| | `FC64_BIND_GENERIC` | `0x71` | Generic binding handle (`NDR64_BIND_GENERIC`) |
| | `FC64_BIND_PRIMITIVE` | `0x72` | Explicit primitive `handle_t` (`NDR64_BIND_PRIMITIVE`) |
| **Member Layout** | `FC64_STRUCTPADN` | `0x90` | Structure memory padding (`NDR64_MEMPAD_FORMAT`) |
| | `FC64_EMBEDDED_COMPLEX` | `0x91` | Embedded complex member (`NDR64_EMBEDDED_COMPLEX_FORMAT`) |
| | `FC64_BUFFER_ALIGN` | `0x92` | Explicit wire buffer alignment (`NDR64_BUFFER_ALIGN_FORMAT`) |
| | `FC64_END` | `0x93` | End of structure member layout (`NDR64_SIMPLE_MEMBER_FORMAT`) |
| **Range** | **`FC64_RANGE`** | **`0xa4`** | `[range(min, max)]` (`NDR64_RANGE_FORMAT`) |

### 4.2 Pointer Descriptor: `NDR64_POINTER_FORMAT` (`sizeof == 16`, `align == 8`)

| Offset | Size | Align | C99 Type | Field | Notes |
|---:|---:|---:|---|---|---|
| `+0x00` | 1 | 1 | `uint8_t` | `FormatCode` | `FC64_RP(0x20)`, `FC64_UP(0x21)`, `FC64_OP(0x22)`, `FC64_FP(0x23)` |
| `+0x01` | 1 | 1 | `uint8_t` | `Flags` | Bitmask: `0x04`=AllocedOnStack, `0x08`=SimplePointer, `0x10`=PointerDeref, `0x20`=MaybeNullSizeIs |
| `+0x02` | 2 | 2 | `uint16_t` | `Reserved` | `0` |
| `+0x04` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` |
| `+0x08` | 8 | 8 | `const void*` | `Pointee` | Pointer to pointee type descriptor |

Common `Flags` combinations: `0x04` (`[out] PIPC_CTX*`), `0x0c` (`0x08 | 0x04`, `[out] int32_t*`), `0x14` (`0x10 | 0x04`, outer `FC64_RP` of `[out, size_is(,*n)] uint8_t**`), `0x20` (`[in, unique, size_is(n)] uint8_t*` and inner `FC64_UP` of `[out] uint8_t**`).

### 4.3 Array Descriptors (`um\ndr64types.h:472–547`)

`NDR64_ARRAY_FLAGS` (`uint8_t` bitmask):
- Bit 0 (`0x01`): `HasPointerInfo`
- Bit 1 (`0x02`): `HasElementInfo`
- Bit 2 (`0x04`): `IsMultiDimensional`
- Bit 3 (`0x08`): `IsArrayofStrings`
- Bits 4..7 (`0xF0`): Reserved (`0`)

#### Measured Binary Layouts (`pack(8)`, 64-bit)

- **`NDR64_ARRAY_ELEMENT_INFO`** (`sizeof == 16`, `align == 8`): `+0x00 uint32_t ElementMemSize (4)`, `+0x04 pad (4)`, `+0x08 const void* Element (8)`.
- **`NDR64_FIX_ARRAY_HEADER_FORMAT`** (`FC64_FIX_ARRAY = 0x40`, `sizeof == 8`, `align == 4`): `+0x00 FormatCode (1)`, `+0x01 Alignment (1, align-1)`, `+0x02 Flags (1)`, `+0x03 Reserved (1)`, `+0x04 uint32_t TotalSize (4)`.
- **`NDR64_CONF_ARRAY_HEADER_FORMAT`** (`FC64_CONF_ARRAY = 0x41`, `sizeof == 16`, `align == 8`): `+0x00 FormatCode (1)`, `+0x01 Alignment (1)`, `+0x02 Flags (1)`, `+0x03 Reserved (1)`, `+0x04 uint32_t ElementSize (4)`, `+0x08 const void* ConfDescriptor (8)`.
- **`NDR64_CONF_VAR_ARRAY_HEADER_FORMAT`** (`FC64_CONFVAR_ARRAY = 0x43`, `sizeof == 24`, `align == 8`): same `+0x00..+0x0F` as `CONF_ARRAY`, plus `+0x10 const void* VarDescriptor (8)`.
- **`NDR64_BOGUS_ARRAY_HEADER_FORMAT`** (`FC64_BOGUS_ARRAY = 0x47`, `sizeof == 16`, `align == 8`): `+0x00 FormatCode (1)`, `+0x01 Alignment (1)`, `+0x02 Flags (1, 0x02=HasElementInfo)`, `+0x03 uint8_t NumberDims (1)`, `+0x04 uint32_t NumberElements (4, 0 if conformant)`, `+0x08 const void* Element (8)`.
- **`NDR64_CONF_VAR_BOGUS_ARRAY_HEADER_FORMAT`** (`sizeof == 40`, `align == 8`): `+0x00 NDR64_BOGUS_ARRAY_HEADER_FORMAT FixedArrayFormat (16)`, `+0x10 const void* ConfDescription (8)`, `+0x18 const void* VarDescription (8)`, `+0x20 const void* OffsetDescription (8)`.

> **Two Mandatory Array Layout Rules**:
> 1. **`FC64_CONF_ARRAY` (`0x41`) always concatenates `NDR64_ARRAY_ELEMENT_INFO`**: Even when `Flags = 0x00` (`HasElementInfo = 0`), the 16-byte `NDR64_CONF_ARRAY_HEADER_FORMAT` **must** be followed immediately in memory by the 16-byte `NDR64_ARRAY_ELEMENT_INFO` (total 32 bytes; see `__midl_frag7` / `__midl_frag17` in Section 6.2).
> 2. **`[system_handle]` conformant arrays require `FC64_BOGUS_ARRAY` (`0x47`)**: Because kernel handles cannot be block-copied, `[size_is(n), system_handle(sh_*)] HANDLE*` must use the 40-byte `NDR64_CONF_VAR_BOGUS_ARRAY_HEADER_FORMAT` (`FormatCode = 0x47`, `Alignment = 0`, `Flags = 0x02`, `NumberDims = 1`, `NumberElements = 0`, `Element = &NDR64_SYSTEM_HANDLE_FORMAT`).

### 4.4 String Descriptors (`um\ndr64types.h:553–597`)

`NDR64_STRING_FLAGS` (`uint8_t` bitmask): bit 0 (`0x01`) = `IsSized`, bit 1 (`0x02`) = `IsRanged`, bits 2..7 = `0`.
- **`NDR64_STRING_HEADER_FORMAT`** (`sizeof == 4`, `align == 2`): `+0x00 FormatCode (1: 0x60/0x61/0x63/0x64)`, `+0x01 Flags (1)`, `+0x02 uint16_t ElementSize (2: 1 for char, 2 for UTF-16LE wchar)`.
- **`NDR64_CONFORMANT_STRING_FORMAT`** (`sizeof == 4`, `align == 2`): `+0x00 Header (4)`.
- **`NDR64_SIZED_CONFORMANT_STRING_FORMAT`** (`sizeof == 16`, `align == 8`): `+0x00 Header (4, Flags=0x01)`, `+0x04 pad (4)`, `+0x08 const void* SizeDescription (8)`.
- **`NDR64_NON_CONFORMANT_STRING_FORMAT`** (`sizeof == 8`, `align == 4`): `+0x00 Header (4)`, `+0x04 uint32_t TotalSize (4)`.

### 4.5 Structure Descriptors (`um\ndr64types.h:323–421`)

`NDR64_STRUCTURE_FLAGS` (`uint8_t` bitmask): bit 0 (`0x01`) = `HasPointerInfo`, bit 1 (`0x02`) = `HasMemberInfo`, bit 2 (`0x04`) = `HasConfArray`, bit 3 (`0x08`) = `HasOrigPointerInfo`, bit 4 (`0x10`) = `HasOrigMemberInfo`.
- **`NDR64_STRUCTURE_HEADER_FORMAT`** (`FC64_STRUCT = 0x30` / `FC64_PSTRUCT = 0x31`, `sizeof == 8`, `align == 4`): `+0x00 FormatCode (1)`, `+0x01 Alignment (1, align-1)`, `+0x02 Flags (1)`, `+0x03 Reserve (1)`, `+0x04 uint32_t MemorySize (4)`.
- **`NDR64_CONF_STRUCTURE_HEADER_FORMAT`** (`FC64_CONF_STRUCT = 0x32`, `sizeof == 16`, `align == 8`): `+0x00..+0x07` same as above (`Flags |= 0x04`), `+0x08 const void* ArrayDescription (8)`.
- **`NDR64_BOGUS_STRUCTURE_HEADER_FORMAT`** (`FC64_BOGUS_STRUCT = 0x34` / `FC64_FORCED_BOGUS_STRUCT = 0x35`, `sizeof == 32`, `align == 8`): `+0x00..+0x07` same as above (`Flags |= 0x02`), `+0x08 OriginalMemberLayout (8)`, `+0x10 OriginalPointerLayout (8)`, `+0x18 PointerLayout (8)`, followed immediately by 8-byte member layout entries (`NDR64_SIMPLE_MEMBER_FORMAT`, `NDR64_MEMPAD_FORMAT` `0x90`, `NDR64_BUFFER_ALIGN_FORMAT` `0x92`, or 16-byte `NDR64_EMBEDDED_COMPLEX_FORMAT` `0x91`), terminated by `FC64_END` (`0x93`).

> **Padding behavior (`[MIDL]`)**: Flat structures with zero internal or trailing padding use `FC64_STRUCT (0x30)` (direct memory copy). Non-conformant structures containing internal/trailing padding or embedded pointers use `FC64_FORCED_BOGUS_STRUCT (0x35)`, while padded or pointer-bearing conformant structures use `FC64_FORCED_CONF_BOGUS_STRUCT (0x37)` (alongside `FC64_CONF_BOGUS_STRUCT (0x36)` and `FC64_CONF_STRUCT (0x32)`), with explicit `FC64_STRUCTPADN` + `FC64_BUFFER_ALIGN` + `FC64_END` entries so uninitialized padding bytes never leak onto the wire.

### 4.6 Context Handle Descriptor: `NDR64_CONTEXT_HANDLE_FORMAT` (`sizeof == 4`, `align == 1`)

| Offset | Size | Align | C99 Type | Field | Notes |
|---:|---:|---:|---|---|---|
| `+0x00` | 1 | 1 | `uint8_t` | `FormatCode` | `0x70` (`FC64_BIND_CONTEXT`) |
| `+0x01` | 1 | 1 | `uint8_t` | `ContextFlags` | Bitmask below |
| `+0x02` | 1 | 1 | `uint8_t` | `RundownRoutineIndex` | 0-based index into `MIDL_STUB_DESC.apfnNdrRundownRoutines` |
| `+0x03` | 1 | 1 | `uint8_t` | `Ordinal` | **Server: 1-based (`1, 2, ...`) / Client: `0`** |

`NDR64_CONTEXT_HANDLE_FLAGS` (`uint8_t` bitmask):
`0x01`=`CannotBeNull`, `0x02`=`Serialize`, `0x04`=`NoSerialize`, `0x08`=`Strict`, `0x10`=`IsReturn`, `0x20`=`IsOut`, `0x40`=`IsIn`, `0x80`=`IsViaPointer`.

- **Role-specific `Ordinal`**: Nearly all NDR64 descriptors are shared verbatim between client and server, except `NDR64_CONTEXT_HANDLE_FORMAT.Ordinal`, which is `1`-based on the server and `0` on the client.
- **Parallel `[async]` on one `[context_handle]` (`NoSerialize = 0x04`)**: To allow concurrent `[async]` calls on the same session handle without HoL blocking, set `NoSerialize` (`0x04`) in **both** `NDR64_BIND_CONTEXT.Flags` and `NDR64_CONTEXT_HANDLE_FORMAT.ContextFlags` (`[MIDL]`):
  - Default serialized: `[out]` = `0xa0` (Strict `0xa8`), `[in]` = `0x41` (Strict `0x49`), `[in,out]` = `0xe1` (Strict `0xe9`).
  - Parallel `NoSerialize`: `[out]` = `0xa4` (Strict `0xac`), `[in]` Bind ext = `0x44` (Strict `0x4c`), `[in]` Type desc = `0x45` (Strict `0x4d`), `[in,out]` Bind ext = `0xe4` (Strict `0xec`), `[in,out]` Type desc = `0xe5` (Strict `0xed`). Server code must synchronize shared context state itself (e.g., `SRWLOCK` + atomic refcount).
- For type-strict context handles (Vista+), `um\ndr64types.h:743–751` defines `NDR64_TYPE_STRICT_CONTEXT_HANDLE`.

### 4.7 System Handle Descriptor: `NDR64_SYSTEM_HANDLE_FORMAT` (`sizeof == 8`, `align == 4`)

| Offset | Size | Align | C99 Type | Field | Notes |
|---:|---:|---:|---|---|---|
| `+0x00` | 1 | 1 | `uint8_t` | `FormatCode` | `0x3c` (`FC64_SYSTEM_HANDLE`) |
| `+0x01` | 1 | 1 | `uint8_t` | `HandleType` | `enum _system_handle_t` (`0x00`..`0x0C`, table below) |
| `+0x02` | 2 | — | `uint8_t[2]` | *(implicit padding)* | `0` *(makes struct **8 bytes** under `pack(8)`, unlike DCE's 6-byte packed stream!)* |
| `+0x04` | 4 | 4 | `uint32_t` | `DesiredAccess` | Win32 `ACCESS_MASK` (`0` = `DUPLICATE_SAME_ACCESS`) |

- **Standalone `[out, system_handle(sh_*, access)] HANDLE*` Descriptor & Auto-Close Contract**:
  - **Descriptor**: `NDR64_PARAM_FORMAT.Type` points directly to the 8-byte `NDR64_SYSTEM_HANDLE_FORMAT` (no `FC64_RP` wrapper), with `Attributes = 0x8113` (`MustSize | MustFree | IsOut | IsSimpleRef | UseCache`) and procedure `Flags |= ServerMustSize (0x00020000)`.
  - **Mandatory Ownership Transfer (Server Auto-Close, `[OBSERVED]`)**: After ALPC marshaling completes for an `[out, system_handle]`, **`rpcrt4.dll` automatically closes the server-side `*out_handle`** — regardless of whether `MustFree` is `1` or `0`. Never assign a shared master handle directly to `*out_handle` (doing so destroys the master handle on the first reply and causes subsequent server calls to fail with `ERROR_INVALID_HANDLE = 6`). Always `DuplicateHandle` per call and transfer ownership of the temporary duplicate to `*out_handle`; `rpcrt4.dll` closes it automatically post-marshal with zero handle leak.

#### Complete `HandleType` Values (`[SDK]` `shared\rpcndr.h:1231–1248` & `[MIDL]`)

| Value | SDK Enum Constant | IDL `sh_*` | Kernel Object Type |
|---:|---|---|---|
| `0x00` | `SYSTEM_HANDLE_FILE` | `sh_file` | File / device |
| `0x01` | `SYSTEM_HANDLE_SEMAPHORE` | `sh_semaphore` | Semaphore |
| `0x02` | `SYSTEM_HANDLE_EVENT` | `sh_event` | Event |
| `0x03` | `SYSTEM_HANDLE_MUTEX` | `sh_mutex` | Mutex |
| `0x04` | `SYSTEM_HANDLE_PROCESS` | `sh_process` | Process |
| `0x05` | `SYSTEM_HANDLE_TOKEN` | `sh_token` | Access token |
| `0x06` | `SYSTEM_HANDLE_SECTION` | `sh_section` | Section (shared memory) |
| `0x07` | `SYSTEM_HANDLE_REG_KEY` | `sh_reg_key` | Registry key (`HKEY`) |
| `0x08` | `SYSTEM_HANDLE_THREAD` | `sh_thread` | Thread |
| `0x09` | `SYSTEM_HANDLE_COMPOSITION_OBJECT` | `sh_composition` | DirectComposition object |
| `0x0A` | `SYSTEM_HANDLE_SOCKET` | `sh_socket` | Socket |
| `0x0B` | `SYSTEM_HANDLE_JOB` | `sh_job` | Job object |
| `0x0C` | `SYSTEM_HANDLE_PIPE` | `sh_pipe` | Named/anonymous pipe |
| `0xFF` | `SYSTEM_HANDLE_INVALID` | — | Invalid sentinel |

> **Warning**: The numeric values above do **not** match the prose listing order in online MIDL `[system_handle]` documentation (notably `sh_event = 0x02`, `sh_process = 0x04`, `sh_section = 0x06`, `sh_pipe = 0x0C`). Always use the exact table values above.

### 4.8 Range Validation Descriptor: `NDR64_RANGE_FORMAT` (`sizeof == 24`, `align == 8`)

| Offset | Size | Align | C99 Type | Field | Notes |
|---:|---:|---:|---|---|---|
| `+0x00` | 1 | 1 | `uint8_t` | `FormatCode` | `0xa4` (`FC64_RANGE`) |
| `+0x01` | 1 | 1 | `uint8_t` | `RangeType` | Base type `FC64_*` (e.g., `0x05` = `FC64_INT32`) |
| `+0x02` | 2 | 2 | `uint16_t` | `Reserved` | `0` |
| `+0x04` | 4 | — | `uint8_t[4]` | *(implicit padding)* | `0` |
| `+0x08` | 8 | 8 | `int64_t` | `MinValue` | Inclusive minimum |
| `+0x10` | 8 | 8 | `int64_t` | `MaxValue` | Inclusive maximum |

When a `[range]` scalar parameter is also referenced by `[size_is(...)]`, the array's correlation descriptor embeds `NDR64_RANGE_FORMAT` inline right after its 4-byte correlation header and changes the header flag from `0x01` to **`0x05`** (`0x01 | 0x04`). Out-of-range wire values fail before invoking the manager (`RPC_X_INVALID_BOUND = 1734` / `RPC_X_BAD_STUB_DATA = 1783`).

### 4.9 Correlation Expression Descriptors (`um\ndr64types.h:603–653`)

NDR64 encodes `[size_is]`, `[length_is]`, `[first_is]`, and `[switch_is]` expressions as a **prefix-notation abstract syntax tree (AST) struct sequence** preceded by a 4-byte `uint32_t` correlation header (`0x01` = early correlation, `0x05` = early correlation + inline `NDR64_RANGE_FORMAT`):

`EXPR_TOKEN` values: `FC_EXPR_CONST32 = 1`, `FC_EXPR_CONST64 = 2`, `FC_EXPR_VAR = 3`, `FC_EXPR_OPER = 4`, `FC_EXPR_NOOP = 5`.

| Struct | `sizeof` | `align` | Binary Layout (`+offset: type field`) |
|---|---:|---:|---|
| `NDR64_EXPR_OPERATOR` | 4 | 1 | `+0x00 uint8_t ExprType (0x04)`, `+0x01 uint8_t Operator`, `+0x02 uint8_t CastType`, `+0x03 uint8_t Reserved (0)` |
| `NDR64_EXPR_VAR` | 8 | 4 | `+0x00 uint8_t ExprType (0x03)`, `+0x01 uint8_t VarType (e.g. 0x06/0x08)`, `+0x02 uint16_t Reserved (0)`, `+0x04 uint32_t Offset` |
| `NDR64_EXPR_CONST32` | 8 | 4 | `+0x00 uint8_t ExprType (0x01)`, `+0x01 uint8_t Reserved`, `+0x02 uint16_t Reserved1 (0)`, `+0x04 uint32_t ConstValue` |
| `NDR64_EXPR_CONST64` | 16 | 8 | `+0x00 uint8_t ExprType (0x02)`, `+0x01 uint8_t Reserved (0x07=FC64_INT64)`, `+0x02 uint16_t Reserved1 (0)`, `+0x04 pad (4)`, `+0x08 int64_t ConstValue` |
| `NDR64_EXPR_NOOP` | 4 | 2 | `+0x00 uint8_t ExprType (0x05)`, `+0x01 uint8_t Size (4)`, `+0x02 uint16_t Reserved (0)` |

#### `[MIDL]` Correlation Expression Patterns (`midl.exe 8.01.0628`)

| Pattern | IDL Example | Prefix-Notation Struct Sequence |
|---|---|---|
| Simple by-value count | `[in, size_is(n)]` | `{ uint32(1), EXPR_VAR{0x03, 0x06, 0, off_n} }` |
| Ranged by-value count | `[in, range(0,65536)] n; [size_is(n)]` | `{ uint32(5), RANGE{0xa4, 0x05, 0, 0, 65536}, EXPR_VAR{0x03, 0x06, 0, off_n} }` |
| Dereferenced `[out]` count | `[out, size_is(,*outN)]` | `{ uint32(1), EXPR_OPER{0x04, 0x05, 0x06, 0}, EXPR_VAR{0x03, 0x08, 0, off_outN} }` |
| Addition | `[in, size_is(n + 4)]` | `{ uint32(1), EXPR_OPER{0x04, 0x0e, 0x00, 0}, EXPR_VAR{0x03, 0x06, 0, off_n}, EXPR_CONST64{0x02, 0x07, 0, 4} }` |
| Multiplication | `[in, size_is(n * 2)]` | `{ uint32(1), EXPR_OPER{0x04, 0x10, 0x00, 0}, EXPR_VAR{0x03, 0x06, 0, off_n}, EXPR_CONST64{0x02, 0x07, 0, 2} }` |
| Constant 0 (`first_is` default) | `[length_is(n)]` implicit offset | `{ uint32(1), EXPR_NOOP{0x05, 4, 0}, EXPR_CONST64{0x02, 0x07, 0, 0} }` |

> **Operator Opcodes and `NDR64_EXPR_NOOP`**:
> - Operator opcodes such as `OP_UNARY_INDIRECTION` (`0x05`), `OP_PLUS` (`0x0e`), and `OP_STAR` (`0x10`) are numeric bytecode literals emitted by `midl.exe` and are **not** predefined C macros in `um\ndr64types.h`; a MIDL-free generator defines its own `uint8_t` constants for them.
> - Whenever an 8-byte-aligned `NDR64_EXPR_CONST64` directly follows the 4-byte `uint32_t` correlation header, insert an explicit 4-byte `NDR64_EXPR_NOOP { 0x05, 4, 0 }` to advance the interpreter cursor to an 8-byte boundary.

---

## 5. NDR64 vs. DCE NDR Wire Encoding Rules

`[SPEC]` This section summarizes the wire encoding contract (`[MS-RPCE]` and Open Group `C706`) applying identically to both `rpcrt4.dll` Dual-Syntax stubs and pure-language NDR64 wire codecs (over `ncacn_ip_tcp`, `ncacn_np`, or `ncalrpc`):

| Wire Feature | DCE NDR (`8A885D04-...` v2.0) | NDR64 (`71710533-...` v1.0) | Codec / Interop Impact |
|---|---|---|---|
| **Transfer Syntax UUID / Ver** | `{8A885D04-1CEB-11C9-9FE8-08002B104860}` v2.0 | `{71710533-BEBA-4937-8319-B5DBEF9CCC36}` v1.0 | Negotiated in Bind / AlterContext PDUs |
| **Endianness / Float** | Big- or little-endian (`0x00000010` little-endian IEEE on Windows) | Little-endian IEEE fixed | Both are little-endian IEEE on Windows |
| **Alignment Rules** | 1 / 2 / 4 / 8 B (pointers and array counts align max 4 B) | **1 / 2 / 4 / 8 / 16 B natural alignment** (pointers & counts align on 8 B) | Distinct padding offsets and constant buffer sizes |
| **Array Conformance (`max_count`)** | **4 bytes** (`uint32_t`, 4 B aligned) | **8 bytes** (`uint64_t`, 8 B aligned) | `[SPEC]` +4 B/dimension header size; 64-bit wire counters remove the 32-bit wire encoding ceiling, but per `[MS-RPCE]` Appendix B (Product Behavior) Windows `rpcrt4.dll` still enforces a **$2^{31}-1$ element / 2 GB** cap on conformant/varying arrays |
| **Array Variance (`offset`, `actual_count`)** | **4 bytes** each (`uint32_t` × 2 = 8 B) | **8 bytes** each (`uint64_t` × 2 = 16 B) | Conformant string header is **24 B** in NDR64 vs. **12 B** in DCE |
| **Pointer Referent ID** | **4 bytes** (`uint32_t`, 4 B aligned; `0` = NULL) | **8 bytes** (`int64_t`, 8 B aligned; `0` = NULL) | 4 B vs. 8 B difference on `[unique]` / `[ptr]` pointers |
| **Top-Level `[ref]` Pointer** | No referent ID on wire (pointee encoded directly) | Same (no referent ID on wire) | Matches `IsSimpleRef = 1` descriptor elision |
| **Embedded Pointers (Struct / Array)** | 4 B referent IDs inline; pointees deferred after struct body in member order | **8 B** referent IDs inline; pointees deferred after struct body in member order | Deferred pointees obey NDR64 8 B alignment |
| **`enum` (without `[v1_enum]`)** | **2 bytes** (`FC_ENUM16`, 16-bit on wire) | **4 bytes** (`FC64_INT32`, always 32-bit on wire) | Plain `enum` and `[v1_enum]` encode identically in NDR64 |
| **`__int3264` / `intptr_t`** | **4 bytes** (truncated to 32-bit on wire) | **8 bytes** (`FC64_INT64`) | Only NDR64 preserves full 64-bit pointer-sized integers |
| **Union Discriminant & Arm Alignment** | Discriminant (2 B / 4 B) followed by selected arm's alignment | Discriminant followed by **maximum alignment across all arms** (`NDR64_UNION_ARM_SELECTOR.Alignment`) | Uniform static layout prediction in NDR64 |
| **`[context_handle]` Wire Format** | **20 bytes** (`uint32_t attributes` + `GUID uuid`, 4 B aligned) | **20 bytes** (identical layout, 4 B aligned) | Identical on-wire representation |
| **`[system_handle]` Transport** | In-band handle index token + out-of-band ALPC kernel duplication (`FC_SYSTEM_HANDLE = 0x3c`) | Same out-of-band ALPC kernel duplication (`FC64_SYSTEM_HANDLE = 0x3c`); in-band slot follows NDR64 alignment | Transparent 32↔64-bit duplication on `ncalrpc` |
| **Correlation Descriptors (`rpcrt4`)** | Packed bytes: **4 B** (`/no_robust`), **6 B** (standard `/robust`), or **16 B** (`HasRangeOnConformance = 0x40`; see [01_dce_ndr_protocol.md](01_dce_ndr_protocol.md)) | Pointer-linked prefix-AST struct sequence (`NDR64_EXPR_*`) | Supports arbitrary expression trees and inline `[range]` |
| **32-Bit (`x86` WoW64) `rpcrt4` Support** | **Full support** (client and server) | **Unsupported** (64-bit processes only) | `[API]` A 64-bit DCE-only (`/protocol dce`) server serves 32-bit clients too; Dual-Syntax (`/protocol all`) is required to offer NDR64 to 64-bit clients while retaining x86 WoW64 interop |

---

## 6. `midl.exe /protocol all /env amd64` Descriptor and C99 Wiring Excerpts

`[MIDL]` Every struct, flag, and table below is excerpted from **MIDL Compiler `8.01.0628`** (Windows SDK `10.0.28000.0`) output on a reference IDL and Application Configuration File (ACF) covering synchronous calls, `[async]`, `[context_handle]`, `[system_handle]` with explicit `DesiredAccess`, `[range]`, `[size_is]` conformant byte arrays, and `[string]` UTF-16LE strings.

> **Structural Excerpt Notice**: The C99 listings in Sections 6.2–6.4 are **structural excerpts**, not standalone compiling translation units. For brevity, the following auxiliary symbols are elided:
> - Secondary `AsyncWork` type and correlation fragments (`__midl_frag26` for `inBuf`, `__midl_frag31` for `outBuf`, and their transitive array/expression fragments), which follow the same `FC64_CONF_ARRAY` / `NDR64_EXPR_*` patterns shown for `SyncOpen` (`__midl_frag7`, `__midl_frag15`).
> - Client stub table boilerplate (`g_ClientStubDesc` and `g_ClientSyntaxInfo`), which mirror `g_ServerStubDesc` and `g_ServerSyntaxInfo` with `DispatchTable = NULL` and `IMPLICIT_HANDLE_INFO = { &g_AutoBindHandle }` (compare the complete single-syntax client stub in Section 6.4).
> - The x64-environment DCE placeholder arrays (`g_DceX64ProcFormat`, `g_DceX64ProcOffsets`, `g_DceX64TypeFormat`), whose byte-exact definitions are specified in [01_dce_ndr_protocol.md](01_dce_ndr_protocol.md) §6.

### 6.1 Reference IDL and ACF (`test_ndr64.idl` + `test_ndr64.acf`)

```idl
// test_ndr64.idl
import "wtypes.idl";

[
    uuid(A1B2C3D4-E5F6-4789-ABCD-0123456789AB),
    version(1.0),
    pointer_default(unique)
]
interface INdr64SpecDemo
{
    typedef [context_handle] void* PIPC_CTX;

    long SyncOpen(
        [in] handle_t hBinding,
        [in, string] const wchar_t* name,
        [in, range(0, 65536)] unsigned long dataSize,
        [in, unique, size_is(dataSize)] const byte* data,
        [in, system_handle(sh_event, 0x001F0003)] HANDLE hEvent,
        [out] PIPC_CTX* outCtx,
        [out] unsigned long* outSize,
        [out, size_is(,*outSize)] byte** outData
    );

    long AsyncWork(
        [in] PIPC_CTX ctx,
        [in] unsigned long seq,
        [in] unsigned long inLen,
        [in, size_is(inLen)] const byte* inBuf,
        [out] unsigned long* outLen,
        [out, size_is(,*outLen)] byte** outBuf
    );

    void SyncClose(
        [in, out] PIPC_CTX* ctx
    );
}
```

```idl
// test_ndr64.acf
interface INdr64SpecDemo
{
    [async] AsyncWork();
}
```

**Verification command**:
```bat
midl /nologo /W4 /env amd64 /Oicf /robust /target NT100 /protocol all ^
     /acf test_ndr64.acf /h demo_all.h /cstub demo_all_c.c /sstub demo_all_s.c test_ndr64.idl
```

### 6.2 Compiler-Emitted NDR64 Type and Procedure Fragments (Pure C99, `pack(8)`)

```c
#pragma pack(push, 8)

static const uint8_t __midl_frag36 = 0x05; /* FC64_INT32 */
static const uint8_t __midl_frag35 = 0x02; /* FC64_INT8  */

/* [in, string] const uint16_t* name (SyncOpen Param 0: referenced directly via IsSimpleRef=1) */
static const struct _NDR64_CONFORMANT_STRING_FORMAT __midl_frag4 = {
    { 0x64 /* FC64_CONF_WCHAR_STRING */, {0}, 2 }
};

/* [in, range(0, 65536)] uint32_t dataSize (SyncOpen Param 1) */
static const struct _NDR64_RANGE_FORMAT __midl_frag5 = {
    0xa4 /* FC64_RANGE */, 0x05 /* FC64_INT32 */, 0, 0, 65536
};

/* [in, unique, size_is(dataSize)] const uint8_t* data (SyncOpen Param 2) */
/* Correlation header = 0x05 (Early | Range) with inline NDR64_RANGE_FORMAT */
static const struct {
    uint32_t                   corr_flags;
    struct _NDR64_RANGE_FORMAT range;
    struct _NDR64_EXPR_VAR     var;
} __midl_frag8 = {
    0x00000005u,
    { 0xa4, 0x05, 0, 0, 65536 },
    { 0x03 /* FC_EXPR_VAR */, 0x06 /* FC64_UINT32 */, 0, 16 /* dataSize offset */ }
};
static const struct {
    struct _NDR64_CONF_ARRAY_HEADER_FORMAT hdr;
    struct _NDR64_ARRAY_ELEMENT_INFO       elem;
} __midl_frag7 = {
    { 0x41 /* FC64_CONF_ARRAY */, 0, {0}, 0, 1, &__midl_frag8 },
    { 1, &__midl_frag35 }
};
static const struct _NDR64_POINTER_FORMAT __midl_frag6 = {
    0x21 /* FC64_UP */, 0x20 /* maybenull_sizeis */, 0, &__midl_frag7
};

/* [in, system_handle(sh_event, 0x001F0003)] HANDLE hEvent (SyncOpen Param 3) */
static const struct _NDR64_SYSTEM_HANDLE_FORMAT __midl_frag10 = {
    0x3c /* FC64_SYSTEM_HANDLE */,
    0x02 /* SYSTEM_HANDLE_EVENT */,
    0x001f0003u /* DesiredAccess */
};

/* [out] PIPC_CTX* outCtx (SyncOpen Param 4: server Ordinal=1, client Ordinal=0) */
static const struct _NDR64_CONTEXT_HANDLE_FORMAT __midl_frag12 = {
    0x70 /* FC64_BIND_CONTEXT */, 0xa0 /* IsViaPointer | IsOut */, 0, 1 /* client=0 */
};

/* [out, size_is(,*outSize)] uint8_t** outData (SyncOpen Param 6) */
static const struct {
    uint32_t                    corr_flags;
    struct _NDR64_EXPR_OPERATOR op;
    struct _NDR64_EXPR_VAR      var;
} __midl_frag18 = {
    0x00000001u,
    { 0x04 /* FC_EXPR_OPER */, 0x05 /* OP_UNARY_INDIRECTION */, 0x06 /* FC64_UINT32 */, 0 },
    { 0x03 /* FC_EXPR_VAR */,  0x08 /* FC64_UINT64 */, 0, 48 /* outSize offset */ }
};
static const struct {
    struct _NDR64_CONF_ARRAY_HEADER_FORMAT hdr;
    struct _NDR64_ARRAY_ELEMENT_INFO       elem;
} __midl_frag17 = {
    { 0x41, 0, {0}, 0, 1, &__midl_frag18 },
    { 1, &__midl_frag35 }
};
static const struct _NDR64_POINTER_FORMAT __midl_frag16 = { 0x21, 0x20, 0, &__midl_frag17 };
static const struct _NDR64_POINTER_FORMAT __midl_frag15 = { 0x20, 0x14, 0, &__midl_frag16 };

/* [in] PIPC_CTX ctx (AsyncWork Param 0) and [in, out] PIPC_CTX* ctx (SyncClose Param 0) */
static const struct _NDR64_CONTEXT_HANDLE_FORMAT __midl_frag22 = { 0x70, 0x41, 0, 1 /* client=0 */ };
static const struct _NDR64_CONTEXT_HANDLE_FORMAT __midl_frag39 = { 0x70, 0xe1, 0, 1 /* client=0 */ };

/* Raw uint16_t Attributes form equivalent to NDR64_PARAM_FORMAT (explicit hex masks) */
typedef struct {
    const void *Type;
    uint16_t    Attributes;
    uint16_t    Reserved;
    uint32_t    StackOffset;
} RAW_NDR64_PARAM;

/* Proc 0: SyncOpen (explicit handle_t @ offset 0; 7 params + 1 return = 8) */
static const struct {
    NDR64_PROC_FORMAT               proc;
    NDR64_BIND_AND_NOTIFY_EXTENSION bind;
    RAW_NDR64_PARAM                 params[8];
} __midl_frag2 = {
    { 0x016e0040u, 72, 8, 100, 0, 0, 8, 8 },
    { { 0x72 /* FC64_BIND_PRIMITIVE */, 0, 0 /* StackOffset */, 0, 0 }, 0 },
    {
        { &__midl_frag4,  0x010bu, 0,  8 }, /* name     */
        { &__midl_frag5,  0x0088u, 0, 16 }, /* dataSize */
        { &__midl_frag6,  0x000bu, 0, 24 }, /* data     */
        { &__midl_frag10, 0x008bu, 0, 32 }, /* hEvent   */
        { &__midl_frag12, 0x0110u, 0, 40 }, /* outCtx   */
        { &__midl_frag36, 0x8150u, 0, 48 }, /* outSize  */
        { &__midl_frag15, 0x8013u, 0, 56 }, /* outData  */
        { &__midl_frag36, 0x00f0u, 0, 64 }, /* return   */
    }
};

/* Proc 1: [async] AsyncWork (PRPC_ASYNC_STATE @ offset 0, PIPC_CTX @ offset 8) */
/* Flags = 0x016e0040 (IsAsync bit is 0; raw [async] uses Ndr64Async* + +8 stack shift) */
static const struct {
    NDR64_PROC_FORMAT               proc;
    NDR64_BIND_AND_NOTIFY_EXTENSION bind;
    RAW_NDR64_PARAM                 params[7];
} __midl_frag21 = {
    { 0x016e0040u, 64, 52, 40, 0, 0, 7, 8 },
    { { 0x70 /* FC64_BIND_CONTEXT */, 0x40 /* IsIn (or 0x44/0x4c with NoSerialize) */, 8, 0, 0 }, 0 },
    {
        { &__midl_frag22, 0x0008u, 0,  8 }, /* ctx    */
        { &__midl_frag36, 0x00c8u, 0, 16 }, /* seq    */
        { &__midl_frag36, 0x00c8u, 0, 24 }, /* inLen  */
        { &__midl_frag26, 0x010bu, 0, 32 }, /* inBuf  (elided fragment; same FC64_CONF_ARRAY pattern as __midl_frag7) */
        { &__midl_frag36, 0x8150u, 0, 40 }, /* outLen */
        { &__midl_frag31, 0x8013u, 0, 48 }, /* outBuf (elided fragment; same FC64_RP->FC64_UP->FC64_CONF_ARRAY pattern as __midl_frag15) */
        { &__midl_frag36, 0x00f0u, 0, 56 }, /* return */
    }
};

/* Proc 2: SyncClose ([in, out] PIPC_CTX* @ offset 0, void return) */
static const struct {
    NDR64_PROC_FORMAT               proc;
    NDR64_BIND_AND_NOTIFY_EXTENSION bind;
    RAW_NDR64_PARAM                 params[1];
} __midl_frag37 = {
    { 0x01000040u, 8, 60, 60, 0, 0, 1, 8 },
    { { 0x70, 0xe0 /* IsViaPointer | IsIn | IsOut */, 0, 0, 0 }, 0 },
    {
        { &__midl_frag39, 0x0118u, 0, 0 },  /* ctx */
    }
};

#pragma pack(pop)
```

### 6.3 Pure C99 Dual-Syntax Server & Client Wiring Tables (`demo_all_s.c` / `demo_all_c.c`)

#### Server-Side Dual-Syntax Wiring

```c
static const RPC_SYNTAX_IDENTIFIER kDceSyntax = {
    {0x8A885D04u, 0x1CEBu, 0x11C9u, {0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}}, {2, 0}
};
static const RPC_SYNTAX_IDENTIFIER kNdr64Syntax = {
    {0x71710533u, 0xBEBAu, 0x4937u, {0x83,0x19,0xB5,0xDB,0xEF,0x9C,0xCC,0x36}}, {1, 0}
};

static const NDR_RUNDOWN g_RundownRoutines[] = { PIPC_CTX_rundown };

static const FormatInfoRef g_Ndr64ProcTable[3] = {
    &__midl_frag2,   /* Proc 0: SyncOpen  */
    &__midl_frag21,  /* Proc 1: AsyncWork */
    &__midl_frag37   /* Proc 2: SyncClose */
};

/* DCE lane dispatch table */
static const RPC_DISPATCH_FUNCTION g_DceDispatchFns[] = {
    NdrServerCall2, NdrAsyncServerCall, NdrServerCall2, NULL
};
static const RPC_DISPATCH_TABLE g_DceDispatchTable = {
    3, (RPC_DISPATCH_FUNCTION *)g_DceDispatchFns, 0
};

/* NDR64 lane dispatch table (Dual-Syntax requires *All entrypoints!) */
static const RPC_DISPATCH_FUNCTION g_Ndr64DispatchFns[] = {
    NdrServerCallAll, Ndr64AsyncServerCallAll, NdrServerCallAll, NULL
};
static const RPC_DISPATCH_TABLE g_Ndr64DispatchTable = {
    3, (RPC_DISPATCH_FUNCTION *)g_Ndr64DispatchFns, 0
};

static const MIDL_SERVER_INFO g_ServerInfo;

static const RPC_SERVER_INTERFACE g_ServerInterface = {
    sizeof(RPC_SERVER_INTERFACE),
    {{0xA1B2C3D4u,0xE5F6u,0x4789u,{0xAB,0xCD,0x01,0x23,0x45,0x67,0x89,0xAB}}, {1, 0}},
    {{0x8A885D04u,0x1CEBu,0x11C9u,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}}, {2, 0}}, /* DCE v2.0 */
    (RPC_DISPATCH_TABLE *)&g_DceDispatchTable,
    0, NULL, NULL,
    &g_ServerInfo,
    0x06000000u /* 0x04000000 | RPCFLG_HAS_MULTI_SYNTAXES (0x02000000) */
};

static const MIDL_STUB_DESC g_ServerStubDesc = {
    (void *)&g_ServerInterface,
    RpcAlloc, RpcFree, /* Private __RPC_API C-ABI allocators */
    { NULL }, g_RundownRoutines, NULL, NULL, NULL,
    g_DceX64TypeFormat, /* DCE x64 type format array (elided; see 01_dce_ndr_protocol.md §6) */
    1,           /* fCheckBounds */
    0x000a0000u, /* NDR Version 10.0 */
    NULL,
    0x08010274,  /* MIDL 8.1.628 */
    NULL, NULL, NULL,
    0x02000001u, /* mFlags (NDR64 / Dual) */
    NULL,
    (void *)&g_ServerInfo,
    NULL
};

static const MIDL_SYNTAX_INFO g_ServerSyntaxInfo[2] = {
    {
        {{0x8A885D04u,0x1CEBu,0x11C9u,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}}, {2, 0}},
        (RPC_DISPATCH_TABLE *)&g_DceDispatchTable,
        g_DceX64ProcFormat, g_DceX64ProcOffsets, g_DceX64TypeFormat,
        NULL, NULL, 0
    },
    {
        {{0x71710533u,0xBEBAu,0x4937u,{0x83,0x19,0xB5,0xDB,0xEF,0x9C,0xCC,0x36}}, {1, 0}},
        (RPC_DISPATCH_TABLE *)&g_Ndr64DispatchTable,
        NULL, (const unsigned short *)g_Ndr64ProcTable, NULL,
        NULL, NULL, 0
    }
};

static const SERVER_ROUTINE g_ManagerRoutines[3] = {
    (SERVER_ROUTINE)SyncOpen,
    (SERVER_ROUTINE)AsyncWork,
    (SERVER_ROUTINE)SyncClose
};

static const MIDL_SERVER_INFO g_ServerInfo = {
    &g_ServerStubDesc,
    g_ManagerRoutines,
    g_DceX64ProcFormat,
    g_DceX64ProcOffsets,
    NULL,
    (RPC_SYNTAX_IDENTIFIER *)&kNdr64Syntax, /* Preferred syntax = NDR64 */
    2,
    (MIDL_SYNTAX_INFO *)g_ServerSyntaxInfo
};
```

#### Client-Side Dual-Syntax Wiring & Calls

```c
static const MIDL_STUBLESS_PROXY_INFO g_DualProxyInfo;

static const RPC_CLIENT_INTERFACE g_DualClientInterface = {
    sizeof(RPC_CLIENT_INTERFACE),
    {{0xA1B2C3D4u,0xE5F6u,0x4789u,{0xAB,0xCD,0x01,0x23,0x45,0x67,0x89,0xAB}}, {1, 0}},
    {{0x8A885D04u,0x1CEBu,0x11C9u,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}}, {2, 0}},
    NULL, 0, NULL, 0,
    &g_DualProxyInfo,
    0x02000000u /* RPCFLG_HAS_MULTI_SYNTAXES */
};

static const MIDL_STUBLESS_PROXY_INFO g_DualProxyInfo = {
    &g_ClientStubDesc, /* Elided client MIDL_STUB_DESC; mirrors g_ServerStubDesc with &g_DualClientInterface and { &g_AutoBindHandle } */
    g_DceX64ProcFormat, g_DceX64ProcOffsets, /* DCE x64 arrays elided; see 01_dce_ndr_protocol.md §6 */
    (RPC_SYNTAX_IDENTIFIER *)&kDceSyntax,
    2,
    (MIDL_SYNTAX_INFO *)g_ClientSyntaxInfo /* Elided; [0]=DCE(DispatchTable=NULL), [1]=NDR64(DispatchTable=NULL) */
};

/* Sync call */
ret = NdrClientCall3((PMIDL_STUBLESS_PROXY_INFO)&g_DualProxyInfo, 0, NULL,
                     hBinding, name, dataSize, data, hEvent, outCtx, outSize, outData);

/* Async call */
Ndr64AsyncClientCall((PMIDL_STUBLESS_PROXY_INFO)&g_DualProxyInfo, 1, NULL,
                     pAsyncState, ctx, seq, inLen, inBuf, outLen, outBuf);
```

### 6.4 NDR64-Only (`nCount = 1`) Pure C99 Wiring and Native ARM64 Diff

1. **NDR64-Only Server & Client (`/protocol ndr64 /env amd64`)**:
   - **Server**: `RPC_SERVER_INTERFACE.TransferSyntax = kNdr64Syntax`, `Flags = 0x04000000`, dispatch table = `{ NdrServerCallNdr64, Ndr64AsyncServerCall64, NdrServerCallNdr64, NULL }`, `MIDL_SYNTAX_INFO` count = `1`, `MIDL_STUB_DESC.pFormatTypes = NULL`, `MIDL_SERVER_INFO.ProcString = NULL`, `MIDL_SERVER_INFO.FmtStringOffset = (const unsigned short *)g_Ndr64ProcTable`.
   - **Client (`nCount = 1`)**: Uses the same `NdrClientCall3` / `Ndr64AsyncClientCall` entrypoints with `TransferSyntax = kNdr64Syntax`, `Flags = 0x00000000`, and `nCount = 1`. Using an `nCount = 1` x64 test client against a Dual-Syntax server structurally forbids silent fallback to DCE NDR and proves the server's NDR64 lane is active:
     ```c
     static RPC_BINDING_HANDLE g_AutoBindHandle = NULL;
     static const MIDL_STUBLESS_PROXY_INFO g_Ndr64ProxyInfo;

     static const RPC_CLIENT_INTERFACE g_Ndr64ClientInterface = {
         sizeof(RPC_CLIENT_INTERFACE),
         {{0xA1B2C3D4u,0xE5F6u,0x4789u,{0xAB,0xCD,0x01,0x23,0x45,0x67,0x89,0xAB}}, {1, 0}},
         {{0x71710533u,0xBEBAu,0x4937u,{0x83,0x19,0xB5,0xDB,0xEF,0x9C,0xCC,0x36}}, {1, 0}},
         NULL, 0, NULL, 0,
         &g_Ndr64ProxyInfo,
         0x00000000u /* Single syntax */
     };

     static const MIDL_STUB_DESC g_Ndr64ClientStubDesc = {
         (void *)&g_Ndr64ClientInterface,
         RpcAlloc, RpcFree,
         { &g_AutoBindHandle },
         NULL, NULL, NULL, NULL,
         NULL,        /* pFormatTypes = NULL */
         1,           /* fCheckBounds */
         0x000a0000u, /* NDR Version 10.0 */
         NULL,
         0x08010274,  /* MIDL 8.1.628 */
         NULL, NULL, NULL,
         0x02000001u, /* mFlags (NDR64 ProxyServerInfo valid) */
         NULL,
         (void *)&g_Ndr64ProxyInfo,
         NULL
     };

     static const MIDL_SYNTAX_INFO g_Ndr64ClientSyntaxes[1] = {{
         {{0x71710533u,0xBEBAu,0x4937u,{0x83,0x19,0xB5,0xDB,0xEF,0x9C,0xCC,0x36}}, {1, 0}},
         NULL, NULL, (const unsigned short *)g_Ndr64ProcTable, NULL, NULL, NULL, 0
     }};

     static const MIDL_STUBLESS_PROXY_INFO g_Ndr64ProxyInfo = {
         &g_Ndr64ClientStubDesc,
         NULL,
         (const unsigned short *)g_Ndr64ProcTable,
         (RPC_SYNTAX_IDENTIFIER *)&kNdr64Syntax,
         1,
         (MIDL_SYNTAX_INFO *)g_Ndr64ClientSyntaxes
     };
     ```
2. **Native ARM64 Dual-Syntax Server (`/protocol all /env arm64`)**:
   - `SyncOpen`'s `NDR64_PROC_FORMAT.Flags` becomes **`0x056e0040`** (`0x016e0040 | HasArmParamLayout(0x04000000)`).
   - Immediately after `params[8]`, append the ARM register placement trailer:
     ```c
     {
         (uint16_t)8, /* Number of Entries */
         (uint8_t)8,  /* Slots Used */
         { 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87 } /* x0..x7 */
     }
     ```

---

## 7. Language-Agnostic Dual-Syntax Generator Architecture and Pitfalls Checklist

### 7.1 Single-Schema Dual-Syntax Pipeline (Any Implementation Language)

Whether implemented via compile-time metaprogramming, build-time codegen, or startup unmanaged-buffer assembly (in C, C++, Rust, Zig, Go, or C#), derive all three ABI artifacts (**x64 NDR64**, **x64-env DCE NDR**, and **x86-env DCE NDR**) from one declarative interface Intermediate Representation (IR):

```mermaid
flowchart TD
    IR["Declarative Interface IR\n(Interface UUID/Ver, Procs, Sync/Async, Params, Ranges, SystemHandles, ContextHandles)"]
    IR --> Layout["ABI Slot & Buffer Calculator\n- x64/ARM64EC: 8 B slots, +8 async shift\n- x86: 4 B slots, +4 async shift\n- Conservative Constant*BufferSize"]
    Layout --> N64["NDR64 Emitter (pack(8))\n- Role-split Ordinal (Server=1+, Client=0)\n- Pointer-linked static or pinned unmanaged DAG\n- FormatInfoRef[] table"]
    Layout --> DCE["DCE NDR Two-Pass Emitter\n- Pass 1: assign fragment byte offsets\n- Pass 2: resolve signed 16-bit relative offsets\n- Separate x64-env & x86-env byte arrays"]
    N64 --> Wire["Runtime Wiring & SEH Bridge\n- Dual Server (nCount=2, Flags=0x06000000, *All)\n- Client (x64 NdrClientCall3 / x86 NdrClientCall4)\n- SEH catch / trampoline + LONG_PTR async reply"]
    DCE --> Wire
```

### 7.2 Universal Pitfalls Checklist

| # | Pitfall | Failure Mode | Required Safeguard |
|---|---|---|---|
| 1 | **Wrong struct packing (not `pack(8)`)** | Misaligned `NDR64_SYSTEM_HANDLE_FORMAT` (8 B), `NDR64_PARAM_FORMAT` (16 B), or `MIDL_STUB_DESC` (152 B) causes an immediate access violation | Verify every struct's exact `sizeof` and field byte offsets against Sections 2–4 |
| 2 | **Wrong `system_handle_t` numeric value** | Access violation (`0xC0000005`), `RPC_X_BAD_STUB_DATA`, or kernel type check failure | Use the exact `[SDK]`/`[MIDL]` values in Section 4.7 (`0x00`..`0x0C`), never documentation prose order |
| 3 | **Assigning a shared master handle directly to `[out, system_handle]`** | `rpcrt4.dll` closes the master handle on first reply; subsequent server calls fail with `ERROR_INVALID_HANDLE (6)` | `rpcrt4.dll` auto-closes `*out_handle` post-marshal regardless of `MustFree`. Always `DuplicateHandle` per call and transfer ownership of the duplicate (Section 4.7) |
| 4 | **Using `FC64_CONF_ARRAY` for `[system_handle]` arrays, or omitting `NDR64_ARRAY_ELEMENT_INFO`** | Handle duplication fails or interpreter reads invalid memory | Use `NDR64_CONF_VAR_BOGUS_ARRAY_HEADER_FORMAT` (`0x47`, `Flags = 0x02`) for handle arrays; always append 16-byte `NDR64_ARRAY_ELEMENT_INFO` immediately after `NDR64_CONF_ARRAY_HEADER_FORMAT` even when `Flags = 0x00` (Section 4.3) |
| 5 | **Setting `NDR64_PROC_FLAGS.IsAsync = 1` (`0x0200`) for raw RPC `[async]`** | Interpreter enters DCOM `[async_uuid]` path and faults | Keep `IsAsync = 0`; use `Ndr64AsyncClientCall` / `Ndr64AsyncServerCallAll` and shift all stack offsets by `+8` (on the DCE lane of a Dual server, set DCE Oi2 Flags `0x80 = HasAsyncHandle` and use `NdrAsyncServerCall`) |
| 6 | **Omitting `NoSerialize (0x04)` on concurrent `[async]` calls sharing one `[context_handle]`** | Fast `[async]` calls suffer HoL blocking behind slow in-flight calls | Set `NoSerialize (0x04)` in **both** `NDR64_BIND_CONTEXT.Flags` and `NDR64_CONTEXT_HANDLE_FORMAT.ContextFlags` (Sections 3.4 & 4.6) |
| 7 | **Using `NdrServerCallNdr64` / `Ndr64AsyncServerCall64` in a Dual-Syntax server** | Multi-syntax dispatch mismatch | Always use **`NdrServerCallAll`** and **`Ndr64AsyncServerCallAll`** in a Dual-Syntax (`nCount >= 2`) server's NDR64 dispatch table |
| 8 | **Missing `0x02000000` (`RPCFLG_HAS_MULTI_SYNTAXES`) or swapped `TransferSyntax`** | Either x86 or x64 clients fail with `RPC_S_UNSUPPORTED_TRANS_SYN (1730)` | Dual-Syntax server must set `RPC_SERVER_INTERFACE.TransferSyntax = DCE`, `Flags = 0x06000000`, `MIDL_SERVER_INFO.pTransferSyntax = NDR64`, `nCount = 2` |
| 9 | **Wrong `MIDL_STUB_DESC.Version` / `mFlags` or wrong callback ABI** | `RPC_X_WRONG_STUB_VERSION (1829)`, ignored `ProxyServerInfo`, or `x86` stack corruption | Set `Version = 0x000a0000`, `mFlags = 0x02000001` for NDR64/Dual, and match standard Windows C ABI (`__stdcall` on `x86`) for `pfnAllocate`, `pfnFree`, `SERVER_ROUTINE`, and `NDR_RUNDOWN` |
| 10 | **Mismatching `IsSimpleRef` (`0x0100`) vs. `FC64_RP`, or passing `NULL` to an empty `[ref]` array** | Double/missing dereference (`0xC0000005`) or `RPC_X_NULL_REF_POINTER (1780)` | When `IsSimpleRef = 1`, `Type` points directly to the pointee (if pointing to `FC64_RP`/`FC64_UP`, set `IsSimpleRef = 0`). Pass a non-null static 1-byte dummy sentinel for 0-byte `[ref]` arrays (Section 3.5) |
| 11 | **Using the same `NDR64_CONTEXT_HANDLE_FORMAT.Ordinal` for client and server** | Corrupted server context-handle tracking slot | Emit `Ordinal = 1, 2, ...` (1-based) on the server and `Ordinal = 0` on the client, with `RundownRoutineIndex` matching `apfnNdrRundownRoutines` |
| 12 | **Underestimating `ConstantClientBufferSize` / `ConstantServerBufferSize`** | Heap corruption when `ClientMustSize = 0` or `ServerMustSize = 0` | Apply the Section 3.1 conservative upper-bound formula (16 B/scalar, 16 B/pointer, 60 B/`context_handle`, `AlignUp(size, 8) + 8` for fixed composites) and always set `ClientMustSize`/`ServerMustSize = 1` when any variable or `[system_handle]` parameter exists |
| 13 | **Moving descriptor memory, unprotected SEH, or `float`/`double`/`ARM64EC` FFI varargs** | Dangling-pointer access violations, uncaught SEH crashes, swallowed fatal faults, or corrupted variadic arguments | Pin descriptors in static or unmanaged OS memory (`HeapAlloc`/`VirtualAlloc`), catch SEH with `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))` in a plain C/asm frame (or use `[comm_status]`), and use a C varargs shim whenever non-C FFI passes `float`/`double` or targets `ARM64EC` (Section 2.8) |
| 14 | **Reusing x64 stubs on native ARM64 (`_M_ARM64`) or fixed-arity FFI on `ARM64EC`** | Incorrect register extraction (`x0`–`x7` / `v0`–`v7`) or corrupted `ARM64EC` variadic calls (`x4`/`x5` missing) | Native ARM64 requires `HasArmParamLayout (0x04000000)` + trailing ARM register placement data; `ARM64EC` reuses x64 descriptors, but variadic `NdrClientCall3`/`Ndr64AsyncClientCall` calls on `ARM64EC` MUST use a true variadic C ABI (`x0`–`x3`, `x4` = stack arg pointer, `x5` = stack arg byte size) and never fixed-arity FFI (Section 2.8) |

### 7.3 `[RECOMMENDED]` Test-Only Cross-Verification Strategy

Because `rpcrt4.dll` interprets descriptor pointers without static schema checks, validate every generator with two test-only layers (zero `midl.exe` dependency in shipped artifacts):
1. **Binary Layout Assertions**: Assert exact byte sizes and field offsets of all emitted structs against Sections 2–4, plus `StackSize` and correlation target `Offset` consistency.
2. **Golden-Diff & Cross-Bitness End-to-End Suite**: In CI tests, validate generated NDR64 struct bytes and DCE format strings against `midl.exe /protocol all /env amd64` (and `/env win32`) outputs using Playbook A's three-tier criteria (*Exact Match* for opcodes/flags/offsets, *Semantic Equivalence* for pointer-graph ordering, and *Safety Invariant* for conservative `Constant*BufferSize` upper bounds), and execute live cross-process `ncalrpc` end-to-end tests (`x64` `nCount = 1` NDR64 client ↔ `x64` Dual server, plus `x86` WoW64 DCE client ↔ `x64` Dual server). See [04_specifications_and_references.md](04_specifications_and_references.md) for the complete verification playbooks.
