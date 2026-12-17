# DCE NDR Protocol Specification for MIDL-Free Windows Local RPC (`ncalrpc`)

- **Transfer Syntax**: Distributed Computing Environment (DCE) Network Data Representation (NDR) (Transfer Syntax UUID `8a885d04-1ceb-11c9-9fe8-08002b104860`, Version `2.0`)
- **Target Runtime**: Windows `rpcrt4.dll` (Windows 10 / 11, `ncalrpc` over kernel Advanced Local Procedure Call (ALPC)) and pure-language DCE NDR wire codecs
- **Reference Baseline**: Windows SDK `10.0.28000.0` (`shared\rpc.h`, `shared\rpcdce.h`, `shared\rpcdcep.h`, `shared\rpcndr.h`, `shared\rpcasync.h`, `um\ndr64types.h`), `midl.exe` `8.01.0628`, Open Group DCE 1.1 (`C706`), Microsoft `[MS-RPCE]`, and Windows 11 Build `26300`
- **Target Architectures**: `x64` (64-bit), `x86` Windows 32-bit on Windows 64-bit (WoW64, 32-bit), and `ARM64` (64-bit)
- **Related Documents**: [README.md](README.md) | [02_ndr64_dual_syntax.md](02_ndr64_dual_syntax.md) | [03_ncalrpc_runtime_and_design.md](03_ncalrpc_runtime_and_design.md) | [04_specifications_and_references.md](04_specifications_and_references.md)
- **Evidence Classification**: Provenance tags throughout this document follow the 6-tier Evidence Classification in [04_specifications_and_references.md](04_specifications_and_references.md): `[SPEC]` (Open Group `C706` / `[MS-RPCE]`), `[API]` (public Win32/RPC API), `[SDK]` (Windows SDK `10.0.28000.0` headers), `[MIDL]` (`midl.exe 8.01.0628` emitted output), `[OBSERVED]` (Windows 11 Build `26300` `rpcrt4.dll` behavior), and `[RECOMMENDED]` (engineering design patterns).

This specification defines the exact C-ABI metadata structures, byte-level `-Oicf` / `-Oi2` format strings, wire serialization rules, and Windows `rpcrt4.dll` runtime contracts required to implement DCE NDR v2.0 without `midl.exe` in **any systems or FFI-capable programming language** (C, C++, Rust, Go, Zig, C#, etc.).

> **Interface Stability Boundary (`[API]` vs. `[SDK]` / `[MIDL]`):** DCE NDR format strings (`__MIDL_ProcFormatString`, `__MIDL_TypeFormatString`) and the `NdrClientCall*` / `NdrAsyncClientCall*` / `NdrServerCall*` interpreter entrypoints are Microsoft compiler-to-engine internal interfaces rather than supported public application APIs. Their binary layouts and flag semantics in this document are derived from Windows SDK `10.0.28000.0` headers (`[SDK]`), Open Group DCE 1.1 / `[MS-RPCE]` (`[SPEC]`), and `midl.exe 8.01.0628` reference output (`[MIDL]`), and are not guaranteed to remain stable across future Windows releases.

---

## Table of Contents

1. [Overview and Role of DCE NDR in Windows `ncalrpc`](#1-overview-and-role-of-dce-ndr-in-windows-ncalrpc)
2. [Binary and C-ABI Metadata Specification](#2-binary-and-c-abi-metadata-specification)
3. [`-Oicf` / `-Oi2` Procedure Format String (`__MIDL_ProcFormatString`) Specification](#3--oicf---oi2-procedure-format-string-__midl_procformatstring-specification)
4. [Type Format String (`__MIDL_TypeFormatString`) Opcodes and Binary Layouts](#4-type-format-string-__midl_typeformatstring-opcodes-and-binary-layouts)
5. [DCE NDR Wire Encoding Rules](#5-dce-ndr-wire-encoding-rules)
6. [`midl.exe` Reference Byte Tables (`win32` / `amd64` / `arm64`)](#6-midlexe-reference-byte-tables-win32--amd64--arm64)
7. [Language-Agnostic Metadata Generator Architecture and Universal Implementation Checklist](#7-language-agnostic-metadata-generator-architecture-and-universal-implementation-checklist)

---

## 1. Overview and Role of DCE NDR in Windows `ncalrpc`

### 1.1 Transfer Syntax Identifiers

DCE NDR (Distributed Computing Environment Network Data Representation, Transfer Syntax Version 2.0) derives from Open Group DCE 1.1 (`C706`) and is executed on Windows by the `rpcrt4.dll` interpreted stub engine (`-Oicf` / `-Oi2`).

```c
/* DCE NDR Transfer Syntax: {8a885d04-1ceb-11c9-9fe8-08002b104860} v2.0 */
static const RPC_SYNTAX_IDENTIFIER kDceTransferSyntax = {
    { 0x8A885D04u, 0x1CEBu, 0x11C9u, { 0x9Fu, 0xE8u, 0x08u, 0x00u, 0x2Bu, 0x10u, 0x48u, 0x60u } },
    { 2u, 0u }
};

/* Companion NDR64 Transfer Syntax: {71710533-beba-4937-8319-b5dbef9ccc36} v1.0 */
static const RPC_SYNTAX_IDENTIFIER kNdr64TransferSyntax = {
    { 0x71710533u, 0xBEBAu, 0x4937u, { 0x83u, 0x19u, 0xB5u, 0xDBu, 0xEFu, 0x9Cu, 0xCCu, 0x36u } },
    { 1u, 0u }
};
```

### 1.2 Why DCE NDR Remains Mandatory for `x86` WoW64 Clients

The 32-bit (`x86` WoW64) `rpcrt4.dll` on 64-bit Windows (`x64` and `ARM64`) **does not implement the NDR64 transfer syntax** (`NdrClientCall3`, `Ndr64AsyncClientCall`, and `NdrServerCallAll` exist only in 64-bit `rpcrt4.dll`).

| Client Architecture | Supported Transfer Syntaxes | Recommended Client Entrypoints | Negotiated Syntax Against a 64-Bit Dual-Syntax Server |
|---|---|---|---|
| `x64` native | NDR64 + DCE NDR | `NdrClientCall3` / `Ndr64AsyncClientCall` (or DCE `NdrClientCall2` / `NdrAsyncClientCall`) | NDR64 v1.0 preferred |
| `ARM64` native | NDR64 + DCE NDR | `NdrClientCall3` / `Ndr64AsyncClientCall` | NDR64 v1.0 preferred |
| `x86` WoW64 | **DCE NDR only** | **`NdrClientCall4` / `NdrAsyncClientCall2`** | **DCE NDR v2.0 selected** |

If a 64-bit server advertises only NDR64 (equivalent to `midl /protocol ndr64`), any 32-bit `x86` WoW64 client fails during bind negotiation with **`RPC_S_UNSUPPORTED_TRANS_SYN` (1730)** (`[API]` / `[MIDL]`). A 64-bit server *can* interoperate with both `x86` WoW64 and 64-bit clients as a **DCE-only (`/protocol dce`)** server; **Dual-Syntax (`/protocol all`)** is required specifically when a 64-bit `ncalrpc` server—whether a Windows service, per-user daemon, or local helper tool—must serve 64-bit clients over **NDR64** while retaining `x86` WoW64 interoperability (including bidirectional OS kernel handle transfer via `[system_handle]`) (`[RECOMMENDED]`):

1. **`x86` clients** emit `x86`-ABI DCE NDR format strings (4-byte stack-slot stride) and call `NdrClientCall4` (sync) and `NdrAsyncClientCall2` (async) (`[MIDL]` / `[RECOMMENDED]`).
2. **`x64` / `ARM64` servers** either advertise DCE NDR v2.0 alone (`/protocol dce`) or—for NDR64 64-bit clients alongside `x86` WoW64 interop—register a single `RPC_SERVER_INTERFACE` advertising **both** DCE NDR v2.0 and NDR64 v1.0 (equivalent to `midl /protocol all`; see [02_ndr64_dual_syntax.md](02_ndr64_dual_syntax.md)). In either mode, the server's DCE leg must emit DCE format strings matching the **server's own 64-bit ABI** (`x64` or `ARM64`: 8-byte stack-slot stride plus the architecture-specific procedure header extension).

> **Cross-bitness `[system_handle]` support (`[MIDL]` / `[OBSERVED]`):** Starting with Windows 10 RS1 (`MIDL_STUB_DESC.Version = 0xa0000`), DCE NDR supports `[system_handle]` (`FC_SYSTEM_HANDLE = 0x3c`) with full parity alongside NDR64. Bidirectional kernel handle duplication across the 32-bit WoW64 ↔ 64-bit process boundary operates natively over `ncalrpc` / ALPC.

### 1.3 Transfer Syntax Negotiation and Scope Split (`rpcrt4.dll` ABI vs. Pure Wire Codecs)

On the initial `ncalrpc` bind, client-side `rpcrt4.dll` (`I_RpcNegotiateTransferSyntax`) and the server runtime select a transfer syntax per association:

```text
[Client]                                         [64-Bit Dual-Syntax Server]
  x86 client: offers [DCE NDR v2.0]                RPC_SERVER_INTERFACE:
  x64/ARM64 : offers [NDR64 v1.0, DCE NDR v2.0]      TransferSyntax = DCE NDR v2.0 (default)
                                                     Flags = 0x06000000 (0x04000000 | 0x02000000)
          ---- ALPC Bind / Syntax Negotiation ---->  InterpreterInfo -> MIDL_SERVER_INFO:
                                                       nCount = 2
                                                       pSyntaxInfo[0] = DCE NDR v2.0 -> NdrServerCall2 / NdrAsyncServerCall
                                                       pSyntaxInfo[1] = NDR64 v1.0   -> NdrServerCallAll / Ndr64AsyncServerCallAll
          <--- Selected Syntax + DispatchTable ----
```

- When `RPC_SERVER_INTERFACE.Flags` includes **`RPCFLG_HAS_MULTI_SYNTAXES` (`0x02000000`)** (standard value `0x06000000`), the runtime searches `MIDL_SERVER_INFO.pSyntaxInfo[0..nCount-1]` and picks the highest-priority syntax offered by the client.
- Incoming calls dispatch via the selected `MIDL_SYNTAX_INFO.DispatchTable`: `NdrServerCall2` / `NdrAsyncServerCall` for DCE NDR, or `NdrServerCallAll` / `Ndr64AsyncServerCallAll` for NDR64.
- Both interpreters unmarshal into the server's native C ABI and invoke the **same** manager function pointer in `MIDL_SERVER_INFO.DispatchTable` (`SERVER_ROUTINE[]`).

**Document scope split for implementers:**
- **Sections 2, 3, 4, and 6** specify the Windows `rpcrt4.dll` in-memory C-ABI descriptor graph and bytecode format strings required when driving `rpcrt4.dll` directly without `midl.exe` (such as over `ncalrpc`).
- **Section 5** specifies the DCE NDR v2.0 wire encoding rules, which apply equally to `rpcrt4.dll` and to standalone pure-language DCE NDR wire codecs (e.g., over `ncacn_ip_tcp` or `ncacn_np`).

---

## 2. Binary and C-ABI Metadata Specification

All C99 structure definitions and byte-offset tables below are derived directly from Windows SDK `10.0.28000.0` (`shared\rpcdcep.h`, `shared\rpcndr.h`, `shared\rpcasync.h`) (`[SDK]`) using default Windows natural alignment (`pack(8)` on 64-bit, `pack(4)` on 32-bit). Non-C languages can construct these exact byte layouts directly from the `Offset | Size | Type | Field` tables.

### 2.1 `RPC_VERSION`, `RPC_SYNTAX_IDENTIFIER`, `RPC_DISPATCH_TABLE`, `RPC_SERVER_INTERFACE`, and `RPC_CLIENT_INTERFACE` (`shared\rpcdcep.h`)

```c
#include <stdint.h>

typedef struct _RPC_VERSION {
    uint16_t MajorVersion;
    uint16_t MinorVersion;
} RPC_VERSION; /* 4 bytes, align 2 */

typedef struct _RPC_SYNTAX_IDENTIFIER {
    uint32_t    Data1;       /* GUID.Data1 */
    uint16_t    Data2;       /* GUID.Data2 */
    uint16_t    Data3;       /* GUID.Data3 */
    uint8_t     Data4[8];    /* GUID.Data4 */
    RPC_VERSION SyntaxVersion;
} RPC_SYNTAX_IDENTIFIER; /* 20 bytes, align 4 */

typedef void (__stdcall * RPC_DISPATCH_FUNCTION)(void *Message /* PRPC_MESSAGE */);

typedef struct _RPC_DISPATCH_TABLE {
    uint32_t               DispatchTableCount;
    RPC_DISPATCH_FUNCTION *DispatchTable;
    intptr_t               Reserved;
} RPC_DISPATCH_TABLE;

typedef struct _RPC_SERVER_INTERFACE {
    uint32_t              Length;                  /* sizeof(RPC_SERVER_INTERFACE): 68 (x86) / 96 (x64, ARM64) */
    RPC_SYNTAX_IDENTIFIER InterfaceId;             /* Interface UUID + Version */
    RPC_SYNTAX_IDENTIFIER TransferSyntax;          /* Default syntax (DCE NDR v2.0) */
    RPC_DISPATCH_TABLE   *DispatchTable;           /* DCE RPC_DISPATCH_TABLE */
    uint32_t              RpcProtseqEndpointCount; /* Usually 0 */
    void                 *RpcProtseqEndpoint;      /* Usually NULL */
    void                 *DefaultManagerEpv;       /* Usually NULL */
    const void           *InterpreterInfo;         /* &MIDL_SERVER_INFO */
    uint32_t              Flags;                   /* See Flags table below */
} RPC_SERVER_INTERFACE;

typedef struct _RPC_CLIENT_INTERFACE {
    uint32_t              Length;                  /* sizeof(RPC_CLIENT_INTERFACE): 68 (x86) / 96 (x64, ARM64) */
    RPC_SYNTAX_IDENTIFIER InterfaceId;             /* Interface UUID + Version */
    RPC_SYNTAX_IDENTIFIER TransferSyntax;          /* DCE: DCE NDR v2.0 */
    RPC_DISPATCH_TABLE   *DispatchTable;           /* Usually NULL (non-null only for [callback]) */
    uint32_t              RpcProtseqEndpointCount; /* Usually 0 */
    void                 *RpcProtseqEndpoint;      /* Usually NULL */
    uintptr_t             Reserved;                /* 0 */
    const void           *InterpreterInfo;         /* Single DCE: NULL / multi-syntax: &MIDL_STUBLESS_PROXY_INFO */
    uint32_t              Flags;                   /* Single DCE: 0x00000000 / multi-syntax: 0x02000000 */
} RPC_CLIENT_INTERFACE;
```

#### Exact Binary Layout: `RPC_DISPATCH_TABLE` (`x86`: 12 B, align 4 | `x64`/`ARM64`: 24 B, align 8)

| `x86` Offset | `x86` Size | `x64`/`ARM64` Offset | `x64`/`ARM64` Size | C-ABI Type | Field |
|---:|---:|---:|---:|---|---|
| `0` | `4` | `0` | `4` | `uint32_t` | `DispatchTableCount` |
| — | — | `4` | `4` | *padding* | *(zero padding)* |
| `4` | `4` | `8` | `8` | `RPC_DISPATCH_FUNCTION*` | `DispatchTable` |
| `8` | `4` | `16` | `8` | `intptr_t` | `Reserved` (`0`) |

#### Exact Binary Layout: `RPC_SERVER_INTERFACE` & `RPC_CLIENT_INTERFACE` (`x86`: 68 B, align 4 | `x64`/`ARM64`: 96 B, align 8)

| `x86` Offset | `x86` Size | `x64`/`ARM64` Offset | `x64`/`ARM64` Size | C-ABI Type | Field (Server / Client) |
|---:|---:|---:|---:|---|---|
| `0` | `4` | `0` | `4` | `uint32_t` | `Length` (`68` on `x86`, `96` on `x64`/`ARM64`) |
| `4` | `20` | `4` | `20` | `RPC_SYNTAX_IDENTIFIER` | `InterfaceId` |
| `24` | `20` | `24` | `20` | `RPC_SYNTAX_IDENTIFIER` | `TransferSyntax` |
| — | — | `44` | `4` | *padding* | *(zero padding)* |
| `44` | `4` | `48` | `8` | `RPC_DISPATCH_TABLE*` | `DispatchTable` |
| `48` | `4` | `56` | `4` | `uint32_t` | `RpcProtseqEndpointCount` (`0`) |
| — | — | `60` | `4` | *padding* | *(zero padding)* |
| `52` | `4` | `64` | `8` | `void*` | `RpcProtseqEndpoint` (`NULL`) |
| `56` | `4` | `72` | `8` | `void*` / `uintptr_t` | `DefaultManagerEpv` (server) / `Reserved` (client) (`0`) |
| `60` | `4` | `80` | `8` | `const void*` | `InterpreterInfo` |
| `64` | `4` | `88` | `4` | `uint32_t` | `Flags` |
| — | — | `92` | `4` | *tail padding* | *(zero padding; total 96 B)* |

#### Exact `Flags` Field Values (`[SDK]` `rpcdcep.h` and `[MIDL]` Output)

| Structure | Configuration | `Flags` Value | Bit Meaning |
|---|---|---|---|
| `RPC_CLIENT_INTERFACE` | Single-syntax DCE (`x86` `/protocol dce`) | `0x00000000` | Single-syntax client |
| `RPC_CLIENT_INTERFACE` | Multi-syntax (`x64`/`ARM64` `/protocol all`) | `0x02000000` | `RPCFLG_HAS_MULTI_SYNTAXES` |
| `RPC_SERVER_INTERFACE` | Single-syntax DCE (`x86` `/protocol dce`) | `0x04000000` | Interpreted single-syntax server |
| `RPC_SERVER_INTERFACE` | Dual-syntax (`x64`/`ARM64` `/protocol all`) | `0x06000000` | `0x04000000 \| RPCFLG_HAS_MULTI_SYNTAXES (0x02000000)` |

> **Header macro note**: In `rpcdcep.h`, `0x02000000` is `RPCFLG_HAS_MULTI_SYNTAXES` and `0x04000000` is aliased as `RPCFLG_HAS_CALLBACK` / `RPCFLG_NDR64_CONTAINS_ARM_LAYOUT`. `midl.exe` unconditionally emits `0x04000000` for single-syntax `-Oicf` servers and `0x06000000` for dual-syntax servers; emit these exact numeric values.

### 2.2 `RPC_DISPATCH_TABLE` and Sync / Async Server Dispatchers

`RPC_DISPATCH_TABLE.DispatchTable` is an array indexed by 0-based procedure number (`ProcNum` `0..N-1`), followed by a trailing `NULL` (`0`) sentinel.

| Transfer Syntax | Synchronous Procedure Slot | `[async]` Procedure Slot |
|---|---|---|
| DCE NDR (single or dual) | `NdrServerCall2` | `NdrAsyncServerCall` |
| NDR64 (dual `/protocol all`) | `NdrServerCallAll` | `Ndr64AsyncServerCallAll` |
| NDR64 (single `/protocol ndr64`) | `NdrServerCallNdr64` | `Ndr64AsyncServerCall64` |

```c
/* Example: Proc 0 = Sync, Proc 1 = [async] (DCE dispatch table) */
static const RPC_DISPATCH_FUNCTION g_DceDispatchFns[3] = {
    NdrServerCall2,
    NdrAsyncServerCall,
    NULL
};
static const RPC_DISPATCH_TABLE g_DceDispatchTable = {
    2u,
    (RPC_DISPATCH_FUNCTION *)g_DceDispatchFns,
    0
};
```

### 2.3 `MIDL_STUB_DESC` (`shared\rpcndr.h`)

#### Exact Binary Layout: `MIDL_STUB_DESC` (`x86`: 80 B, align 4 | `x64`/`ARM64`: 152 B, align 8)

| # | `x86` Offset | `x86` Size | `x64`/`ARM64` Offset | `x64`/`ARM64` Size | C-ABI Type | Field | Single DCE Client (`x86`) | Single DCE Server (`x86`) | Dual-Syntax Server (`x64`/`ARM64`) |
|---:|---:|---:|---:|---:|---|---|---|---|---|
| 0 | `0` | `4` | `0` | `8` | `void*` | `RpcInterfaceInformation` | `&ClientIf` | `&ServerIf` | `&ServerIf` |
| 1 | `4` | `4` | `8` | `8` | `void* (__stdcall *)(size_t)` | `pfnAllocate` | Allocator callback | Allocator callback | Allocator callback |
| 2 | `8` | `4` | `16` | `8` | `void (__stdcall *)(void*)` | `pfnFree` | Free callback | Free callback | Free callback |
| 3 | `12` | `4` | `24` | `8` | `void*` (union) | `IMPLICIT_HANDLE_INFO` | `&AutoBindHandle` | `NULL` | `NULL` |
| 4 | `16` | `4` | `32` | `8` | `const NDR_RUNDOWN*` | `apfnNdrRundownRoutines` | `NULL` | `RundownRoutines` (if `[context_handle]`) | `RundownRoutines` (if `[context_handle]`) |
| 5 | `20` | `4` | `40` | `8` | `const void*` | `aGenericBindingRoutinePairs` | `NULL` | `NULL` | `NULL` |
| 6 | `24` | `4` | `48` | `8` | `const void*` | `apfnExprEval` | `NULL` | `NULL` | `NULL` |
| 7 | `28` | `4` | `56` | `8` | `const void*` | `aXmitQuintuple` | `NULL` | `NULL` | `NULL` |
| 8 | `32` | `4` | `64` | `8` | `const uint8_t*` | `pFormatTypes` | `TypeFormat.Format` | `TypeFormat.Format` | `TypeFormat.Format` (DCE leg) |
| 9 | `36` | `4` | `72` | `4` | `int32_t` | `fCheckBounds` | `1` | `1` | `1` |
| 10 | `40` | `4` | `76` | `4` | `uint32_t` | `Version` | **`0xa0000`** | **`0xa0000`** | **`0xa0000`** |
| 11 | `44` | `4` | `80` | `8` | `void*` | `pMallocFreeStruct` | `NULL` | `NULL` | `NULL` |
| 12 | `48` | `4` | `88` | `4` | `int32_t` | `MIDLVersion` | `0x8010274` | `0x8010274` | `0x8010274` |
| — | — | — | `92` | `4` | *padding* | *(zero padding)* | — | — | — |
| 13 | `52` | `4` | `96` | `8` | `const COMM_FAULT_OFFSETS*` | `CommFaultOffsets` | `NULL` (or `&CommFaultOffsets[0]` for `[comm_status]`/`[fault_status]`) | `NULL` | `NULL` |
| 14 | `56` | `4` | `104` | `8` | `const void*` | `aUserMarshalQuadruple` | `NULL` | `NULL` | `NULL` |
| 15 | `60` | `4` | `112` | `8` | `const void*` | `NotifyRoutineTable` | `NULL` | `NULL` (or table) | `NULL` (or table) |
| 16 | `64` | `4` | `120` | `8` | `uintptr_t` | `mFlags` | **`0x1`** | **`0x1`** | **`0x2000001`** |
| 17 | `68` | `4` | `128` | `8` | `const void*` | `CsRoutineTables` | `NULL` | `NULL` | `NULL` |
| 18 | `72` | `4` | `136` | `8` | `void*` | `ProxyServerInfo` | `NULL` | `NULL` | `&ServerInfo` |
| 19 | `76` | `4` | `144` | `8` | `const void*` | `pExprInfo` | `NULL` | `NULL` | `NULL` |

#### C-ABI Calling Convention for `pfnAllocate` and `pfnFree`

Reusable libraries should avoid exporting global `MIDL_user_allocate` / `MIDL_user_free` symbols (which collide if linked alongside other RPC stubs in the same process) and instead pass private allocator callbacks directly in `MIDL_STUB_DESC`. Their ABI signature is **`__stdcall`** on 32-bit `x86` (`__RPC_API` in `<rpcndr.h>`) and the standard Microsoft 64-bit Windows ABI on `x64`/`ARM64`:

```c
static void * __stdcall rpc_alloc(size_t size) { return HeapAlloc(GetProcessHeap(), 0, size); }
static void   __stdcall rpc_free(void *ptr)    { if (ptr) HeapFree(GetProcessHeap(), 0, ptr); }
```

Higher-level languages map these via their standard Windows C-ABI callback mechanism (for example, `extern "system"` in Rust, `callconv(.winapi)` in Zig, `syscall.NewCallback` in Go, or `[UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]` in C#). Because `__stdcall` is a no-op on 64-bit Windows, omitting it goes unnoticed on `x64`/`ARM64` but breaks compilation or corrupts the stack on 32-bit `x86`. Distinct `MIDL_STUB_DESC.pfnAllocate` / `pfnFree` pairs are isolated per interface (requiring no global `MIDL_user_*` symbols); custom implementations must return memory aligned to at least `8` bytes (`x86`) or `16` bytes (`x64`/`ARM64`), reserve headroom for `NdrAllocate`'s active `+24`-byte (`x64`) / `+16`-byte (`x86`) rollback-list trailer, and support cross-thread `pfnFree` invoked synchronously inside `RpcAsyncCompleteCall` for `[async]` procedures (see [03_ncalrpc_runtime_and_design.md](03_ncalrpc_runtime_and_design.md) §3.4 for the full allocator and ALPC buffer-aliasing contract).

#### `MIDL_STUB_DESC.Version` (NDR Library Version, `[MIDL]`)

| Value | `midl /target` | Target OS Baseline | Features Enabled |
|---|---|---|---|
| `0x50002` | `NT50` | Windows 2000 | `-Oicf`, `[async]`, `/no_robust` |
| `0x60000` | `NT51` | Windows XP | `/robust`, NDR64 baseline |
| `0x60001` | `NT60` | Windows Vista | `/robust`, NDR64 extensions, `[range]` |
| `0x60002` | `NT61` | Windows 7 | Windows 7 NDR extensions |
| `0x60003` | `NT62` | Windows 8 | Windows 8 NDR extensions |
| **`0xa0000`** | **`NT100`** | **Windows 10+ (`NT100` / `NT102`)** | **`[system_handle]` (`FC_SYSTEM_HANDLE`), `NdrClientCall4` / `NdrAsyncClientCall2`** |

> **Warning (`[MIDL]` / `[OBSERVED]`):** Setting `Version` below `0xa0000` on an interface that uses `[system_handle]` causes `RPC_X_WRONG_STUB_VERSION` or runtime failure. Always emit **`Version = 0xa0000`** on Windows 10+ (`[RECOMMENDED]`).

#### `MIDL_STUB_DESC.mFlags`

- **`0x1`**: Single-syntax DCE interpreted stub (`midl /protocol dce`).
- **`0x2000001`**: `0x1 | 0x02000000` (multi-syntax / stubless proxy / NDR64 enabled; `midl /protocol all` and `/protocol ndr64`). Pair **`0x2000001`** with `ProxyServerInfo = &ServerInfo` (server) or `&ProxyInfo` (multi-syntax / NDR64 client).

### 2.4 `MIDL_SYNTAX_INFO`, `MIDL_SERVER_INFO`, `MIDL_STUBLESS_PROXY_INFO`, `SERVER_ROUTINE`, and `NDR_RUNDOWN`

```c
/* From shared\rpcndr.h — standard C-ABI callback types */
typedef void (__stdcall * NDR_RUNDOWN)(void *context);
typedef int32_t (__stdcall * SERVER_ROUTINE)();

typedef union _CLIENT_CALL_RETURN {
    void    *Pointer;
    intptr_t Simple;
} CLIENT_CALL_RETURN; /* 4 B on x86, 8 B on x64/ARM64 */
```

#### Exact Binary Layout: `MIDL_SYNTAX_INFO` (`x86`: 48 B, align 4 | `x64`/`ARM64`: 80 B, align 8)

| `x86` Offset | `x86` Size | `x64`/`ARM64` Offset | `x64`/`ARM64` Size | C-ABI Type | Field | Notes |
|---:|---:|---:|---:|---|---|---|
| `0` | `20` | `0` | `20` | `RPC_SYNTAX_IDENTIFIER` | `TransferSyntax` | DCE NDR v2.0 or NDR64 v1.0 |
| — | — | `20` | `4` | *padding* | *(zero padding)* | — |
| `20` | `4` | `24` | `8` | `RPC_DISPATCH_TABLE*` | `DispatchTable` | Per-syntax dispatch table (client: `NULL`) |
| `24` | `4` | `32` | `8` | `const uint8_t*` | `ProcString` | DCE: `ProcFormat.Format` / NDR64: `NULL` |
| `28` | `4` | `40` | `8` | `const uint16_t*` | `FmtStringOffset` | DCE: `uint16_t[]` offset table / NDR64: `const void*[]` proc table cast |
| `32` | `4` | `48` | `8` | `const uint8_t*` | `TypeString` | DCE: `TypeFormat.Format` / NDR64: `NULL` |
| `36` | `4` | `56` | `8` | `const void*` | `aUserMarshalQuadruple` | Usually `NULL` |
| `40` | `4` | `64` | `8` | `const void*` | `pMethodProperties` | Usually `NULL` |
| `44` | `4` | `72` | `8` | `uintptr_t` | `pReserved2` | `0` |

#### Exact Binary Layout: `MIDL_SERVER_INFO` (`x86`: 32 B, align 4 | `x64`/`ARM64`: 64 B, align 8)

| `x86` Offset | `x86` Size | `x64`/`ARM64` Offset | `x64`/`ARM64` Size | C-ABI Type | Field | Notes |
|---:|---:|---:|---:|---|---|---|
| `0` | `4` | `0` | `8` | `const MIDL_STUB_DESC*` | `pStubDesc` | Pointer to `MIDL_STUB_DESC` |
| `4` | `4` | `8` | `8` | `const SERVER_ROUTINE*` | `DispatchTable` | Manager function pointer array `[ProcNum]` |
| `8` | `4` | `16` | `8` | `const uint8_t*` | `ProcString` | DCE `ProcFormat.Format` |
| `12` | `4` | `24` | `8` | `const uint16_t*` | `FmtStringOffset` | DCE `ProcNum -> ProcFormat` offset table |
| `16` | `4` | `32` | `8` | `const void*` | `ThunkTable` | Usually `NULL` |
| `20` | `4` | `40` | `8` | `RPC_SYNTAX_IDENTIFIER*` | `pTransferSyntax` | Single DCE: `NULL` / Dual: `&kNdr64TransferSyntax` |
| `24` | `4` | `48` | `8` | `uintptr_t` | `nCount` | Single DCE: `0` / Dual: `2` |
| `28` | `4` | `56` | `8` | `MIDL_SYNTAX_INFO*` | `pSyntaxInfo` | Single DCE: `NULL` / Dual: `&SyntaxInfo[0]` |

#### Exact Binary Layout: `MIDL_STUBLESS_PROXY_INFO` (`x86`: 24 B, align 4 | `x64`/`ARM64`: 48 B, align 8)

| `x86` Offset | `x86` Size | `x64`/`ARM64` Offset | `x64`/`ARM64` Size | C-ABI Type | Field | Notes |
|---:|---:|---:|---:|---|---|---|
| `0` | `4` | `0` | `8` | `const MIDL_STUB_DESC*` | `pStubDesc` | Pointer to `MIDL_STUB_DESC` |
| `4` | `4` | `8` | `8` | `const uint8_t*` | `ProcFormatString` | Multi-syntax: DCE `ProcFormat.Format` (NDR64-only: `NULL`) |
| `8` | `4` | `16` | `8` | `const uint16_t*` | `FormatStringOffset` | DCE offset table (NDR64-only: `const void*[]` proc table) |
| `12` | `4` | `24` | `8` | `RPC_SYNTAX_IDENTIFIER*` | `pTransferSyntax` | `/protocol all` client: `&kDceTransferSyntax` (DCE NDR `8A885D04-1CEB-11C9-9FE8-08002B104860` v2.0); `/protocol ndr64` (`nCount = 1`): `&kNdr64TransferSyntax` (whereas `/protocol all` *server* `MIDL_SERVER_INFO.pTransferSyntax` points to `&kNdr64TransferSyntax`) (`[MIDL]`) |
| `16` | `4` | `32` | `8` | `uintptr_t` | `nCount` | Offered syntax count (`1` or `2`) |
| `20` | `4` | `40` | `8` | `MIDL_SYNTAX_INFO*` | `pSyntaxInfo` | Pointer to `MIDL_SYNTAX_INFO[]` |

- **`SERVER_ROUTINE`**: Server manager callback array using the standard Windows C ABI (`__stdcall` on `x86`, Microsoft x64/ARM64 Windows ABI on 64-bit). Both DCE and NDR64 dispatch to the same function. For `[async]` methods, parameter 0 is `PRPC_ASYNC_STATE`, the function returns `void`, and the Interface Definition Language (IDL) return value (e.g., `HRESULT`) is completed via `RpcAsyncCompleteCall(pAsync, &reply)`. Always back `pReply` with a pointer-sized **`LONG_PTR` (`intptr_t`)** slot on both server and client (`intptr_t reply = (intptr_t)hr;`) so the reply buffer matches both 4-byte (`x86`) and 8-byte (`x64`/`ARM64`) return slots safely.
- **`NDR_RUNDOWN`**: Cleanup callback table (`void __stdcall rundown(void *context)`) invoked automatically by `rpcrt4.dll` when a client holding a `[context_handle]` disconnects or terminates. Indexed by the 0-based `RundownRoutineIndex` byte in `FC_BIND_CONTEXT`.

### 2.5 Interpreter Entrypoints, the `x86` ABI Hazard, and Cross-Language FFI Contracts

DCE NDR entrypoints exported by `rpcrt4.dll` (`shared\rpcndr.h`, lines 2573–2618, 2670–2726):

```c
/* Client entrypoints — cdecl (RPC_VAR_ENTRY) on x86, Windows x64/ARM64 variadic ABI on 64-bit */
CLIENT_CALL_RETURN __cdecl NdrClientCall2(
    const MIDL_STUB_DESC *pStubDescriptor, const uint8_t *pFormat, ...);
CLIENT_CALL_RETURN __cdecl NdrAsyncClientCall(
    const MIDL_STUB_DESC *pStubDescriptor, const uint8_t *pFormat, ...);

/* Client entrypoints — x86 (32-bit) ONLY (#if !defined(_WIN64) && !defined(_ARM_)) */
CLIENT_CALL_RETURN __cdecl NdrClientCall4(
    const MIDL_STUB_DESC *pStubDescriptor, const uint8_t *pFormat, ...);
CLIENT_CALL_RETURN __cdecl NdrAsyncClientCall2(
    const MIDL_STUB_DESC *pStubDescriptor, const uint8_t *pFormat, ...);

/* Server entrypoints — __stdcall (RPC_ENTRY) on x86, Windows x64/ARM64 ABI on 64-bit */
void __stdcall NdrServerCall2(void *pRpcMsg);
void __stdcall NdrAsyncServerCall(void *pRpcMsg);
```

#### Why `NdrClientCall4` and `NdrAsyncClientCall2` Are Mandatory on `x86`

Legacy 32-bit `x86` stubs invoked `NdrClientCall2` / `NdrAsyncClientCall` with a single pointer to parameter 0 inside the caller's stack frame:

```c
/* [UNSAFE ON x86] Legacy ABI: passes ONLY the address of parameter 0! */
ret = NdrClientCall2(&StubDesc, &ProcFormat[0], (unsigned char *)&hBinding);
NdrAsyncClientCall(&StubDesc, &ProcFormat[64], (unsigned char *)&pAsync);
```

This pattern relies on an **x86 ABI / frame-pointer optimization hazard** that fails under optimizing compilers:

1. **Runtime assumption**: On `x86`, `NdrClientCall2` and `NdrAsyncClientCall` read their first variadic slot as `StackTop`—a raw pointer to parameter 0 on the **caller's** stack frame—and walk subsequent parameters directly at `StackTop + StackOffset`.
2. **Compiler optimization breakage**: Because only `&hBinding` (or `&pAsync`) is referenced inside the wrapper body, optimizing compilers that inline the call site, omit frame pointers (FPO), pass arguments in registers, reorder stack slots, or eliminate dead stores do **not** keep parameters `1..N` contiguous in memory after `&arg0`. `NdrClientCall2` then reads unrelated stack memory, causing **`STATUS_ACCESS_VIOLATION` (`0xC0000005`)** or silent data corruption.
3. **Safe `x86` ABI (`NdrClientCall4` / `NdrAsyncClientCall2`)**:
   ```c
   /* [SAFE ON x86] Modern ABI: passes ALL arguments directly via variadic (...) slots */
   ret = NdrClientCall4(&StubDesc, &ProcFormat[0], hBinding, inSize, inBuf, hEvent, outSize, outBuf);
   NdrAsyncClientCall2(&StubDesc, &ProcFormat[64], pAsync, hBinding, seq, inSize, inBuf, outSize, outBuf);
   ```
   Passing all RPC parameters directly as variadic arguments forces the `x86` `cdecl` ABI to push every parameter contiguously onto `NdrClientCall4`'s **own** stack frame. Inside `rpcrt4.dll`, `NdrClientCall4` / `NdrAsyncClientCall2` captures `va_start(args, pFormat)` and delegates that guaranteed-contiguous stack pointer to `NdrClientCall2` / `NdrAsyncClientCall`.
4. **`x86` IEEE-754 `float` variadic rule**: Standard C variadic default argument promotion widens single-precision `float` (4 bytes) to `double` (8 bytes), shifting every subsequent 4-byte `x86` stack offset by +4 bytes. In `x86` calls to `NdrClientCall4` / `NdrAsyncClientCall2`, always pass the raw 32-bit IEEE-754 bit pattern of a `float` as a `uint32_t` value (e.g., via `memcpy(&u32, &fval, 4)` in C or equivalent bit-cast in other languages).
5. **`x64` / `ARM64` note**: On 64-bit Windows, `NdrClientCall2` and `NdrAsyncClientCall` already accept true variadic arguments directly (spilling register arguments into the caller's home space), so `NdrClientCall4` and `NdrAsyncClientCall2` exist only on 32-bit `x86`.

#### Cross-Language FFI and Runtime-Binding Contracts

1. **Win32 Structured Exception Handling (SEH)**: `NdrClientCall4`, `NdrAsyncClientCall2`, `NdrClientCall2`, and `NdrAsyncClientCall` report transport and marshaling faults (`RPC_S_SERVER_UNAVAILABLE = 1722`, `RPC_X_BAD_STUB_DATA = 1783`, `RPC_X_NULL_REF_POINTER = 1780`, etc.) by raising **Win32 Structured Exceptions (SEH)** rather than returning error codes.
   - In C, wrap calls with `RpcTryExcept { ... } RpcExcept(RpcExceptionFilter(RpcExceptionCode())) { status = RpcExceptionCode(); } RpcEndExcept` (macros and `RpcExceptionFilter` declared in `<rpc.h>` / `<rpcdce.h>`, `[API]`). Unlike a blanket `__except (EXCEPTION_EXECUTE_HANDLER)`, `RpcExceptionFilter` returns `EXCEPTION_CONTINUE_SEARCH` for fatal faults such as `STATUS_ACCESS_VIOLATION` and `STATUS_STACK_OVERFLOW` so crashes propagate cleanly rather than being swallowed, while catching non-fatal RPC transport and marshaling exceptions (`[RECOMMENDED]`).
   - **FFI / Non-C languages**: C++ callers with unwinding destructors must isolate `RpcTryExcept` / `RpcExcept` (`__try` / `__except`) inside a plain C or trivially destructible Plain Old Data (POD) wrapper frame so stack unwinding does not conflict with SEH. Languages without native Win32 SEH frame emission (such as pure `CGO_ENABLED=0` Go, Rust, Zig, or C#) must either invoke `rpcrt4.dll` through a tiny C or assembly SEH trampoline (using `RpcExceptionFilter`) that converts the exception code into a returned `uint32_t`, or use the native **`[comm_status]` / `[fault_status]`** metadata ABI specified below so `rpcrt4.dll` intercepts exceptions internally and writes the status code into a normal return slot or `[out]` parameter without raising SEH to the caller.
2. **Unmanaged Pinned Descriptor Graphs**: `RPC_SERVER_INTERFACE`, `RPC_CLIENT_INTERFACE`, `MIDL_STUB_DESC`, `MIDL_SERVER_INFO`, `MIDL_SYNTAX_INFO`, `COMM_FAULT_OFFSETS`, and the format-string byte arrays contain cyclic and self-referential raw pointers held across the lifetime of an interface registration or active call. In garbage-collected or moving-heap languages (Go, C#/.NET, JVM), **never** place these descriptors on a GC-managed heap; allocate them in static read-only data or unmanaged OS memory (`VirtualAlloc` / `HeapAlloc` / C static globals).
3. **UTF-16LE String ABI (`RPC_WSTR`)**: Windows RPC Unicode APIs (`RpcStringBindingComposeW`, `RpcServerUseProtseqEpW`, etc.) take `RPC_WSTR`, which is defined in `<rpcdce.h>` as `uint16_t*` (`unsigned short*`) by default (unless native `wchar_t` mode is enabled in C++). Always pass NUL-terminated UTF-16LE `uint16_t*` buffers across FFI boundaries.

#### `[comm_status]` / `[fault_status]` Non-SEH Error-Handling ABI (`COMM_FAULT_OFFSETS`)

When a procedure declares `[comm_status]` and/or `[fault_status]` on its return value or an `[out] error_status_t*` parameter, `rpcrt4.dll` catches RPC exceptions inside its own SEH frame and delivers the 32-bit little-endian (LE) `error_status_t` (`uint32_t`) status code directly to the caller's stack frame. This enables crash-free error handling in non-SEH languages without a C/assembly SEH trampoline.

```c
/* From shared\rpcndr.h (lines 941-945) — 4 B, align 2 on x86, x64, and ARM64 */
typedef uint32_t error_status_t;

typedef struct _COMM_FAULT_OFFSETS {
    int16_t CommOffset;   /* Offset +0 (2 B LE): transport / binding / security status slot */
    int16_t FaultOffset;  /* Offset +2 (2 B LE): stub / marshaling / server-fault status slot */
} COMM_FAULT_OFFSETS;
```

##### Exact Binary Layout and Sentinel Values (`[SDK]`, `[MIDL]`, and `[OBSERVED]` Build `26300` `rpcrt4.dll`)

| Field | Offset (`x86`/`x64`/`ARM64`) | Size | Type | Encoded Value | Runtime Meaning |
|---|---:|---:|---|---|---|
| `CommOffset` | `0` | `2` | `int16_t` LE | **`-2` (`0xFFFE`)** | **Absent** — `[comm_status]` not bound; communication exceptions still raise Win32 SEH |
| `CommOffset` | `0` | `2` | `int16_t` LE | **`-1` (`0xFFFF`)** | **Return value** — write caught communication status into `CLIENT_CALL_RETURN.Simple` |
| `CommOffset` | `0` | `2` | `int16_t` LE | **`>= 0` (`StackOffset`)** | **`[out] error_status_t*` parameter** — dereference pointer at `pArgList + CommOffset` and write status |
| `FaultOffset` | `2` | `2` | `int16_t` LE | **`-2` (`0xFFFE`)** | **Absent** — `[fault_status]` not bound; stub/server faults still raise Win32 SEH |
| `FaultOffset` | `2` | `2` | `int16_t` LE | **`-1` (`0xFFFF`)** | **Return value** — write caught fault status into `CLIENT_CALL_RETURN.Simple` |
| `FaultOffset` | `2` | `2` | `int16_t` LE | **`>= 0` (`StackOffset`)** | **`[out] error_status_t*` parameter** — dereference pointer at `pArgList + FaultOffset` and write status |

##### Wiring and Runtime Semantics

1. **Client-Side Table Ownership**: Populate `MIDL_STUB_DESC.CommFaultOffsets` (offset `52` on `x86`, offset `96` on `x64`/`ARM64`) with a pointer to an array `COMM_FAULT_OFFSETS[NumProcs]` indexed by 0-based **`ProcNum`**. Procedures in the same interface that do **not** use `[comm_status]` or `[fault_status]` must still occupy their `ProcNum` slot with `{ -2, -2 }`.
2. **Server Side and Multi-Syntax**: On the server, `MIDL_STUB_DESC.CommFaultOffsets` is **`NULL`** (exception-to-status mapping is purely client-side; `MIDL_SERVER_INFO`, `MIDL_STUBLESS_PROXY_INFO`, and `MIDL_SYNTAX_INFO` carry no separate `CommFaultOffsets` pointer). In dual-syntax `x64`/`ARM64` clients (`NdrClientCall3`), both DCE NDR and NDR64 share the single `MIDL_STUB_DESC.CommFaultOffsets` array (see [02_ndr64_dual_syntax.md](02_ndr64_dual_syntax.md)).
3. **DCE Procedure & Parameter Encoding**:
   - Set **`Oi_flags |= 0x20`** (`HasCommOrFault`, yielding **`0x68`** instead of `0x48`; see §3.2) on every procedure that uses `[comm_status]` and/or `[fault_status]`. Both client and server format strings carry `Oi_flags = 0x68`.
   - `Oi2Flags` is **not** modified by `[comm_status]`/`[fault_status]` (no `ClientMustSize` or `ServerMustSize` bit is forced on; `HasReturn = 0x04` reflects only whether the procedure has a non-`void` return value).
   - Emit `error_status_t` with base opcode **`FC_ERROR_STATUS_T` (`0x10`)**: return value uses `ParamAttr = 0x0070` (`IsOut | IsReturn | IsBasetype`); an `[out] error_status_t*` parameter uses `ParamAttr = 0x2150` (`IsOut | IsBasetype | IsSimpleRef | ServerAllocSize=8`). On the wire, `FC_ERROR_STATUS_T` marshals identically to a 4-byte `uint32_t`, and the server manager routine receives/returns it normally (`RPC_S_OK = 0` on success).
   - Works identically on **`[async]`** procedures (`Oi_flags = 0x68`, `Oi2Flags |= 0x80` = `0xc4`, `NdrAsyncClientCall2` / `NdrAsyncClientCall`), with non-negative stack offsets accounting for `PRPC_ASYNC_STATE` at slot `0x00`.
4. **Always Bind BOTH `CommOffset` and `FaultOffset` in Non-SEH Clients**: Communication errors (`RPC_S_SERVER_UNAVAILABLE = 1722`, `ERROR_ACCESS_DENIED = 5`, `RPC_S_CALL_FAILED = 1726`) are routed exclusively through `CommOffset`, whereas client marshaling faults (`RPC_X_NULL_REF_POINTER = 1780`, `RPC_X_BAD_STUB_DATA = 1783`) and server faults are routed exclusively through `FaultOffset`. Binding only `[comm_status]` (`{ -1, -2 }`) still raises an uncaught Win32 SEH exception on `1780`; binding only `[fault_status]` (`{ -2, -1 }`) still raises SEH on `1722`. Non-SEH clients must bind **both** fields—either `{ -1, -1 }` on an `error_status_t` return value or `{ stack_off, stack_off }` on a shared `[out] error_status_t*` parameter (always passing a valid non-null pointer). When an exception is caught via an `[out]` parameter, `rpcrt4.dll` writes the status code into `*pStatus`, leaves any unrelated status parameter untouched, and returns `0` in `CLIENT_CALL_RETURN.Simple`.

##### `COMM_FAULT_OFFSETS` Matrix (`[MIDL]` `midl.exe 8.01.0628`)

All entries below assume explicit `[in] handle_t h` at slot `0` and `[in] uint32_t seq` at slot `1` (`x86` offset `4` / `x64` & `ARM64` offset `8`):

| `ProcNum` | Signature & Application Configuration File (ACF) Attributes | `Oi_flags` | `Oi2Flags` | Status Param `ParamAttr` | `x86` `{Comm, Fault}` | `x64`/`ARM64` `{Comm, Fault}` |
|---:|---|---|---|---|---|---|
| `0` | `long PlainCall(h, seq, [out] uint32_t* out_seq)` | `0x48` | `0x44` | — | `{ -2, -2 }` | `{ -2, -2 }` |
| `1` | `[comm_status, fault_status] error_status_t RetBoth(h, seq, out_seq)` | `0x68` | `0x44` | `0x0070` (ret `0x10`) | `{ -1, -1 }` | `{ -1, -1 }` |
| `2` | `[comm_status] error_status_t RetCommOnly(h, seq, out_seq)` | `0x68` | `0x44` | `0x0070` (ret `0x10`) | `{ -1, -2 }` | `{ -1, -2 }` |
| `3` | `[fault_status] error_status_t RetFaultOnly(h, seq, out_seq)` | `0x68` | `0x44` | `0x0070` (ret `0x10`) | `{ -2, -1 }` | `{ -2, -1 }` |
| `4` | `long ParamBoth(h, seq, out_seq, [out, comm_status, fault_status] error_status_t* st)` | `0x68` | `0x44` | `0x2150` (`0x10`) | `{ 12, 12 }` | `{ 24, 24 }` |
| `5` | `long ParamSplit(h, seq, [out, comm_status] error_status_t* c, [out, fault_status] error_status_t* f)` | `0x68` | `0x44` | `0x2150` (`0x10`) | `{ 8, 12 }` | `{ 16, 24 }` |
| `6` | `[comm_status] error_status_t RetCommParamFault(h, seq, [out, fault_status] error_status_t* f)` | `0x68` | `0x44` | `0x2150` + `0x0070` | `{ -1, 8 }` | `{ -1, 16 }` |
| `7` | `void VoidParamCommOnly(h, seq, [out, comm_status] error_status_t* c)` | `0x68` | `0x40` | `0x2150` (`0x10`) | `{ 8, -2 }` | `{ 16, -2 }` |

---

## 3. `-Oicf` / `-Oi2` Procedure Format String (`__MIDL_ProcFormatString`) Specification

Both procedure and type format strings are wrapped with a leading 2-byte `int16_t Pad = 0` inside an 8-byte-packed structure so that `Format[0]` sits on an even 2-byte boundary. All multi-byte integers inside `Format[]` are little-endian (`NdrFcShort` = 2 B LE, `NdrFcLong` = 4 B LE).

```c
#pragma pack(push, 8)
struct ProcFormatString {
    int16_t Pad;          /* Always 0 (ensures 2-byte alignment of Format[0]) */
    uint8_t Format[SIZE];
};
#pragma pack(pop)
```

### 3.1 Procedure Header Byte Layout

Each procedure descriptor is a contiguous byte sequence:

| Rel. Offset | Size | Field | Condition / Meaning |
|---|---|---|---|
| `+0` | 1 B | `handle_type` | `0x00`=`FC_EXPLICIT_HANDLE`, `0x31`=`FC_BIND_GENERIC`, `0x32`=`FC_BIND_PRIMITIVE`, `0x33`=`FC_AUTO_HANDLE` |
| `+1` | 1 B | `Oi_flags` | `INTERPRETER_FLAGS` (standard `-Oicf`: `0x48`) |
| `+2` | 4 B | `RpcFlags` | Present when `Oi_flags & 0x08` (`HasRpcFlags`). 4 B LE (typically `0x00000000`) |
| `+6` | 2 B | `ProcNum` | 0-based operation number (2 B LE) |
| `+8` | 2 B | `StackSize` | Total stack frame size of all arguments + return slot in bytes (2 B LE) |
| `+10` | 0 / 4 / 6 B | Explicit Handle Desc | Present only when `handle_type == 0x00` (§3.3) |
| `+H` | 2 B | `ClientBufferSize` | Precomputed constant client marshaling buffer estimate (2 B LE) |
| `+H+2` | 2 B | `ServerBufferSize` | Precomputed constant server marshaling buffer estimate (2 B LE) |
| `+H+4` | 1 B | `Oi2Flags` | `INTERPRETER_OPT_FLAGS` (§3.4; **`HasAsyncHandle` = `0x80` lives here**) |
| `+H+5` | 1 B | `NumberParams` | Count of 6-byte parameter descriptors that follow (includes return value; excludes explicit `handle_t` and `PRPC_ASYNC_STATE`) |
| `+H+6` | 0 / 8 / 10 / var | Header Extension | Present when `Oi2Flags & 0x40` (`HasExtensions`) (§3.5) |
| `+P` | `6 * NumberParams` B | Parameter Descriptors | Array of 6-byte parameter descriptors (§3.6) |

*(Append a single trailing `0x00` terminator byte at the end of the entire `ProcFormatString.Format[]` array.)*

#### Conservative Upper-Bound Estimation for `ClientBufferSize` and `ServerBufferSize`

`ClientBufferSize` (request direction) and `ServerBufferSize` (reply direction) specify the constant wire buffer reservation allocated before dynamic sizing runs. Under-estimating risks buffer overrun during marshaling, while modest over-estimation is safe. A generator can safely compute each direction's constant buffer size (`Client` = `[in]` params, `Server` = `[out]` params + return value) by summing these upper bounds and rounding up to an 8-byte multiple:

- Each fixed-size primitive scalar, simple `[ref]` scalar, or return value: **8 B** (covers 8-byte scalars and alignment padding).
- Each `[context_handle]`: **24 B** (20-byte wire handle + alignment margin; `midl.exe` emits generous values such as `56 B` / `64 B` for context-handle procedures).
- Variable-size arrays and `[system_handle]` parameters (`MustSize = 1`): sized dynamically during the sizing pass (`ClientMustSize` / `ServerMustSize`), contributing `0 B` to the constant term (adding an `8`–`16 B` safety margin per pointer/header is harmless).

### 3.2 `Oi_flags` (`INTERPRETER_FLAGS`, Offset `+1`)

| Bit | Mask | Name | Meaning |
|---:|---|---|---|
| 0 | `0x01` | `FullPtrUsed` | Set when `[ptr]` (`FC_FP`) is used (yields `0x49`) |
| 1 | `0x02` | `RpcSsAllocUsed` | Uses `RpcSsAllocate` package |
| 2 | `0x04` | `ObjectProc` | Component Object Model (COM) `[object]` method (`0` for raw RPC) |
| 3 | `0x08` | `HasRpcFlags` | 4-byte `RpcFlags` field is present (always `1` in `-Oicf`) |
| 4 | `0x10` | `IgnoreObjectException` | Ignore COM object exceptions |
| 5 | `0x20` | `HasCommOrFault` | Uses `[comm_status]` or `[fault_status]` |
| 6 | `0x40` | `UseNewInitRoutines` | NT4+ initialization routines (always `1` in `-Oicf`) |
| 7 | `0x80` | `Unused` | Unused (`0`) |

Standard raw-RPC `-Oicf` procedures emit **`0x48`** (`UseNewInitRoutines | HasRpcFlags`), **`0x49`** when full pointers (`[ptr]`) are present, or **`0x68`** (`0x48 | 0x20`, adding `HasCommOrFault`) when `[comm_status]` and/or `[fault_status]` is enabled via `MIDL_STUB_DESC.CommFaultOffsets` (§2.5).

### 3.3 Explicit Handle Descriptors (`handle_type == 0x00`)

#### (A) Primitive Binding Handle: `FC_BIND_PRIMITIVE` (`0x32`, 4 Bytes)

```text
+0:     0x32         /* FC_BIND_PRIMITIVE */
+1:     flag         /* 0x00 (by-value handle_t) / 0x80 (via pointer handle_t*) */
+2..+3: StackOffset  /* uint16 LE — Sync: 0x0000 / [async]: x86=0x0004, x64 & ARM64=0x0008 */
```

#### (B) Context Binding Handle: `FC_BIND_CONTEXT` (`0x30`, 6 Bytes)

```text
+0:     0x30                 /* FC_BIND_CONTEXT */
+1:     CtxtFlags            /* §4.7: default=0x48, parallel NoSerialize=0x4c, in/out via ptr=0xe8 */
+2..+3: StackOffset          /* uint16 LE — Sync: 0x0000 / [async]: x86=0x0004, x64 & ARM64=0x0008 */
+4:     RundownRoutineIndex  /* 0-based index into MIDL_STUB_DESC.apfnNdrRundownRoutines[] */
+5:     ParamOrdinal         /* 0-based ordinal of the binding parameter (typically 0) */
```

> **Critical `NumberParams` counting rules**:
> - An explicit primitive **`handle_t` (`FC_BIND_PRIMITIVE`)** is **excluded** from Parameter Descriptors and **not** counted in `NumberParams`.
> - An explicit **`[context_handle]` (`FC_BIND_CONTEXT`)** appears in **both** the Explicit Handle Descriptor **and** the Parameter Descriptors (it **is** counted in `NumberParams`).
> - The `[async]` leading **`PRPC_ASYNC_STATE`** parameter is **excluded** from Parameter Descriptors and **not** counted in `NumberParams`, but it **does** occupy stack slot `0x00` and increases `StackSize` and every subsequent parameter's `StackOffset`.

#### (C) Generic Binding Handle: `FC_BIND_GENERIC` (`0x31`, 6 Bytes, Reference)

```text
+0:     0x31
+1:     flag_and_size            /* Low nibble: handle size; 0x80: via pointer */
+2..+3: StackOffset              /* uint16 LE */
+4:     BindingRoutinePairIndex  /* Index into aGenericBindingRoutinePairs */
+5:     0x00                     /* Padding */
```

### 3.4 `Oi2Flags` (`INTERPRETER_OPT_FLAGS`)

| Bit | Mask | Name | Meaning |
|---:|---|---|---|
| 0 | `0x01` | `ServerMustSize` | Server requires dynamic reply sizing (conformant `[out]` arrays, single `[out, system_handle]`, etc.) |
| 1 | `0x02` | `ClientMustSize` | Client requires dynamic request sizing (conformant `[in]` arrays, `[in, system_handle]`, etc.) |
| 2 | `0x04` | `HasReturn` | Procedure has a non-void IDL return value (`1` even for `[async]` if IDL declares a return type) |
| 3 | `0x08` | `HasPipes` | Uses RPC `pipe` parameters |
| 4 | `0x10` | `Unused` | Unused (`0`) |
| 5 | `0x20` | `HasAsyncUuid` | Distributed Component Object Model (DCOM) `[async_uuid]` (`0` for raw RPC) |
| 6 | `0x40` | `HasExtensions` | Procedure Header Extension follows (§3.5; always `1` under `/robust`) |
| 7 | **`0x80`** | **`HasAsyncHandle`** | **Raw RPC `[async]` procedure (hidden `PRPC_ASYNC_STATE` at stack offset `0x00`)** |

> **Important**: `HasAsyncHandle` (`0x80`) resides in **`Oi2Flags` (`INTERPRETER_OPT_FLAGS`)**, not in extension `Flags2` (`INTERPRETER_OPT_FLAGS2`).
> Common values:
> - `0x44`: `HasReturn | HasExtensions` (fixed-size sync procedure)
> - `0x45`: `ServerMustSize | HasReturn | HasExtensions` (sync procedure returning single `[out, system_handle]` or variable `[out]` buffer)
> - `0x46`: `ClientMustSize | HasReturn | HasExtensions` (variable `[in]` only)
> - `0x47`: `ServerMustSize | ClientMustSize | HasReturn | HasExtensions` (variable `[in]` and `[out]`)
> - `0xc4` / `0xc7`: Same with **`HasAsyncHandle` (`0x80`)** OR'd in (`[async]` procedure)
> - Adding `[comm_status]` / `[fault_status]` does **not** change `Oi2Flags` (it sets only `Oi_flags |= 0x20`; `HasReturn` remains `0` for `void` procedures with an `[out] error_status_t*` parameter).

### 3.5 Procedure Header Extensions (`NDR_PROC_HEADER_EXTS` / `EXTS64` / `ARM64`)

Present immediately after `NumberParams` whenever `Oi2Flags & 0x40` (`HasExtensions`) is set.

#### (A) `x86` (`NDR_PROC_HEADER_EXTS`, Fixed 8 Bytes)

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 1 B | `uint8_t` | `Size` | `0x08` |
| `+1` | 1 B | `uint8_t` | `Flags2` | `INTERPRETER_OPT_FLAGS2` (table (D) below) |
| `+2` | 2 B | `uint16_t` LE | `ClientCorrHint` | Client correlation cache slot hint |
| `+4` | 2 B | `uint16_t` LE | `ServerCorrHint` | Server correlation cache slot hint |
| `+6` | 2 B | `uint16_t` LE | `NotifyIndex` | `NotifyRoutineTable` index (`0` if unused) |

#### (B) `x64` (`NDR_PROC_HEADER_EXTS64`, Fixed 10 Bytes)

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 1 B | `uint8_t` | `Size` | `0x0a` |
| `+1` | 1 B | `uint8_t` | `Flags2` | `INTERPRETER_OPT_FLAGS2` (table (D) below) |
| `+2` | 2 B | `uint16_t` LE | `ClientCorrHint` | Client correlation cache slot hint |
| `+4` | 2 B | `uint16_t` LE | `ServerCorrHint` | Server correlation cache slot hint |
| `+6` | 2 B | `uint16_t` LE | `NotifyIndex` | `NotifyRoutineTable` index (`0` if unused) |
| `+8` | 2 B | `uint16_t` LE | `FloatArgMask` | Floating-point register mask for x64 slots 0–3 |

- **`FloatArgMask` bit encoding (`[MIDL]` `/env amd64`)**:
  Under the Windows x64 ABI, the first four C arguments occupy `RCX/XMM0`, `RDX/XMM1`, `R8/XMM2`, and `R9/XMM3`. `FloatArgMask` uses **2 bits per slot** for slots $i \in \{0, 1, 2, 3\}$ (bits $[2i+1 : 2i]$):
  - `00` = integer / pointer / handle, `01` = 32-bit `float`, `10` = 64-bit `double`.
  - Example (`[MIDL]`): `(handle_t h, float f1, double d2, uint32_t n, ...)` → slot 0=`00`, slot 1=`01` (`0x04`), slot 2=`10` (`0x20`), slot 3=`00` → **`FloatArgMask = 0x0024` (36)**. Procedures with no floating-point arguments in slots 0–3 emit `0x0000`.

#### (C) `ARM64` Variable-Length Extension (`Size = 8 + 2 + 1 + N + pad`, `[MIDL]` `/env arm64`)

Under Windows ARM64 (ARM 64-bit Procedure Call Standard, AAPCS64), eight general-purpose registers (`x0..x7`) and eight floating-point registers (`v0..v7`) are assigned independently. Starting at offset `+8`, the `ARM64` DCE extension emits a register-placement table in place of `FloatArgMask`:

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 1 B | `uint8_t` | `Size` | `8 + 2 + 1 + N + ((1 + N) & 1)` (always even) |
| `+1` | 1 B | `uint8_t` | `Flags2` | `INTERPRETER_OPT_FLAGS2` |
| `+2` | 2 B | `uint16_t` LE | `ClientCorrHint` | Client correlation cache slot hint |
| `+4` | 2 B | `uint16_t` LE | `ServerCorrHint` | Server correlation cache slot hint |
| `+6` | 2 B | `uint16_t` LE | `NotifyIndex` | `NotifyRoutineTable` index (`0` if unused) |
| `+8` | 2 B | `uint16_t` LE | `NumEntries` | Total C arguments (`N`, incl. `handle_t` / `PRPC_ASYNC_STATE`; excl. return) |
| `+10` | 1 B | `uint8_t` | `SlotsUsed` | `N` |
| `+11` | `N` B | `uint8_t[N]` | `Placement` | Per-argument register/stack placement byte |
| `+11+N` | 0 or 1 B | `uint8_t` | `Pad` | `0x00` if `(1 + N)` is odd, keeping extension 2-byte aligned |

`Placement[i]` encodings (`[MIDL]` `/env arm64`):
- `0x80`–`0x87`: general-purpose registers `x0`–`x7`
- `0x88`–`0x8f`: floating-point registers `v0`–`v7` (`float`/`double`)
- `0xf8`: stack-passed argument (beyond register capacity)

Example (6 integer/pointer arguments): `Size = 0x12 (18)`, `NumEntries = 6`, `SlotsUsed = 6`, `Placement = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85}`, `Pad = 0x00`.

#### (D) `Flags2` (`INTERPRETER_OPT_FLAGS2`, Offset `+1`)

| Bit | Mask | Name | Meaning |
|---:|---|---|---|
| 0 | `0x01` | `HasNewCorrDesc` | Uses `/robust` correlation descriptors (6 B or 16 B; always `1` in modern stubs) |
| 1 | `0x02` | `ClientCorrCheck` | Client performs correlation check on reply unmarshaling (e.g., `[out, size_is]`) |
| 2 | `0x04` | `ServerCorrCheck` | Server performs correlation check on request unmarshaling (e.g., `[in, size_is]`) |
| 3 | `0x08` | `HasNotify` | Procedure uses ACF `[notify]` (`NotifyIndex` valid) |
| 4 | `0x10` | `HasNotify2` | Procedure uses ACF `[notify_flag]` (`NotifyIndex` valid) |
| 5 | `0x20` | `Unused` | Unused (`0`) |
| 6 | `0x40` | `HasRangeOnConformance` | Set interface-wide when `[range]` applies to a correlation expression variable (such as a `size_is` length parameter), expanding **all** correlation descriptors to 16 bytes (§4.9); standalone `[in, range(...)]` scalars do **not** set this bit (`[MIDL]`) |
| 7 | `0x80` | `HasBigByValueParam` | Extended large by-value struct support (typically `0`) |

### 3.6 Parameter Descriptors (6 Bytes per Parameter)

Each parameter descriptor is exactly 6 bytes. Bit 6 of `ParamAttr` (`IsBasetype = 0x0040`) selects between inline primitive encoding and a Type Format String offset:

| Rel. Offset | Size | Type | Case 1 (`ParamAttr & 0x0040 != 0`) | Case 2 (`ParamAttr & 0x0040 == 0`) |
|---:|---:|---|---|---|
| `+0` | 2 B | `uint16_t` LE | `ParamAttr` (`PARAM_ATTRIBUTES`) | `ParamAttr` (`PARAM_ATTRIBUTES`) |
| `+2` | 2 B | `uint16_t` LE | `StackOffset` | `StackOffset` |
| `+4` | 1 B | `uint8_t` | `BaseType` (`FC_*` primitive opcode) | `TypeOffset` low byte (absolute offset into `__MIDL_TypeFormatString.Format[]`) |
| `+5` | 1 B | `uint8_t` | `0x00` (padding) | `TypeOffset` high byte |

#### `PARAM_ATTRIBUTES` (16-Bit Little-Endian Bitmask)

| Bit(s) | Mask | Name | Meaning |
|---:|---|---|---|
| 0 | `0x0001` | `MustSize` | Requires dynamic buffer sizing pass |
| 1 | `0x0002` | `MustFree` | Requires `NdrFree*` cleanup pass |
| 2 | `0x0004` | `IsPipe` | RPC `pipe` parameter |
| 3 | `0x0008` | `IsIn` | `[in]` direction |
| 4 | `0x0010` | `IsOut` | `[out]` direction |
| 5 | `0x0020` | `IsReturn` | Function return value slot |
| 6 | `0x0040` | `IsBasetype` | Bytes `+4..+5` hold `BaseType<1>, 0x00` rather than `TypeOffset<2>` |
| 7 | `0x0080` | `IsByValue` | By-value compound type, `[system_handle]`, or `[range]`-constrained scalar |
| 8 | `0x0100` | `IsSimpleRef` | Simple `[ref]` pointer (bypasses outer `FC_RP` wrapper in Type Format String) |
| 9 | `0x0200` | `IsDontCallFreeInst` | Suppresses `free_inst` for `represent_as` / `user_marshal` |
| 10 | `0x0400` | `SaveForAsyncFinish` | Preserves argument until async completion |
| 11–12 | `0x1800` | `Unused` | Unused (`0`) |
| 13–15 | `0xe000` | `ServerAllocSize` | Server stack pre-allocation size in 8-byte units: `(units << 13)` (e.g., `0x2000` = 1 × 8 = 8 bytes) |

#### Common `ParamAttr` Patterns (`[MIDL]`)

| Hex | Bits Set | Typical IDL Parameter |
|---|---|---|
| `0x0048` | `IsIn \| IsBasetype` | `[in] unsigned long n` |
| `0x0070` | `IsOut \| IsReturn \| IsBasetype` | Return value `HRESULT` / `long` (`FC_LONG`) or `[comm_status]`/`[fault_status]` `error_status_t` (`FC_ERROR_STATUS_T = 0x10`) |
| `0x0088` | `IsIn \| IsByValue` | `[in, range(0, 65536)] unsigned long n` (`IsBasetype=0`, points to `FC_RANGE`) |
| `0x008a` | `MustFree \| IsIn \| IsByValue` | By-value `[in] SIMPLE_STRUCT s` (flat `FC_STRUCT`, `MustSize = 0`; on `x64` DCE, `> 8 B` `FC_STRUCT` emits `0x010a` [`MustFree \| IsIn \| IsSimpleRef`] and sets `Flags2` bit `0x80` [`HasBigByValueParam`]) |
| `0x008b` | `MustSize \| MustFree \| IsIn \| IsByValue` | Single `[in, system_handle(...)] HANDLE h`, or padded by-value `[in]` `FC_BOGUS_STRUCT` |
| `0x000b` | `MustSize \| MustFree \| IsIn` | `[in, unique, size_is(n)] const byte* buf`, `[in, unique, size_is(n), system_handle(...)] HANDLE* arr` |
| `0x000a` | `MustFree \| IsIn` | `[in, unique] unsigned long* p`, `[in] unsigned long fixedArr[4]`, `[in, ptr] unsigned long* fp` |
| `0x010b` | `MustSize \| MustFree \| IsIn \| IsSimpleRef` | `[in, string] const wchar_t* s`, `[in, size_is(n)] const byte* refBuf`, `[in] PTR_STRUCT* s2` |
| `0x0158` | `IsIn \| IsOut \| IsBasetype \| IsSimpleRef` | `[in, out] unsigned long* pVal` |
| `0x2150` | `IsOut \| IsBasetype \| IsSimpleRef \| SrvAlloc(8)` | `[out] unsigned long* outSize` (`FC_LONG`) or `[out, comm_status, fault_status] error_status_t*` (`FC_ERROR_STATUS_T = 0x10`) |
| `0x2113` | `MustSize \| MustFree \| IsOut \| IsSimpleRef \| SrvAlloc(8)` | Single `[out, system_handle(sh_*, access)] HANDLE*` (`TypeOffset` points directly to `FC_SYSTEM_HANDLE`; `0x2111` with `MustFree=0` is also accepted, with identical server auto-close behavior—see §4.8 and §5.5) |
| `0x2013` | `MustSize \| MustFree \| IsOut \| SrvAlloc(8)` | `[out, size_is(,*outSize)] byte** outBuf`, `[out, size_is(,*n), system_handle(...)] HANDLE** outArr` |
| `0x0008` | `IsIn` | `[in] HSESSION ctx` (by-value context handle) |
| `0x0110` | `IsOut \| IsSimpleRef` | `[out] HSESSION* outCtx` |
| `0x0118` | `IsIn \| IsOut \| IsSimpleRef` | `[in, out] HSESSION* pCtx` |

### 3.7 `x64` vs. `x86` vs. `ARM64` Stack-Slot and Offset Rules

| Property | `x86` (32-Bit) | `x64` (64-Bit) | `ARM64` (64-Bit) |
|---|---|---|---|
| Base stack-slot stride | **4 bytes** | **8 bytes** | **8 bytes** |
| Integers (`byte`/`short`/`long`/`float`), pointers, `HANDLE` | 4 bytes | 8 bytes | 8 bytes |
| 64-bit scalars (`hyper`, `double`) | **8 bytes** (packed on 4-byte boundary) | 8 bytes | 8 bytes |
| By-value structs (`struct S`) | `align_up(sizeof(S), 4)` | `align_up(sizeof(S), 8)` (ABI indirect if >8 B) | `align_up(sizeof(S), 8)` |
| Return value slot offset | `StackSize - 4` (`-8` for 64-bit return) | `StackSize - 8` | `StackSize - 8` |
| Sync explicit `handle_t` offset | `0x0000` | `0x0000` | `0x0000` |
| Sync first user parameter offset | `0x0004` | `0x0008` | `0x0008` |
| **`[async]` `PRPC_ASYNC_STATE` offset** | **`0x0000` (implicit slot 0)** | **`0x0000` (implicit slot 0)** | **`0x0000` (implicit slot 0)** |
| **`[async]` explicit handle offset** | **`0x0004` (slot 1)** | **`0x0008` (slot 1)** | **`0x0008` (slot 1)** |
| **`[async]` first user parameter offset** | **`0x0008` (slot 2)** | **`0x0010` (slot 2)** | **`0x0010` (slot 2)** |
| Procedure header extension size | Fixed `8` (`0x08`) | Fixed `10` (`0x0a`) | Variable `12..` (with placement table) |

> **Per-architecture Type Format String rule**: Correlation descriptors (`[size_is]`, `[length_is]`, etc.) inside `__MIDL_TypeFormatString` embed the **target architecture's parameter `StackOffset`**. Consequently, `x86` clients (4-byte slots) and 64-bit `x64`/`ARM64` dual-syntax servers (8-byte slots) require separate Type Format Strings with matching stack offsets, even though their structural shape and internal relative offsets are identical.

---

## 4. Type Format String (`__MIDL_TypeFormatString`) Opcodes and Binary Layouts

`__MIDL_TypeFormatString` is likewise prefixed by `int16_t Pad = 0`, and `Format[0..1]` is reserved as `0x00, 0x00` (offset `0` denotes "no type"; real descriptors start at offset `2`).

### 4.1 Relative Offset Rule

Every 2-byte relative offset inside `__MIDL_TypeFormatString` (pointer targets, `FC_EMBEDDED_COMPLEX`, structure pointer layouts, etc.) is a **signed 16-bit little-endian integer (`int16_t`) measured from the byte position of the offset field itself**:

$$\text{TargetOffset} = \text{OffsetFieldPos} + \text{int16}(\text{Value})$$

- **Forward example**: `0x02, 0x00` (`+2`) located at offset `4` points to `4 + 2 = 6`.
- **Backward example**: `0x94, 0xff` (`-108`) located at offset `416` points to `416 + (-108) = 308`.

### 4.2 Primitive Type Opcodes (`[MIDL]` / `[SPEC]`)

| Opcode | Name | IDL / C Type | Wire Size | Wire Alignment |
|---|---|---|---:|---:|
| `0x01` | `FC_BYTE` | `byte` (`uint8_t`) | 1 | 1 |
| `0x02` | `FC_CHAR` | `char` / `unsigned char` | 1 | 1 |
| `0x03` | `FC_SMALL` | `small` / `unsigned small` (`int8_t`/`uint8_t`) | 1 | 1 |
| `0x04` | `FC_USMALL` | `unsigned small` (used in correlation low nibble) | 1 | 1 |
| `0x05` | `FC_WCHAR` | `wchar_t` (`uint16_t`, UTF-16LE) | 2 | 2 |
| `0x06` | `FC_SHORT` | `short` / `unsigned short` (`int16_t`/`uint16_t`) | 2 | 2 |
| `0x07` | `FC_USHORT` | `unsigned short` (used in correlation low nibble) | 2 | 2 |
| `0x08` | `FC_LONG` | `long` / `unsigned long` / `HRESULT` / `__int3264` (DCE) | 4 | 4 |
| `0x09` | `FC_ULONG` | `unsigned long` (used in correlation low nibble) | 4 | 4 |
| `0x0a` | `FC_FLOAT` | `float` (IEEE-754 binary32) | 4 | 4 |
| `0x0b` | `FC_HYPER` | `hyper` (`int64_t` / `uint64_t`) | 8 | 8 |
| `0x0c` | `FC_DOUBLE` | `double` (IEEE-754 binary64) | 8 | 8 |
| `0x0d` | `FC_ENUM16` | `enum` (default 16-bit wire encoding) | 2 | 2 |
| `0x0e` | `FC_ENUM32` | `[v1_enum] enum` (32-bit wire encoding) | 4 | 4 |
| `0x0f` | `FC_IGNORE` | Ignored field | 0 | — |
| `0x10` | `FC_ERROR_STATUS_T` | `error_status_t` (`uint32_t`) | 4 | 4 |

> **Note**: In procedure parameter descriptors, unsigned integers (`unsigned small`, `unsigned short`, `unsigned long`) are emitted as `FC_SMALL` (`0x03`), `FC_SHORT` (`0x06`), and `FC_LONG` (`0x08`). In correlation descriptors, signedness matters, so `FC_ULONG` (`0x09`) and `FC_USHORT` (`0x07`) are used explicitly in the low nibble.

### 4.3 Pointer Descriptors (`FC_RP`, `FC_UP`, `FC_OP`, `FC_FP`)

| Opcode | Name | IDL Attribute | Allows `NULL` | Allows Aliasing | Wire Referent ID |
|---|---|---|---|---|---|
| `0x11` | `FC_RP` | `[ref]` | No (`RPC_X_NULL_REF_POINTER = 1780`) | No | Omitted for top-level / 4 B when embedded |
| `0x12` | `FC_UP` | `[unique]` | Yes (`0x00000000`) | No | Always 4 B |
| `0x13` | `FC_OP` | Object pointer (COM / DCOM) | Yes | No | Always 4 B |
| `0x14` | `FC_FP` | `[ptr]` (full pointer) | Yes | Yes (graph tracking; requires `FullPtrUsed`) | Always 4 B |

#### Pointer Attribute Byte (`+1` Offset)

| Bit | Mask | Constant | Meaning |
|---:|---|---|---|
| 0 | `0x01` | `FC_ALLOCATE_ALL_NODES` | `allocate(all_nodes)` |
| 1 | `0x02` | `FC_DONT_FREE` | `allocate(dont_free)` |
| 2 | `0x04` | `FC_ALLOCED_ON_STACK` | Pointee / inner pointer allocated on stub stack (`[out]` params) |
| 3 | `0x08` | `FC_SIMPLE_POINTER` | Pointee is a primitive type or unsized conformant string (inline 4-byte layout) |
| 4 | `0x10` | `FC_POINTER_DEREF` | Pointer-to-pointer indirection (e.g., outer `FC_RP` of `[out] byte**` uses `0x14 = 0x10 \| 0x04`) |
| 5 | `0x20` | `FC_MAYBENULL_SIZEIS` | `[unique, size_is(...)]` conformant array pointer (allows `NULL` when `count == 0`) |

#### Two 4-Byte Pointer Layouts

```text
/* (1) FC_SIMPLE_POINTER (attr & 0x08 != 0): */
+0:     FC_RP / FC_UP / FC_OP / FC_FP
+1:     attr (e.g., 0x08, 0x0c)
+2:     PointeeFormatChar (e.g., 0x08 = FC_LONG, 0x25 = FC_C_WSTRING, 0x22 = FC_C_CSTRING)
+3:     0x5c (FC_PAD)

/* (2) Complex pointer (attr & 0x08 == 0): */
+0:     FC_RP / FC_UP / FC_OP / FC_FP
+1:     attr (e.g., 0x00, 0x04, 0x14, 0x20)
+2..+3: RelativeOffsetToPointee (int16 LE)
```

> **DCE vs. NDR64 pointer opcodes**: DCE uses `FC_RP = 0x11` and `FC_UP = 0x12`, whereas NDR64 uses `FC64_RP = 0x20` and `FC64_UP = 0x21`. Never mix opcodes across syntaxes.
>
> **Empty arrays (`count == 0`) and implicit `[ref]` pointers**: A top-level `[in, size_is(n)] const byte* buf` without `[unique]` defaults to `[ref]` (`FC_RP`, `IsSimpleRef = 1`). Passing `buf == NULL` even when `n == 0` raises **`RPC_X_NULL_REF_POINTER` (1780)** during client marshaling. Either declare the parameter `[unique]` (`FC_UP` + `FC_MAYBENULL_SIZEIS = 0x20`), or—when keeping `[ref]`—pass the address of a static non-null 1-byte dummy sentinel (`static const uint8_t kDummy = 0; &kDummy`) whenever `n == 0`.

### 4.4 Array Descriptors (`FC_SMFARRAY`, `FC_CARRAY`, `FC_CVARRAY`, `FC_BOGUS_ARRAY`)

#### (A) Fixed-Size Small Array: `FC_SMFARRAY` (`0x1d`, `< 64 KB`) / `FC_LGFARRAY` (`0x1e`, `>= 64 KB`)

```text
+0:     0x1d (FC_SMFARRAY)    /* FC_LGFARRAY(0x1e) uses a 4-byte TotalByteSize */
+1:     alignment - 1         /* e.g., uint32_t (4 B) -> 0x03, uint8_t (1 B) -> 0x00 */
+2..+3: TotalByteSize         /* uint16 LE (e.g., uint32_t[4] -> 16 = 0x0010) */
[optional: FC_PP pointer layout]
+4:     ElementType           /* e.g., 0x08 = FC_LONG */
+5:     0x5b (FC_END)
```

#### (B) 1-D Conformant Array: `FC_CARRAY` (`0x1b`, `[size_is]`)

```text
+0:          0x1b (FC_CARRAY)
+1:          alignment - 1          /* e.g., byte[] -> 0x00, uint32_t[] -> 0x03 */
+2..+3:      ElementSize            /* uint16 LE (byte -> 1, uint32_t -> 4) */
+4..+4+C-1:  ConformanceDescriptor  /* C = 4 (/no_robust), 6 (/robust), 16 (/robust + HasRangeOnConformance) */
[optional: FC_PP pointer layout]
+4+C:        ElementType            /* e.g., 0x01 = FC_BYTE */
+5+C:        0x5b (FC_END)
```

#### (C) 1-D Conformant Varying Array: `FC_CVARRAY` (`0x1c`, `[size_is, length_is]`)

```text
+0:            0x1c (FC_CVARRAY)
+1:            alignment - 1
+2..+3:        ElementSize            /* uint16 LE */
+4..+4+C-1:    ConformanceDescriptor  /* size_is */
+4+C..+4+2C-1: VarianceDescriptor     /* length_is */
[optional: FC_PP pointer layout]
+4+2C:         ElementType
+5+2C:         0x5b (FC_END)
```

#### (D) Complex-Element Array: `FC_BOGUS_ARRAY` (`0x21`) — Required for `[system_handle]` Arrays

Because each `[system_handle]` element has a wire size (4-byte `HandleIndex` + out-of-band ALPC attribute) distinct from its 64-bit memory size (8-byte `HANDLE`) and requires custom per-element marshaling, arrays of `[system_handle]` **must** use **`FC_BOGUS_ARRAY` (`0x21`)**:

```text
+0:            0x21 (FC_BOGUS_ARRAY)
+1:            alignment - 1          /* 0x00 for HANDLE arrays */
+2..+3:        NumberOfElements       /* uint16 LE (0x0000 for conformant arrays) */
+4..+4+C-1:    ConformanceDescriptor  /* size_is correlation (or 0xffffffff + 0x0000... if fixed) */
+4+C..+4+2C-1: VarianceDescriptor     /* No length_is -> 0xffffffff + CorrFlags 0x0000 (+ range zeros) */
+4+2C:         0x4c (FC_EMBEDDED_COMPLEX)
+5+2C:         0x00 (reserved)
+6+2C..+7+2C:  RelOffsetToElem        /* int16 LE signed relative offset to FC_SYSTEM_HANDLE */
+8+2C:         0x5c (FC_PAD)
+9+2C:         0x5b (FC_END)
```

### 4.5 Conformant Strings (`FC_C_CSTRING`, `FC_C_WSTRING`)

| Opcode | Name | IDL Type | Element Width |
|---|---|---|---:|
| `0x22` | `FC_C_CSTRING` | `[string] char*` / `unsigned char*` | 1 byte (NUL-terminated) |
| `0x25` | `FC_C_WSTRING` | `[string] wchar_t*` (`uint16_t*`) | 2 bytes (UTF-16LE NUL-terminated) |

- **Unsized (`[in, string] const wchar_t*`)**: The pointer descriptor sets `FC_SIMPLE_POINTER` (`0x08`) and encodes `0x11, 0x08, 0x25, 0x5c` (or `FC_UP` `0x12, 0x08, 0x25, 0x5c`) in 4 bytes. Standalone string type descriptor is 2 bytes (`0x25, 0x5c`).
- **Sized (`[out, string, size_is(maxChars)] wchar_t*`)**: `FC_C_WSTRING` (`0x25`) followed by `FC_STRING_SIZED` (`0x44`) and a 4/6/16-byte correlation descriptor.

### 4.6 Structure Descriptors (`FC_STRUCT`, `FC_PSTRUCT`, `FC_BOGUS_STRUCT`)

#### (A) Simple Structure: `FC_STRUCT` (`0x15`)

Identical memory and wire layouts, no pointers, no trailing/inter-member padding mismatches (e.g., `{ uint32_t x; uint32_t y; }`):

```text
+0:     0x15 (FC_STRUCT)
+1:     alignment - 1      /* Max member alignment - 1 (e.g., 4 B -> 0x03) */
+2..+3: MemorySize         /* uint16 LE sizeof(Struct) */
+4..:   Member format chars (e.g., 0x08, 0x08), [0x5c (FC_PAD)], 0x5b (FC_END)
```

#### (B) Simple Structure with Pointers: `FC_PSTRUCT` (`0x16`)

Used on `x86` when pointer size (4 B) matches wire Referent ID size (4 B) and no other memory/wire divergence exists (on `x64`/`ARM64`, pointer size is 8 B ≠ 4 B, so the same struct becomes `FC_BOGUS_STRUCT`):

```text
+0:     0x16 (FC_PSTRUCT)
+1:     alignment - 1
+2..+3: MemorySize                /* uint16 LE */
+4:     0x4b (FC_PP), 0x5c (FC_PAD)
        0x46 (FC_NO_REPEAT), 0x5c /* Arrays use FC_FIXED_REPEAT=0x47 / FC_VARIABLE_REPEAT=0x48 */
        OffsetInMemory            /* uint16 LE byte offset in C struct */
        OffsetInBuffer            /* uint16 LE byte offset in wire struct */
        <4-byte Pointer Descriptor>
        0x5b (FC_END)             /* End of pointer layout */
+N:     Member layout (pointers represented as FC_LONG=0x08 placeholders), 0x5b (FC_END)
```

#### (C) General / Complex Structure: `FC_BOGUS_STRUCT` (`0x1a`) / `FC_FORCED_BOGUS_STRUCT` (`0xb1`)

Used for structs containing pointers on 64-bit targets, padding (`FC_STRUCTPAD1..7` = `0x3d..0x43`), `FC_ENUM16`, conformant arrays, or `FC_SYSTEM_HANDLE`:

```text
+0:     0x1a (FC_BOGUS_STRUCT) or 0xb1 (FC_FORCED_BOGUS_STRUCT)
+1:     alignment - 1
+2..+3: MemorySize         /* uint16 LE sizeof(Struct) */
+4..+5: OffsetToConfArray  /* int16 LE relative offset to trailing conformant array (0 if none) */
+6..+7: OffsetToPtrLayout  /* int16 LE relative offset to sequential 4-byte pointer descriptors (0 if none) */
+8..:   Member layout:
          primitives / FC_POINTER (0x36) / FC_STRUCTPAD1..7 (0x3d..0x43) /
          FC_EMBEDDED_COMPLEX (0x4c, 0x00, int16 LE RelOffset) / FC_PAD (0x5c) / FC_END (0x5b)
[Pointer Layout]: One 4-byte pointer descriptor per FC_POINTER (0x36), in declaration order
```

### 4.7 `[context_handle]` Descriptor (`FC_BIND_CONTEXT` = `0x30`)

In `__MIDL_TypeFormatString`, a `[context_handle]` descriptor is fixed at 4 bytes (all 8 flag bits match `NDR64_CONTEXT_HANDLE_FLAGS` in `ndr64types.h`):

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 1 B | `uint8_t` | `FormatCode` | `0x30` (`FC_BIND_CONTEXT`) |
| `+1` | 1 B | `uint8_t` | `CtxtFlags` | 8-bit flags (table below) |
| `+2` | 1 B | `uint8_t` | `RundownRoutineIndex` | 0-based index into `MIDL_STUB_DESC.apfnNdrRundownRoutines[]` |
| `+3` | 1 B | `uint8_t` | `ParamOrdinal` | Parameter ordinal (typically `0`) |

#### `CtxtFlags` Bit Definitions (`[SDK]` / `[MIDL]`)

| Bit | Mask | Name | Meaning |
|---:|---|---|---|
| 0 | `0x01` | `CannotBeNull` | Rejects `NULL` input context handle (`RPC_X_SS_IN_NULL_CONTEXT`) |
| 1 | `0x02` | `Serialize` | ACF `[context_handle_serialize]` (exclusive per-handle lock) |
| 2 | `0x04` | `NoSerialize` | ACF `[context_handle_noserialize]` (shared lock allowing concurrent calls) |
| 3 | `0x08` | `Strict` | ACF `[strict_context_handle]` (type-strict interface scoping; **always enable**) |
| 4 | `0x10` | `IsReturn` | Context handle returned as function return value |
| 5 | `0x20` | `IsOut` | `[out]` direction |
| 6 | `0x40` | `IsIn` | `[in]` direction |
| 7 | `0x80` | `IsViaPointer` | Passed via pointer (`HSESSION*`) |

Common flag values (`[MIDL]`):
- `[out] HSESSION*` (open/create): `0xa8` (`via_ptr | out | strict`)
- `[in] HSESSION` (default exclusive serialized access): Explicit Handle Descriptor `0x48` (`in | strict`) / Type Format String `0x49` (`in | strict | can't_be_null`)
- `[in] HSESSION` (**concurrent non-serialized access**): Explicit Handle Descriptor **`0x4c`** (`in | strict | no_serialize`) / Type Format String **`0x4d`** (`in | strict | no_serialize | can't_be_null`)
- `[in, out] HSESSION*` (close/destroy, acquires exclusive lock): Explicit Handle Descriptor `0xe8` (`via_ptr | in | out | strict`) / Type Format String `0xe9` (`+ can't_be_null`)

#### Concurrent `[async]` Calls on One `[context_handle]` and `NoSerialize` (`0x04`)

When neither `Serialize` nor `NoSerialize` is specified (`0x48` / `0x49`), `rpcrt4.dll` acquires an **exclusive per-context-handle lock** for the entire duration of each call. If a long-running `[async]` call is in flight on a session context handle, any subsequent call on the **same** context handle suffers head-of-line (HoL) blocking on the server until the first call completes via `RpcAsyncCompleteCall`.

To execute multiple concurrent calls (such as a fast-path request alongside an in-flight slow `[async]` operation) on the same `[context_handle]` with zero HoL blocking, set **`NoSerialize` (`0x04`)** in **both** the Explicit Handle Descriptor (`0x4c`) and the Type Format String (`0x4d`). Leave teardown methods (`CloseSession`) with exclusive flags (`0xe8` / `0xe9`) so `rpcrt4.dll` drains all active shared-lock calls before invoking the close handler. When an `[async]` method binds via an explicit `[in] HSESSION`, `PRPC_ASYNC_STATE` occupies slot `0x00`, so both `FC_BIND_CONTEXT` and the `HSESSION` parameter descriptor sit at `StackOffset = 0x04` (`x86`) or `0x08` (`x64`/`ARM64`).

### 4.8 `[system_handle]` Descriptor (`FC_SYSTEM_HANDLE` = `0x3c`)

In DCE NDR, `[system_handle]` uses opcode **`0x3c` (`FC_SYSTEM_HANDLE`)**—identical to NDR64 (`FC64_SYSTEM_HANDLE = 0x3c`), as emitted by `midl.exe 8.01.0628` (`[MIDL]`) across `/env win32 /protocol dce`, `/env amd64 /protocol dce`, and `/env arm64 /protocol all`.

#### 6-Byte Binary Layout

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 1 B | `uint8_t` | `FormatCode` | `0x3c` (`FC_SYSTEM_HANDLE`) |
| `+1` | 1 B | `uint8_t` | `HandleType` | `system_handle_t` (`0x00`..`0x0c`; table below) |
| `+2` | 4 B | `uint32_t` LE | `AccessMask` | 32-bit desired access mask (`0x00000000` = duplicate with source rights) |

Examples (`[MIDL]`):
- `[in, system_handle(sh_event)] HANDLE hEvent` → `0x3c, 0x02, 0x00, 0x00, 0x00, 0x00`
- `[in, system_handle(sh_file, 0x00120089)] HANDLE hFile` → `0x3c, 0x00, 0x89, 0x00, 0x12, 0x00`
- `[out, system_handle(sh_section, 0x0004)] HANDLE* outSec` → Type descriptor `0x3c, 0x06, 0x04, 0x00, 0x00, 0x00`

#### Procedure and Type Descriptor Patterns by Passing Mode

| IDL Parameter Form | Required `Oi2Flags` Bit | `ParamAttr` | `TypeOffset` Target |
|---|---|---|---|
| Single `[in, system_handle(sh_*, mask)] HANDLE` | `ClientMustSize (0x02)` | `0x008b` (`MustSize \| MustFree \| IsIn \| IsByValue`) | Directly to 6-byte `FC_SYSTEM_HANDLE` |
| Single `[out, system_handle(sh_*, mask)] HANDLE*` | `ServerMustSize (0x01)` | `0x2113` (`MustSize \| MustFree \| IsOut \| IsSimpleRef \| SrvAlloc(8)`) * | Directly to 6-byte `FC_SYSTEM_HANDLE` (`IsSimpleRef` skips outer `FC_RP [alloced_on_stack]`) |
| Array `[in, unique, size_is(n), system_handle(...)] HANDLE*` | `ClientMustSize (0x02)` | `0x000b` (`MustSize \| MustFree \| IsIn`) | `FC_UP [maybenull_sizeis]` → `FC_BOGUS_ARRAY (0x21)` → `FC_EMBEDDED_COMPLEX (0x4c)` → `FC_SYSTEM_HANDLE` |
| Array `[out, size_is(,*n), system_handle(...)] HANDLE**` | `ServerMustSize (0x01)` | `0x2013` (`MustSize \| MustFree \| IsOut \| SrvAlloc(8)`) | `FC_RP [alloced_on_stack, pointer_deref]` → `FC_UP` → `FC_BOGUS_ARRAY (0x21)` → `FC_EMBEDDED_COMPLEX` → `FC_SYSTEM_HANDLE` |

*\* For single `[out, system_handle] HANDLE*`, `midl.exe` emits `0x2113` (`MustFree = 1`). The runtime also accepts `0x2111` (`MustFree = 0`), and in both cases `rpcrt4.dll` automatically closes the server-side `*out_handle` after ALPC marshaling (§5.5).*

#### Complete `system_handle_t` Subtype Table (`shared\rpcndr.h` Lines 1231–1248, `[SDK]` / `[MIDL]`)

| Hex | Dec | `<rpcndr.h>` Enumerator | IDL Attribute | Kernel Object Type |
|---|---:|---|---|---|
| `0x00` | 0 | `SYSTEM_HANDLE_FILE` | `sh_file` | File / I/O device |
| `0x01` | 1 | `SYSTEM_HANDLE_SEMAPHORE` | `sh_semaphore` | Semaphore |
| `0x02` | 2 | `SYSTEM_HANDLE_EVENT` | `sh_event` | Event |
| `0x03` | 3 | `SYSTEM_HANDLE_MUTEX` | `sh_mutex` | Mutex |
| `0x04` | 4 | `SYSTEM_HANDLE_PROCESS` | `sh_process` | Process |
| `0x05` | 5 | `SYSTEM_HANDLE_TOKEN` | `sh_token` | Access token |
| `0x06` | 6 | `SYSTEM_HANDLE_SECTION` | `sh_section` | Memory section (file mapping) |
| `0x07` | 7 | `SYSTEM_HANDLE_REG_KEY` | `sh_reg_key` | Registry key (`HKEY`) |
| `0x08` | 8 | `SYSTEM_HANDLE_THREAD` | `sh_thread` | Thread |
| `0x09` | 9 | `SYSTEM_HANDLE_COMPOSITION_OBJECT` | `sh_composition` | DirectComposition surface |
| `0x0a` | 10 | `SYSTEM_HANDLE_SOCKET` | `sh_socket` | WinSock socket |
| `0x0b` | 11 | `SYSTEM_HANDLE_JOB` | `sh_job` | Job object |
| `0x0c` | 12 | `SYSTEM_HANDLE_PIPE` | `sh_pipe` | Named / anonymous pipe |
| `0xff` | 255 | `SYSTEM_HANDLE_INVALID` | — | Invalid sentinel |

> **Rule**: Always map handle types strictly to the exact numeric values in this table (identical to `enum _system_handle_t` in `<rpcndr.h>`). Never infer values from alphabetical documentation lists, which differ from the wire descriptor bytes and cause interpreter crashes (`0xC0000005`).

### 4.9 `/robust` Correlation Descriptors and `[range]` (`FC_RANGE`)

Depending on `Flags2` in the procedure header extension, correlation descriptors (`[size_is]`, `[length_is]`, `[switch_is]`) take one of **three binary lengths**:

| Mode | `Flags2` Condition | Length | Layout |
|---|---|---:|---|
| Legacy (`/no_robust`) | `HasNewCorrDesc == 0` | **4 bytes** | `CorrType<1>, CorrOp<1>, Offset<2>` |
| Standard `/robust` | `HasNewCorrDesc == 1`, `HasRangeOnConformance == 0` | **6 bytes** | `CorrType<1>, CorrOp<1>, Offset<2>, CorrFlags<2>` |
| Range-extended `/robust` | `HasNewCorrDesc == 1`, `HasRangeOnConformance == 1` (`0x40`) | **16 bytes** | `CorrType<1>, CorrOp<1>, Offset<2>, CorrFlags<2>, HasRange<1>, Pad<1>, Min<4>, Max<4>` |

> **All-or-nothing interface rule (`[MIDL]`):** A standalone `[in, range(0, 100)] long scalar` that is not referenced by a correlation expression does **not** set `Flags2 & 0x40` (unranged correlation descriptors remain 6 bytes). `midl.exe` sets `Flags2 |= 0x40` (`HasRangeOnConformance`) **interface-wide** on **every** procedure—and expands **every** correlation descriptor in the interface to 16 bytes—specifically when a `[range(...)]` attribute applies to a **correlation expression variable** (such as a `size_is` length parameter); arrays without `[range]` pad the trailing 10 bytes with `0x00, 0x00, 0x00000000, 0x00000000`. Always keep `HasRangeOnConformance` and correlation descriptor width (6 B vs. 16 B) synchronized.

#### (A) `CorrType` Byte (High Nibble = Base, Low Nibble = Variable Type)

- **High nibble (correlation base)**:
  - `0x00` `FC_NORMAL_CONFORMANCE`: Field inside a conformant struct, measured relative to the **end of the nonconformant fixed part of the struct** (the start of the trailing conformant array), hence negative (e.g., `-4` / `0xfffc` when the length field immediately precedes the conformant array, or `-8` / `0xfff8` when a 4-byte field separates them) (`[MIDL]`)
  - `0x10` `FC_POINTER_CONFORMANCE`: Field inside a struct containing a sized pointer, measured **positively from the start of the struct** (`0x19` = `0x10 | FC_ULONG`) (`[MIDL]`)
  - `0x20` `FC_TOP_LEVEL_CONFORMANCE`: Procedure parameter (`StackOffset` from `StackTop`; `0x29` = `0x20 | FC_ULONG`)
  - `0x40` `FC_CONSTANT_CONFORMANCE`: Constant expression (24-bit constant in the following 3 bytes)
  - `0x80` `FC_TOP_LEVEL_MULTID_CONFORMANCE`: Multi-dimensional top-level array
- **Low nibble (type)**: `0x03` (`FC_SMALL`), `0x04` (`FC_USMALL`), `0x06` (`FC_SHORT`), `0x07` (`FC_USHORT`), `0x08` (`FC_LONG`), `0x09` (`FC_ULONG`), `0x0b` (`FC_HYPER`).

#### (B) `CorrOp` Byte

| Value | Name | Meaning |
|---|---|---|
| `0x00` | (none) | Use value directly (e.g., `[in] unsigned long inSize`) |
| `0x54` | `FC_DEREFERENCE` | Dereference pointer once (e.g., `[out, size_is(,*outSize)]`) |
| `0x55` | `FC_DIV_2` | Divide by 2 |
| `0x56` | `FC_MULT_2` | Multiply by 2 |
| `0x57` | `FC_ADD_1` | Add 1 |
| `0x58` | `FC_SUB_1` | Subtract 1 |
| `0x59` | `FC_CALLBACK` | Evaluate via `apfnExprEval` callback |

#### (C) `CorrFlags` (`NDR_CORRELATION_FLAGS`, 2-Byte Little-Endian Bitmask)

| Bit | Mask | Name | Meaning |
|---:|---|---|---|
| 0 | `0x0001` | `Early` (`FC_EARLY_CORRELATION`) | Referenced parameter appears before the array and is evaluated immediately; late correlation (size parameter appearing **after** the array) is indicated by **`Early == 0`** (`CorrFlags = 0x0000`), not `Split` (`[MIDL]`) |
| 1 | `0x0002` | `Split` (`FC_SPLIT_CORRELATION`) | Marks **DCOM `[async_uuid]`** split `Begin_*`/`Finish_*` calls (raw RPC `[async]` emits `Early = 0x0001`; late correlation uses `Early == 0`) (`[MIDL]`) |
| 2 | `0x0004` | `IsIidIs` | `[iid_is]` correlation |
| 3 | `0x0008` | `DontCheck` | Suppress correlation check |
| 4 | `0x0010` | `Range` | Referenced parameter carries `[range]` (`0x0011` = `Early \| Range`) |

#### (D) `[range]` Descriptor: `FC_RANGE` (`0xb7`, 10 Bytes)

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 1 B | `uint8_t` | `FormatCode` | `0xb7` (`FC_RANGE`) |
| `+1` | 1 B | `uint8_t` | `BaseType` | Primitive opcode (e.g., `0x08` = `FC_LONG`) |
| `+2` | 4 B | `int32_t`/`uint32_t` LE | `MinValue` | Inclusive lower bound |
| `+6` | 4 B | `int32_t`/`uint32_t` LE | `MaxValue` | Inclusive upper bound |

A `[in, range(0, 65536)] unsigned long` parameter uses `ParamAttr = 0x0088` (`IsIn | IsByValue`, **`IsBasetype = 0`**) with `TypeOffset` pointing to `FC_RANGE`. Out-of-range wire values automatically fail unmarshaling with `RPC_X_BAD_STUB_DATA` (1783).

---

## 5. DCE NDR Wire Encoding Rules

The wire representation rules in §5.1–§5.4 follow Open Group DCE 1.1 (`C706`) and Microsoft `[MS-RPCE]` (`[SPEC]`).

### 5.1 Data Representation and Alignment

- **DataRepresentation**: Little-endian, ASCII, IEEE floating-point (`RPC_MESSAGE.DataRepresentation = 0x00000010`) across Windows `x86`, `x64`, and `ARM64`.
- **Natural alignment**: Every primitive aligns to a multiple of its wire size from the start of the stub payload buffer:
  - `byte` / `char` / `small`: 1-byte aligned
  - `short` / `wchar_t` / `enum16`: 2-byte aligned
  - `long` / `ulong` / `float` / `enum32` / `error_status_t` / Referent ID / array counts: **4-byte aligned**
  - `hyper` / `double`: **8-byte aligned**
- **Struct alignment**: A struct aligns to the maximum natural alignment of its members. If a struct ends with a conformant array, the 4-byte `MaxCount` is hoisted immediately **before** the struct body.

### 5.2 4-Byte Conformance, Variance, and Referent IDs

Unlike NDR64 (which uses 8-byte counts and 8-byte referent IDs), DCE NDR encodes all conformance counts, variance counts, offsets, and pointer referent IDs as **4-byte unsigned integers (`uint32_t`, 4-byte aligned)**:

| Construct | Wire Layout |
|---|---|
| Top-level `[ref]` pointer (`FC_RP`) | **No** Referent ID; pointee serialized directly |
| Top-level `[unique]` / `[ptr]` pointer (`FC_UP`/`FC_FP`) | `uint32_t ReferentId` (`0` = `NULL`; non-zero e.g. `0x00020000` followed by pointee) |
| Conformant array (`FC_CARRAY`, `[size_is(N)]`) | `uint32_t MaxCount (= N)` → `Element[0..N-1]` |
| Conformant varying array (`FC_CVARRAY`, `[size_is(M), length_is(L)]`) | `uint32_t MaxCount (= M)` → `uint32_t Offset (= 0)` → `uint32_t ActualCount (= L)` → `Element[0..L-1]` |
| Conformant string (`FC_C_WSTRING` / `FC_C_CSTRING`) | `uint32_t MaxCount` → `uint32_t Offset (= 0)` → `uint32_t ActualCount` (incl. NUL) → characters |
| `[out, size_is(,*outSize)] byte** outBuf` (reply) | `*outSize` (`uint32_t`, 4 B) → outer `[ref]` omits ID → inner `[unique]` `ReferentId` (4 B) → if non-zero: `MaxCount` (4 B) + `byte[MaxCount]` |

### 5.3 Deferred Pointee Traversal

Pointers **embedded inside** a structure or array are not marshaled inline:

1. While marshaling the enclosing structure or array body, each embedded pointer writes only its **4-byte Referent ID** inline.
2. Immediately after the enclosing structure or array body finishes, the pointees for all non-null embedded pointers are marshaled **breadth-first in declaration order**.
3. If a deferred pointee itself contains embedded pointers, the same rule applies recursively.

### 5.4 Context Handle Wire Representation

A `[context_handle]` is always **20 bytes** (4-byte aligned) on the wire in both DCE NDR and NDR64 (`shared\rpcndr.h` lines 521–524):

| Rel. Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `+0` | 4 B | `uint32_t` LE | `ContextTypeAttributes` | Typically `0x00000000` |
| `+4` | 16 B | `GUID` | `ContextUuid` | Server context identifier (all 20 bytes zero for `NULL`) |

### 5.5 `[system_handle]` ALPC Out-of-Band Marshaling and Server Auto-Close Contract

`[system_handle]` never transmits raw process-local `HANDLE` integer values on the wire. Instead, `rpcrt4.dll` attaches handles out-of-band via the kernel ALPC handle attribute (`ALPC_MESSAGE_HANDLE_ATTRIBUTE`) using the runtime primitives declared in `shared\rpcdcep.h` (lines 350–391):

```text
[Sender Process]                                   [Windows Kernel (ALPC)]                  [Receiver Process]
NDR Interpreter (FC_SYSTEM_HANDLE 0x3c)
  1. If Handle != NULL:
     I_RpcSetSystemHandle(Handle, Type,
       AccessMask, CallObj, &HandleIndex)
     -> Registers handle in ALPC attribute array
     -> Writes 4-byte uint32_t HandleIndex
        into DCE wire buffer (4-byte aligned)
     If Handle == NULL:
     -> Writes 0x00000000 into wire buffer
                                                   2. On ALPC message transit:
                                                      Kernel validates object type &
                                                      AccessMask, then duplicates kernel
                                                      object into receiver's handle table
                                                      (no cross-process DuplicateHandle needed)
                                                                                            NDR Interpreter (FC_SYSTEM_HANDLE 0x3c)
                                                                                            3. Reads 4-byte HandleIndex from buffer
                                                                                               If HandleIndex != 0:
                                                                                               I_RpcGetSystemHandle(pMem, Type,
                                                                                                 AccessMask, HandleIndex, CallObj)
                                                                                               -> Writes receiver HANDLE to *pMem
                                                                                               If HandleIndex == 0: writes NULL
```

- **Wire size**: Always **4 bytes (`uint32_t`)** in DCE NDR regardless of sender/receiver bitness (`x86` 4-byte vs. `x64`/`ARM64` 8-byte `HANDLE`).
- **Local-only transport**: Strictly requires `ncalrpc` (ALPC); non-local transports fail inside `I_RpcSetSystemHandle`.
- **Server-side `[out, system_handle]` auto-close (ownership transfer) contract (`[OBSERVED]` Build `26300` `rpcrt4.dll`)**: Whenever a server manager returns a handle via `[out, system_handle]` (either a single `HANDLE*` or a `HANDLE**` array), **`rpcrt4.dll` automatically closes the server-side handle via `I_RpcFreeSystemHandle` (`CloseHandle`) after ALPC reply marshaling completes**—regardless of whether `ParamAttr.MustFree` is `1` (`0x2113`) or `0` (`0x2111`). Returning a handle via `[out, system_handle]` is therefore strictly **ownership transfer** to the RPC runtime:
  - **Never** assign a shared long-lived master handle (such as a persistent shared-memory section or notification event) directly to `*out_handle`; doing so invalidates the master handle on the first reply, causing subsequent server operations (e.g., `SetEvent`) to fail with `ERROR_INVALID_HANDLE (6)`.
  - **Always** create a per-call duplicate via `DuplicateHandle(GetCurrentProcess(), master, GetCurrentProcess(), &dup, desired_access, FALSE, 0)` (pre-restricting rights as defense-in-depth alongside the descriptor `AccessMask`) and store `dup` in `*out_handle`. Because `rpcrt4.dll` closes `dup` after ALPC transit, zero server handle leaks occur.
- **Error cleanup**: On call abort or unretrieved handles, `rpcrt4.dll` releases remaining handles via `I_RpcFreeSystemHandleCollection` / `I_RpcFreeSystemHandle`.

---

## 6. `midl.exe` Reference Byte Tables (`win32` / `amd64` / `arm64`)

To provide a byte-exact `[MIDL]` reference oracle, the minimal IDL/ACF below—covering synchronous calls, `[async]`, `[context_handle]`, `[system_handle]`, and `[size_is]` byte buffers—was compiled with `midl.exe 8.01.0628` (Windows SDK `10.0.28000.0`) for `/env win32`, `/env amd64`, and `/env arm64`.

### 6.1 Reference IDL (`min_sample.idl`) and ACF (`min_sample.acf`)

```idl
// min_sample.idl
import "wtypes.idl";

[
    uuid(a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d),
    version(1.0),
    pointer_default(unique)
]
interface IMinDceSample
{
    typedef [context_handle] void* HSESSION;

    // Proc 0: Sync + [size_is] byte buffer + [system_handle(sh_event)]
    HRESULT SyncTransfer(
        [in] handle_t hBinding,
        [in] unsigned long inSize,
        [in, unique, size_is(inSize)] const byte* inBuf,
        [in, system_handle(sh_event)] HANDLE hEvent,
        [out] unsigned long* outSize,
        [out, size_is(,*outSize)] byte** outBuf
    );

    // Proc 1: [async] + [size_is] byte buffer
    HRESULT AsyncTransfer(
        [in] handle_t hBinding,
        [in] unsigned long seq,
        [in] unsigned long inSize,
        [in, unique, size_is(inSize)] const byte* inBuf,
        [out] unsigned long* outSize,
        [out, size_is(,*outSize)] byte** outBuf
    );

    // Proc 2: Open [context_handle]
    HRESULT OpenSession(
        [in] handle_t hBinding,
        [out] HSESSION* outCtx
    );

    // Proc 3: Close [context_handle] (explicit context handle binding)
    HRESULT CloseSession(
        [in, out] HSESSION* pCtx
    );
}
```

```idl
// min_sample.acf
[
    strict_context_handle
]
interface IMinDceSample
{
    [async] AsyncTransfer();
}
```

#### Compilation Commands

```bat
REM x86 client/server DCE NDR
midl /nologo /char signed /env win32 /Oicf /robust /target NT100 /protocol dce ^
     /acf min_sample.acf /h min_x86.h /cstub min_x86_c.c /sstub min_x86_s.c min_sample.idl

REM x64 dual-syntax server (DCE NDR + NDR64)
midl /nologo /char signed /env amd64 /Oicf /robust /target NT100 /protocol all ^
     /acf min_sample.acf /h min_x64.h /cstub min_x64_c.c /sstub min_x64_s.c min_sample.idl

REM ARM64 dual-syntax server (DCE NDR + NDR64)
midl /nologo /char signed /env arm64 /Oicf /robust /target NT100 /protocol all ^
     /acf min_sample.acf /h min_arm64.h /cstub min_arm64_c.c /sstub min_arm64_s.c min_sample.idl
```

#### Emitted Sizes and Dispatch Summary

| Item | `/env win32` (`x86`) | `/env amd64` (`x64`) | `/env arm64` (`ARM64`) |
|---|---|---|---|
| `PROC_FORMAT_STRING_SIZE` | `211` bytes | `219` bytes | `241` bytes |
| `TYPE_FORMAT_STRING_SIZE` | `101` bytes | `101` bytes | `101` bytes |
| `FormatStringOffsetTable` | `{ 0, 64, 128, 168 }` | `{ 0, 66, 132, 174 }` | `{ 0, 74, 148, 194 }` |
| DCE Server `RPC_DISPATCH_FUNCTION[]` | `{ NdrServerCall2, NdrAsyncServerCall, NdrServerCall2, NdrServerCall2, NULL }` | Same | Same |
| Client Entrypoints | `NdrClientCall4` (Procs 0,2,3) / `NdrAsyncClientCall2` (Proc 1) | `NdrClientCall3` / `Ndr64AsyncClientCall` (`/protocol all`) | Same |

### 6.2 `__MIDL_ProcFormatString` Byte Breakdown (`x86` vs. `x64`)

*(Notation: `u16(x)` = 2-byte little-endian `x & 0xff, x >> 8`; `u32(x)` = 4-byte little-endian.)*

#### Proc 0: `SyncTransfer` (`x86` start = `0` / `x64` start = `0`)

| Field | `x86` Offset | `x86` Bytes | `x64` Offset | `x64` Bytes | Notes |
|---|---|---|---|---|---|
| HandleType / OiFlags | `0..1` | `0x00, 0x48` | `0..1` | `0x00, 0x48` | `FC_EXPLICIT_HANDLE`, `UseNewInitRoutines\|HasRpcFlags` |
| `RpcFlags` | `2..5` | `u32(0x0)` | `2..5` | `u32(0x0)` | 0 |
| `ProcNum` | `6..7` | `u16(0x0)` | `6..7` | `u16(0x0)` | Opnum 0 |
| `StackSize` | `8..9` | `u16(0x1c)` (28) | `8..9` | `u16(0x38)` (56) | 7 slots × 4 B / 8 B (`hBinding` + 5 params + return) |
| Explicit Handle | `10..13` | `0x32, 0x00, u16(0x0)` | `10..13` | `0x32, 0x00, u16(0x0)` | `FC_BIND_PRIMITIVE`, offset 0 |
| `ClientBuf` / `ServerBuf` | `14..17` | `u16(0x8), u16(0x24)` | `14..17` | `u16(0x8), u16(0x24)` | Client = 8 B, Server = 36 B |
| `Oi2Flags` / `NumParams` | `18..19` | `0x47, 0x06` | `18..19` | `0x47, 0x06` | `SrvMustSize\|CltMustSize\|HasReturn\|HasExt`, 6 params |
| Header Ext | `20..27` | `0x08, 0x07, u16(1), u16(1), u16(0)` | `20..29` | `0x0a, 0x07, u16(1), u16(1), u16(0), u16(0)` | `Flags2=0x07` (`NewCorr\|CltCorr\|SrvCorr`); `x64` adds `FloatArgMask=0` |
| Param 0 (`inSize`) | `28..33` | `u16(0x48), u16(0x04), 0x08, 0x00` | `30..35` | `u16(0x48), u16(0x08), 0x08, 0x00` | `[in] FC_LONG` |
| Param 1 (`inBuf`) | `34..39` | `u16(0x0b), u16(0x08), u16(0x02)` | `36..41` | `u16(0x0b), u16(0x10), u16(0x02)` | `[in, unique, size_is]` → Type@2 |
| Param 2 (`hEvent`) | `40..45` | `u16(0x8b), u16(0x0c), u16(0x12)` | `42..47` | `u16(0x8b), u16(0x18), u16(0x12)` | `[in, by_val]` `FC_SYSTEM_HANDLE` → Type@18 |
| Param 3 (`outSize`) | `46..51` | `u16(0x2150), u16(0x10), 0x08, 0x00` | `48..53` | `u16(0x2150), u16(0x20), 0x08, 0x00` | `[out, simple_ref, srv_alloc=8] FC_LONG` |
| Param 4 (`outBuf`) | `52..57` | `u16(0x2013), u16(0x14), u16(0x1c)` | `54..59` | `u16(0x2013), u16(0x28), u16(0x1c)` | `[out, size_is(,*outSize)]` → Type@28 |
| Return (`HRESULT`) | `58..63` | `u16(0x70), u16(0x18), 0x08, 0x00` | `60..65` | `u16(0x70), u16(0x30), 0x08, 0x00` | `[out, return] FC_LONG` |

#### Proc 1: `AsyncTransfer` (`[async]`, `x86` start = `64` / `x64` start = `66`)

| Field | `x86` Offset | `x86` Bytes | `x64` Offset | `x64` Bytes | Notes |
|---|---|---|---|---|---|
| Header (`0..9`) | `64..73` | `0x00, 0x48, u32(0), u16(1), u16(0x20)` | `66..75` | `0x00, 0x48, u32(0), u16(1), u16(0x40)` | Opnum 1, `StackSize` = 8 slots (32 / 64 B, incl. `pAsync`) |
| Explicit Handle | `74..77` | `0x32, 0x00, u16(0x04)` | `76..79` | `0x32, 0x00, u16(0x08)` | **`pAsync` occupies `0x00`; `hBinding` shifts to `0x04` / `0x08`** |
| `ClientBuf` / `ServerBuf` | `78..81` | `u16(0x10), u16(0x24)` | `80..83` | `u16(0x10), u16(0x24)` | Client = 16 B (`seq` + `inSize`), Server = 36 B |
| `Oi2Flags` / `NumParams` | `82..83` | **`0xc7`**, `0x06` | `84..85` | **`0xc7`**, `0x06` | **`0xc7` = `0x47 \| HasAsyncHandle(0x80)`**, 6 params |
| Header Ext | `84..91` | `0x08, 0x07, u16(1), u16(1), u16(0)` | `86..95` | `0x0a, 0x07, u16(1), u16(1), u16(0), u16(0)` | `Flags2=0x07` |
| Param 0 (`seq`) | `92..97` | `u16(0x48), u16(0x08), 0x08, 0x00` | `96..101` | `u16(0x48), u16(0x10), 0x08, 0x00` | Slot 2 |
| Param 1 (`inSize`) | `98..103` | `u16(0x48), u16(0x0c), 0x08, 0x00` | `102..107` | `u16(0x48), u16(0x18), 0x08, 0x00` | Slot 3 |
| Param 2 (`inBuf`) | `104..109` | `u16(0x0b), u16(0x10), u16(0x30)` | `108..113` | `u16(0x0b), u16(0x20), u16(0x30)` | Type@48 |
| Param 3 (`outSize`) | `110..115` | `u16(0x2150), u16(0x14), 0x08, 0x00` | `114..119` | `u16(0x2150), u16(0x28), 0x08, 0x00` | Slot 5 |
| Param 4 (`outBuf`) | `116..121` | `u16(0x2013), u16(0x18), u16(0x40)` | `120..125` | `u16(0x2013), u16(0x30), u16(0x40)` | Type@64 |
| Return (`HRESULT`) | `122..127` | `u16(0x70), u16(0x1c), 0x08, 0x00` | `126..131` | `u16(0x70), u16(0x38), 0x08, 0x00` | Slot 7 (delivered via `RpcAsyncCompleteCall`) |

#### Proc 2: `OpenSession` (`[out] HSESSION*`, `x86` start = `128` / `x64` start = `132`)

| Field | `x86` Offset | `x86` Bytes | `x64` Offset | `x64` Bytes | Notes |
|---|---|---|---|---|---|
| Header + Explicit Handle | `128..141` | `0x00, 0x48, u32(0), u16(2), u16(0x0c), 0x32, 0x00, u16(0)` | `132..145` | `0x00, 0x48, u32(0), u16(2), u16(0x18), 0x32, 0x00, u16(0)` | Opnum 2, Stack = 12 / 24 B |
| `Oi2` + Ext | `142..155` | `u16(0), u16(0x40), 0x44, 0x02, 0x08, 0x01, u16(0), u16(0), u16(0)` | `146..161` | `u16(0), u16(0x40), 0x44, 0x02, 0x0a, 0x01, u16(0), u16(0), u16(0), u16(0)` | `ServerBuf=64`, `Oi2=0x44`, `Flags2=0x01` |
| Param 0 (`outCtx`) | `156..161` | `u16(0x110), u16(0x04), u16(0x58)` | `162..167` | `u16(0x110), u16(0x08), u16(0x58)` | `[out, simple_ref]` → Type@88 (`FC_BIND_CONTEXT`) |
| Return (`HRESULT`) | `162..167` | `u16(0x70), u16(0x08), 0x08, 0x00` | `168..173` | `u16(0x70), u16(0x10), 0x08, 0x00` | `[out, return] FC_LONG` |

#### Proc 3: `CloseSession` (`[in, out] HSESSION*`, `x86` start = `168` / `x64` start = `174`)

| Field | `x86` Offset | `x86` Bytes | `x64` Offset | `x64` Bytes | Notes |
|---|---|---|---|---|---|
| Header (`0..9`) | `168..177` | `0x00, 0x48, u32(0), u16(3), u16(0x08)` | `174..183` | `0x00, 0x48, u32(0), u16(3), u16(0x10)` | Opnum 3, Stack = 8 / 16 B |
| Explicit Context Handle | `178..183` | **`0x30, 0xe8, u16(0), 0x00, 0x00`** | `184..189` | **`0x30, 0xe8, u16(0), 0x00, 0x00`** | 6 B: `FC_BIND_CONTEXT`, `via_ptr\|in\|out\|strict`, RundownIdx = 0, Ordinal = 0 |
| `Oi2` + Ext | `184..197` | `u16(0x38), u16(0x40), 0x44, 0x02, 0x08, 0x01, u16(0), u16(0), u16(0)` | `190..205` | `u16(0x38), u16(0x40), 0x44, 0x02, 0x0a, 0x01, u16(0), u16(0), u16(0), u16(0)` | `ClientBuf=56`, `ServerBuf=64`, `NumParams=2` (includes `pCtx`) |
| Param 0 (`pCtx`) | `198..203` | `u16(0x118), u16(0x00), u16(0x60)` | `206..211` | `u16(0x118), u16(0x00), u16(0x60)` | `[in, out, simple_ref]` offset 0 → Type@96 |
| Return (`HRESULT`) | `204..209` | `u16(0x70), u16(0x04), 0x08, 0x00` | `212..217` | `u16(0x70), u16(0x08), 0x08, 0x00` | `[out, return] FC_LONG` |
| Terminator | `210` | `0x00` | `218` | `0x00` | Trailing zero byte |

#### `ARM64` Procedure Header Extension Delta (`/env arm64`)

The `ARM64` `ProcFormatString` has identical stack offsets and `TypeFormatString` to `x64`, differing only in the variable-length header extension:
- **Proc 0 (`SyncTransfer`, offset 0)**: Ext `Size = 0x12 (18)` → `0x12, 0x07, u16(1), u16(1), u16(0), u16(6), 0x06, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x00`
- **Proc 1 (`AsyncTransfer`, offset 74)**: Ext `Size = 0x12 (18)` → `0x12, 0x07, u16(1), u16(1), u16(0), u16(7), 0x07, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86` (7 C args incl. `pAsync`; `1 + 7 = 8` even, so no pad byte)
- **Proc 2 (`OpenSession`, offset 148)**: Ext `Size = 0x0e (14)` → `0x0e, 0x01, u16(0), u16(0), u16(0), u16(2), 0x02, 0x80, 0x81, 0x00`
- **Proc 3 (`CloseSession`, offset 194)**: Ext `Size = 0x0c (12)` → `0x0c, 0x01, u16(0), u16(0), u16(0), u16(1), 0x01, 0x80`

### 6.3 `__MIDL_TypeFormatString` Byte Breakdown (101 Bytes; `x86` vs. `x64`/`ARM64`)

Both architectures share the exact same 101-byte layout; **only the 4 bolded correlation stack offsets** double between 4-byte (`x86`) and 8-byte (`x64`/`ARM64`) stack slots.

| Offset | Bytes (`x86` / **`x64` & `ARM64`**) | Notes |
|---|---|---|
| `0..1` | `u16(0x0)` | Reserved dummy header |
| `2..5` | `0x12, 0x20, u16(0x2)` | `SyncTransfer::inBuf`: `FC_UP [maybenull_sizeis]` → `@6` |
| `6..17` | `0x1b, 0x00, u16(1), 0x29, 0x00, `**`u16(0x04 / 0x08)`**`, u16(1), 0x01, 0x5b` | `FC_CARRAY` of `FC_BYTE`, corr = `inSize` (`x86`: `0x04`, `x64`/`ARM64`: `0x08`), `early` |
| `18..23` | **`0x3c, 0x02, u32(0x0)`** | `SyncTransfer::hEvent`: `FC_SYSTEM_HANDLE`, `SYSTEM_HANDLE_EVENT (0x02)`, `AccessMask = 0` |
| `24..27` | `0x11, 0x0c, 0x08, 0x5c` | `FC_RP [alloced_on_stack, simple_pointer]` → `FC_LONG` (`outSize`, bypassed by `IsSimpleRef`) |
| `28..31` | `0x11, 0x14, u16(0x2)` | `SyncTransfer::outBuf`: `FC_RP [alloced_on_stack, pointer_deref]` → `@32` |
| `32..35` | `0x12, 0x20, u16(0x2)` | `FC_UP [maybenull_sizeis]` → `@36` |
| `36..47` | `0x1b, 0x00, u16(1), 0x29, 0x54, `**`u16(0x10 / 0x20)`**`, u16(1), 0x01, 0x5b` | `FC_CARRAY` of `FC_BYTE`, corr = `*outSize` (`FC_DEREFERENCE = 0x54`, `x86`: `0x10`, `x64`/`ARM64`: `0x20`) |
| `48..51` | `0x12, 0x20, u16(0x2)` | `AsyncTransfer::inBuf`: `FC_UP [maybenull_sizeis]` → `@52` |
| `52..63` | `0x1b, 0x00, u16(1), 0x29, 0x00, `**`u16(0x0c / 0x18)`**`, u16(1), 0x01, 0x5b` | `FC_CARRAY` of `FC_BYTE`, corr = `inSize` (`x86`: `0x0c`, `x64`/`ARM64`: `0x18`) |
| `64..67` | `0x11, 0x14, u16(0x2)` | `AsyncTransfer::outBuf`: `FC_RP [alloced_on_stack, pointer_deref]` → `@68` |
| `68..71` | `0x12, 0x20, u16(0x2)` | `FC_UP [maybenull_sizeis]` → `@72` |
| `72..83` | `0x1b, 0x00, u16(1), 0x29, 0x54, `**`u16(0x14 / 0x28)`**`, u16(1), 0x01, 0x5b` | `FC_CARRAY` of `FC_BYTE`, corr = `*outSize` (`x86`: `0x14`, `x64`/`ARM64`: `0x28`) |
| `84..87` | `0x11, 0x04, u16(0x2)` | `FC_RP [alloced_on_stack]` → `@88` |
| `88..91` | **`0x30, 0xa8, 0x00, 0x00`** | `OpenSession::outCtx`: `FC_BIND_CONTEXT`, `via_ptr\|out\|strict`, RundownIdx = 0 |
| `92..95` | `0x11, 0x04, u16(0x2)` | `FC_RP [alloced_on_stack]` → `@96` |
| `96..99` | **`0x30, 0xe9, 0x00, 0x00`** | `CloseSession::pCtx`: `FC_BIND_CONTEXT`, `via_ptr\|in\|out\|strict\|can't_be_null`, RundownIdx = 0 |
| `100` | `0x00` | Terminator byte |

---

## 7. Language-Agnostic Metadata Generator Architecture and Universal Implementation Checklist

### 7.1 Abstract Interface Intermediate Representation (IR) → Multi-Target Byte-Stream Emission Pipeline

Hand-maintaining raw DCE NDR byte arrays is fragile because inserting a single field shifts every subsequent `TypeOffset` and negative `int16_t` relative back-offset. Regardless of implementation language (compile-time macro, build-time code generator, or runtime unmanaged-memory builder), derive all target artifacts from a single declarative Interface IR:

```text
[Single Declarative Interface IR]
  (Interface UUID, Version, Rundown table, Procedures[], Params[], Types[], Direction, Flags)
         │
         ├── Pass 1: Target ABI Stack Layout (parameterized by Arch = x86 | x64 | arm64)
         │     • Slot stride = 4 B (x86) or 8 B (x64, arm64)
         │     • Prepend hidden PRPC_ASYNC_STATE slot at 0x00 when [async]
         │     • Compute each parameter's StackOffset, total StackSize, FloatArgMask (x64),
         │       or ARM64 Placement[] table, plus conservative ClientBufferSize / ServerBufferSize
         │
         ├── Pass 2: Type Format String Emission (with 2-byte Pad=0 + Format[0..1]=0x00,0x00)
         │     • Emit non-primitive type descriptors (FC_SYSTEM_HANDLE, FC_BIND_CONTEXT, arrays,
         │       pointers, structs, FC_RANGE) and record each node's absolute TypeOffset
         │     • Resolve all signed int16_t relative offsets (TargetOffset - OffsetFieldPos)
         │     • Embed Pass-1 StackOffsets into 6-byte (or 16-byte if [range]) correlation descriptors
         │
         ├── Pass 3: Procedure Format String Emission (with 2-byte Pad=0)
         │     • Record each procedure's start offset into FormatStringOffsetTable[]
         │     • Emit HandleType, Oi_flags, RpcFlags, ProcNum, StackSize, Explicit Handle Desc,
         │       Oi2 header, Arch Header Extension, and 6-byte Parameter Descriptors
         │
         └── Pass 4: Static / Unmanaged Descriptor Graph Wiring
               • Populate RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE, RPC_DISPATCH_TABLE,
                 MIDL_STUB_DESC, MIDL_SYNTAX_INFO, MIDL_SERVER_INFO / MIDL_STUBLESS_PROXY_INFO
               • Pin all structs & byte arrays in static read-only data or non-moving OS heap memory
```

### 7.2 Common Pitfalls and Failure Modes

| Pitfall | Root Cause | Symptom / Failure Mode | Prevention |
|---|---|---|---|
| Calling `NdrClientCall2` / `NdrAsyncClientCall` on `x86` | Legacy single-pointer `&arg0` ABI breaks under optimizing compilers (FPO, inlining, register allocation) | `0xC0000005` crash or corrupted arguments | Always call `NdrClientCall4` and `NdrAsyncClientCall2` on 32-bit `x86` |
| Passing raw `float` to `NdrClientCall4` on `x86` | C variadic promotion widens `float` to 8-byte `double`, shifting subsequent 4-byte offsets | Corrupted marshaling / access violation | Pass the raw 32-bit IEEE-754 bit pattern as `uint32_t` |
| Wrong calling convention on `pfnAllocate`/`pfnFree`/`SERVER_ROUTINE` | `__stdcall` is a no-op on `x64`/`ARM64` but mandatory on `x86` | `x86` stack corruption or link/compile error | Bind all callbacks with `x86` `__stdcall` / Windows 64-bit C ABI |
| Setting `MIDL_STUB_DESC.Version < 0xa0000` | `0x50002`–`0x60003` predate Windows 10 `[system_handle]` support | `RPC_X_WRONG_STUB_VERSION` or runtime failure | Always set `Version = 0xa0000` |
| Wrong `system_handle_t` byte values | Using alphabetical documentation ordinals instead of `<rpcndr.h>` enum values | `0xC0000005` inside interpreter or wrong object-type rejection | Use the exact `0x00..0x0c` values from §4.8 (`enum _system_handle_t`) with opcode `0x3c` |
| Returning a master handle directly via `[out, system_handle]` | `rpcrt4.dll` automatically closes `*out_handle` after ALPC marshaling regardless of `MustFree` | Master handle closed after first call; subsequent `SetEvent`/`MapViewOfFile` fails with `ERROR_INVALID_HANDLE (6)` | Always `DuplicateHandle` per call and transfer the duplicate's ownership to `*out_handle` |
| Omitting `NoSerialize (0x04)` on concurrent `[context_handle]` methods | Default `0x48`/`0x49` acquires an exclusive per-context lock | Fast calls stall behind an in-flight `[async]` call on the same session (HoL blocking) | Set `0x4c` (Explicit Handle Desc) and `0x4d` (Type Format String) on concurrent methods; keep `0xe8`/`0xe9` on close |
| Putting `HasAsyncHandle (0x80)` in `Flags2` instead of `Oi2Flags` | Bit 7 of `Oi2Flags` (`0xc7`) vs. `Flags2` (`0x07`) | Async dispatch failure / stack offset mismatch | Set bit `0x80` (`HasAsyncHandle`) in `Oi2Flags`; keep `PRPC_ASYNC_STATE` at `0x00` and shift explicit handle to `0x04`/`0x08` |
| Passing `NULL` for `count == 0` on an implicit `[ref]` array | `[in, size_is(n)] const byte*` without `[unique]` is `FC_RP` | Client raises `RPC_X_NULL_REF_POINTER (1780)` | Use `[unique]` (`FC_UP` + `0x20`) or pass a static non-null 1-byte dummy address when `n == 0` |
| Mismatched correlation width (6 B vs. 16 B) | Mixing `Flags2 & 0x40` (`HasRangeOnConformance`) with 6-byte descriptors | `RPC_X_BAD_STUB_DATA (1783)` or interpreter desynchronization | Keep `HasRangeOnConformance = 0` with 6-byte descriptors, or set `0x40` with 16-byte descriptors uniformly |
| Using `x64` 10-byte `EXTS64` on `ARM64` | `ARM64` DCE requires the variable-length register placement extension | Corrupted arguments when invoking `ARM64` server manager routines | Emit `NumEntries<2>, SlotsUsed<1>, Placement[N], Pad` for `ARM64` |
| Allocating descriptors on a moving GC heap | `rpcrt4.dll` retains raw pointers into `MIDL_STUB_DESC` / `MIDL_SYNTAX_INFO` / format strings | Random crashes after GC compaction | Store all descriptor graphs in static read-only data or unmanaged OS memory (`VirtualAlloc`/`HeapAlloc`) |
| Inverting `COMM_FAULT_OFFSETS` sentinels or binding only one of `[comm_status]` / `[fault_status]` | `-2` (`0xFFFE`) = absent, `-1` (`0xFFFF`) = return value; `[comm_status]` misses stub/server faults (`1780`) and `[fault_status]` misses transport errors (`1722`) | Uncaught Win32 SEH crash in non-SEH languages or status written to wrong slot | Set bit `0x20` (`HasCommOrFault`) in `Oi_flags`, populate `COMM_FAULT_OFFSETS[ProcNum]` with `{ -2, -2 }` for plain procs, and bind **both** `CommOffset` and `FaultOffset` (`{ -1, -1 }` or `{ stack_off, stack_off }`) |

### 7.3 Universal Implementation Checklist

- [ ] **Dual-Syntax Server Registration**: On 64-bit servers (`x64` and `ARM64`), configure `RPC_SERVER_INTERFACE.Flags = 0x06000000`, default `TransferSyntax = kDceTransferSyntax`, `MIDL_SYNTAX_INFO[2]` (`[0]` = DCE NDR, `[1]` = NDR64), `MIDL_STUB_DESC.mFlags = 0x2000001`, and `MIDL_STUB_DESC.ProxyServerInfo = &ServerInfo` so `x86` WoW64 clients negotiate DCE NDR seamlessly while 64-bit clients negotiate NDR64 (see [02_ndr64_dual_syntax.md](02_ndr64_dual_syntax.md)).
- [ ] **`x86` Client Entrypoints and C-ABI Callbacks**: Invoke **`NdrClientCall4`** (sync) and **`NdrAsyncClientCall2`** (async) on `x86`, pass `float` values as raw 32-bit unsigned integer bit-patterns, bind `pfnAllocate`/`pfnFree`/`SERVER_ROUTINE`/`NDR_RUNDOWN` with the `x86` `__stdcall` / 64-bit Windows C ABI, and pass UTF-16LE `uint16_t*` strings for `RPC_WSTR`.
- [ ] **Stub Version, Alignment, and Buffer Bounds**: Set `MIDL_STUB_DESC.Version = 0xa0000` everywhere, verify all descriptor struct sizes (`68`/`96`, `80`/`152`, `48`/`80`, `32`/`64`, `24`/`48`, `COMM_FAULT_OFFSETS` = `4`), prefix format strings with `int16_t Pad = 0`, and compute conservative 8-byte-aligned upper bounds for `ClientBufferSize` and `ServerBufferSize`.
- [ ] **Per-Architecture DCE Emission**: Generate `x86` (4-byte slots, 8-byte `EXTS`), `x64` (8-byte slots, 10-byte `EXTS64` with `FloatArgMask`), and `ARM64` (8-byte slots, variable-length placement extension) from a single Interface IR, including architecture-specific correlation stack offsets in `__MIDL_TypeFormatString`.
- [ ] **`[async]` Contract**: Set `Oi2Flags |= 0x80` (`HasAsyncHandle`), place `PRPC_ASYNC_STATE` at `0x00` and the explicit binding handle at `0x04` (`x86`) / `0x08` (`x64`/`ARM64`), map the DCE `RPC_DISPATCH_TABLE` slot to `NdrAsyncServerCall`, and pass a pointer-sized `LONG_PTR` (`intptr_t`) slot as `pReply` to `RpcAsyncCompleteCall`.
- [ ] **`[system_handle]` Contract**: Emit opcode **`0x3c`** (`FC_SYSTEM_HANDLE`) with the exact `0x00..0x0c` `system_handle_t` bytes; emit single `[out, system_handle] HANDLE*` with `Oi2Flags |= 0x01` and `ParamAttr = 0x2113` (or `0x2111`) pointing directly to `FC_SYSTEM_HANDLE`, and handle arrays with `FC_BOGUS_ARRAY (0x21)` + `FC_EMBEDDED_COMPLEX (0x4c)`. Always `DuplicateHandle` per `[out]` call to satisfy the runtime's automatic server-side close contract.
- [ ] **`[context_handle]` Contract**: Always enable `Strict (0x08)`, register `NDR_RUNDOWN` callbacks in `MIDL_STUB_DESC.apfnNdrRundownRoutines`, include explicit context handles in both the 6-byte Explicit Handle Descriptor and Parameter Descriptors, and set `NoSerialize (0x04)` (`0x4c` / `0x4d`) on procedures that must run concurrently on a shared context handle.
- [ ] **Empty `[ref]` Arrays and Correlation Consistency**: Pass a non-null 1-byte static dummy pointer when sending `count == 0` over an implicit `[ref]` array (or use `[unique]` + `FC_MAYBENULL_SIZEIS`), and keep `HasRangeOnConformance` strictly aligned with 6-byte vs. 16-byte correlation descriptors.
- [ ] **SEH Isolation, `[comm_status]`/`[fault_status]`, Pinning, and Oracle Cross-Checking (`[API]` / `[RECOMMENDED]`)**: Pin all descriptor graphs in static or unmanaged memory; catch `rpcrt4.dll` Win32 SEH faults cleanly via C `RpcTryExcept` / `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))` (never blanket `EXCEPTION_EXECUTE_HANDLER`), a C++ destructor-free POD frame, a C/assembly SEH trampoline using `RpcExceptionFilter`, or native `[comm_status]`/`[fault_status]` (`Oi_flags |= 0x20`, `FC_ERROR_STATUS_T = 0x10`, and `MIDL_STUB_DESC.CommFaultOffsets` binding **both** `CommOffset` and `FaultOffset`); and cross-check emitted byte streams against `midl.exe` (`/env win32`, `/env amd64`, `/env arm64`) and live cross-bitness `x86` ↔ `x64` tests (see [04_specifications_and_references.md](04_specifications_and_references.md)).
