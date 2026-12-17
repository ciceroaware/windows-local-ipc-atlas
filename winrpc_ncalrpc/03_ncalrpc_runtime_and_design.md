# Windows `ncalrpc` / WinRPC Runtime Contract Specification

**Scope:** Language-agnostic, Application Binary Interface (ABI)-first normative specification for the Windows `ncalrpc` (Advanced Local Procedure Call, ALPC) local Remote Procedure Call (RPC) transport, WinRPC runtime contracts, security boundaries, handle transfer, custom allocators, and asynchronous teardown across `x64`, `x86` Windows 32-bit on Windows 64-bit (WoW64), and `ARM64` in any programming language (C, C++, Rust, Go, Zig, C#, etc.), combining documented public Win32 / WinRPC APIs (`[API]`/`[SDK]`) with Microsoft's internal compiler-to-engine NDR stub interfaces (`[MIDL]`/`[OBSERVED]`; see [04_specifications_and_references.md#evidence-classification](04_specifications_and_references.md#evidence-classification)).

- **Verification Baseline:** Windows 11 Build `26300` (`26H2`, `UBR 10251`) & Windows SDK `10.0.28000.0` (`shared\rpcdce.h`, `shared\rpcdcep.h`, `shared\rpcasync.h`, `shared\rpcndr.h`, `shared\rpcnterr.h`, `shared\winerror.h`, `um\ndr64types.h`, `um\winsvc.h`). Note: `rpcasync.h` resides in **`shared\`**, not `um\`.
- **Normative Keywords:** `MUST`, `MUST NOT`, `SHOULD`, and `MAY` carry RFC 2119 force. All layouts use standard C99 / Win32 C ABI.
- **Evidence Classification:** Claims carry explicit 6-tier provenance tags — `[SPEC]`, `[API]`, `[SDK]`, `[MIDL]`, `[OBSERVED]`, and `[RECOMMENDED]` — defined in [04_specifications_and_references.md#evidence-classification](04_specifications_and_references.md#evidence-classification).
- **Companion Specifications:** [README.md](README.md) ([Glossary](README.md#glossary)) · Distributed Computing Environment (DCE) Network Data Representation (NDR) v2.0 (`8a885d04-1ceb-11c9-9fe8-08002b104860`) → [01_dce_ndr_protocol.md](01_dce_ndr_protocol.md) · NDR64 v1.0 (`71710533-beba-4937-8319-b5dbef9ccc36`) & Dual-Syntax → [02_ndr64_dual_syntax.md](02_ndr64_dual_syntax.md) · Primary Specs & Verification Playbooks → [04_specifications_and_references.md](04_specifications_and_references.md)

### Runtime Actors & Server Entry Points

| Actor / Identifier | Role & WinRPC Runtime Invocation Point |
|---|---|
| **`IfCallback`** (`RPC_IF_CALLBACK_FN`) | Optional per-interface pre-unmarshal security callback passed to `RpcServerRegisterIf3`. Runs after Endpoint and Interface Security Descriptor (SD) checks and before NDR unmarshaling; `ALLOW` decisions are cached by caller token identity unless explicitly scoped/disabled (§2.4). |
| **`SERVER_ROUTINE`** (`MIDL_SERVER_INFO.DispatchTable`) | Server RPC manager/handler routine invoked after NDR unmarshaling succeeds. Owns business logic, refcounted concurrency slots, `[out]` population, and exact application error returns (§2.4). |
| **`NDR_RUNDOWN`** | Server cleanup callback (`void (__RPC_USER *)(void *)` in `MIDL_STUB_DESC.apfnNdrRundownRoutines`) invoked automatically by `rpcrt4.dll` when a client owning a `[context_handle]` disconnects or terminates abnormally (§3.1, §3.3). |
| **`pfnAllocate` / `pfnFree`** | Per-interface C-ABI allocator callbacks in `MIDL_STUB_DESC` used by `rpcrt4.dll` for non-aliased parameter buffers; isolated per interface with no global `MIDL_user_allocate`/`MIDL_user_free` symbols required (§3.4). |
| **`[context_handle]`** | Server-allocated opaque session pointer bound by `rpcrt4.dll` to the client's kernel ALPC association; validates per-call ownership and triggers `NDR_RUNDOWN` on abnormal client exit (§3.1). |
| **`[system_handle]`** | Kernel object handle (`sh_file`, `sh_event`, `sh_mutex`, `sh_process`, `sh_section`, `sh_reg_key`, `sh_pipe`) duplicated across processes, Integrity Levels (IL), and AppContainer (AC) boundaries by kernel ALPC with descriptor-enforced access-mask narrowing (§3.2). |

**Contents:** [§1 Transport & Topologies](#1-ncalrpc--kernel-alpc-transport-internals) · [§2 Security & Admission Control](#2-security--access-control-model) · [§3 Handles, Shared Memory, Teardown, & Allocators](#3-context_handle-system_handle-shared-memory-teardown--allocators) · [§4 Async RPC, Deadlines, & Host DLLs](#4-asynchronous-rpc-latency-bounded-waits-cancellation--host-injected-dlls) · [§5 Library Primitives & Composition](#5-language-agnostic-ncalrpc-library-building-blocks--composition-matrix) · [§6 SDK Error Codes & C-ABI Appendix](#6-appendix-windows-sdk-10028000-error-codes--companion-c-abi-reference)

---

## 1. `ncalrpc` & Kernel ALPC Transport Internals

### 1.1 Object Manager Namespace Isolation & Endpoint Naming

**Contract:** `ncalrpc` maps directly onto kernel ALPC ports whose Object Manager directory depends on whether the server runs inside an AppContainer token.

| Server Execution Context | Kernel Object Manager Port Path | External Medium-IL / High-IL Reachability |
|---|---|---|
| Standard process (Windows Service / High-IL / Medium-IL / Low-IL) | `\RPC Control\<Endpoint>` | **Reachable** (all callers permitted by Security Descriptor Definition Language [SDDL], including ACs) |
| AppContainer process (including zero-capability ACs) | `\Sessions\<SessionId>\AppContainerNamedObjects\<AppContainerSid>\RPC Control\<Endpoint>` *(where `SID` is Security Identifier; `[OBSERVED]`)* | **Unreachable** (`1722` / `1753`) |

**Normative Rules:**
- Servers serving external Medium-IL/High-IL clients **MUST NOT** host `ncalrpc` directly inside an AppContainer (`[OBSERVED]` / `[RECOMMENDED]`). To isolate compute in an AppContainer, place a non-AppContainer broker on `\RPC Control\<Endpoint>` that relays over private inherited pipes or hands out a pre-connected message-mode pipe (`[out, system_handle(sh_pipe, ...)]`).
- Static endpoint names passed to `RpcServerUseProtseqEpW(L"ncalrpc", ..., endpoint, sd)` **MUST** be `1` to `32,753` UTF-16 code units long (`[OBSERVED]`: `0` returns `RPC_S_INVALID_ENDPOINT_FORMAT = 1706 [0x6AA]`, `[SDK]`; `32,754` fails). Although ASCII alphanumerics, `.`, `_`, `-`, spaces, and Unicode are accepted, implementations **SHOULD** stay under `260` characters using `[A-Za-z0-9._-]` (`[RECOMMENDED]`).

**Failure Modes & Traps:**
- *Silent `RPC_S_OK` inside AppContainers (`[OBSERVED]`):* All five registration calls (`RpcServerUseProtseqEpW`, `RpcServerUseProtseqW`, `RpcServerRegisterIf3`, `RpcEpRegisterW`, `RpcServerListen`) return `0 (RPC_S_OK)` inside an AppContainer, yet the port is created under `\Sessions\<SessionId>\AppContainerNamedObjects\<AppContainerSid>\RPC Control\` (on Build `26300`, `NtOpenDirectoryObject` succeeds on `\Sessions\<SessionId>\AppContainerNamedObjects` and returns `STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034` on `\AppContainerNamedObjects` without the session prefix). External clients fail with `RPC_S_SERVER_UNAVAILABLE (1722)` (static) or `EPT_S_NOT_REGISTERED (1753)` (dynamic `epmapper`).

### 1.2 ALPC Inline-Copy Cliff (`4,096 B` Total Message) & Payload Sizing Physics

**Contract (`[OBSERVED]`):** Kernel ALPC copies payloads inline after the message header up to a **`4,096 B` total ALPC message ceiling** (`PORT_MESSAGE` + LRPC PDU + NDR64 conformant-array headers) and transitions to section-view / large-buffer paths above it. Subtracting header overhead on Windows 11 Build `26300`:
- Request payloads (`[in]`, `~112 B` header) spill out of inline between **`3,968 B` and `3,984 B`** (`5.20 → 9.00 µs`).
- Reply payloads (`[out]`, `~80 B` header) spill out of inline between **`4,016 B` and `4,024 B`** (`4.40 → 16.80 µs`, reaching `19.00 µs` at `4 KB` Reply-Only and `25.20 µs` symmetric Echo).
- Payloads from **`256 B` through `3,840 B`** remain flat at **`4.1–5.0 µs` p50**.

**Unified Reproducible Micro-Benchmark (`[OBSERVED]`):**
- **Environment:** Windows 11 `26H2` Build `26300` (`UBR 10251`), Intel Core `i9-13900KF` (24C/32T, 3.0 GHz base), Windows `Balanced` power plan (`381b4222-f694-41f0-9685-ff5bb260df2e`), `QueryPerformanceCounter` (`10 MHz`).
- **Harness:** Single server/client binary pair, `warmup = 500`, `N = 5,000` timed iterations/configuration, single-threaded client, persistent binding, `RPC_SECURITY_QOS_V3_W.Sid` (`MUTUAL_AUTH | IDENTITY_DYNAMIC | IDENTIFY`) + `RPC_C_AUTHN_LEVEL_PKT_PRIVACY (6)` + `RPC_C_AUTHN_WINNT (10)`, explicit Dual-SD, NDR64 dual-syntax.

**1. Payload Sweep (Hardened `QOS_V3.Sid + PKT_PRIVACY`, no `IfCallback`):**

| Payload Size | Symmetric Echo (`[in]+[out]`) `p50 / p95 / p99` (µs) | Reply-Only (`[out]`) `p50 / p95 / p99` (µs) | Observed ALPC Path |
|---:|---:|---:|---|
| **256 B** | **4.30** / 4.70 / 5.50 | **4.10** / 4.30 / 5.30 | Inline (req & reply) |
| **1,024 B (1 KB)** | **4.70** / 5.00 / 7.90 | **4.20** / 4.30 / 6.70 | Inline (req & reply) |
| **2,048 B (2 KB)** | **4.70** / 5.50 / 15.20 | **4.40** / 12.20 / 17.00 | Inline (req & reply) |
| **3,072 B (3 KB)** | **4.70** / 5.30 / 9.40 | **4.30** / 11.60 / 11.80 | Inline (req & reply) |
| **3,584 B (3.5 KB)** | **5.00** / 5.50 / 8.50 | **4.40** / 4.50 / 4.80 | Inline (req & reply) |
| **3,840 B** | **4.80** / 6.70 / 8.80 | **4.40** / 4.60 / 5.00 | Inline (req & reply) |
| **3,968 B** | **5.20** / 5.90 / 12.10 | **4.40** / 4.70 / 6.60 | Inline (req & reply) |
| **3,984 B** | **9.00** / 25.30 / 37.30 | **4.40** / 4.50 / 6.20 | **Echo `[in]` crosses `4,096 B` ALPC inline limit** (`+3.8 µs`; reply still inline) |
| **4,016 B** | **8.90** / 9.50 / 19.00 | **4.40** / 4.50 / 5.20 | Echo `[in]` section-view; reply still inline |
| **4,024 B** | **22.00** / 27.60 / 45.80 | **16.80** / 20.60 / 30.20 | **`[out]` reply crosses `4,096 B` ALPC inline limit** (`3.8×–4.2×` cliff) |
| **4,096 B (4 KB)** | **25.20** / 37.00 / 61.80 | **19.00** / 21.50 / 30.50 | Section-view / large-buffer |
| **8,192 B (8 KB)** | **27.00** / 36.40 / 54.00 | **19.90** / 23.60 / 33.70 | Section-view / large-buffer |
| **65,536 B (64 KB)** | **88.50** / 113.40 / 184.80 | **47.10** / 60.50 / 101.40 | Section-view (Echo = 128 KB total; Reply-Only = 64 KB) |

**2. Same-Run `256 B` Security & `IfCallback` Overhead Comparison (`[OBSERVED]`, identical harness/environment):**

| `256 B` Configuration (same binary, same run) | Symmetric Echo (`[in]+[out]`) `p50 / p95 / p99` (µs) | Reply-Only (`[out]`) `p50 / p95 / p99` (µs) | Delta vs. Hardened Baseline (`p50`) |
|---|---:|---:|---:|
| Unauthenticated (no `QOS_V3`, no `IfCallback`) | 4.20 / 4.50 / 7.30 | 4.20 / 4.40 / 6.40 | `~0.0 µs` |
| **Hardened `QOS_V3.Sid + PKT_PRIVACY`, no `IfCallback`** | **4.10** / 10.90 / 11.20 | **4.00** / 4.20 / 4.70 | **baseline** |
| **Hardened + `IfCallback` (default RPC `ALLOW`-cached `TSA://ProcUnique` + PID cap)** | **4.10** / 5.90 / 11.00 | **4.00** / 4.10 / 5.10 | **`+0.0 µs`** (`1` callback / `11,000` RPCs) |
| **Hardened + `IfCallback` + `RPC_IF_SEC_NO_CACHE` (server PID-table cache)** | **4.10** / 4.30 / 5.70 | **4.10** / 4.10 / 5.50 | **`+0.0–0.1 µs`** (`11,000` callbacks) |
| Hardened + `IfCallback` + `RPC_IF_SEC_NO_CACHE` (uncached per-call impersonate + `TokenSecurityAttributes`) | **7.10** / 8.50 / 18.70 | **7.10** / 8.10 / 12.80 | **`+3.0–3.1 µs` (`+73–78%`)** (`11,000` callbacks) |

*(Note: Under the tested conditions, neither hardened `QOS_V3.Sid + PKT_PRIVACY` nor RPC-cached `IfCallback` exhibited measurable per-call `p50` latency overhead relative to the baseline.)*

**Normative Rules (`[RECOMMENDED]` / `[OBSERVED]`):**
- Hot-path RPC payloads **SHOULD** stay `<= 3.5 KB` (below the `~3,968 B` `[in]` and `~4,016 B` `[out]` ALPC inline ceilings) to remain on the flat `4.1–5.0 µs` `p50` path (`[OBSERVED]`). Crossing `4 KB` adds `~15–21 µs` (`19.00 µs` Reply-Only / `25.20 µs` Echo), which is still faster than splitting into multiple round trips unless payloads grow large.
- High-concurrency servers **SHOULD** rely on the RPC runtime's native ALPC thread pool rather than custom event loops: in separate Build `26300` multi-client stress tests (`[OBSERVED]`), `64` concurrent persistent `ncalrpc` sessions sustained **`~576,000 req/s` (`p50 ~50 µs`)**, outperforming a single-threaded `CreateIoRing` (Windows 11 I/O Ring API) pipe loop (`~402,000 req/s`).
- For infrequent `>= 64 KB–4 MB` responses, servers **SHOULD** offload via an immutable `[out, system_handle(sh_section, SECTION_MAP_READ)]` (§3.2; `[OBSERVED]` on Build `26300`: `~128–173 µs` at `256 KB`, `~410–610 µs` at `1 MB`, `~1.50–2.37 ms` at `4 MB` vs. `~3.13 ms` over direct `ncalrpc`) or pagination; for sustained large streaming to native Win32 peers or brokered AppContainer workers, hand off a pre-connected `PIPE_TYPE_MESSAGE` (`sh_pipe`: `[OBSERVED]` `~6–8 µs` up to `16 KB`, `~20.9 µs` at `64 KB`, `~151 µs` at `1 MB`, `~616 µs` at `4 MB`, zero section creation or demand-zero soft faults).

### 1.3 Deployment Topologies, Activation, & Endpoint Squatting

**Contract:** Server identity, activation mode, and endpoint binding determine resistance to cross-user impersonation and same-user denial-of-service (DoS) squatting.

| Deployment Topology | Server Identity (`QOS_V3.Sid`) | Admin Install? | Activation & Endpoint Model | Strengths & Caveats |
|---|---|---|---|---|
| **1. Same-User Tool / Per-User Daemon / CLI** | Current user's `TokenUser` SID (or none in local dev) | **No** | Per-user static `ncalrpc:[MyTool_<UserSid>]` or dynamic `epmapper` | Zero install friction; blocks cross-user impersonation. Same-user siblings share the user SID and can claim unclaimed endpoints. |
| **2. Windows Service (`NT SERVICE\<Name>`)** | Kernel-assigned Service SID (`S-1-5-80-...`, `SERVICE_SID_TYPE_UNRESTRICTED`, `[API]`) | **Yes** | `SERVICE_AUTO_START` boot-claimed static `ncalrpc:[StaticEp]` **or** `SERVICE_DEMAND_START` + `epmapper` trigger | Unforgeable identity (`0 ms` hijack window with client `QOS_V3.Sid` pinning); reachable from all sessions & ACs. Boot-claimed static defeats runtime squatting (`1740`), leaving only the brief service-restart gap (§1.4); dynamic trades squatting protection for zero idle RAM. |
| **3. Brokered / Relayed Sandboxed Worker** | Broker user SID or Service SID (`S-1-5-80-...`) | Depends on broker | Broker owns `\RPC Control\<Endpoint>`; worker uses inherited `sh_pipe` / `sh_section` | Mandatory for AppContainer workers (§1.1) or non-Win32 runtimes (WebAssembly [WASM] / VM). |

| Endpoint Mode | Server Registration APIs | Client Binding | `epmapper` Dependency | Service Control Manager (SCM) `RPC_INTERFACE_EVENT` Trigger |
|---|---|---|---|---|
| **Static** | `RpcServerUseProtseqEpW(L"ncalrpc", ..., L"StaticEp", sd)` | `ncalrpc:[StaticEp]` | **None** | **Never fires** (dormant service returns `1722`) |
| **Dynamic** | `RpcServerUseProtseqW` + `RpcServerInqBindings` + `RpcEpRegisterW` | `ncalrpc:` | **Required** | **Supported** (wakes dormant `SERVICE_DEMAND_START` service) |

**Squatting Matrix (Virtual Account Windows Service):**

| Service Configuration | Non-Elevated Medium-IL Squatter | Unpinned Client | Service-SID-Pinned Client (`QOS_V3.Sid`) | Genuine Service State |
|---|---|---|---|---|
| **Dormant `DEMAND_START` + dynamic `epmapper` trigger** | `RpcEpRegisterW` **succeeds (`0`)** | **Hijacked** | **Permanent DoS (`EPT_S_NOT_REGISTERED = 1753`)** | **Remains `STOPPED`** |
| **Running `AUTO_START` + dynamic `epmapper`** | `RpcEpRegisterW` succeeds (`0`) | Reaches genuine service | Reaches genuine service | Vulnerable on crash/restart |
| **Boot-claimed `AUTO_START` + static `ncalrpc:[Ep]`** | `RpcServerUseProtseqEpW` **rejected (`1740`)** while bound | Blocked while bound; vulnerable during restart gap without SID pin | **Succeeds (attempt #1, `~0.13 ms`); rejects restart-gap squatters (`err=5`)** | **`RUNNING` (squatter-resistant while bound; `~35 ms` restart gap requires client `QOS_V3.Sid` pinning)** |

**Normative Rules:**
- When configuring a per-service Virtual Account (`NT SERVICE\<ServiceName>`) via `ChangeServiceConfigW`, callers **MUST** pass **`lpPassword = NULL`** (`[API]`/`[OBSERVED]`: passing `L""` fails with `ERROR_INVALID_SERVICE_ACCOUNT = 1057`).
- Where same-user squatting DoS is in scope, services **SHOULD** deploy as **`SERVICE_AUTO_START`** claiming a static `ncalrpc:[StaticEndpoint]` before interactive logon (`[RECOMMENDED]`): while bound, kernel ALPC rejects squatters with **`RPC_S_DUPLICATE_ENDPOINT (1740)`** (`[OBSERVED]`), eliminating `epmapper` and client-side process ID (PID) or executable-path checks. Because the endpoint is temporarily unbound during the **`~35 ms` service-restart gap** (§1.4), clients **MUST** still enforce Service-SID pinning (`RPC_SECURITY_QOS_V3_W.Sid` + `RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH`, `[API]`) so any restart-gap squatter is rejected with `ERROR_ACCESS_DENIED (5)` rather than hijacking traffic.
- Where zero idle RAM outweighs same-user squatting risk, services **MAY** register `SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT` with `RPC_INTERFACE_EVENT_GUID` (`{bc90d167-9470-4139-a9ba-be0bbbf5b74d}`, `um\winsvc.h:443`, `[SDK]`), waking from zero-capability ACs in `~49 ms` cold (`~40 ms` crash respawn, `[OBSERVED]`) with zero `CreateProcess`/`OpenSCManager`.

**Failure Modes & Traps:**
- *`epmapper` trigger suppression:* Any non-elevated process registering the same interface UUID via `RpcEpRegisterW` causes `epmapper` to observe an active entry and **suppress the SCM `RPC_INTERFACE_EVENT` trigger**. SID-pinned clients reject the squatter and fail permanently with `1753` while the genuine service stays `STOPPED`.

### 1.4 In-Place Live Service Restarts & Zero-Reboot Upgrades

**Contract:** Static-endpoint Windows Services support in-place binary replacement (`stop` → overwrite `.exe` → `start`) with zero OS reboot, zero client restarts, and a **`0 ms` peer-hijack window**.

```mermaid
sequenceDiagram
    participant Client as Client Process (Active / Idle)
    participant CfgSec as Read-Only Config Section
    participant Svc1 as Service v1 (NT SERVICE\...)
    participant Svc2 as Service v2 (NT SERVICE\...)

    Note over Svc1: SERVICE_CONTROL_STOP received
    Svc1->>CfgSec: Release-store: reattach_required = 1
    Svc1->>Client: Drain in-flight async calls (~0.4 ms)
    Svc1->>Svc1: RpcServerUnregisterIf(TRUE) & exit (~49 ms)
    Note over Svc1,Svc2: In-place .exe overwrite (~1 ms) / ALPC port freed immediately (0 x 1740)
    Note over Client: Calls in gap fail fast (~77 us, 1722) / idle clients issue 0 RPCs
    Svc2->>Svc2: RpcServerUseProtseqEpW(StaticEp) = 0 + RegisterIf3(V1 & V2) (~34 ms)
    Client->>Svc2: Reuse existing QOS_V3.Sid-pinned binding -> auto-reconnects
    Client->>Svc2: Send stale [context_handle] -> ERROR_INVALID_HANDLE (6)
    Client->>Client: RpcSmDestroyClientContext(&h_old) & open fresh session
```

**Normative Rules:**
- **Graceful stop:** While running, the binary is locked (`ERROR_SHARING_VIOLATION = 32`). On `SERVICE_CONTROL_STOP`, the service **SHOULD** release-store `reattach_required = 1` in its read-only shared-memory section (§3.2), complete in-flight async calls (`~0.4 ms`), call `RpcServerUnregisterIf(..., TRUE)`, and exit (`~49 ms`). Kernel ALPC frees `\RPC Control\<StaticEndpoint>` immediately even while clients hold open `RPC_BINDING_HANDLE`s, so `CopyFileW` (`~1 ms`) + restart (`~34 ms`, `~83 ms` total downtime) binds with `0 (RPC_S_OK)` and zero `1740`.
- **Client reconnect & stale contexts:** Existing `QOS_V3.Sid`-pinned bindings auto-reconnect (`RPC_S_OK`; calls in the dead gap fail fast in `~77 µs` with `1722`). Stale `[context_handle]` calls return **`ERROR_INVALID_HANDLE (6)`** (`= RPC_X_SS_CONTEXT_MISMATCH`); clients **MUST** destroy them locally with `RpcSmDestroyClientContext(&h_ctx)` and open a fresh session.
- **Zero reconnect storms & crash coverage:** To prevent thundering herds, clients **SHOULD** also arm a `PTP_WAIT` on `[out, system_handle(sh_process, SYNCHRONIZE)]` setting an atomic `service_dead = 1` flag **without issuing eager reconnect RPCs** (idle clients issue `0` RPCs during upgrades and lazily re-attach on next activity).
- **Interface evolution & `version(Major.Minor)` matching (`[SPEC]` / `[API]` / `[RECOMMENDED]`):** DCE/WinRPC interface negotiation matches the interface UUID and **`MajorVersion` strictly**, and accepts any client with **`Server.MinorVersion >= Client.MinorVersion`** (minor-version bumps **MUST** be strictly append-only at the end of the dispatch table without mutating existing `OpNum`s or wire signatures; mismatched major version or unknown UUID fails with **`RPC_S_UNKNOWN_IF (1717)`**, and calling a higher-minor `OpNum` against an older server fails with **`RPC_S_PROCNUM_OUT_OF_RANGE (1745)`**). For breaking changes, bump `MajorVersion` (or mint a new UUID) and co-register `V1` and `V2` via separate `RpcServerRegisterIf3` calls on the same ALPC port.
- **Security invariant (`[API]` / `[OBSERVED]`):** Because `RPC_SECURITY_QOS_V3_W.Sid` pins `S-1-5-80-...` with `RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH`, no non-SCM process can impersonate the service; the `~35 ms` exit-to-start gap is strictly an availability gap (`0 ms` peer-hijack window—a local squatter claiming the freed endpoint name during that gap is rejected by SID-pinned clients with `ERROR_ACCESS_DENIED = 5`, though it can cause `RPC_S_DUPLICATE_ENDPOINT = 1740` for the restarting service).

---

## 2. Security & Access-Control Model

### 2.1 Mutual Authentication & Server SID Pinning (`RPC_SECURITY_QOS_V3_W`)

**Contract (`[API]` / `[OBSERVED]`):** Clients verify server identity in kernel ALPC via `RPC_SECURITY_QOS_V3_W` mutual authentication pinned to the expected server SID (user `TokenUser` SID or `S-1-5-80-...` Service SID); **no measurable per-call latency overhead was observed under the tested conditions** (§1.2 `[OBSERVED]`: `4.20 µs` unauthenticated vs. `4.10 µs` Echo / `4.00 µs` Reply-Only hardened `QOS_V3.Sid + PKT_PRIVACY` at `256 B` p50 on Build `26300`).

```c
/* shared\rpcdce.h (Windows SDK 10.0.28000) */
#define RPC_C_AUTHN_LEVEL_PKT_PRIVACY        6
#define RPC_C_AUTHN_WINNT                    10
#define RPC_C_AUTHZ_NONE                     0
#define RPC_C_IMP_LEVEL_IDENTIFY             2
#define RPC_C_QOS_IDENTITY_STATIC            0
#define RPC_C_QOS_IDENTITY_DYNAMIC           1
#define RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH   0x1
#define RPC_C_SECURITY_QOS_VERSION_3         3L

typedef struct _RPC_SECURITY_QOS_V3_W {
    unsigned long Version;                    /* 3 (RPC_C_SECURITY_QOS_VERSION_3) */
    unsigned long Capabilities;               /* 0x1 (RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH) */
    unsigned long IdentityTracking;           /* 1 (RPC_C_QOS_IDENTITY_DYNAMIC) */
    unsigned long ImpersonationType;          /* 2 (RPC_C_IMP_LEVEL_IDENTIFY) */
    unsigned long AdditionalSecurityInfoType; /* 0 */
    union { RPC_HTTP_TRANSPORT_CREDENTIALS_W *HttpCredentials; } u; /* NULL */
    void *Sid;                                /* Binary PSID (valid through RpcBindingSetAuthInfoExW) */
} RPC_SECURITY_QOS_V3_W, *PRPC_SECURITY_QOS_V3_W;
```

| Field | `x86` Offset (Size) | `x64`/`ARM64` Offset (Size) | Normative Value |
|---|---:|---:|---|
| `Version` | `0x00` (`4`) | `0x00` (`4`) | `3` (`RPC_C_SECURITY_QOS_VERSION_3`) |
| `Capabilities` | `0x04` (`4`) | `0x04` (`4`) | `0x1` (`RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH`) |
| `IdentityTracking` | `0x08` (`4`) | `0x08` (`4`) | `1` (`RPC_C_QOS_IDENTITY_DYNAMIC`) |
| `ImpersonationType` | `0x0C` (`4`) | `0x0C` (`4`) | `2` (`RPC_C_IMP_LEVEL_IDENTIFY`) |
| `AdditionalSecurityInfoType` | `0x10` (`4`) | `0x10` (`4`) | `0` |
| `u.HttpCredentials` | `0x14` (`4`) | `0x18` (`8`, 4 B pad before) | `NULL` (`0`) |
| `Sid` | `0x18` (`4`) | `0x20` (`8`) | Binary `PSID` (must remain valid during call) |
| **Total `sizeof`** | **`0x1C` (`28` B)** | **`0x28` (`40` B)** | — |

```c
RPC_SECURITY_QOS_V3_W qos = { 0 };
qos.Version           = RPC_C_SECURITY_QOS_VERSION_3;       /* 3L */
qos.Capabilities      = RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH; /* 0x1 */
qos.IdentityTracking  = RPC_C_QOS_IDENTITY_DYNAMIC;         /* 1 */
qos.ImpersonationType = RPC_C_IMP_LEVEL_IDENTIFY;           /* 2 */
qos.Sid               = expected_server_sid;
RPC_STATUS st = RpcBindingSetAuthInfoExW(
    binding, NULL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_AUTHN_WINNT,
    NULL, RPC_C_AUTHZ_NONE, (RPC_SECURITY_QOS *)&qos);
```

**Normative Rules:**
- Clients **MUST** pass `ServerPrincName = NULL`, `AuthnLevel = RPC_C_AUTHN_LEVEL_PKT_PRIVACY (6)`, `AuthnSvc = RPC_C_AUTHN_WINNT (10)`, `AuthIdentity = NULL`, `AuthzSvc = RPC_C_AUTHZ_NONE (0)`, and `RPC_SECURITY_QOS_V3_W` with `Sid` pointing to the expected binary SID. Mismatched server SIDs fail in kernel ALPC with **`ERROR_ACCESS_DENIED (5)`**. Prefer `QOS_V3_W.Sid` over string `ServerPrincName` (`QOS` v1), which performs local account-name lookup and fails locally with **`ERROR_NONE_MAPPED (1332)`** (not `RPC_S_SEC_PKG_ERROR = 1825`) on unresolvable strings before any ALPC check runs.
- Servers **SHOULD NOT** call `RpcServerRegisterAuthInfoW` on `ncalrpc`; kernel ALPC handles local authentication natively.

### 2.2 Dual Security Descriptors (Dual-SD), AppContainer vs. Less Privileged AppContainer (LPAC), & Interface Multiplexing

**Contract:** Every interface registered in a process is multiplexed across every ALPC endpoint opened by that process; access control requires explicit Security Descriptors on both the endpoint and every interface.

**Default Public Desktop + AppContainer SDDL (omitting LPAC):**

```text
D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)
```

| Access Control Entry (ACE) / Label | Principal | Purpose |
|---|---|---|
| `(A;;GA;;;SY)` | `LOCAL SYSTEM` | OS / SCM administrative access |
| `(A;;GA;;;BA)` | `Built-in Administrators` | Elevated administrative tools |
| `(A;;GRGW;;;AU)` | `Authenticated Users` | Standard Medium-IL, High-IL, and Packaged Full-Trust user processes |
| `(A;;GRGW;;;AC)` | `S-1-15-2-1` (`ALL APPLICATION PACKAGES`) | Standard AppContainers (Shell Search, Universal Windows Platform [UWP] apps, WebView2 hosts) |
| `S:(ML;;NW;;;LW)` | Mandatory Label: Low Integrity (`0x1000`) | Allows Low-IL and AppContainer callers to connect and transact |

**Normative Rules:**
- **Dual-SD Mandate (`[RECOMMENDED]` / `[OBSERVED]`):** Servers **MUST** supply an explicit `SecurityDescriptor` to **both** `RpcServerUseProtseqEpW` (governs `NtAlpcConnectPort`) **and** the 8th parameter of **every** `RpcServerRegisterIf3` call in the process—never `NULL`.
- **Caller-Scope, Per-User AC, & LPAC Decision Matrix (`[OBSERVED]` / `[RECOMMENDED]`):** Adding a wildcard sandbox SID—especially `S-1-15-2-2` (`LPAC`, built to isolate untrusted code/data)—to a global `\RPC Control\` Dual-SD exposes the endpoint to *every* matching sandbox on the machine. Select the narrowest caller boundary that fits:

| Caller Model | Recommended Dual-SD / Mechanism (`[RECOMMENDED]`) | Isolation & Blast-Radius Notes |
|---|---|---|
| **Private same-user desktop tool (Medium-IL only)** | `D:(A;;GA;;;<UserSid>)` | Blocks Low-IL, AppContainer, and other users. |
| **Per-user non-service daemon + same-user AC** | `D:(A;;GA;;;<UserSid>)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)` *(omit `AU`/`WD`)* | Under two-pass `SeAccessCheck`, `AC` matches only Pass 2, so omitting `AU`/`WD` natively blocks other users' ACs in Pass 1 (`5`, `[OBSERVED]`) without Conditional ACEs. Keeping `AU + AC` admits them (`0`, `[OBSERVED]`) unless `IfCallback` verifies `TokenUser == <UserSid>` (`OpenAsSelf = TRUE`); scope endpoints and check `TokenSessionId` on multi-session RDP hosts. |
| **Self-owned / brokered LPAC, AC, or anti-tamper worker** | **No global worker port:** hand off a **pre-connected private handle** at launch (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, [`named_pipe/02` §4.2](../named_pipe/02_security_namespaces_and_hardening.md#42-eliminating-the-public-namespace-createpipe-vs-pre-connected-private-named-pipe-pair)); for dynamic post-spawn handles across anti-tamper (where user-mode `DuplicateHandle` fails `5`), use a **host-hosted `ncalrpc` `[system_handle]` broker** (`[OBSERVED]`) | **Zero global worker exposure:** eliminates ambient reachability; kernel ALPC `[system_handle]` duplicates handles without `PROCESS_DUP_HANDLE`. |
| **Independently launched anti-tamper client** | Same-user Dual-SD `D:(A;;GA;;;<UserSid>)` + `RPC_IF_SEC_NO_CACHE` + **Two-Token `TSA://ProcUnique` Binding** (§2.4) | Kernel MACL covers Process/Thread only; `S-1-20-*` fails in DACLs (`5`) and impersonation strips anti-tamper fields (`0`/`87`) (`[OBSERVED]`). Never call `RpcServerRegisterAuthInfoW` (`1747` inside anti-tamper). |
| **Fixed, known sandboxed packages** | Dual-SD scoped to **specific Package SIDs or a custom named Capability SID** (`DeriveCapabilitySidsFromName`, `[API]`) | Admits only authorized packages/capabilities; blocks unrelated third-party LPAC/AC sandboxes. |
| **Third-party Desktop + UWP apps (Service)** | `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)` | Standard multi-user service Dual-SD; still excludes LPAC (`S-1-15-2-2`). |
| **Third-party isolated LPAC *(last resort)*** | **Verify empirically first** that the client runs inside an isolated LPAC process (not a broker/AC); if strictly unavoidable, expose only a **dedicated minimal-privilege `RpcServerRegisterIf3` interface (and ideally separate ALPC endpoint)** with `S-1-15-2-2` | Confines untrusted-code blast radius with `[range]` bounds and `IfCallback` auditing; never co-mingle with Desktop/AC or control interfaces. |
| **Co-hosted administrative interface** | `D:(A;;GA;;;SY)(A;;GA;;;BA)` *(append `(A;;0x0;;;OW)` in same-user hosts)* | Rejects unprivileged callers pre-unmarshal (`5`); `(A;;0x0;;;OW)` suppresses implicit owner `WRITE_DAC`. |

**Failure Modes & Traps:**
- *`NULL` interface SD breaks all AppContainers (`[OBSERVED]`):* Omitting `RpcServerRegisterIf3`'s `SecurityDescriptor` causes `rpcrt4.dll`'s default check to reject **every** AppContainer caller (regardless of capabilities) with `ERROR_ACCESS_DENIED (5)`.
- *Interface multiplexing exposure (`[OBSERVED]`):* Registering an admin interface with `SecurityDescriptor = NULL` in a process that also hosts a public `AU + AC + Low-ML` ALPC port lets any unprivileged client invoke the admin interface.
- *Same-user `OWNER_RIGHTS` leak (`[API]` / `[OBSERVED]`):* In a same-user non-service host, Windows grants implicit owner rights (**`READ_CONTROL | WRITE_DAC`**) to the object owner (`S-1-3-4`, `OW`) whenever no explicit Owner Rights ACE is present—allowing a same-user caller to read or rewrite the Discretionary Access Control List (DACL) on a restricted `RpcServerRegisterIf3` SD or kernel object unless **`(A;;0x0;;;OW)`** is included (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0;;;OW)`). Under `NT SERVICE\<Name>`, the owner is `S-1-5-80-...`, distinct from interactive users.

### 2.3 Interface Registration Flags, Win32 C-ABI Contract, & One-Time Session Auditing

**`RpcServerRegisterIf3` Flags (`shared\rpcdce.h:3135-3145`, `[SDK]`):**

| Flag | Value | Runtime Behavior & Normative Guidance |
|---|---:|---|
| `RPC_IF_AUTOLISTEN` | `0x0001` | `[API]` Auto-listens without a global `RpcServerListen` loop; drain via `RpcServerUnregisterIf(if_spec, NULL, TRUE)`. |
| `RPC_IF_ALLOW_SECURE_ONLY` | `0x0008` | **`[API]`:** Rejects calls with authentication level `<= RPC_C_AUTHN_LEVEL_NONE` (applies regardless of transport). **`[OBSERVED]`** (Build `26300`): `ncalrpc` automatically supplies an implicit kernel ALPC security context (`AuthLvl = 6 [PKT_PRIVACY]`, `AuthSvc = 10 [WINNT]`) even when `RpcBindingSetAuthInfoExW` is omitted or `RPC_C_AUTHN_LEVEL_NONE` is set, so unauthenticated `ncalrpc` calls still pass while unauthenticated `ncacn_np`/network calls fail with `ERROR_ACCESS_DENIED (5)`. Use client `QOS_V3_W` for mutual auth. |
| `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH` | `0x0010` | `[OBSERVED]` No-op on `ncalrpc` (implicit ALPC token reports `AuthenticationLevel = 6`, `AuthenticationService = 10` even without `RpcBindingSetAuthInfoExW`). |
| `RPC_IF_ALLOW_LOCAL_ONLY` | `0x0020` | **`[API]`:** Rejects remote calls and network protocols (`ncacn_*`/`ncadg_*`), allowing **`ncalrpc` and local `ncacn_np` calls not originating from the Server service** (does not restrict strictly to `ncalrpc`). **MUST** enable by default (`[RECOMMENDED]`). |
| `RPC_IF_SEC_NO_CACHE` | `0x0040` | `[API]` Disables `IfCallback` `ALLOW` caching (`[OBSERVED]`: `+0.0–0.1 µs` p50 with a server PID-table cache, §1.2). **MUST** set for PID, path, or stateful/rate-limit checks (§2.4). |
| `RPC_IF_SEC_CACHE_PER_PROC` | `0x0080` | `[API]` Scopes `IfCallback` `ALLOW` caching per `OpNum` (Vista+). Safe for static per-method token checks via `RpcServerInqCallAttributesW.OpNum` (§2.4). |
| `RPC_IF_ASYNC_CALLBACK` | `0x0100` | `[API]` Permits asynchronous security callbacks (Vista+). |

**C-ABI Linkage & String Contract (`[API]` / `[SDK]`):**
- **OS DLLs / Libs:** `rpcrt4.dll` (`rpcrt4.lib`) for WinRPC; `advapi32.dll` (`advapi32.lib`) for SDDL/SID helpers (`ConvertStringSecurityDescriptorToSecurityDescriptorW`, `ConvertStringSidToSidW`, `LookupAccountNameW`) and token queries.
- **C/C++ Include Order:** `<windows.h>` → `<rpc.h>` → `<rpcndr.h>` → `<ndr64types.h>` (64-bit) + `<sddl.h>`.
- **`RPC_WSTR` ABI:** NUL-terminated UTF-16LE (`uint16_t*`); defaults to `unsigned short*` in `<rpcdce.h>` unless `RPC_USE_NATIVE_WCHAR` is defined (`*uint16` Go, `*const u16` Rust/Zig, `char*`/`ushort*` C#).

```c
RPC_STATUS st_ep = RpcServerUseProtseqEpW(
    (RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, /* 10 (or RPC_C_LISTEN_MAX_CALLS_DEFAULT = 1234) */
    (RPC_WSTR)endpoint_utf16, endpoint_sd);
RPC_STATUS st_if = RpcServerRegisterIf3(
    if_spec, NULL, NULL,
    RPC_IF_AUTOLISTEN | RPC_IF_ALLOW_LOCAL_ONLY | RPC_IF_ALLOW_SECURE_ONLY,
    RPC_C_LISTEN_MAX_CALLS_DEFAULT, /* 1234 */
    0x100000, /* MaxRpcSize: ignored for ncalrpc ([API]/[OBSERVED]); enforce bounds via IDL [range] */
    NULL,     /* IfCallback */
    interface_sd); /* Explicit per-interface SD; NEVER NULL */
```

**One-Time Session Token Auditing (`[RECOMMENDED]` / `[OBSERVED]`):**
- Uncached per-call `RpcImpersonateClient` + `OpenThreadToken` + `GetTokenInformation(TokenSecurityAttributes)` inflates `256 B` RTT by **`+3.0–3.1 µs` (`+73–78%`)** (`4.10 µs → 7.10 µs` Echo; `4.00 µs → 7.10 µs` Reply-Only, §1.2 `[OBSERVED]`). Session servers **SHOULD** audit once at `[context_handle]` creation (or cache per-PID in a server table under `RPC_IF_SEC_NO_CACHE`, `4.10 µs` p50) and rely on the handle's ALPC association:
  1. Query PID via `I_RpcBindingInqLocalClientPID(binding, &client_pid)` (`shared\rpcdcep.h:555`, `[SDK]`/`[API]`) or `RpcServerInqCallAttributesW` (`RPC_CALL_ATTRIBUTES_V2_W`/`V3_W`, `Flags = RPC_QUERY_CLIENT_PID = 0x10`, `shared\rpcasync.h:458, 522`, `[SDK]`/`[API]`).
  2. Call `RpcImpersonateClient(binding)` (`shared\rpcdce.h:2263`, `[API]`) → `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)` → `GetTokenInformation` (`TokenUser`, `TokenSessionId`, `TokenIntegrityLevel`, `TokenIsAppContainer`) → **MUST** call `RpcRevertToSelf()` (`shared\rpcdce.h:2286`, `[API]`) on every exit path. If `[in, system_handle(sh_process, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)]` (`0x00101000`) is passed, verify `GetProcessId(client_proc) == client_pid` once here (`[API]`/`[OBSERVED]`: `SYNCHRONIZE` alone fails `GetProcessId` with `ERROR_ACCESS_DENIED = 5`).

### 2.4 Custom Admission Control (`RPC_IF_CALLBACK_FN`), Per-Method Auth, & Per-PID Quotas

**Contract:** `rpcrt4.dll` enforces a strict 5-gate server evaluation pipeline following client mutual-auth connection verification: **`Endpoint SD` → `Interface SD` → `IfCallback` → `NDR Unmarshal` → `SERVER_ROUTINE`**.

```mermaid
flowchart TD
    In["Client ncalrpc call (RpcBindingSetAuthInfoExW: PKT_PRIVACY + WINNT + QOS_V3.Sid)"]
    G1["1. Endpoint SD (ALPC port connect)"]
    Auth["Kernel ALPC Mutual Auth: Server TokenUser == QOS_V3.Sid"]
    G2["2. Interface SD (RpcServerRegisterIf3)"]
    G3["3. IfCallback (optional; ALLOW-cached unless NO_CACHE / CACHE_PER_PROC)"]
    G4["4. NDR Unmarshal ([range] / pfnAllocate)"]
    G5["5. SERVER_ROUTINE (refcounted slots & [context_handle] quotas)"]

    In --> G1
    G1 -- "deny -> 5" --> R5["Client gets RPC_S_ACCESS_DENIED (5)"]
    G1 -- "allow" --> Auth
    Auth -- "SID mismatch -> 5" --> R5
    Auth -- "SID matched (no measurable delta)" --> G2
    G2 -- "deny -> 5" --> R5
    G2 -- "allow" --> G3
    G3 -- "any non-zero -> collapsed to 5" --> R5
    G3 -- "RPC_S_OK (read-only / token-bucket only)" --> G4
    G4 -- "bad data / out-of-memory -> 1783 or 14 (SERVER_ROUTINE skipped)" --> R4["Client gets 1783 / 14"]
    G4 -- "ok" --> G5
    G5 -- "quota / busy -> 69, 170, etc." --> Rc["Client gets exact status"]
```

**Normative Rules:**
1. **Error-code collapse:** Every non-zero `IfCallback` return (`14`, `69`, `170`, `1723`, or custom) is collapsed to **`RPC_S_ACCESS_DENIED (5)`**. Operations requiring distinct quota/backpressure codes (e.g., `ERROR_TOO_MANY_SESS = 69`, `ERROR_BUSY = 170`) **MUST** reject inside `SERVER_ROUTINE`.
2. **Mandatory cache flags:** Default `IfCallback` `ALLOW` (`RPC_S_OK`) caching is keyed strictly by **caller token identity** (not binding handle, PID, or procedure; denials are never cached). Without explicit flags, sibling same-user processes and other `OpNum` methods **bypass `IfCallback`**:
   - **MUST** set **`RPC_IF_SEC_CACHE_PER_PROC (0x0080)`** for static per-method token policies inspected via `RpcServerInqCallAttributesW` (`RPC_CALL_ATTRIBUTES_V2_W.OpNum`, valid before NDR unmarshaling).
   - **MUST** set **`RPC_IF_SEC_NO_CACHE (0x0040)`** for any PID, executable-path, or stateful/rate-limit policy (`+0.0–0.1 µs` p50 with a server PID-table cache, §1.2 `[OBSERVED]`).
3. **No refcounted slots in `IfCallback` & `[in, range]` timing (`[OBSERVED]` / `[RECOMMENDED]`):** Servers **MUST NOT** increment refcounted concurrency counters inside `IfCallback`. `[in, range]` bounds are enforced by the **receiver's NDR unmarshaler** (after `IfCallback` returns `RPC_S_OK`, not skipped during client marshaling): if unmarshaling rejects a call (e.g., `RPC_X_BAD_STUB_DATA = 1783`), `SERVER_ROUTINE` never runs and any slot incremented in `IfCallback` leaks permanently. Restrict `IfCallback` to read-only fast-reject or time-decayed token buckets; acquire/release refcounted slots inside `SERVER_ROUTINE`.
4. **PID-reuse-immune per-process quotas (`[RECOMMENDED]` / `[OBSERVED]`):** `IfCallback` cannot count open stateless `RPC_BINDING_HANDLE`s (bindings multiplex onto one ALPC association; `RpcBindingFree` triggers zero callbacks). Enforce per-process session quotas via **`[context_handle]` + `NDR_RUNDOWN`** (paired with two-event `Disconnect (1)` teardown for `[async]`, §3.3), keyed by `(pid, creation_time)` (via `PROCESS_QUERY_LIMITED_INFORMATION`) or **`TSA://ProcUnique`** from `GetTokenInformation(TokenSecurityAttributes)` **`[OBSERVED]`** (`TokenSecurityAttributes = 39` is documented as `Reserved` in Microsoft Learn `TOKEN_INFORMATION_CLASS` `[API]`, and its structs are omitted from user-mode `um\winnt.h`; on Build `26300`, `TSA://ProcUnique` is constant per process instance, unique across PID reuse, and readable under `SecurityIdentification` via `RpcImpersonateClient` → `OpenThreadToken(TOKEN_QUERY)` with zero `OpenProcess` and zero time-of-check to time-of-use [TOCTOU] race). **MUST NOT** key by `TokenStatistics.TokenId` (`[OBSERVED]`: rotates on every ALPC impersonation).
5. **Token predicates over executable paths (`[API]` / `[RECOMMENDED]`):** Prefer token/SID/capability predicates (`TokenIntegrityLevel`, `TokenIsAppContainer`, `TokenAppContainerSid`, `TokenCapabilities`), which succeed under `SecurityIdentification`. **`[API]` Requirement (`GetTokenInformation`):** Whenever `TokenIsAppContainer` returns `0`, callers **MUST** also verify that the token is **not** an identification-level impersonation token (`TokenImpersonationLevel != SecurityIdentification`) before granting non-AppContainer privileges—if it is an identification-level token, return `ERROR_ACCESS_DENIED (5)`. *(Note: `RpcImpersonateClient` on an `RPC_C_IMP_LEVEL_IDENTIFY` binding produces a `SecurityIdentification` thread token; evaluate AppContainer separation deliberately against `TokenAppContainerSid` / `TokenIntegrityLevel` or require `RPC_C_IMP_LEVEL_IMPERSONATE` when relying on `TokenIsAppContainer == 0` for non-AppContainer privilege grants.)*

```c
/* [OBSERVED] TokenSecurityAttributes (39, um\winnt.h:12495 — documented as "Reserved" in
 * Learn TOKEN_INFORMATION_CLASS [API]; C99 layout omitted from user-mode um\winnt.h).
 * Name is UNICODE_STRING (Length in bytes, excluding NUL), NOT CLAIM_SECURITY_ATTRIBUTE_V1's PWSTR. */
#define TOKEN_SECURITY_ATTRIBUTE_TYPE_UINT64 0x02

typedef struct _TOKEN_UNICODE_STRING {           /* x86: 8 B  | x64/ARM64: 16 B */
    uint16_t  Length;                            /* 0x00 (2)  | 0x00 (2): byte length, no NUL */
    uint16_t  MaximumLength;                     /* 0x02 (2)  | 0x02 (2) */
    uint16_t *Buffer;                            /* 0x04 (4)  | 0x08 (8, 4 B pad before) */
} TOKEN_UNICODE_STRING;

typedef struct _TOKEN_SECURITY_ATTRIBUTE_V1 {    /* x86: 24 B | x64/ARM64: 40 B */
    TOKEN_UNICODE_STRING Name;                   /* 0x00 (8)  | 0x00 (16): L"TSA://ProcUnique" */
    uint16_t             ValueType;              /* 0x08 (2)  | 0x10 (2): 0x02 (UINT64) */
    uint16_t             Reserved;               /* 0x0A (2)  | 0x12 (2) */
    uint32_t             Flags;                  /* 0x0C (4)  | 0x14 (4) */
    uint32_t             ValueCount;             /* 0x10 (4)  | 0x18 (4): 2 for TSA://ProcUnique */
    union {
        int64_t              *pInt64;            /* 0x14 (4)  | 0x20 (8, 4 B pad before) */
        uint64_t             *pUint64;           /* pUint64[0..1]: 128-bit process-instance key */
        TOKEN_UNICODE_STRING *pString;
        void                 *pRaw;
    } Values;
} TOKEN_SECURITY_ATTRIBUTE_V1;

typedef struct _TOKEN_SECURITY_ATTRIBUTES_INFORMATION { /* x86: 12 B | x64/ARM64: 16 B */
    uint16_t Version;                            /* 0x00 (2)  | 0x00 (2): 1 */
    uint16_t Reserved;                           /* 0x02 (2)  | 0x02 (2) */
    uint32_t AttributeCount;                     /* 0x04 (4)  | 0x04 (4) */
    union {
        TOKEN_SECURITY_ATTRIBUTE_V1 *pAttributeV1; /* 0x08 (4) | 0x08 (8) */
    } Attribute;
} TOKEN_SECURITY_ATTRIBUTES_INFORMATION;
```

**Failure Modes & Traps:**
- *Anti-tamper process isolation (`PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION`) impersonation stripping (`[SDK]` / `[OBSERVED]` Build `26300` / `[RECOMMENDED]`):* Anti-tamper's kernel MACL applies **only to Process and Thread objects** (not Token objects, ALPC ports, or sections), and `S-1-20-*` SIDs (`TokenAppIdentitySid`: `S-1-20-1-*` packaged / `S-1-20-2-*` unpackaged PE-hash; `TokenAppInstanceSid`: `S-1-20-3-*`; `TokenAppSuiteSid`: `S-1-20-5-*` packaged-only) are not in `TokenGroups` and never match Dual-SD DACLs (`5`). Crucially, **`RpcImpersonateClient` → `OpenThreadToken(..., OpenAsSelf = TRUE)` strips `TokenHasTamperProtection` (`0`) and `TokenAppIdentitySid` / `TokenAppInstanceSid` (`ERROR_INVALID_PARAMETER = 87`)** in both `IfCallback` and `SERVER_ROUTINE` at both `IDENTIFY` and `IMPERSONATE` levels, while preserving **`TSA://ProcUnique`**. To authenticate an anti-tamper caller TOCTOU-free: set **`RPC_IF_SEC_NO_CACHE (0x0040)`** (default token-identity caching otherwise lets unprotected same-user callers bypass `IfCallback`), correlate `TSA://ProcUnique` from `hImpTok` (post-revert) against `hPrimaryTok` opened via `RpcServerInqCallAttributesW(RPC_QUERY_CLIENT_PID)` → `OpenProcess(0x1000)` → `OpenProcessToken(TOKEN_QUERY)` (MACL preserves `0x1000`, tokens have no MACL), verify `TokenHasTamperProtection == 1` + `TokenAppIdentitySid` on `hPrimaryTok`, and amortize via `[context_handle]` + retained `hProc` PID cache. Also note `RpcServerRegisterAuthInfoW(..., RPC_C_AUTHN_WINNT)` returns `1747` inside anti-tamper (never call on `ncalrpc`).
- *Impersonated `OpenProcess` fails with `1346`:* Under `RPC_C_IMP_LEVEL_IDENTIFY` (or when `client_IL > server_IL` without `SeImpersonatePrivilege`, triggering silent downgrade to `SecurityIdentification`), impersonated `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` fails with **`ERROR_BAD_IMPERSONATION_LEVEL (1346)`**. Executable-path checks (`OpenProcess` + `QueryFullProcessImageNameW` or undocumented `NtQuerySystemInformation(SystemProcessIdInformation = 88)`) remain advisory-only against same-user binary renaming or DLL injection.

---

## 3. `[context_handle]`, `[system_handle]`, Shared Memory, Teardown, & Allocators

### 3.1 Strict / Type-Strict `[context_handle]` & `NoSerialize (0x04)`

**Contract:** `[context_handle]` binds a server session pointer to the client's kernel ALPC association, enforcing per-call ownership and invoking `NDR_RUNDOWN` on abnormal client exit.

**Normative Rules:**
- Descriptors **SHOULD** set strict/type-strict flags ([01_dce_ndr_protocol.md](01_dce_ndr_protocol.md), [02_ndr64_dual_syntax.md](02_ndr64_dual_syntax.md)) to prevent cross-interface or cross-type handle forgery.
- **Client recovery:** Upon receiving `ERROR_INVALID_HANDLE (6)` (`= RPC_X_SS_CONTEXT_MISMATCH`, `shared\rpcnterr.h:55`), clients **MUST NOT** issue a remote close RPC; they **MUST** release client state locally via **`RpcSmDestroyClientContext(&ctx_handle)`** (`shared\rpcndr.h:2883`, equivalent to `RpcSsDestroyClientContext`), which frees runtime memory and sets `ctx_handle = NULL`.
- **Server rundown:** Register `void (__RPC_USER *NDR_RUNDOWN)(void *context)` (`shared\rpcndr.h:296`, `__stdcall` on `x86`, standard 64-bit ABI on `x64`/`ARM64`) in `MIDL_STUB_DESC.apfnNdrRundownRoutines`. Idle `TerminateProcess` fires rundown in **`~0.52–0.70 ms`** across High-IL, Medium-IL, and AppContainers with zero extra OS handles.
- **Concurrent `[async]` calls (`NoSerialize = 0x04`):** By default, the runtime acquires an exclusive per-handle lock, serializing calls on the same session. To eliminate head-of-line (HoL) blocking for concurrent `[async]` calls on one `[context_handle]`, set **`NoSerialize (0x04)`** in **both** the procedure bind extension and context-handle type descriptor, and synchronize teardown via `RpcSsContextLockShared` / `RpcSsContextLockExclusive` (`shared\rpcasync.h:422-433`) or a server-side lock.

### 3.2 `[system_handle]` Access-Mask Enforcement, Ownership Transfer, & Shared Memory

**Contract:** Since Windows 10 v1607, `ncalrpc` duplicates kernel handles across IL, AppContainer, and **anti-tamper process isolation** boundaries via `[system_handle(sh_*, AccessMask)]` in kernel mode without `PROCESS_DUP_HANDLE` (`[OBSERVED]` Build `26300`: both `sh_section` with `"D:(A;;0x0;;;OW)"` and `sh_pipe` succeed bidirectionally across anti-tamper even though user-mode `DuplicateHandle(..., pi.hProcess, ...)` fails with `5`).

| Microsoft Interface Definition Language (MIDL) Subtype (`enum _system_handle_t`) | `HandleType` | Typical Use & Least-Privilege Mask | Runtime Constraints |
|---|---:|---|---|
| `sh_file` | `0x00` | Files / I/O (`FILE_GENERIC_READ`, etc.) | Conformant arrays scale freely (`1`–`64+` `[OBSERVED]` `x64` & `x86`) |
| `sh_event` | `0x02` | Async wake signaling (consumers: **`SYNCHRONIZE` = `0x00100000`** only) | Auto-reset + drain-all prevents lost wakeups; consumer `SetEvent` fails `err=5` (`[OBSERVED]`) |
| `sh_mutex` | `0x03` | Intra-thread mutex (**unsuitable** for async completion) | **Cross-thread `ReleaseMutex` fails `ERROR_NOT_OWNER (288)`** (`[API]`) |
| `sh_process` | `0x04` | Peer liveness (`SYNCHRONIZE` = `0x00100000`; add `PROCESS_QUERY_LIMITED_INFORMATION` = `0x1000` → `0x00101000` if calling `GetProcessId`) | `VM_READ` escalation denied (`err=5`); `GetProcessId` fails `err=5` without `0x1000` (`[API]`/`[OBSERVED]`) |
| `sh_section` | `0x06` | Read-only shared state / large responses (**`SECTION_MAP_READ` = `0x0004`** only) | Pair with **unnamed `"D:(A;;0x0;;;OW)"` + `SEC_RESERVE`** (`[RECOMMENDED]`) |
| `sh_reg_key` | `0x07` | Registry keys (`KEY_READ`, etc.) | `REG_OPTION_VOLATILE` takes `~878 ns` (`>130×` slower than read-only shared memory, `[OBSERVED]`) |
| `sh_pipe` | `0x0C` | Pre-connected pipes (`FILE_GENERIC_READ \| FILE_GENERIC_WRITE`) | Streaming: `~6–8 µs` (`<= 16 KB`), `~151 µs` (`1 MB`) (`[OBSERVED]`) |

*(Note: MIDL `[callback]` procedures are strictly synchronous nested calls on the client's active calling thread—not unsolicited server push—create UI/COM re-entrancy hazards, and reject all handle parameters with `MIDL2215` `[MIDL]`; use `sh_event` + pull or `[async]` long-poll instead.)*

**Normative Rules (Access Masks & Ownership):**
- **Defense-in-depth access masks (`[SDK]` / `[RECOMMENDED]`):** Set a non-zero mask in DCE `FC_SYSTEM_HANDLE.AccessMask` / NDR64 `NDR64_SYSTEM_HANDLE_FORMAT.DesiredAccess` (`um\ndr64types.h:241-246`, `[SDK]`); `0` duplicates the sender's full rights. Senders **SHOULD** narrow via `DuplicateHandle` before sending **and** enforce the descriptor mask.
- **`[in, system_handle]` (`[OBSERVED]`):** The runtime closes the server's duplicated handle when `SERVER_ROUTINE` returns. Servers retaining it **MUST** `DuplicateHandle` a copy with minimum rights.
- **`[out, system_handle]` (Mandatory Server Ownership Transfer, `[OBSERVED]`):** After `SERVER_ROUTINE` returns, `rpcrt4.dll` duplicates `*out_handle` over ALPC and **automatically closes the server's `*out_handle` regardless of `MustFree`** (`[OBSERVED]` on Build `26300`). Servers **MUST NOT** write a shared master handle directly into `*out_handle`; they **MUST** call `DuplicateHandle` per invocation (zero server leaks). Clients own their duplicated handle and **MUST** close it via `CloseHandle` (`RegCloseKey` for `sh_reg_key`).

**Normative Pattern (`[RECOMMENDED]`): Zero-Filesystem Read-Only Shared-Memory Broadcast (`"D:(A;;0x0;;;OW)"` + `SEC_RESERVE`):**
Avoids AppContainer `%APPDATA%`/`%LOCALAPPDATA%`/`HKCU` `ERROR_ACCESS_DENIED (5)` and UI-thread antivirus / endpoint detection and response (AV/EDR) minifilter stalls, sharing violations, and User Account Control (UAC) profile splits:
1. Build an Owner-Rights-stripped Empty DACL (**`"D:(A;;0x0;;;OW)"`** — an empty Owner Rights ACE for `S-1-3-4` that strips implicit owner `READ_CONTROL | WRITE_DAC` rights while granting access to nobody) via `ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;0x0;;;OW)", SDDL_REVISION_1, &ro_sd, NULL)` and create an **unnamed** section: `CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_ro, PAGE_READWRITE | SEC_RESERVE, 0, max_reserve_bytes, NULL)`.
2. Server maps `FILE_MAP_WRITE`, commits active pages (`VirtualAlloc(view, 4096, MEM_COMMIT, PAGE_READWRITE)`), and returns a `DuplicateHandle`-narrowed `[out, system_handle(sh_section, SECTION_MAP_READ)]`. Clients call `MapViewOfFile(h_section, FILE_MAP_READ, 0, 0, 0)` once per process.
3. **Empirical tamper immunity (`[OBSERVED]` on Build `26300`):**
   - *Why bare `"D:"` is insufficient for same-user hosts:* On bare `"D:"`, Windows still grants the section owner implicit **`READ_CONTROL | WRITE_DAC`** (`[API]`/`[OBSERVED]`). Even holding only an unnamed `SECTION_MAP_READ`-only handle (`h_ro`), a same-user Medium-IL caller (and a Low-IL caller if Low Mandatory Label `S:(ML;;NW;;;LW)` is attached) can escalate to write access in 4 steps: `DuplicateHandle(h_ro -> WRITE_DAC)` (`0`) → `SetSecurityInfo` (installing a permissive DACL, `0`) → `DuplicateHandle(h_ro -> SECTION_MAP_WRITE)` (`0`) → `MapViewOfFile(FILE_MAP_WRITE)` (`0`, overwriting section memory).
   - *Protection via `"D:(A;;0x0;;;OW)"`:* Including `(A;;0x0;;;OW)` strips implicit owner `READ_CONTROL | WRITE_DAC`, blocking Step 1 (`DuplicateHandle(h_ro -> WRITE_DAC)`) with **`ERROR_ACCESS_DENIED (5)`** across **all** tested caller classes (same-user Medium-IL, Low-IL, Restricted Token, and AppContainer). Direct `MapViewOfFile(FILE_MAP_WRITE)` and `DuplicateHandle(SECTION_MAP_WRITE)` fail with **`ERROR_ACCESS_DENIED (5)`**; `VirtualProtect(PAGE_READWRITE)` and `VirtualAlloc(MEM_COMMIT, PAGE_READWRITE)` fail with **`ERROR_INVALID_PARAMETER (87)`**; direct writes raise Win32 Structured Exception Handling (SEH) **`STATUS_ACCESS_VIOLATION (0xC0000005)`**; `FILE_MAP_COPY` mutates private copy-on-write pages only.
4. **Zero-remap dynamic growth & fast reads (`[OBSERVED]` / `[RECOMMENDED]`):** Committing additional pages (`VirtualAlloc(view, 128–256 KB, MEM_COMMIT, PAGE_READWRITE)`) updates shared prototype Page Table Entries (PTEs) so mapped `FILE_MAP_READ` clients see new pages immediately with zero remapping. Pairing with a **double-buffered inactive-bank seqlock** (acquire-only reads) yields **`~3.5–6.4 ns/lookup`** with writer-crash safety.
5. **Cold one-shot large responses (`256 KB–4 MB`, `[RECOMMENDED]` / `[OBSERVED]`):** Allocate a per-call unnamed `"D:(A;;0x0;;;OW)"` `sh_section`, write once, unmap, and send `[out, system_handle(sh_section, SECTION_MAP_READ)]` (`0 KB` resting working set, `~128–173 µs` at `256 KB`, `~410–610 µs` at `1 MB`). *(Note: on anonymous sections, `PrefetchVirtualMemory` adds overhead without eliminating demand-zero soft faults, `SEC_LARGE_PAGES` requires `SeLockMemoryPrivilege`, and `OfferVirtualMemory` loses speedup once trimmed.)*

**Failure Modes & Traps:**
- *`SEC_NO_CHANGE | SEC_RESERVE` fails:* `CreateFileMappingW` rejects `PAGE_READWRITE | SEC_RESERVE | SEC_NO_CHANGE (0x00400000)` with **`ERROR_INVALID_PARAMETER (87)`**.
- *Shared-memory FIFO ring buffers:* `WaitOnAddress` is strictly intra-process (cross-process `WakeByAddressSingle` times out with `ERROR_TIMEOUT = 1460`); ring buffers also couple stalled-client backpressure, pin 32-bit `x86` WoW64 address space, and add wrap-around/TOCTOU attack surface.
- *`sh_mutex` cross-thread failure:* Although a crashed owner triggers `WAIT_ABANDONED (128)`, releasing a mutex from another thread (thread pool, I/O Completion Port [IOCP], GPU callback) fails with **`ERROR_NOT_OWNER (288)`**. Use an auto-reset `SYNCHRONIZE`-only `sh_event` + `PullAllUpdates` drain-all RPC (eliminating lost-wakeup races; broker signals worker crash in `~0.68 ms`).

### 3.3 Client-Death Detection, ALPC Rundown Deadlock, & Two-Stage Server Teardown

**Contract:** Prompt server cleanup on `TerminateProcess`, crash, or out-of-memory (OOM) kill must satisfy four kernel/RPC constraints.

**Constraint 1 (No `OpenProcess` from Virtual Account, `[OBSERVED]`):** `NT SERVICE\<ServiceName>` gets **`ERROR_ACCESS_DENIED (5)`** on `OpenProcess(SYNCHRONIZE)` and `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` for **100%** of interactive user processes (High-IL, Medium-IL, AC). Use ALPC disconnect/rundown notifications (zero handles, detects clean unload) or client-supplied `[in, system_handle(sh_process, SYNCHRONIZE)]` for pure liveness wait (`~1.0 ms` exit notification, `VM_READ` denied `err=5`, 1 handle/client; add `PROCESS_QUERY_LIMITED_INFORMATION` → `0x00101000` if also calling `GetProcessId`, §2.3).

**Constraint 2 (Parked `[async]` RPC Blocks Rundown Indefinitely, `[OBSERVED]`):** Any uncompleted `[async]` RPC parked on a client's ALPC association **blocks `[context_handle]` rundown indefinitely**—even if the parked call takes only a plain `[in] handle_t` and no `[context_handle]`—because it retains a reference on the ALPC association. Rundown fires (`~25 µs`) only after every pending async call on that association calls `RpcAsyncCompleteCall`. *(Designs that never park `[async]` calls on ALPC trigger automatic rundown in `~0.78 ms` with zero subscriptions.)*

**Constraint 3 (Two-Event `RpcServerSubscribeForNotification`, `shared\rpcasync.h:663-671`, `[SDK]` / `[OBSERVED]`):**

```c
/* shared\rpcasync.h:663-671 (Windows SDK 10.0.28000.0, [SDK]); bitmask 3 or reused hEvent -> 87 */
typedef enum _RPC_NOTIFICATIONS {
    RpcNotificationCallNone         = 0,
    RpcNotificationClientDisconnect = 1,
    RpcNotificationCallCancel       = 2   /* [SDK]/[OBSERVED]: header comment marks "internal for Windows" */
} RPC_NOTIFICATIONS;
#define RpcNotificationCallStatusChange RpcNotificationClientDisconnect
```

Observed Windows 11 Build `26300` behavior (`[OBSERVED]`) on persistent `[context_handle]` bindings:

| Subscription Configuration | Return | Client `TerminateProcess` | Live `RpcAsyncCancelCall(TRUE)` | Live `RpcAsyncCancelCall(FALSE)` |
|---|---:|---|---|---|
| `RpcNotificationClientDisconnect (1)` `[API]` | **`0`** | **Fires (`~0.6 ms`)** → unblocks rundown | Does not fire (`RpcServerTestCancel == 0`) | Does not fire |
| `RpcNotificationCallCancel (2)` *(`[SDK]`/`[OBSERVED]`, internal in header)* | **`0`** | Does not fire | **Fires (`RpcServerTestCancel == 0`)** | **Fires** |
| Bitmask `1 \| 2 = 3`, or reusing one `hEvent` | **`87`** | Fails (`ERROR_INVALID_PARAMETER`) | Fails | Fails |
| **Two distinct `hEvent`s: `Disconnect (1)` + `CallCancel (2)`** | **Both `0`** | **`h_disconnect_event` fires** | **`h_cancel_event` fires** | **`h_cancel_event` fires** |

- **Normative Rule:** To detect both client crash and live cancellation with zero polling, servers **MAY** subscribe `Disconnect (1)` (`[API]`) and `CallCancel (2)` (`[SDK]`/`[OBSERVED]`, header-commented internal for Windows) on **two distinct `hEvent` handles**. If strictly avoiding SDK-internal enum values, subscribe `Disconnect (1)` only and detect live cancels via periodic `RpcServerTestCancel(RpcAsyncGetCallHandle(p_async))` (`[API]`) or an explicit cancel RPC.

- **Server-Side `RpcAsyncAbortCall` vs. `RpcAsyncCompleteCall` (`[API]` / `[SDK]` `shared\rpcasync.h:220`):** A server manager terminates each async call with **either** `RpcAsyncCompleteCall(p_async, &reply)` (normal return, marshaling `[out]` parameters) **or** `RpcAsyncAbortCall(p_async, ExceptionCode)` (aborting with an RPC/Win32 status code, bypassing `[out]` marshaling and surfacing `ExceptionCode` as the client's `RpcAsyncCompleteCall` return status). Both APIs consume `p_async` and release the parked call (unblocking `[context_handle]` rundown); servers **MUST NEVER** call both on the same `RPC_ASYNC_STATE` (nor free/unsubscribe before draining `PTP_WAIT`s per Constraint 4).

**Constraint 4 (Race-Free, Deadlock-Free `PTP_WAIT` → `PTP_WORK` Teardown, `[API]` / `[OBSERVED]` / `[RECOMMENDED]`):**
Calling `RpcAsyncCompleteCall` while a notification is still subscribed or a `PTP_WAIT` is armed risks a **`rpcrt4.dll` use-after-free**; calling `WaitForThreadpoolWaitCallbacks` inside that `PTP_WAIT` callback **self-deadlocks**; and `[API]` (`RpcServerUnsubscribeForNotification`) requires comparing `[out] NotificationsQueued` against the number of notifications received so cleanup waits for any already-queued notification callback before closing handles. Servers **MUST** synchronize dispatch arming with `arm_lock` **before** subscribing/arming/launching, refcount `ctx` across dispatch + worker + `complete_work`, and hand off completion to a dedicated `PTP_WORK`:

```mermaid
sequenceDiagram
    participant Trig as Trigger (Worker / Disconnect / Cancel)
    participant Gate as Atomic Gate (CAS ACTIVE -> COMPLETING)
    participant Work as Dedicated PTP_WORK (srv_on_safe_complete_work)
    participant Rpc as rpcrt4.dll

    Trig->>Gate: First winner claims completion (ACTIVE -> COMPLETING)
    Gate->>Work: InterlockedIncrement(&refs) + SubmitThreadpoolWork(complete_work)
    Note over Work: Runs outside all PTP_WAIT callbacks (no self-deadlock)
    Work->>Work: 0. Acquire/Release arm_lock exclusive (fences dispatch subscribe + arm + launch)
    Work->>Rpc: 1. RpcServerUnsubscribeForNotification (Disconnect & CallCancel) -> compare queued vs *_notif_received
    Work->>Work: 2. SetThreadpoolWait(NULL) + WaitForThreadpoolWaitCallbacks((queued == recvd) ? TRUE : FALSE) + CloseThreadpoolWait + CloseHandle(events)
    Work->>Rpc: 3. Stage [out] on S_OK (or free) + RpcAsyncCompleteCall(p_async, &long_ptr_reply) & check status
    Work->>Work: 4. DisassociateCurrentThreadFromCallback + CloseThreadpoolWork + srv_ctx_release(ctx)
```

Stress-tested C99 server teardown state machine (`[OBSERVED]` on Build `26300`: `5,000` concurrent cancel-vs-complete races + `60` `TerminateProcess` crash trials with `120` parked async calls; `38` `queued != notif_received` drain events handled cleanly; `0` crashes, `0` deadlocks, `0` UAF, `0` leaks, `100%` session rundown):

```c
enum { SRV_STATE_ACTIVE = 0, SRV_STATE_COMPLETING = 1 };

typedef struct ServerAsyncCtx {
    PRPC_ASYNC_STATE p_async;
    unsigned char  **out_buf;
    unsigned long   *out_len;
    unsigned char   *staged_out_buf;
    unsigned long    staged_out_len;
    SRWLOCK          arm_lock;          /* Held exclusive across subscribe + arm + launch */
    volatile LONG    refs;              /* Dispatch ref + worker ref + complete_work ref */
    volatile LONG    state;             /* SRV_STATE_ACTIVE -> SRV_STATE_COMPLETING */
    HRESULT          result_hr;
    HANDLE           h_disconnect_event;
    HANDLE           h_cancel_event;
    PTP_WAIT         disconnect_wait;
    PTP_WAIT         cancel_wait;
    int              disc_subscribed;
    int              cancel_subscribed;
    volatile LONG    disc_notif_received;
    volatile LONG    cancel_notif_received;
    PTP_WORK         complete_work;
} ServerAsyncCtx;

static void srv_ctx_release(ServerAsyncCtx *ctx) {
    if (InterlockedDecrement(&ctx->refs) == 0) {
        if (ctx->staged_out_buf != NULL) midl_user_free(ctx->staged_out_buf);
        free(ctx);
    }
}

/* Exactly one trigger (worker / Disconnect PTP_WAIT / CallCancel PTP_WAIT) wins. */
int srv_trigger_complete(ServerAsyncCtx *ctx, HRESULT hr, unsigned char *buf, unsigned long len) {
    if (InterlockedCompareExchange(&ctx->state, SRV_STATE_COMPLETING, SRV_STATE_ACTIVE)
            == SRV_STATE_ACTIVE) {
        ctx->result_hr = hr;
        ctx->staged_out_buf = buf;
        ctx->staged_out_len = len;
        InterlockedIncrement(&ctx->refs); /* ref owned by complete_work */
        SubmitThreadpoolWork(ctx->complete_work);
        return 1;
    }
    if (buf != NULL) midl_user_free(buf); /* loser frees its own staging buffer */
    return 0;
}

static void srv_unsub_and_drain(
    PRPC_ASYNC_STATE p_async, RPC_NOTIFICATIONS kind, int *p_subscribed,
    PTP_WAIT *p_wait, HANDLE *p_event, volatile LONG *p_notif_received)
{
    unsigned long queued = 0;
    if (*p_subscribed) {
        (void)RpcServerUnsubscribeForNotification(RpcAsyncGetCallHandle(p_async), kind, &queued);
        *p_subscribed = 0;
    }
    /* After Unsubscribe returns, rpcrt4.dll cannot signal *p_event again.
     * If queued != recvd, a queued PTP_WAIT callback may still be pending/running:
     * disarm future waits and drain with FALSE before closing handles (ctx->refs > 0). */
    if (*p_wait != NULL) {
        unsigned long recvd = (unsigned long)InterlockedCompareExchange(p_notif_received, 0, 0);
        SetThreadpoolWait(*p_wait, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(*p_wait, (queued == recvd) ? TRUE : FALSE);
        CloseThreadpoolWait(*p_wait);
        *p_wait = NULL;
    }
    if (*p_event != NULL) { CloseHandle(*p_event); *p_event = NULL; }
}

void CALLBACK srv_on_safe_complete_work(PTP_CALLBACK_INSTANCE inst, PVOID raw, PTP_WORK work) {
    ServerAsyncCtx *ctx = (ServerAsyncCtx *)raw;
    LONG_PTR reply;
    RPC_STATUS st;

    AcquireSRWLockExclusive(&ctx->arm_lock);  /* 0. Fence against dispatch arming */
    ReleaseSRWLockExclusive(&ctx->arm_lock);

    /* 1. Unsubscribe FIRST, then disarm & drain EVERY PTP_WAIT before closing events */
    srv_unsub_and_drain(ctx->p_async, RpcNotificationClientDisconnect,
        &ctx->disc_subscribed, &ctx->disconnect_wait, &ctx->h_disconnect_event,
        &ctx->disc_notif_received);
    srv_unsub_and_drain(ctx->p_async, RpcNotificationCallCancel,
        &ctx->cancel_subscribed, &ctx->cancel_wait, &ctx->h_cancel_event,
        &ctx->cancel_notif_received);

    /* 2. Transfer [out] only on success; free any unused staged buffer */
    if (ctx->result_hr == S_OK && ctx->staged_out_buf != NULL) {
        *ctx->out_buf = ctx->staged_out_buf;
        *ctx->out_len = ctx->staged_out_len;
        ctx->staged_out_buf = NULL;
        ctx->staged_out_len = 0;
    } else {
        *ctx->out_buf = NULL;
        *ctx->out_len = 0;
        if (ctx->staged_out_buf != NULL) {
            midl_user_free(ctx->staged_out_buf);
            ctx->staged_out_buf = NULL;
            ctx->staged_out_len = 0;
        }
    }

    reply = (LONG_PTR)ctx->result_hr;          /* 3. Pointer-width reply slot */
    st = RpcAsyncCompleteCall(ctx->p_async, &reply);
    if (st != RPC_S_OK) { /* Log / record completion status; rpcrt4.dll owns *out_buf cleanup */ }

    DisassociateCurrentThreadFromCallback(inst); /* 4. Detach, close work, drop ref */
    CloseThreadpoolWork(work);
    srv_ctx_release(ctx); /* ctx freed only when dispatch + worker + complete_work refs == 0 */
}
```

*(Dispatch lifecycle: initialize `ctx->refs = 1`, acquire `arm_lock` exclusive **before** subscribing notifications, arming `PTP_WAIT`s, incrementing `ctx->refs` for the worker, and launching async work; then release `arm_lock` and call `srv_ctx_release(ctx)` for the dispatch ref. Each `PTP_WAIT` callback calls `InterlockedIncrement` on its `*_notif_received` counter and invokes `srv_trigger_complete`.)*

Servers **SHOULD** fan all termination triggers (`Disconnect (1)`, `NDR_RUNDOWN`, ownership changes) into one per-session cancellation event so downstream compute/GPU queues and reverse queries abort fail-fast (`< 1–6 ms`, `[RECOMMENDED]`/`[OBSERVED]`).

### 3.4 Custom Allocator (`pfnAllocate` / `pfnFree`) Runtime Contract

**Contract (`[OBSERVED]` on Build `26300`):** `rpcrt4.dll` invokes `MIDL_STUB_DESC.pfnAllocate`/`pfnFree` only when a parameter cannot be aliased in place inside `PRPC_MESSAGE->Buffer` (inline ALPC buffer up to the `4,096 B` total-message ceiling [§1.2] or `MEM_MAPPED` ALPC section view above it). The matrix below holds identically for sync and `[async]` calls across `NDR64 x64`, `DCE x64`, and `DCE x86` WoW64:

| Parameter Pattern | Syntax / Arch | Server Runtime `pfnAllocate`? | Server `[out]` Auto-`pfnFree`? | Client `[out]` `pfnAllocate`? |
|---|---|---|---|---|
| Flat `[in, size_is(len)] T*` or `[in, string] wchar_t*` | All | **No** (zero-copy alias in `PRPC_MESSAGE->Buffer`) | N/A | No |
| `[in]` pointer-bearing struct (nested `[size_is]`) | `NDR64 x64`, `DCE x86` | **No** (struct & leaves aliased; wire width == memory width) | N/A | No |
| `[in]` pointer-bearing struct (nested `[size_is]`) | `DCE x64` | **Struct: Yes** (4 B wire vs. 8 B ptr); **leaves: No** (aliased) | N/A | No |
| `[in]` or `[in, out]` `[size_is(cap), length_is(len)]` | All | **Yes** (`cap + 24/16` B, even if `cap == len`; runtime-freed) | N/A (freed with `[in]`) | No (caller buffer) |
| `[out, size_is(cap), length_is(*out_len)] T*` | All | **Yes** (`cap + 24/16` B + `memset(0, cap)` before handler) | **Yes** (after reply marshal) | **No** (caller buffer) |
| Callee-allocated `[out, size_is(,*out_len)] T**` | All | **No** (handler calls `pfnAllocate`) | **Yes** (after marshal / `RpcRaiseException`) | **Yes** (non-null; caller owns) |

**1. Runtime Requirements (`[API]` / `[OBSERVED]`):**
- **Alignment & edge contract (`[API]` / `[OBSERVED]`):** `rpcrt4.dll` never re-aligns returned pointers. `pfnAllocate` **MUST** guarantee **`>= 8 B` (`x86`) and `>= 16 B` (`x64`/`ARM64`)** alignment (matching `HeapAlloc`), **SHOULD** return a valid non-null pointer for `size == 0`, and `pfnFree(NULL)` **SHOULD** be a no-op.
- **Cross-thread deallocation (`[API]` / `[OBSERVED]`):** For `[async]` servers, `pfnAllocate` and `pfnFree` **MUST** be thread-safe and **MUST** support cross-thread deallocation (allocations made on a dispatch/unmarshal thread are freed on the thread invoking `RpcAsyncCompleteCall`).
- **Payload bounding without `MaxRpcSize` (`[API]` / `[OBSERVED]`):** **`RpcServerRegisterIf3.MaxRpcSize` has no effect on `ncalrpc`** (`[API]` Microsoft Learn; `[OBSERVED]` on Build `26300`: `MaxRpcSize = 64` still admits `4 MB` payloads over `ncalrpc`, whereas `ncacn_np` rejects multi-fragment `64 KB` calls with `RPC_S_CALL_FAILED_DNE = 1727`). Because `pfnAllocate` caps also do **not** bound zero-copy ALPC-aliased `[in]` payloads, servers **MUST** apply IDL **`[range(min, max)]`** to every size/length variable, enforce explicit bounds on nested arrays and aggregate buffer sizes, and cap concurrent calls—distinguishing pre-unmarshal ALPC buffer consumption (bounded by `[range]` and concurrency) from manager-routine heap consumption (bounded by `pfnAllocate` caps and handler checks).
- **ALPC-aliased `[in]` lifetime (`[OBSERVED]`):** Server `[in]` pointers (both ALPC-aliased and `pfnAllocate`) remain valid until handler return (sync) or `RpcAsyncCompleteCall` (`[async]`). Servers **MUST NOT** retain ALPC-aliased `[in]` pointers past completion (`MEM_MAPPED` views unmap and inline buffers reuse); retaining an `[in]` pointer is valid **only** behind an authoritative tracked-pointer/range check proving `pfnAllocate` ownership.

**2. Observed Runtime Behavior (`[OBSERVED]` on Windows 11 Build `26300`):**
- **Active rollback trailer (`+24 B` `x64` / `+16 B` `x86`):** `rpcrt4.dll` requests `ALIGN_UP(n, 8) + 24` (`x64`) or `+ 16` (`x86`) and writes an internal rollback-list trailer at `[n, n + 24)` (`[n, n + 16)` `x86`). Returning `NULL` mid-unmarshal cleanly unwinds prior allocations in last-in, first-out (LIFO) order (`0` leaks) and aborts with **`RPC_S_OUT_OF_MEMORY (14)`**.
- **Synchronous worker-thread `pfnFree`:** `RpcAsyncCompleteCall` synchronously invokes `pfnFree` for both `[in]` and `[out]` allocations on the completing worker thread (`T_dispatch -> T_worker`), and treats `pfnFree` as opaque (never inspects heap headers around `*out_buf`).
- **Isolation & heap crossover:** Distinct `MIDL_STUB_DESC.pfnAllocate`/`pfnFree` pairs per interface are completely isolated with zero global `MIDL_user_allocate`/`MIDL_user_free`. Windows Low-Fragmentation Heap (LFH) matches custom allocators at `<= 16 KB`; custom slabs show measurable benefit above `16 KB` (`>= 64 KB`).

**3. Implementation Recommendations (`[RECOMMENDED]` — Optional Optimization, Not Mandatory):**
- **General-purpose baseline:** Standard thread-safe allocators (`HeapAlloc`/`HeapFree` or C `malloc`/`free`) satisfy every `[API]`/`[OBSERVED]` requirement for both sync and `[async]` servers with zero custom slab complexity.
- **High-throughput custom slabs (`> 16 KB`):** When implementing optional client TLS direct-unmarshal buffers or server `[out]` recycling slabs, reserve **`>= +24 B` (`x64`) / `>= +16 B` (`x86`)** headroom for the observed rollback trailer plus heap fallback. Restrict lock-free TLS bump arenas to sync-only paths; for high-throughput `[async]` servers that opt into custom slabs, an **owner-tagged sharded TLS slab with a lock-free atomic multi-producer, single-consumer (MPSC) remote-free list** (e.g., `InterlockedPushEntrySList`) is **RECOMMENDED** (not a mandatory requirement—any thread-safe allocator supporting cross-thread free is compliant).

---

## 4. Asynchronous RPC, Latency-Bounded Waits, Cancellation, & Host-Injected DLLs

### 4.1 `RPC_ASYNC_STATE` & Client Lifecycle Invariants

```c
/* shared\rpcasync.h:56-178 (Windows SDK 10.0.28000) */
#define RPC_ASYNC_VERSION_1_0           sizeof(RPC_ASYNC_STATE)
#define RPC_C_NOTIFY_ON_SEND_COMPLETE   0x1
#define RPC_C_INFINITE_TIMEOUT          INFINITE
#define RpcAsyncGetCallHandle(pAsync)   (((PRPC_ASYNC_STATE)(pAsync))->RuntimeInfo)

typedef struct _RPC_ASYNC_STATE {
    unsigned int                Size;             /* sizeof(RPC_ASYNC_STATE) */
    unsigned long               Signature;
    long                        Lock;
    unsigned long               Flags;
    void                       *StubInfo;
    void                       *UserInfo;         /* Caller-owned context */
    void                       *RuntimeInfo;      /* Call handle */
    RPC_ASYNC_EVENT             Event;            /* RpcCallComplete(0)..RpcClientCancel(4) */
    RPC_NOTIFICATION_TYPES      NotificationType;
    RPC_ASYNC_NOTIFICATION_INFO u;                /* APC / IOC / HWND / hEvent / NotificationRoutine */
    LONG_PTR                    Reserved[4];
} RPC_ASYNC_STATE, *PRPC_ASYNC_STATE;
```

**Normative Rules:**
1. **Stationary address:** `RPC_ASYNC_STATE` and all `[in]`/`[out]` buffers **MUST** remain at fixed addresses (no compacting garbage-collector [GC] moves or stack frame pops) until `RpcAsyncCompleteCall` returns.
2. **Init order:** Call `RpcAsyncInitializeHandle(&async, sizeof(RPC_ASYNC_STATE))`, then set `UserInfo`, `NotificationType`, and `u`.
3. **Win32 SEH fault isolation (`[API]` / `[RECOMMENDED]`):** Client entrypoints (`NdrClientCall3`, `Ndr64AsyncClientCall`, `NdrClientCall4`, `NdrAsyncClientCall2`) report transport/stub faults via Win32 SEH (`RpcExceptionCode()` / `GetExceptionCode()`): C uses **`RpcTryExcept` / `RpcExcept(RpcExceptionFilter(RpcExceptionCode()))`** (or `__try`/`__except(RpcExceptionFilter(GetExceptionCode()))`, Vista+, `[API]`)—never blanket `__except(EXCEPTION_EXECUTE_HANDLER)`—so fatal process faults (`STATUS_ACCESS_VIOLATION`, `STATUS_STACK_OVERFLOW`, `STATUS_IN_PAGE_ERROR`, etc.) propagate (`EXCEPTION_CONTINUE_SEARCH`) instead of being swallowed; C++ **MUST** isolate SEH in a plain-C / plain old data (POD) helper with no unwinding destructors; non-SEH languages (Go, Rust, Zig, C#) **MUST** use a C/asm SEH trampoline or `[comm_status]`/`[fault_status]` metadata. If call initiation raises SEH immediately (e.g., `1722`), callers **MUST NOT** call `RpcAsyncCompleteCall`.
4. **Exactly-once completion & zero-initialized `LONG_PTR` reply (`[API]` / `[OBSERVED]`):** Once initiated (`RpcAsyncGetCallStatus == RPC_S_ASYNC_CALL_PENDING [997]` while active), callers **MUST** call `RpcAsyncCompleteCall(&async, &reply)` **exactly once** (even after `RpcAsyncCancelCall`) with a pointer-width `LONG_PTR` reply buffer (`8 B` `x64`/`ARM64`, `4 B` `x86`). For 32-bit return types (`long`, `HRESULT`, `RPC_STATUS`) on 64-bit targets, `RpcAsyncCompleteCall` overwrites only the **low 32 bits** of the `LONG_PTR` slot (`[OBSERVED]`)—callers **MUST** zero-initialize `LONG_PTR reply = 0` before calling `RpcAsyncCompleteCall` and cast the result to `int32_t`/`HRESULT`.

### 4.2 Notification Mechanisms & Unsupported `RpcNotificationTypeHwnd`

| `RPC_NOTIFICATION_TYPES` (`[SDK]`) | Value | Windows 11 Behavior / Latency (`[OBSERVED]` / `[SDK]`) | Normative Guidance |
|---|---:|---|---|
| **`RpcNotificationTypeEvent` + `PTP_WAIT`** | `1` | **`~17.6 µs` p50** (`+1.1 ms` on `35 ms` work, `0` timer ticks, `[OBSERVED]`) | **Recommended default (`[RECOMMENDED]`, especially UI & host DLLs).** Zero dedicated threads, deterministic `WaitForThreadpoolWaitCallbacks` barrier, built-in `pftTimeout` hard watchdog (avoids `SetTimer` `+26.4 ms` `15.6 ms`-tick quantization). |
| **`RpcNotificationTypeCallback`** | `5` | **`~15.5 µs` p50** (`[OBSERVED]`) | Fastest raw callback on RPC runtime thread; `shared\rpcasync.h:153` (`[SDK]`) notes `// This option is available only to OLE`; requires custom teardown fence. |
| `RpcNotificationTypeIoc` (IOCP) | `3` | Supported (`[API]`) | Fit for daemons with an existing IOCP loop; avoid in host-injected DLLs. |
| `RpcNotificationTypeApc` | `2` | Supported (`[API]`) | Requires alertable waits; fragile in third-party GUI message loops. |
| ~~`RpcNotificationTypeHwnd`~~ | `4` | **SEH `1764 (RPC_S_CANNOT_SUPPORT)`** (`[OBSERVED]`) | **MUST NOT use on `ncalrpc`.** |

### 4.3 Why `RPC_C_OPT_CALL_TIMEOUT` Is Ignored & Bounded-Wait Patterns

**Contract (`[API]` / `[OBSERVED]`):** Synchronous `ncalrpc` calls **cannot** enforce client-side timeouts:
- Microsoft Learn [`RpcBindingSetOption`](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcbindingsetoption) (`[API]`): *"For datagram, asynchronous, or local RPC calls, this option is ignored by the RPC run-time."*
- Microsoft Learn [`RpcMgmtSetComTimeout`](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtsetcomtimeout) (`[API]`): *"This option is ignored for `ncalrpc` and `ncadg_*` protocol sequences."* (Similarly, `RpcCancelThread` / `RpcCancelThreadEx` [`shared\rpcdce.h:2697-2704`, `[SDK]`] is not a viable bounded-timeout mechanism on synchronous `ncalrpc` calls.)
- **Trap (`[OBSERVED]`):** `RpcBindingSetOption(binding, RPC_C_OPT_CALL_TIMEOUT /*12*/, ms)` returns `0 (RPC_S_OK)` and stores the value for `RpcBindingInqOption`, yet sync `ncalrpc` blocks indefinitely (whereas `ncacn_np`/`ncacn_ip_tcp` abort with `1818`).

| Bounded-Wait Pattern | Fast Path (`<=` Budget) | Overflow Path (`>` Budget) | Trade-Offs & Guarantees |
|---|---|---|---|
| **A. Client Unified `[async]` (`Wait-or-Cancel` / `Wait-or-Promote`)** | Start `[async]` + `WaitForSingleObject(hEvent, budget)` → inline `RpcAsyncCompleteCall` (`~11–20 µs`, `1 RTT`, `~4–7 µs` over sync). | **Cancelable:** `RpcAsyncCancelCall(TRUE)` (`~77 µs`, `1818`, zero wire desync). **Stateful:** `Wait-or-Promote` arms `SetThreadpoolWait(tp_wait, h_event, &hard_watchdog_ft)`, unblocking caller immediately. | Protects even if server deadlocks. `Wait-or-Promote` avoids *ambiguous-commit* divergence via server per-session FIFO + client monotonic epoch (`reply.epoch >= last_applied_epoch`). Account for Windows' `15.6 ms` tick (`15 ms` → `~16–31 ms`; use `10–12 ms` or `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` for `16.6 ms` frames). |
| **B. Server/Broker Sync `Wait-or-Ticket` + `sh_event`** | Sync RPC; server waits up to budget on worker → returns inline (`~16.5 µs`, `1 RTT`, zero async stubs). | Server returns `STATUS_PENDING(ticket)`. On completion or worker crash (`~0.68 ms`), server signals auto-reset `SYNCHRONIZE`-only `sh_event` → client `PTP_WAIT` → `SyncPullAllUpdates` drain-all RPC. | Zero `[async]` data-plane stubs and zero parked-ALPC rundown deadlocks (automatic rundown `~0.78 ms`, zero subscriptions). Costs a ticket queue, 2nd RTT on overflow, and trusting the thin front-end not to deadlock. |

### 4.4 Cancellation Semantics, Multiplexing, & Host-Injected DLL Constraints

| Cancel Call | Semantics | Typical Unblock | Server Propagation (Persistent Binding + `[context_handle]`) | Critical Notes |
|---|---|---:|---|---|
| `RpcAsyncCancelCall(&a, FALSE)` | **Cooperative:** signals server, waits for completion | `~0.77 ms` (polled) | Fires `CallCancel (2)` + `RpcServerTestCancel() == RPC_S_OK`; no `Disconnect (1)`. | Blocks if server is hung. |
| `RpcAsyncCancelCall(&a, TRUE)` | **Abortive:** immediately abandons client wait | **`~0.06–0.08 ms` (`~77 µs`)** | Fires `CallCancel (2)` + `RpcServerTestCancel() == RPC_S_OK` (`Disconnect (1)` on ALPC disconnect). | `RpcAsyncCompleteCall` returns `1818 (RPC_S_CALL_CANCELLED)`. **Does NOT signal `hEvent`!** |

**Delivery & Retry Semantics (`[API]` / `[RECOMMENDED]`):** WinRPC provides at-most-once *transport*, **not** exactly-once execution. **`RPC_S_CALL_FAILED_DNE (1727)`** guarantees the call failed before reaching server execution (safe to retry blindly), whereas **`RPC_S_CALL_FAILED (1726)`** (server crash mid-call) and **`RPC_S_CALL_CANCELLED (1818)`** (abortive client cancel) are **outcome-ambiguous**—the server may already have executed a side-effecting mutation. Furthermore, cancellation (`RpcAsyncCancelCall` / `RpcServerTestCancel`) is advisory and never rolls back server-side mutations. Do **not** blindly replay non-idempotent RPCs after `1726` or `1818` without application-level idempotency keys or monotonic epochs (`Wait-or-Promote`).

**Multiplexing & Race-Free Client Cancel Barrier (`[API]` / `[OBSERVED]` / `[RECOMMENDED]`):**
- Reuse **one persistent `RPC_BINDING_HANDLE` per client process**: it multiplexes concurrent sync and `[async]` calls with **zero HoL blocking** (`~20 µs` mean alongside a `100 ms` async call, `[OBSERVED]`) and zero FIFO wire desync after abortive cancel (unlike `CancelIoEx` on pipes). Concurrent `[async]` calls on the same `[context_handle]` require `NoSerialize (0x04)` (§3.1).
- **`[API]` Ordering Constraint (`RpcAsyncCompleteCall`):** *"Subsequent calls to the `RpcAsyncCompleteCall` or `RpcAsyncCancelCall` functions have undefined results until a new call on the `RPC_ASYNC_STATE` structure is initiated."* Because abortive `RpcAsyncCancelCall(TRUE)` also **never signals `hEvent`** (`[OBSERVED]`), clients **MUST** coordinate the `PTP_WAIT` completion callback and canceler through an atomic 4-state ownership machine (`CLI_STATE_IN_FLIGHT -> COMPLETING | CANCELING -> COMPLETED`) so `RpcAsyncCancelCall` **never** runs after `RpcAsyncCompleteCall`, wait for `PTP_WAIT` drain before closing handles, loop past transient `RPC_S_ASYNC_CALL_PENDING (997)`, and free any callee-allocated `[out]` buffers if a server reply beat cancellation (`RPC_S_OK`):

*(Stress-tested `[OBSERVED]` on Build `26300`: `5,000` tight cancel-vs-complete races across `8` threads; `cancel_after_complete = 0`, `double_complete = 0`, `401` `RPC_S_ASYNC_CALL_PENDING` retries, `15` `RPC_S_OK`-beat-cancel races with `[out]` buffers cleanly freed, `0` leaks/UAF/UB.)*

```c
enum {
    CLI_STATE_IN_FLIGHT  = 0,
    CLI_STATE_COMPLETING = 1,
    CLI_STATE_CANCELING  = 2,
    CLI_STATE_COMPLETED  = 3
};

typedef struct ClientAsyncCtx {
    RPC_ASYNC_STATE async_state;
    HANDLE          h_event;
    PTP_WAIT        tp_wait;
    volatile LONG   state;          /* IN_FLIGHT -> COMPLETING | CANCELING -> COMPLETED */
    RPC_STATUS      complete_status;
    HRESULT         reply_hr;
    unsigned long   out_len;
    unsigned char  *out_buf;
} ClientAsyncCtx;

void CALLBACK cli_on_rpc_wait(
    PTP_CALLBACK_INSTANCE inst, PVOID raw, PTP_WAIT wait, TP_WAIT_RESULT wait_res)
{
    ClientAsyncCtx *ctx = (ClientAsyncCtx *)raw;
    (void)inst; (void)wait; (void)wait_res;
    if (InterlockedCompareExchange(&ctx->state, CLI_STATE_COMPLETING, CLI_STATE_IN_FLIGHT)
            == CLI_STATE_IN_FLIGHT) {
        LONG_PTR reply = 0; /* MUST zero-init (low 32b written on x64) */
        RPC_STATUS st = RpcAsyncCompleteCall(&ctx->async_state, &reply);
        ctx->complete_status = st;
        ctx->reply_hr = (st == RPC_S_OK) ? (HRESULT)reply : E_FAIL;
        InterlockedExchange(&ctx->state, CLI_STATE_COMPLETED);
    }
}

void cli_cancel_or_drain(ClientAsyncCtx *ctx) {
    LONG prev = InterlockedCompareExchange(&ctx->state, CLI_STATE_CANCELING, CLI_STATE_IN_FLIGHT);
    if (prev == CLI_STATE_IN_FLIGHT) {
        /* Canceler won sole ownership: callback cannot call RpcAsyncCompleteCall. */
        LONG_PTR reply = 0;
        RPC_STATUS st;
        if (ctx->tp_wait != NULL) SetThreadpoolWait(ctx->tp_wait, NULL, NULL);
        (void)RpcAsyncCancelCall(&ctx->async_state, TRUE); /* Guaranteed BEFORE CompleteCall */
        if (ctx->tp_wait != NULL) {
            WaitForThreadpoolWaitCallbacks(ctx->tp_wait, FALSE);
            CloseThreadpoolWait(ctx->tp_wait);
            ctx->tp_wait = NULL;
        }
        while ((st = RpcAsyncCompleteCall(&ctx->async_state, &reply)) == RPC_S_ASYNC_CALL_PENDING)
            SwitchToThread();
        ctx->complete_status = st;
        ctx->reply_hr = (st == RPC_S_OK) ? (HRESULT)reply : E_FAIL;
        InterlockedExchange(&ctx->state, CLI_STATE_COMPLETED);
    } else {
        /* Callback won IN_FLIGHT -> COMPLETING (or COMPLETED): NEVER call RpcAsyncCancelCall! */
        if (ctx->tp_wait != NULL) {
            SetThreadpoolWait(ctx->tp_wait, NULL, NULL);
            WaitForThreadpoolWaitCallbacks(ctx->tp_wait, FALSE);
            CloseThreadpoolWait(ctx->tp_wait);
            ctx->tp_wait = NULL;
        }
    }
    if (ctx->h_event != NULL) { CloseHandle(ctx->h_event); ctx->h_event = NULL; }
    /* Server reply can beat cancel and return st == RPC_S_OK with populated [out] buffers: */
    if (ctx->out_buf != NULL) { midl_user_free(ctx->out_buf); ctx->out_buf = NULL; }
}
```

**Additional Constraints & Design Choices for In-Process Host-Injected DLLs** *(Component Object Model [COM] / shell extensions, UI plugins in arbitrary third-party hosts)*:
1. **Loader-lock safety (`[API]`) & threading model (`[RECOMMENDED]`):** **MUST NOT** spawn threads or invoke WinRPC inside `DllMain` or static initializers (loader-lock deadlock). Prefer OS thread-pool items (`PTP_WORK`/`PTP_WAIT`) to keep per-host thread footprint minimal and avoid `ExitProcess` teardown races; persistent background threads remain an option in pinned DLLs when justified (never started from `DllMain`), whereas unloadable DLLs must join/drain every owned thread before `FreeLibrary`.
2. **No blocking sync RPC in `PTP_WORK` (`[OBSERVED]`):** Blocking sync RPC against a stalled server stalls `WaitForThreadpoolWorkCallbacks` for seconds (`~1.5 s`). Use `[async]` RPC + `cli_cancel_or_drain` (`< 0.1 ms`) when dispatching from thread-pool callbacks.
3. **Zero host filesystem/registry I/O (`[RECOMMENDED]`):** Avoid `%APPDATA%`/`HKCU` (AppContainer `ACCESS_DENIED`, AV/EDR stalls); use `"D:(A;;0x0;;;OW)"` `SEC_RESERVE` `sh_section` (§3.2).
4. **Native DLL unloading policy (`[RECOMMENDED]`):** Choose explicitly between two valid lifetime models: either **pin the module for process lifetime** via `GET_MODULE_HANDLE_EX_FLAG_PIN` (and return `S_FALSE` from `DllCanUnloadNow`), scoping teardown to per-instance/per-session boundaries—often the more pragmatic choice when linking modern native dependencies (e.g., Abseil) that do not guarantee clean `FreeLibrary` teardown—or **support `FreeLibrary` unloading** by deterministically canceling in-flight calls and draining every `PTP_WAIT`/`PTP_WORK` callback before module unload.
5. **Runtime & language trade-offs (`[RECOMMENDED]`):** Lean native languages (C, C++, Rust, Zig) minimize memory footprint, startup overhead across many host processes, transitive DLL dependencies (including AppContainer ACL requirements), and process-global hook conflicts. For **pinned** DLLs, GC/runtime-thread languages (e.g., .NET Native Ahead-of-Time [AOT] or Go shared DLLs) are not categorically ruled out when the runtime avoids process-wide singleton conflicts (unlike single-instance managed CLR hosts), provided the implementer accounts for process-global interactions—such as Vectored Exception / Continue Handler (VEH/VCH) clashes with host crash or SEH handling, GC thread-suspension hooks, per-host memory footprint, and transitive DLL ACLs.

---

## 5. Language-Agnostic `ncalrpc` Library Building Blocks & Composition Matrix

| Building Block | Required OS-ABI & Runtime Invariants |
|---|---|
| **1. Dual-Syntax Metadata Emitter** | Emit DCE NDR (`8a885d04-...` v2.0) + NDR64 (`71710533-...` v1.0) from one abstract schema (zero `midl.exe`). Store self-referential descriptors in static read-only or OS-pinned unmanaged memory (never moving/GC heap). Supply private C-ABI (`__stdcall` `x86`) `MIDL_STUB_DESC.pfnAllocate`/`pfnFree` (no global `MIDL_user_allocate`/`MIDL_user_free`). |
| **2. Multi-Arch `rpcrt4.dll` Dispatch** | **Clients:** `x64` (`NdrClientCall3`/`Ndr64AsyncClientCall`), `x86` WoW64 (**`NdrClientCall4`/`NdrAsyncClientCall2`** only—never `NdrClientCall2`/`NdrAsyncClientCall`, broken by optimizing compiler frame-pointer/inlining on `x86`), `ARM64` (`NdrClientCall3`/`Ndr64AsyncClientCall` + `HasArmParamLayout`). **Servers:** 64-bit (`x64`/`ARM64`) Dual-Syntax serving all client bitnesses. |
| **3. Binding & Security Primitives** | Persistent binding + `RPC_SECURITY_QOS_V3_W` (`MUTUAL_AUTH`, `IDENTITY_DYNAMIC`, `IMP_LEVEL_IDENTIFY`, `Sid`) + `WINNT` + `PKT_PRIVACY`. Enforce Dual-SD (`RpcServerUseProtseqEpW` + every `RpcServerRegisterIf3`, never `NULL`), default `ALLOW_LOCAL_ONLY \| ALLOW_SECURE_ONLY \| AUTOLISTEN` (noting `ALLOW_LOCAL_ONLY` permits `ncalrpc` and non-Server-service local `ncacn_np`), omit `RpcServerRegisterAuthInfoW`, enforce IDL `[range]` bounds (`MaxRpcSize` is ignored on `ncalrpc`), offer SDDL presets (`CurrentUserOnly`, `AdminOnly` with `(A;;0x0;;;OW)` in same-user hosts, `PublicDesktopAndAppContainer` omitting `LPAC`), and audit tokens once at session open. |
| **4. Async, Deadlines, & Teardown** | First-class sync & `[async]`. **MUST NOT** call `RPC_C_OPT_CALL_TIMEOUT` or `RpcNotificationTypeHwnd`. Standardize on `RpcNotificationTypeEvent` + `PTP_WAIT` (`Wait-or-Cancel`, `Wait-or-Promote` + `pftTimeout`, 4-state `cli_cancel_or_drain`) with zero-initialized `LONG_PTR` reply slots. |
| **5. Context & Two-Stage Crash Guards** | Type-strict `[context_handle]` + `NoSerialize (0x04)` opt-in, `NDR_RUNDOWN`, client `RpcSmDestroyClientContext`, and server two-event subscription (`Disconnect [1]` + separate-`hEvent` `CallCancel [2]` `[SDK]`/`[OBSERVED]` or `RpcServerTestCancel`) with refcounted `arm_lock` + `NotificationsQueued`-checked `PTP_WAIT` → `PTP_WORK` teardown. |
| **6. `[system_handle]` & Shared Memory** | Explicit non-zero access masks on all handle descriptors (`SYNCHRONIZE \| PROCESS_QUERY_LIMITED_INFORMATION` when calling `GetProcessId`); mandatory per-call `DuplicateHandle` on `[out, system_handle]` (`[OBSERVED]` auto-close independent of `MustFree`). Optional helpers for `"D:(A;;0x0;;;OW)"` `SEC_RESERVE` `SECTION_MAP_READ` seqlock store, cold one-shot `sh_section`, and auto-reset `SYNCHRONIZE`-only `sh_event`. |
| **7. Cross-Language ABI & Foreign Function Interface (FFI) Hygiene** | Isolate Win32 SEH (C `RpcTryExcept`/`RpcExcept(RpcExceptionFilter(RpcExceptionCode()))`, C++ POD frame, or C/asm SEH trampoline / `[comm_status]` in Go/Rust/Zig/C#), pass a non-null static 1-byte dummy sentinel for empty `[in, size_is(0)]` `[ref]` arrays, pass UTF-16LE `uint16_t*` for `RPC_WSTR`, and depend only on `rpcrt4.dll` (+ `advapi32.dll` for SDDL/SID). |

| Application Class | Recommended Primitive Composition |
|---|---|
| **Minimal CLI Tool / Per-User Utility** | Blocks `1 + 2 + 3 + 7`: Sync `ncalrpc`, same-user static endpoint, `CurrentUserOnly` Dual-SD, `QOS_V3` user-SID pin, SEH fault translation. |
| **Per-User Daemon + Handle Handoff** | Add Blocks `5 + 6`: `[context_handle]` + `NDR_RUNDOWN` + `[out, system_handle]` (`DuplicateHandle` + strict `DesiredAccess`) for `sh_pipe`/`sh_section`/`sh_event`. |
| **Latency-Sensitive UI / Host-Injected DLL** | Add Block `4` (lean native language recommended; see §4.4 for pinned GC-runtime trade-offs): Unified `[async]` (`Wait-or-Promote`/`Wait-or-Cancel`) or server `Wait-or-Ticket` + auto-reset `sh_event`, `NoSerialize (0x04)`, zero-filesystem `"D:(A;;0x0;;;OW)"` `SEC_RESERVE` section, loader-lock-safe threading, explicit module-pin or `FreeLibrary`-drain policy. |
| **Multi-Host Windows Service (Desktop + AC + Live Upgrades)** | Full suite (`1`–`7`): Boot-claimed `SERVICE_AUTO_START` Virtual Account (`NT SERVICE\<Name>`), `QOS_V3` `S-1-5-80-...` pin, `PublicDesktopAndAppContainer` Dual-SD (no `LPAC`), per-interface SDs on admin interfaces, `V1`+`V2` coexistence, `PTP_WAIT`→`PTP_WORK` teardown, lazy shared-memory + `sh_process` re-attach. |

---

## 6. Appendix: Windows SDK `10.0.28000` Error Codes & Companion C-ABI Reference

### 6.1 Error Codes Quick Reference

Cross-checked against Windows SDK `10.0.28000.0` (`[SDK]`) headers `shared\winerror.h`, `shared\rpcnterr.h`, `shared\rpcdce.h`, and `shared\rpcasync.h`:

| Symbol | Dec (`Hex`) | Header Location | Primary `ncalrpc` Operational Context |
|---|---:|---|---|
| `RPC_S_OK` (`= ERROR_SUCCESS`) | `0` (`0x0`) | `rpcnterr.h:34` | Success *(also returned misleadingly by AC server APIs and `RPC_C_OPT_CALL_TIMEOUT`)* |
| `ERROR_ACCESS_DENIED` (`= RPC_S_ACCESS_DENIED`) | `5` (`0x5`) | `winerror.h:279` / `rpcnterr.h:41` | Missing `RpcServerRegisterIf3` SD for AC, blocked admin interface, SID mismatch, Virtual Account `OpenProcess(SYNCHRONIZE)`, `GetProcessId` on `SYNCHRONIZE`-only `sh_process`, narrowed handle tamper (`MapViewOfFile(WRITE)` / `DuplicateHandle(WRITE_DAC)` blocked by `"D:(A;;0x0;;;OW)"`), collapsed `IfCallback` non-zero |
| `ERROR_INVALID_HANDLE` (`= RPC_X_SS_CONTEXT_MISMATCH`) | `6` (`0x6`) | `winerror.h:288` / `rpcnterr.h:55` | Stale `[context_handle]` after server restart; or server reusing master handle directly returned via `[out, system_handle]` |
| `RPC_S_OUT_OF_MEMORY` (`= ERROR_OUTOFMEMORY`) | `14` (`0xE`) | `winerror.h:360` / `rpcnterr.h:36` | Returned after clean LIFO unmarshal rollback when `pfnAllocate` returns `NULL` (or rejects oversized allocation) |
| `ERROR_SHARING_VIOLATION` | `32` (`0x20`) | `winerror.h:522` | Overwriting a running service `.exe` before stopping it |
| `ERROR_INVALID_PARAMETER` | `87` (`0x57`) | `winerror.h:838` | `RpcServerSubscribeForNotification` bitmask `3` or reused `hEvent`; `CreateFileMappingW(SEC_NO_CHANGE \| SEC_RESERVE)`; `VirtualProtect`/`VirtualAlloc` read/write on `FILE_MAP_READ` view |
| `ERROR_BROKEN_PIPE` | `109` (`0x6D`) | `winerror.h:946` | Pre-connected `sh_pipe` peer exit or client `CloseHandle` (ambiguous without broker state) |
| `ERROR_NOT_OWNER` | `288` (`0x120`) | `winerror.h:1999` | Cross-thread `ReleaseMutex` on `sh_mutex` from thread pool / IOCP / worker callback |
| `RPC_S_ASYNC_CALL_PENDING` (`= ERROR_IO_PENDING`) | `997` (`0x3E5`) | `rpcnterr.h:43` | `RpcAsyncGetCallStatus` (or transient `RpcAsyncCompleteCall` post-abort) while `[async]` call is in flight |
| `ERROR_INVALID_SERVICE_ACCOUNT` | `1057` (`0x421`) | `winerror.h:6858` | Passing `L""` instead of `NULL` for `lpPassword` in `ChangeServiceConfigW` for `NT SERVICE\<Name>` |
| `ERROR_NONE_MAPPED` | `1332` (`0x534`) | `winerror.h:8908` | Local name-lookup failure on unresolvable string `ServerPrincName` in `QOS` v1 (not `RPC_S_SEC_PKG_ERROR = 1825`) |
| `ERROR_BAD_IMPERSONATION_LEVEL` | `1346` (`0x542`) | `winerror.h:9025` | `OpenThreadToken(..., OpenAsSelf = FALSE)` or opening securable objects under `RPC_C_IMP_LEVEL_IDENTIFY` |
| `ERROR_TIMEOUT` | `1460` (`0x5B4`) | `winerror.h:10059` | Cross-process `WaitOnAddress` failure (strictly intra-process API) |
| `RPC_S_INVALID_ENDPOINT_FORMAT` | `1706` (`0x6AA`) | `winerror.h:10874` | Empty endpoint string passed to `RpcServerUseProtseqEpW` |
| `RPC_S_UNKNOWN_IF` | `1717` (`0x6B5`) | `winerror.h:10973` | Interface UUID or `MajorVersion` mismatch (or `Server.MinorVersion < Client.MinorVersion`) |
| `RPC_S_SERVER_UNAVAILABLE` | `1722` (`0x6BA`) | `winerror.h:11018` | Server stopped, restart gap, AC-trapped port, or dormant static-endpoint service |
| `RPC_S_CALL_FAILED` | `1726` (`0x6BE`) | `winerror.h:11054` | Server terminated while an RPC call was in flight (outcome-ambiguous; do not blindly retry non-idempotent calls) |
| `RPC_S_CALL_FAILED_DNE` | `1727` (`0x6BF`) | `winerror.h:11063` | Call failed before reaching server execution ("Did Not Execute"; retry-safe) |
| `RPC_S_UNSUPPORTED_TRANS_SYN` | `1730` (`0x6C2`) | `winerror.h:11090` | `x86` DCE NDR client connecting to an NDR64-only 64-bit server |
| `RPC_S_INVALID_BOUND` (`= RPC_X_INVALID_BOUND`) | `1734` (`0x6C6`) | `winerror.h:11117` / `rpcnterr.h:52` | `[range(min, max)]` or array-bound validation rejection inside NDR unmarshaling |
| `RPC_S_DUPLICATE_ENDPOINT` | `1740` (`0x6CC`) | `winerror.h:11162` | Kernel ALPC rejection of squatter attempting to claim an already-bound static `ncalrpc` endpoint |
| `RPC_S_PROCNUM_OUT_OF_RANGE` | `1745` (`0x6D1`) | `winerror.h:11207` | Client invoked an `OpNum` beyond the registered server dispatch table (e.g., newer minor-version client vs. older server) |
| `EPT_S_NOT_REGISTERED` | `1753` (`0x6D9`) | `winerror.h:11279` | `epmapper` UUID squatting suppressing SCM `RPC_INTERFACE_EVENT` trigger, or unregistered dynamic interface |
| `RPC_S_CANNOT_SUPPORT` | `1764` (`0x6E4`) | `winerror.h:11378` | SEH raised immediately when specifying `RpcNotificationTypeHwnd` on `ncalrpc` |
| `RPC_X_NULL_REF_POINTER` | `1780` (`0x6F4`) | `winerror.h:11513` | Passing `NULL` to a `[ref]` param (use `[unique]` or non-null 1-byte dummy sentinel for empty `[in, size_is(0)]` arrays) |
| `RPC_X_BAD_STUB_DATA` | `1783` (`0x6F7`) | `winerror.h:11540` | Malformed NDR wire payload, truncated buffer, or `/robust` correlation check failure |
| `RPC_S_CALL_CANCELLED` | `1818` (`0x71A`) | `winerror.h:11855` | Returned by `RpcAsyncCompleteCall` after abortive `RpcAsyncCancelCall(TRUE)` (outcome-ambiguous; does not roll back server mutations) |
| `RPC_S_SEC_PKG_ERROR` | `1825` (`0x721`) | `winerror.h:11918` | Security package error returned by SSP (distinct from `ERROR_NONE_MAPPED = 1332`) |
| `RPC_X_WRONG_STUB_VERSION` | `1829` (`0x725`) | `winerror.h:11954` | Incompatible `MIDL_STUB_DESC.Version` vs. runtime interpreter expectation |

### 6.2 Companion Win32 C-ABI Reference (For Headerless FFI)

All functions use `__stdcall` on `x86` and standard Microsoft 64-bit Windows ABI on `x64`/`ARM64` (`RPC_WSTR` = NUL-terminated UTF-16LE `uint16_t*`):

| DLL | Function | C-ABI Signature |
|---|---|---|
| `rpcrt4.dll` | `RpcStringBindingComposeW` | `RPC_STATUS (RPC_WSTR ObjUuid, RPC_WSTR Protseq, RPC_WSTR NetworkAddr, RPC_WSTR Endpoint, RPC_WSTR Options, RPC_WSTR *StringBinding)` |
| `rpcrt4.dll` | `RpcBindingFromStringBindingW` | `RPC_STATUS (RPC_WSTR StringBinding, RPC_BINDING_HANDLE *Binding)` |
| `rpcrt4.dll` | `RpcBindingFree` | `RPC_STATUS (RPC_BINDING_HANDLE *Binding)` |
| `rpcrt4.dll` | `RpcStringFreeW` | `RPC_STATUS (RPC_WSTR *String)` |
| `rpcrt4.dll` | `RpcServerUnregisterIf` | `RPC_STATUS (RPC_IF_HANDLE IfSpec, UUID *MgrTypeUuid, unsigned int WaitForCallsToComplete)` |
| `advapi32.dll` | `ConvertStringSecurityDescriptorToSecurityDescriptorW` | `BOOL (LPCWSTR StringSecurityDescriptor, DWORD StringSDRevision, PSECURITY_DESCRIPTOR *SecurityDescriptor, PULONG SecurityDescriptorSize)` *(free via `LocalFree`)* |
| `kernel32.dll` | `LocalFree` | `HLOCAL (HLOCAL hMem)` |
| `kernel32.dll` | `CreateFileMappingW` | `HANDLE (HANDLE hFile, LPSECURITY_ATTRIBUTES lpAttributes, DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName)` |
| `kernel32.dll` | `MapViewOfFile` | `LPVOID (HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh, DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap)` |
| `kernel32.dll` | `DuplicateHandle` | `BOOL (HANDLE hSourceProcessHandle, HANDLE hSourceHandle, HANDLE hTargetProcessHandle, LPHANDLE lpTargetHandle, DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions)` |

**Exact Numeric Constants & SDDL Templates:**

| Constant / Template | Exact Value | Header Location |
|---|---:|---|
| `SDDL_REVISION_1` | `1` | `shared\sddl.h:41` |
| `PAGE_READWRITE` | `0x04` | `um\winnt.h:16334` |
| `SEC_RESERVE` | `0x04000000` | `um\winnt.h:16452` |
| `SECTION_MAP_WRITE` / `FILE_MAP_WRITE` | `0x0002` | `um\winnt.h:16308` / `um\memoryapi.h:33` |
| `SECTION_MAP_READ` / `FILE_MAP_READ` | `0x0004` | `um\winnt.h:16309` / `um\memoryapi.h:34` |
| `SYNCHRONIZE` | `0x00100000` | `um\winnt.h:10606` (`[SDK]`) |
| `PROCESS_QUERY_LIMITED_INFORMATION` | `0x00001000` | `um\winnt.h` (`[SDK]`) |
| `DUPLICATE_SAME_ACCESS` | `0x00000002` | `um\winnt.h:17734` (`[SDK]`) |
| `INVALID_HANDLE_VALUE` | `(uintptr_t)-1` (`0xFFFFFFFF` / `0xFFFFFFFFFFFFFFFF`) | `um\handleapi.h` (`[SDK]`) |
| Read-only shared-memory section SDDL | `D:(A;;0x0;;;OW)` | `[RECOMMENDED]` |
| Current-user-only SDDL | `D:(A;;GA;;;<UserSid>)` | `[RECOMMENDED]` |
| Admin-only SDDL (same-user host) | `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0;;;OW)` | `[RECOMMENDED]` |
| Desktop + AppContainer SDDL (no LPAC) | `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)` | `[RECOMMENDED]` |

**`SECURITY_ATTRIBUTES` Binary Layout (`um\minwinbase.h:46-50`):**

| Field | C Type | `x86` Offset (Size) | `x64`/`ARM64` Offset (Size) | Value |
|---|---|---:|---:|---|
| `nLength` | `uint32_t` (`DWORD`) | `0x00` (`4`) | `0x00` (`4`) | `12` (`x86`) / `24` (`x64`/`ARM64`) |
| *(padding)* | — | — | `0x04` (`4`) | `0` |
| `lpSecurityDescriptor` | `void*` | `0x04` (`4`) | `0x08` (`8`) | `PSECURITY_DESCRIPTOR` (or `0`) |
| `bInheritHandle` | `int32_t` (`BOOL`) | `0x08` (`4`) | `0x10` (`4`) | `0` (`FALSE`) or `1` (`TRUE`) |
| *(trailing padding)* | — | — | `0x14` (`4`) | `0` |
| **Total `sizeof`** | — | **`12` B (`0x0C`)** | **`24` B (`0x18`)** | — |
