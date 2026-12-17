# Windows Named Pipe Security, Namespaces, & Hardening

This specification defines the normative security model, Security Descriptor (SD) and Discretionary Access Control List (DACL) bitmask contract, Security Descriptor Definition Language (SDDL) hardening, client impersonation defenses, peer identity verification, and AppContainer (AC) namespace rules across Integrity Level (IL) boundaries for local Windows Named Pipes implemented by the Named Pipe File System (NPFS) kernel driver (`npfs.sys`). All rules are language-agnostic and apply to any runtime binding the Win32 C Application Binary Interface (ABI).

- **Verification Baseline:** Windows 11 Build `26300` / Windows Software Development Kit (SDK) `10.0.28000.0`
- **Evidence Classification:** Claims carry explicit provenance tags — `[SPEC]`, `[API]`, `[SDK]`, `[OBSERVED]`, and `[RECOMMENDED]` — defined in [`03_specifications_and_references.md#evidence-classification`](03_specifications_and_references.md#evidence-classification) and [`../README.md#evidence-classification`](../README.md#evidence-classification) (`[MIDL]` applies only to `winrpc_ncalrpc/`).
- **Companion Documents:** See [`README.md#glossary`](README.md#glossary) for Windows-specific terminology, [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) for framing, overlapped I/O (§3.1–§3.5), and C99 ABI / Dynamic-Link Library (DLL) export tables (§4.1–§4.4), and [`03_specifications_and_references.md`](03_specifications_and_references.md) for official specifications, open-source references, and audit playbooks.

**Normative Conventions:** The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as described in Request for Comments (RFC) 2119.

---

## Security Primitives & Trust Boundaries

| Primitive | Constant / Mechanism | Boundary Protected | Normative Baseline |
|---|---|---|---|
| **First-Instance Ownership** | `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x00080000`, `[SDK]`) | Server name claim in `\Device\NamedPipe\` | **MUST** set on instance #1 to fail closed (`ERROR_ACCESS_DENIED = 5`, `[API]`) against pre-existing squatters (`[RECOMMENDED]`). |
| **Instance Creation Right** | `FILE_CREATE_PIPE_INSTANCE` (`0x0004`, `[SDK]`) | Multi-instance server pool integrity | **MUST NOT** grant `0x0004` via `GRGW` (`FILE_GENERIC_READ \| FILE_GENERIC_WRITE = 0x0012019F`) in any untrusted client Access Control Entry (ACE); use client mask **`0x0012019B`** instead (`[OBSERVED]` / `[RECOMMENDED]`). |
| **Local-Only Transport Lock** | `PIPE_REJECT_REMOTE_CLIENTS` (`0x00000008`, `[SDK]`) | Local machine vs. Server Message Block (SMB) network & loopback | **MUST** set on instance #1 for local Inter-Process Communication (IPC); blocks `\\127.0.0.1\pipe\...` and remote SMB (`5`, `[API]` / `[OBSERVED]`). |
| **Client Impersonation Cap** | `SECURITY_SQOS_PRESENT` (`0x00100000`, `[SDK]`) | Security Quality of Service (SQOS) token exposure to pipe server | **MUST** pair with `SECURITY_IDENTIFICATION` (`0x00010000`) or `SECURITY_ANONYMOUS` (`0x00000000`) on `CreateFileW` (`[API]` / `[RECOMMENDED]`). |
| **PID-Reuse-Immune Identity** | `ImpersonateNamedPipeClient` + `TSA://ProcUnique` *(kernel Token Security Attribute, 128-bit per-process ID; `[OBSERVED]`)* | Server-side peer accounting & quota attribution | **SHOULD** inspect `TokenSecurityAttributes` (`39`, documented as `Reserved` in Learn `[API]`; `[OBSERVED]` Build `26300`) via `OpenThreadToken(..., OpenAsSelf = TRUE)` to eliminate Process Identifier (PID) reuse Time-of-Check to Time-of-Use (TOCTOU) races (`[RECOMMENDED]`). |

---

## Table of Contents

- [1. Pipe Squatting, `FILE_FLAG_FIRST_PIPE_INSTANCE`, & Second-Instance DACL Inheritance](#1-pipe-squatting-file_flag_first_pipe_instance--second-instance-dacl-inheritance)
  - [1.1 First-Instance Exclusive Claim (`FILE_FLAG_FIRST_PIPE_INSTANCE`)](#11-first-instance-exclusive-claim-file_flag_first_pipe_instance)
  - [1.2 Second-Instance Security Descriptor Inheritance & `SECURITY_ATTRIBUTES` ABI](#12-second-instance-security-descriptor-inheritance--security_attributes-abi)
  - [1.3 Local-Only Transport Lock (`PIPE_REJECT_REMOTE_CLIENTS`)](#13-local-only-transport-lock-pipe_reject_remote_clients)
- [2. The `GRGW` (`0x0004`) Rogue-Instance Vulnerability & Hardened SDDL Design](#2-the-grgw-0x0004-rogue-instance-vulnerability--hardened-sddl-design)
  - [2.1 Bitmask Anatomy of `FILE_GENERIC_WRITE` & `FILE_CREATE_PIPE_INSTANCE`](#21-bitmask-anatomy-of-file_generic_write--file_create_pipe_instance)
  - [2.2 Why Hardened Client Mask `0x0012019B` Does Not Break `GENERIC_READ | GENERIC_WRITE` Clients](#22-why-hardened-client-mask-0x0012019b-does-not-break-generic_read--generic_write-clients)
  - [2.3 Hardened SDDL Templates & AppContainer vs. Less Privileged AppContainer (LPAC) Policy](#23-hardened-sddl-templates--appcontainer-vs-less-privileged-appcontainer-lpac-policy)
  - [2.4 Failure Modes & Traps (Same-User Low-IL & Deny-ACE Ordering)](#24-failure-modes--traps-same-user-low-il--deny-ace-ordering)
- [3. Client Protection (`SECURITY_SQOS_PRESENT`), Server-Side Identity, & `TSA://ProcUnique`](#3-client-protection-security_sqos_present-server-side-identity--tsaprocunique)
  - [3.1 Client Protection Against Malicious Servers (`SECURITY_SQOS_PRESENT`)](#31-client-protection-against-malicious-servers-security_sqos_present)
  - [3.2 Server-Side Client Verification & PID-Reuse Immunity (`TSA://ProcUnique`)](#32-server-side-client-verification--pid-reuse-immunity-tsaprocunique)
  - [3.3 Client-Side Server Verification Gap](#33-client-side-server-verification-gap)
- [4. AppContainer Pipe Namespaces & Pre-Connected / Anonymous Handle-Handoff Pipes](#4-appcontainer-pipe-namespaces--pre-connected--anonymous-handle-handoff-pipes)
  - [4.1 Zero-Capability AppContainer Pipe Namespace Rules](#41-zero-capability-appcontainer-pipe-namespace-rules)
  - [4.2 Eliminating the Public Namespace: `CreatePipe` vs. Pre-Connected Private Named Pipe Pair](#42-eliminating-the-public-namespace-createpipe-vs-pre-connected-private-named-pipe-pair)
- [5. Security Constants & Hardening Checklist](#5-security-constants--hardening-checklist)
  - [5.1 Authoritative Windows SDK `10.0.28000.0` Security Constants](#51-authoritative-windows-sdk-100280000-security-constants)
  - [5.2 Security-Relevant Win32 Error Codes & `HRESULT` Values](#52-security-relevant-win32-error-codes--hresult-values)
  - [5.3 Implementation & Audit Hardening Checklist](#53-implementation--audit-hardening-checklist)

---

## 1. Pipe Squatting, `FILE_FLAG_FIRST_PIPE_INSTANCE`, & Second-Instance DACL Inheritance

### 1.1 First-Instance Exclusive Claim (`FILE_FLAG_FIRST_PIPE_INSTANCE`)

**Contract (`[API]` / `[SDK]`):** Every named pipe name under `\Device\NamedPipe\` shares a flat machine-wide kernel object namespace (outside AppContainer `LOCAL\` subtrees, §4.1). When `CreateNamedPipeW` is called without `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x00080000`, `um\winbase.h:150`, `[SDK]`), `npfs.sys` silently attaches the caller as an additional server instance of an already-existing pipe—even if another process created instance #1 with an attacker-controlled Security Descriptor (SD).

**Normative Rules (`[RECOMMENDED]` / `[API]`):**
- Servers **MUST** include `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x00080000`) in `dwOpenMode` when creating instance #1 of any named pipe.
- If `CreateNamedPipeW` with `FILE_FLAG_FIRST_PIPE_INSTANCE` fails with **`ERROR_ACCESS_DENIED (5)`**, the server **MUST** treat the pipe name as already claimed (either by a duplicate server instance in the same process or by another process squatting the name) and **MUST NOT** fall back to omitting the flag on the same name.
- Servers **MUST** omit `FILE_FLAG_FIRST_PIPE_INSTANCE` on subsequent instances (#2..#N) of the same pipe; passing it when any handle to the pipe already exists fails unconditionally with `ERROR_ACCESS_DENIED (5)` (both intra-process and cross-process, `[API]` / `[OBSERVED]`).
- To prevent unprivileged pre-launch squatting of well-known service pipe names, privileged services **SHOULD** claim their static pipe name at service startup under an elevated or per-service account before untrusted interactive sessions start, or use pre-connected handle handoff (§4.2).

### 1.2 Second-Instance Security Descriptor Inheritance & `SECURITY_ATTRIBUTES` ABI

**Contract (`[API]` / `[OBSERVED]`):** A named pipe's Security Descriptor—including its DACL and Mandatory Integrity Level (IL) label—is bound to the kernel Pipe Control Block created by **instance #1** and is immutable across subsequent `CreateNamedPipeW` calls on the same name. `npfs.sys` **silently ignores `lpSecurityAttributes`** on every non-first instance.

**Observed Kernel Behavior (`npfs.sys`, `[OBSERVED]` on Windows 11 Build `26300`):**
- If instance #1 is created with a permissive Security Descriptor (for example, `0x0012019B` for `AC` plus Low Mandatory Label) and instance #2 is created with a restrictive Security Descriptor (for example, `LOCAL SYSTEM` only plus High Mandatory Label), instance #2 creation **succeeds (`err = 0`)**.
- Querying both handles with `GetSecurityInfo` returns identical Security Descriptor Definition Language (SDDL) strings matching instance #1.
- While instance #1 is occupied, an AppContainer client connecting to the pipe is routed to instance #2 and connects with `err = 0`, completely bypassing instance #2's ignored restrictive descriptor.

**`SECURITY_ATTRIBUTES` C99 ABI (`um\minwinbase.h:46-50`, `[SDK]`; `x86`: `sizeof = 12`, `alignof = 4`; `x64` / `ARM64`: `sizeof = 24`, `alignof = 8` — harmonized with [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §4.1):**

| Field | C99 / Win32 Type | `x86` Offset (Size) | `x64` / `ARM64` Offset (Size) | Normative Value |
|---|---|---:|---:|---|
| `nLength` | `DWORD` (`uint32_t`) | `0` (`4`) | `0` (`4`) | **MUST** equal `sizeof(SECURITY_ATTRIBUTES)` (`12` on `x86`, `24` on `x64`/`ARM64`). |
| *(interior padding)* | — | — | `4` (`4`) | Aligns `lpSecurityDescriptor` to an 8-byte boundary on 64-bit targets. |
| `lpSecurityDescriptor` | `LPVOID` (`void *`) | `4` (`4`) | `8` (`8`) | Non-null SD from `ConvertStringSecurityDescriptorToSecurityDescriptorW`; free via `LocalFree` after `CreateNamedPipeW`. |
| `bInheritHandle` | `BOOL` (`int32_t`) | `8` (`4`) | `16` (`4`) | `0` (`FALSE`) on public server handles unless explicitly inheriting via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (§4.2). |
| *(trailing padding)* | — | — | `20` (`4`) | Aligns struct stride to `8` bytes (`sizeof = 24`). |

```c
/* Hardened instance #1 creation (kernel32.dll + advapi32.dll C ABI). */
SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, FALSE };
if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl_utf16, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) {
    return GetLastError();
}
HANDLE h_inst1 = CreateNamedPipeW(
    pipe_name_utf16,
    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
    max_instances, out_buf_bytes, in_buf_bytes, 0, &sa);
DWORD err = (h_inst1 == INVALID_HANDLE_VALUE) ? GetLastError() : ERROR_SUCCESS;
LocalFree(sa.lpSecurityDescriptor); /* Safe to free immediately after CreateNamedPipeW */
```

**Normative Rules:**
- Servers **MUST** construct and pass the authoritative, final `SECURITY_ATTRIBUTES` on **instance #1** alongside `FILE_FLAG_FIRST_PIPE_INSTANCE`.
- Servers **MUST NOT** rely on `lpSecurityAttributes` passed to instance #2..#N to narrow permissions for administrative or privileged worker instances sharing a pipe name; distinct privilege tiers **MUST** use distinct pipe names.
- Servers **SHOULD** keep instance #1 (or at least one server handle to the pipe) open for the lifetime of the service endpoint; once the last server and client handles close, `npfs.sys` destroys the pipe object and the name becomes available for squatting again.

### 1.3 Local-Only Transport Lock (`PIPE_REJECT_REMOTE_CLIENTS`)

**Contract (`[API]` / `[SDK]` / `[SPEC]`):** By default, `CreateNamedPipeW` sets `dwPipeMode` to `PIPE_ACCEPT_REMOTE_CLIENTS` (`0x00000000`, `um\winbase.h:344`, `[SDK]`), permitting remote SMB (`[MS-SMB2]`, `[SPEC]`) clients (and SMB loopback connections) to open the pipe whenever the host's `IPC$` share is reachable. Setting `PIPE_REJECT_REMOTE_CLIENTS` (`0x00000008`, `um\winbase.h:345`, `[SDK]`) instructs `npfs.sys` to reject all SMB-originated opens.

**Observed Remote-Client Policy Matrix (`[OBSERVED]`, Windows 11 Build `26300`):**

| Instance #1 Mode | Instance #2 Mode | `GetNamedPipeInfo` (`lpFlags`, both instances) | Local `\\.\pipe\...` (Medium-IL & AC) | SMB Loopback (`\\127.0.0.1\pipe\...`, `\\localhost\pipe\...`) |
|---|---|---|---|---|
| `PIPE_REJECT_REMOTE_CLIENTS` | `PIPE_ACCEPT_REMOTE_CLIENTS` | `0x0000000D` (`SERVER_END \| TYPE_MESSAGE \| REJECT_REMOTE`) | Succeeds (`0`) | Blocked (**`ERROR_ACCESS_DENIED = 5`**) |
| `PIPE_ACCEPT_REMOTE_CLIENTS` | `PIPE_REJECT_REMOTE_CLIENTS` | `0x00000005` (`SERVER_END \| TYPE_MESSAGE`) | Succeeds (`0`) | Succeeds (`0`) |

**Normative Rules (`[RECOMMENDED]` / `[API]`):**
- Local-IPC servers **MUST** set `PIPE_REJECT_REMOTE_CLIENTS` (`0x00000008`) on **instance #1** (and **SHOULD** set it uniformly on all instances for clarity).
- Because the remote-client policy is **pipe-wide and locked by instance #1** (`[OBSERVED]`), a server **MUST NOT** assume setting `PIPE_REJECT_REMOTE_CLIENTS` on instance #2 retrofits protection onto an existing pipe.
- Auditors and self-tests **MAY** check active enforcement at runtime by calling `GetNamedPipeInfo(hPipe, &flags, NULL, NULL, NULL)` (`um\namedpipeapi.h:162`, `[SDK]` / `[API]`) and testing `(flags & PIPE_REJECT_REMOTE_CLIENTS) != 0`.

**Failure Modes & Traps:**
- *Silent SMB loopback bypass:* If `PIPE_REJECT_REMOTE_CLIENTS` is omitted on instance #1, connections to `\\127.0.0.1\pipe\<Name>` and `\\localhost\pipe\<Name>` traverse the SMB redirector (`srv2.sys` / `mrxsmb.sys`) and succeed (`err = 0`), exposing the endpoint to remote SMB access whenever firewall and share policies allow it.
- *Transient close-and-recreate window:* Closing all server instances during a restart or configuration reload releases the pipe name, allowing a racing local attacker to become instance #1 with a permissive DACL and `PIPE_ACCEPT_REMOTE_CLIENTS`.

---

## 2. The `GRGW` (`0x0004`) Rogue-Instance Vulnerability & Hardened SDDL Design

### 2.1 Bitmask Anatomy of `FILE_GENERIC_WRITE` & `FILE_CREATE_PIPE_INSTANCE`

**Contract (`[SDK]` / `[API]`):** In Windows file access masks (`um\winnt.h:16618-16656`, `[SDK]`), specific right bit `0x0004` is overloaded by object type: on regular files it means `FILE_APPEND_DATA`, on directories it means `FILE_ADD_SUBDIRECTORY`, and on named pipes it means **`FILE_CREATE_PIPE_INSTANCE`**. Because `FILE_GENERIC_WRITE` includes `FILE_APPEND_DATA` (`0x0004`), any DACL Access Control Entry (ACE) granting `GRGW` (`FILE_GENERIC_READ | FILE_GENERIC_WRITE`) to untrusted Security Identifier (SID) principals implicitly grants them the right to call `CreateNamedPipeW` and instantiate **rogue server instances** on an existing multi-instance pipe.

| Access Mask / SDDL Token | Hex Value | Exact Component Rights (`um\winnt.h`, `[SDK]`) | Allows `CreateFileW(GR\|GW)`? (`[OBSERVED]`) | Allows Rogue `CreateNamedPipeW`? (`[OBSERVED]`) |
|---|---:|---|---|---|
| `FILE_GENERIC_READ` (`GR`) | `0x00120089` | `SYNCHRONIZE \| READ_CONTROL \| FILE_READ_DATA (0x01) \| FILE_READ_EA (0x08) \| FILE_READ_ATTRIBUTES (0x80)` | Read only | No |
| `FILE_GENERIC_WRITE` (`GW`) | `0x00120116` | `SYNCHRONIZE \| READ_CONTROL \| FILE_WRITE_DATA (0x02) \| FILE_CREATE_PIPE_INSTANCE (0x04) \| FILE_WRITE_EA (0x10) \| FILE_WRITE_ATTRIBUTES (0x100)` | Write only | **YES (VULNERABLE)** |
| `GRGW` (`FILE_GENERIC_READ \| FILE_GENERIC_WRITE`) | `0x0012019F` | Union of `FILE_GENERIC_READ` and `FILE_GENERIC_WRITE` (includes **`0x0004`**) | Yes (`0`) | **YES (VULNERABLE)** |
| **Hardened Client Mask** | **`0x0012019B`** | `0x0012019F & ~0x0004` (`SYNCHRONIZE \| READ_CONTROL \| FILE_READ_DATA \| FILE_WRITE_DATA \| FILE_READ_EA \| FILE_WRITE_EA \| FILE_READ_ATTRIBUTES \| FILE_WRITE_ATTRIBUTES`) | **Yes (`0`)** | **NO (`5`)** |
| **Minimal Explicit Client Mask** | **`0x00000183`** | `FILE_READ_DATA (0x01) \| FILE_WRITE_DATA (0x02) \| FILE_READ_ATTRIBUTES (0x80) \| FILE_WRITE_ATTRIBUTES (0x100)` | Explicit open (`0`); `GR\|GW` fails (`5`) | **NO (`5`)** |
| `FILE_ALL_ACCESS` (`FA` / `GA`) | `0x001F01FF` | `STANDARD_RIGHTS_REQUIRED (0x000F0000) \| SYNCHRONIZE \| 0x01FF` (includes `0x0004`) | Yes (`0`) | **YES (Server Owner Only)** |

**Why `GRGW` Enables Live Man-in-the-Middle (MITM) Hijacking from Zero-Capability AppContainers (`[OBSERVED]`, Windows 11 Build `26300`):**
- An unprivileged Zero-Capability AppContainer **cannot** create a *new* global named pipe under `\\.\pipe\<Name>` (`ERROR_ACCESS_DENIED = 5`, §4.1).
- However, if an existing multi-instance pipe (`nMaxInstances > 1`) grants `GRGW` (`0x0012019F`) to ALL APPLICATION PACKAGES (`AC`, `S-1-15-2-1`) or Authenticated Users (`AU`), that same Zero-Capability AppContainer **can** call `CreateNamedPipeW` on the existing pipe name (`err = 0`) and register rogue server instance #2.
- Whenever the legitimate server's instance #1 is temporarily occupied (or between disconnect and reconnect cycles), `npfs.sys` routes the next Medium-IL or High-IL victim's `CreateFileW` directly to the attacker's rogue instance #2, letting the attacker read confidential client payloads, forge replies, and—if the victim omitted `SECURITY_SQOS_PRESENT` (§3.1)—impersonate the victim's token.

### 2.2 Why Hardened Client Mask `0x0012019B` Does Not Break `GENERIC_READ | GENERIC_WRITE` Clients

**Contract (`[OBSERVED]` / `[RECOMMENDED]`):** Omitting bit `0x0004` (`FILE_CREATE_PIPE_INSTANCE`) from client ACEs via **`0x0012019B`** blocks all untrusted `CreateNamedPipeW` attempts with `ERROR_ACCESS_DENIED (5)` **without breaking existing clients that open the pipe using `CreateFileW(..., GENERIC_READ | GENERIC_WRITE, ...)` (`0xC0000000`)**.

**Kernel Mechanism (`npfs!NpCreateClientEnd`, `[OBSERVED]` on Windows 11 Build `26300`):**
- During a client's `IRP_MJ_CREATE` *(pipe open request)* I/O Request Packet (IRP) against an existing named pipe, `npfs!NpCreateClientEnd` *(internal `npfs.sys` client-open handler)* explicitly strips `FILE_CREATE_PIPE_INSTANCE (0x0004)` before performing the DACL access check.
- Consequently, a Zero-Capability AppContainer opening a `0x0012019B`-protected pipe with `GENERIC_READ | GENERIC_WRITE` (or even `FILE_GENERIC_WRITE = 0x00120116`) **succeeds (`err = 0`, `GrantedAccess = 0x0012019F`)**, can call `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)` (`err = 0`), and completes full duplex message-mode I/O.
- This exemption applies **strictly** to bit `0x0004`: denying `FILE_WRITE_DATA (0x0002)` immediately rejects `GENERIC_READ | GENERIC_WRITE` with `ERROR_ACCESS_DENIED (5)` while still permitting `FILE_READ_DATA`.
- Clients requesting minimal explicit rights **MUST** include `FILE_WRITE_ATTRIBUTES (0x0100)` (`0x00000183` total; kernel grants `0x00100183` with `SYNCHRONIZE`). Opening a pipe with only `FILE_READ_DATA | FILE_WRITE_DATA` (`0x0003`) succeeds on `CreateFileW` (`0`) but causes `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)` to fail with **`ERROR_ACCESS_DENIED (5)`**.

```mermaid
flowchart TD
    subgraph Vuln["Vulnerable: GRGW (0x0012019F) + Omitted FIRST_PIPE_INSTANCE"]
        V1["Server creates pipe with GRGW for AU and AC (grants 0x0004)"]
        V2["Legitimate server instance #1 busy serving client A"]
        V3["Zero-Capability AppContainer calls CreateNamedPipeW (err = 0)"]
        V4["Victim connects to rogue instance #2 (default SQOS = Impersonation)"]
        V5["Attacker intercepts payload and impersonates victim token"]
        V1 --> V2 --> V3 --> V4 --> V5
    end
    subgraph Hard["Hardened: 0x0012019B + FIRST_PIPE_INSTANCE + SQOS"]
        H1["Service claims instance #1: FIRST_PIPE_INSTANCE + REJECT_REMOTE"]
        H2["DACL grants GA to SY/BA/Service SID and 0x0012019B to AU/AC"]
        H3["Rogue CreateNamedPipeW blocked by kernel (ERROR_ACCESS_DENIED = 5)"]
        H4["Client CreateFileW(GR + GW) succeeds (npfs masks 0x0004 on open)"]
        H5["Client sets SQOS_PRESENT + IDENTIFICATION; server checks TSA://ProcUnique"]
        H1 --> H2
        H2 -->|"Attacker"| H3
        H2 -->|"Legitimate Client"| H4
        H4 --> H5
    end
```

### 2.3 Hardened SDDL Templates & AppContainer vs. Less Privileged AppContainer (LPAC) Policy

**Contract (`[SPEC]` / `[RECOMMENDED]`):** Every named pipe **MUST** carry an explicit Security Descriptor (`[MS-DTYP]`, `[SPEC]`) matched to its deployment principal and minimum required client trust boundary.

**SDDL Shorthand Key (`[SPEC]` `[MS-DTYP]` / `[SDK]` `shared\sddl.h`):**
- **DACL / SACL prefixes & ACE types:** `D:` introduces the Discretionary Access Control List (DACL); `S:` introduces the System Access Control List (SACL, holding mandatory labels). Inside `(type;flags;rights;;;trustee)`, `A` = Access Allowed ACE and `D` = Access Denied ACE.
- **Rights tokens:** `GA` = Generic All (`FILE_ALL_ACCESS`), `FA` = File All Access (`0x001F01FF`), `FR` = File Generic Read (`0x00120089`), `GRGW` = Generic Read + Write (`0x0012019F`, unsafe for pipe clients), and **`0x0012019B`** = hardened client mask omitting `0x0004`.
- **Well-known trustee SIDs:** `SY` = LOCAL SYSTEM, `BA` = Built-in Administrators, `AU` = Authenticated Users, `AC` = ALL APPLICATION PACKAGES (`S-1-15-2-1`), `RC` = Restricted Code (`S-1-5-12`, used by `CreateRestrictedToken` sandboxes), `WD` = Everyone (`World`), and `AN` = Anonymous Logon.
- **Mandatory label SACL:** `S:(ML;;NW;;;LW)` sets a Mandatory Integrity Label (`ML`) with `NO_WRITE_UP` (`NW`, `shared\sddl.h:133`, `[SDK]`, blocking write/modify access from processes *below* the label) at Low Integrity Level (`LW`, `0x1000`), allowing Low-IL and AppContainer callers to connect. An optional stricter SACL variant is `NWNX` (`NO_WRITE_UP | NO_EXECUTE_UP`, combining `NW` with `NX` at `shared\sddl.h:135`, `[SDK]`, to also block execute-up from below `LW`).

| Deployment Model | Recommended SDDL String (`[RECOMMENDED]` / `[SPEC]`) | Principal Coverage & Notes |
|---|---|---|
| **Windows Service (Virtual Account) serving Desktop + AppContainer** | `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<ServiceSid>)(A;;0x0012019B;;;AU)(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` | `NT SERVICE\<Name>` (`S-1-5-80-...`) owns `GA` (can spawn instances #2..#N); Authenticated Users (`AU`) and ALL APPLICATION PACKAGES (`AC`, `S-1-15-2-1`) get `0x0012019B` (no `0x0004`); Low Mandatory Label permits Low-IL & AppContainer clients. |
| **Windows Service (`LOCAL SYSTEM`) serving Desktop + AppContainer** | `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` | Same as above when running directly as LOCAL SYSTEM (`SY`). Omits LPAC by default. |
| **Server accepting Restricted-Token (`CreateRestrictedToken`) sandboxes** | Append **`(A;;0x0012019B;;;RC)`** to the service or desktop-plus-sandbox SDDL above (with `S:(ML;;NW;;;LW)` when clients run at Low IL) | Grants Restricted Code (`RC`, `S-1-5-12`) client access without `0x0004`. Required by Windows' two-pass restricting-SID `SeAccessCheck` intersection (`[API]` / `[OBSERVED]`): omitting `RC` blocks restricted-token clients (`5`), while granting `GRGW`/`GA` to `RC` exposes rogue `CreateNamedPipeW`. |
| **Dedicated minimal-privilege pipe for third-party LPAC *(last resort)*** | Append `(A;;0x0012019B;;;S-1-15-2-2)` to a dedicated minimal-privilege service pipe | Grants `S-1-15-2-2` without `0x0004`; never co-mingle with existing Desktop/AC or control pipes (see Sandbox Caller Matrix below). |
| **Private same-user desktop tool (Medium-IL only)** | `D:(A;;GA;;;<UserSid>)` | No `AU`, no `AC`, no Low Mandatory Label (defaults to caller's Medium Mandatory Label, blocking Low-IL and AppContainer callers). |
| **Interactive per-user non-service daemon serving same-user Desktop + AppContainer** | `D:(A;;GA;;;<UserSid>)(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` *(omit `AU` and `WD`; for `nMaxInstances > 1`, pre-allocate and hold all `nMaxInstances` slots at startup or use `nMaxInstances = 1` / §4.2 handoff)* | Exploits Windows' two-pass AppContainer `SeAccessCheck` intersection (`[OBSERVED]` Build `26300`): omitting `AU`/`WD` causes another logged-in user's AppContainer to fail Pass 1 (`err = 5`), while same-user AppContainers match `<UserSid>` (Pass 1) ∩ `AC` (Pass 2) = `0x0012019B` (`err = 0`) without Conditional ACEs. Scope pipe names by SID + session ID (`ProcessIdToSessionId`) and verify `TokenSessionId` (and `TokenUser` if `AU` is ever added) for multi-session RDP isolation. |
| **Elevated administrative control pipe** | `D:(A;;GA;;;SY)(A;;GA;;;BA)` | Restricts both client connections and server instances strictly to LOCAL SYSTEM (`SY`) and Built-in Administrators (`BA`). |

**Normative Rules (`[RECOMMENDED]` / `[API]` / `[OBSERVED]`):**
- **Never grant `GRGW` to untrusted clients:** Multi-instance servers **MUST** replace `GRGW` with **`0x0012019B`** in every client ACE (`AU`, `AC`, `RC`, `S-1-15-2-2`, or specific capability SIDs).
- **Serve Restricted-Token (`CreateRestrictedToken` / `RC` = `S-1-5-12`) clients with `(A;;0x0012019B;;;RC)` (`[API]` / `[OBSERVED]`):** When a client runs under a restricted token whose `SidsToRestrict` list contains Restricted Code (`S-1-5-12`, SDDL `RC`, `shared\sddl.h:174`, `[SDK]`), the Windows kernel runs `SeAccessCheck` in two independent passes against the DACL—Pass 1 using the token's primary user and group SIDs, and Pass 2 using its restricting SIDs—and **intersects** the granted access masks. Omitting an `RC` ACE blocks restricted-token clients on `CreateFileW` with **`ERROR_ACCESS_DENIED (5)`** even when `AU` or `<OwnerSid>` is allowed; granting `GRGW` or `GA` to `RC` exposes rogue `CreateNamedPipeW` (`err = 0`). Granting **`(A;;0x0012019B;;;RC)`** permits `CreateFileW(GENERIC_READ | GENERIC_WRITE)` (`0`) and `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)` (`0`) while blocking rogue `CreateNamedPipeW` with **`ERROR_ACCESS_DENIED (5)`** (`[OBSERVED]`, Windows 11 Build `26300`).
- **Distinct server identity for cross-IL pipes:** Any multi-instance pipe carrying `S:(ML;;NW;;;LW)` **SHOULD** run under a dedicated Windows Service Virtual Account (`NT SERVICE\<ServiceName>`, configured with `SERVICE_SID_TYPE_UNRESTRICTED` so Windows adds the service's unique `S-1-5-80-...` SID to its process token) or `LOCAL SYSTEM`, rather than an interactive user account.
- **Sandbox Caller Boundary & LPAC Last-Resort Matrix (`[RECOMMENDED]`):** Wildcard `S-1-15-2-2` (`ALL RESTRICTED APPLICATION PACKAGES`) exposes a global pipe to *every* unrelated LPAC sandbox on the machine, undermining the untrusted-code isolation LPAC exists to enforce. Choose the narrowest caller boundary that fits:

| Sandbox Caller Model | Recommended Mechanism (`[RECOMMENDED]`) | Blast-Radius & Isolation Trade-Off |
|---|---|---|
| **1. Self-owned / brokered LPAC, AC, or anti-tamper worker** | **Pre-connected private handle handoff** (`nMaxInstances = 1`, CSPRNG name, self-only DACL, **`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`**, §4.2) | **Zero global exposure:** blocks third-party LPAC/AC and same-user interference. For **anti-tamper** (`PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION`, `ShareInstanceWithChildren = 0`) children, `HANDLE_LIST` is mandatory—`DuplicateHandle(..., pi.hProcess, ...)` fails (`5`) because the kernel MACL strips `PROCESS_DUP_HANDLE` (`0x00101C01`, `[OBSERVED]`). Composes unprivileged with LPAC and `CONTAINMENT_CONFIGURATION` (`[OBSERVED]`). |
| **1a. Independently launched anti-tamper client** | Same-user endpoint (`nMaxInstances = 1` or saturated pool) + **Two-Token `TSA://ProcUnique` Binding** (§3.2) | Anti-tamper MACL covers **Process & Thread only** (not pipes/sections); `S-1-20-*` fails in DACLs (`5`) and manual MACL ACEs (`0x16`/`0x17`) fail (`1314`) (`[OBSERVED]`). Verify `TokenHasTamperProtection` + `TokenAppIdentitySid` on primary token. |
| **2. Fixed, known sandboxed packages** | Global pipe scoped to **specific Package SIDs or a custom named Capability SID** (`DeriveCapabilitySidsFromName`, `[API]`) | Admits only authorized packages/capabilities; blocks unrelated third-party LPAC/AC sandboxes. |
| **3. Arbitrary third-party interactive UWP apps (AC)** | `(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` (omitting `AU`/`WD` on per-user servers, §2.4) | Admits standard AppContainers while still excluding LPAC (`S-1-15-2-2`). |
| **4. Arbitrary third-party isolated LPAC *(last resort)*** | **Verify empirically first** that the client actually executes inside an isolated LPAC process (not a broker/AC); if strictly unavoidable, isolate onto a **dedicated minimal-privilege pipe** with `(A;;0x0012019B;;;S-1-15-2-2)` | Confines untrusted-code blast radius; never widens an existing Desktop/AC or control endpoint. |

- **Explicit `SECURITY_ATTRIBUTES` lifetime (`[API]`):** Allocate the binary Security Descriptor via `ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)`, pass `&sa` (`nLength = sizeof(SECURITY_ATTRIBUTES)`, `bInheritHandle = FALSE`) to instance #1's `CreateNamedPipeW`, and release it with `LocalFree` after `CreateNamedPipeW` returns.

### 2.4 Failure Modes & Traps (Same-User Low-IL & Deny-ACE Ordering)

**Empirical SDDL Access Decision Matrix (Non-Elevated User-Owned Multi-Instance Pipe with `S:(ML;;NW;;;LW)`, `[OBSERVED]` on Windows 11 Build `26300`):**

| SDDL Configuration Tested | Server Self Inst #2 | Zero-Capability AC Rogue Inst | Unrestricted Low-IL Rogue Inst | Zero-Capability AC `CreateFileW(GR\|GW)` | Verdict |
|---|---|---|---|---|---|
| `D:(A;;GRGW;;;AU)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)` | Succeeds (`0`) | **SUCCEEDS (`0`) — MITM!** | **SUCCEEDS (`0`) — MITM!** | Succeeds (`0`) | **VULNERABLE** |
| `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<OwnerSid>)(A;;0x0012019B;;;AU)(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` | Succeeds (`0`) | Blocked (`5`) | **SUCCEEDS (`0`) — CAVEAT!** | Succeeds (`0`) | **Unsafe vs. unrestricted Low-IL; safe under `NT SERVICE\<Name>`** |
| `D:(A;;GA;;;<OwnerSid>)(D;;0x0004;;;WD)(A;;GRGW;;;AU)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)` | Succeeds (`0`) | **SUCCEEDS (`0`) — BYPASS!** | **SUCCEEDS (`0`)** | Succeeds (`0`) | **VULNERABLE (AC two-pass bypass)** |
| `D:(D;;0x0004;;;WD)(A;;GA;;;<OwnerSid>)(A;;GRGW;;;AU)(A;;GRGW;;;AC)S:(ML;;NW;;;LW)` | **FAILS (`5`)** | Blocked (`5`) | Blocked (`5`) | Succeeds (`0`) | **Broken for multi-instance servers** |
| `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` | **FAILS (`5`)** *(user)* / **OK (`0`)** *(SY/BA)* | Blocked (`5`) | Blocked (`5`) | Succeeds (`0`) | **Hardened for `SY`/`BA` or single-instance user pipes** |

- **Trap 1 — Same-User Low-IL Rogue Instance via `(A;;GA;;;<OwnerSid>)`:**
  In a non-service, user-owned server hosting a multi-instance pipe with `S:(ML;;NW;;;LW)`, granting `(A;;GA;;;<OwnerSid>)` blocks Zero-Capability AppContainer rogue `CreateNamedPipeW` (`err = 5`), **but an *unrestricted* same-user Low-IL process still succeeds (`err = 0`)**! An unrestricted Low-IL process under the same user account still carries `<OwnerSid>` as its `TokenUser` *(primary user SID)* (matching `Owner GA`) and satisfies `ML = LW` (`NO_WRITE_UP` only blocks writing from processes *below* `LW`, such as Untrusted IL). By contrast, a **restricted-token (`S-1-5-12`) same-user Low-IL sandbox IS blocked (`err = 5`)** when the DACL includes `(A;;0x0012019B;;;RC)`: Pass 1 matches `(A;;GA;;;<OwnerSid>)`, but Pass 2 evaluates the restricting SID `S-1-5-12` against `0x0012019B` (omitting `0x0004`), so the two-pass `SeAccessCheck` intersection denies `FILE_CREATE_PIPE_INSTANCE` while still allowing `CreateFileW(GENERIC_READ | GENERIC_WRITE)` (`err = 0`).
  *Mitigations (against unrestricted same-user Low-IL callers):* (1) Host the server as a Windows Service under `NT SERVICE\<Name>` (`S-1-5-80-...`, distinct from interactive user SIDs); (2) cap `nMaxInstances = 1` (or pre-allocate and permanently hold all `nMaxInstances` slots at startup so any rogue `CreateNamedPipeW` hits **`ERROR_PIPE_BUSY = 231`**); or (3) omit `(A;;GA;;;<OwnerSid>)` when using a single-instance pipe or pre-connected handle handoff (§4.2).
- **Trap 2 — Cross-User AppContainer Leak via Copied `AU + AC` Templates & Multi-Session Naming Collisions (`[OBSERVED]` on Build `26300` / `[RECOMMENDED]`):**
  Windows evaluates AppContainer access in two intersected passes—Pass 1 against the user SID/groups (`AC` does **not** match Pass 1: bare `D:(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)` fails with `err = 5`), and Pass 2 against the package/AppContainer SIDs (`AC = S-1-15-2-1`). Consequently, omitting `AU` and `WD` (`D:(A;;GA;;;<UserASid>)(A;;0x0012019B;;;AC)S:(ML;;NW;;;LW)`) natively blocks User B's AppContainers in the kernel (`err = 5`, `[OBSERVED]`), **whereas copying a service template that includes `(A;;0x0012019B;;;AU)` alongside `AC` satisfies Pass 1 via `AU` and Pass 2 via `AC`, allowing User B's AppContainers to connect (`err = 0`, `[OBSERVED]`)** unless the server explicitly rejects `TokenUser != <UserASid>` after accept. Separately, because `\Device\NamedPipe\` is machine-wide (§1.1), static `\\.\pipe\App_<UserName>` names collide across multiple RDP/Fast User Switching sessions of the same user and permit pre-logon DoS squatting; scope per-user pipe names by SID + session ID (`ProcessIdToSessionId`) and verify `TokenSessionId`, or use a boot-claimed `NT SERVICE\<Name>` / pre-connected handle handoff (§4.2).
- **Trap 3 — Deny-ACE Ordering Bypass Against AppContainers:**
  Never try to patch `GRGW` by combining `(A;;GA;;;<OwnerSid>)` with `(D;;0x0004;;;WD)` and `(A;;GRGW;;;AC)`:
  - Placing `(A;;GA;;;<OwnerSid>)` **before** `(D;;0x0004;;;WD)` + `(A;;GRGW;;;AC)` **fails to block AppContainer rogue instances (`err = 0`)!** Windows evaluates AppContainer access in two passes: the user-token pass matches `(A;;GA;;;<OwnerSid>)` before encountering the Everyone (`WD`) Deny ACE, and the package/AppContainer pass matches `(A;;GRGW;;;AC)` without matching `WD`.
  - Placing `(D;;0x0004;;;WD)` **first** blocks both AppContainer and same-user Low-IL rogue instances (`5`), **but also blocks the server itself** from creating instance #2 (`5`) because `WD` matches every process token.
  - **Normative rule:** Servers **MUST NOT** rely on `(D;;0x0004;;;WD)` over `GRGW`; use positive-allow **`0x0012019B`** for clients and isolate `GA` strictly to privileged/service server SIDs.
- **Trap 4 — `NULL` `lpSecurityAttributes` Default DACL:**
  Passing `lpSecurityAttributes = NULL` applies the process token's default DACL, which grants `FA` to `SY`, `BA`, and `<OwnerSid>` and `FILE_GENERIC_READ` to `WD` and Anonymous Logon (`AN`), blocking cross-user or AppContainer clients while still exposing same-user Low-IL servers if the label is lowered. Always specify an explicit SDDL.

---

## 3. Client Protection (`SECURITY_SQOS_PRESENT`), Server-Side Identity, & `TSA://ProcUnique`

### 3.1 Client Protection Against Malicious Servers (`SECURITY_SQOS_PRESENT`)

**Contract (`[API]` / `[SDK]`):** Every `CreateFileW` open of a named pipe negotiates a SQOS impersonation cap encoded in `dwFlagsAndAttributes` (`um\winbase.h:358-367`, `[SDK]`). When a client **omits** `SECURITY_SQOS_PRESENT` (`0x00100000`), Windows silently defaults to **`SecurityImpersonation (2)`** with dynamic context tracking—allowing any server listening on that pipe name (legitimate, compromised, or squatting) to call `ImpersonateNamedPipeClient` and open securable OS objects (files, registry keys, network shares, other pipes) using the client's full security identity (`[API]` / `[OBSERVED]`).

**Static vs. Dynamic SQOS Context Tracking (`[API]` / `[OBSERVED]`):** *Static* tracking (default whenever `SECURITY_SQOS_PRESENT` is set without `SECURITY_CONTEXT_TRACKING`) snapshots the client's token at `CreateFileW` time, allowing immediate server-side `ImpersonateNamedPipeClient`. *Dynamic* tracking (used when `SECURITY_SQOS_PRESENT` is omitted or `SECURITY_CONTEXT_TRACKING = 0x00040000` is set) captures the client's current token on each write, so server-side `ImpersonateNamedPipeClient` fails with `1368` (`ERROR_CANNOT_IMPERSONATE`) until after the server reads at least one byte/message.

| `CreateFileW` SQOS Flags | Tracking | Pre-Read Impersonate | Post-Read Impersonate | `OpenThreadToken(TRUE)` | `OpenThreadToken(FALSE)` (`[OBSERVED]`) | Securable Object Open |
|---|---|---|---|---|---|---|
| *(Default — no `SQOS_PRESENT`)* | Dynamic | Fails **`1368`** | OK (`0`) | OK (`0`, `Impersonation = 2`) | OK (`0`) | **ALLOWED (`0`) — DANGEROUS** |
| `SQOS_PRESENT \| ANONYMOUS` | Static | OK (`0`) | OK (`0`) | Fails **`1347`** | Fails **`1347`** | **BLOCKED (`1346`)** |
| **`SQOS_PRESENT \| IDENTIFICATION`** | **Static** | **OK (`0`)** | **OK (`0`)** | **OK (`0`, `Identification = 1`)** | `TOKEN_QUERY` OK; broader rights fail **`1346`** *(1)* | **BLOCKED (`1346`)** |
| `SQOS_PRESENT \| IDENTIFICATION \| CONTEXT_TRACKING` | Dynamic | Fails **`1368`** | OK (`0`) | OK (`0`, `Identification = 1`) | `TOKEN_QUERY` OK; broader rights fail **`1346`** *(1)* | **BLOCKED (`1346`)** |
| `SQOS_PRESENT \| IMPERSONATION` | Static | OK (`0`) | OK (`0`) | OK (`0`, `Impersonation = 2`) | OK (`0`) | **ALLOWED (`0`) — DANGEROUS** |

*(1)* **`[OBSERVED]` (Windows 11 Build `26300`):** Under `SECURITY_IDENTIFICATION`, `OpenThreadToken(..., OpenAsSelf = FALSE)` succeeds (`0`) for `TOKEN_QUERY` alone on standard tokens, but fails with `ERROR_BAD_IMPERSONATION_LEVEL (1346)` when requesting broader token rights (`TOKEN_DUPLICATE` / `TOKEN_IMPERSONATE`) or opening tokens with restrictive DACLs; servers **MUST** pass `OpenAsSelf = TRUE` (`[RECOMMENDED]`).

```c
/* Hardened client open: static SecurityIdentification + effective-only privileges. */
HANDLE h_client = CreateFileW(
    pipe_name_utf16,
    GENERIC_READ | GENERIC_WRITE, /* Or minimal explicit 0x00000183 (must include 0x0100) */
    0, NULL, OPEN_EXISTING,
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | SECURITY_EFFECTIVE_ONLY,
    NULL);
if (h_client != INVALID_HANDLE_VALUE) {
    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(h_client, &mode, NULL, NULL); /* Requires FILE_WRITE_ATTRIBUTES (0x0100) */
}
```

**Normative Rules (`[RECOMMENDED]` / `[API]` / `[OBSERVED]`):**
- **Clients MUST set `SECURITY_SQOS_PRESENT` (`0x00100000`):**
  - When the server needs to authenticate the client's SID, Integrity Level, AppContainer identity, or `TSA://ProcUnique`, clients **MUST** pass **`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`** (`0x00110000`), optionally OR'd with `SECURITY_EFFECTIVE_ONLY` (`0x00080000`) to hide disabled privileges and groups.
  - When the server does **not** need to inspect the client token (for example, pre-connected private handles or anonymous telemetry), clients **SHOULD** pass **`SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`** (`0x00100000`).
  - Clients **MUST NOT** pass `SECURITY_IMPERSONATION` (`0x00020000`), `SECURITY_DELEGATION` (`0x00030000`), or omit `SECURITY_SQOS_PRESENT` unless the server is explicitly authorized and authenticated to act on the client's behalf on securable objects.
- **Servers MUST pass `OpenAsSelf = TRUE` to `OpenThreadToken` (`[RECOMMENDED]` / `[OBSERVED]`):**
  Under `SECURITY_IDENTIFICATION` on Windows 11 Build `26300` (`[OBSERVED]`), requesting `TOKEN_QUERY` alone with `OpenAsSelf = FALSE` succeeds (`0`) for standard same-user and AppContainer tokens, whereas requesting broader token rights (`TOKEN_DUPLICATE = 0x0002`, `TOKEN_IMPERSONATE = 0x0004`) with `OpenAsSelf = FALSE`, encountering a restrictive client token DACL, or opening securable objects (`CreateFileW`, `OpenThread`) while impersonating fails with **`ERROR_BAD_IMPERSONATION_LEVEL (1346)`**. Servers **MUST** pass **`OpenAsSelf = TRUE`** so the kernel evaluates the token access check against the server's own process token—guaranteeing deterministic behavior regardless of requested rights or client token DACLs while still returning the impersonated client token (`SecurityIdentification = 1`).
- **Servers MUST revert immediately and fail-fast on `RevertToSelf` failure (`[RECOMMENDED]` / `[API]`):**
  Servers **MUST** keep the `ImpersonateNamedPipeClient` → `OpenThreadToken(TOKEN_QUERY, TRUE)` → `RevertToSelf` window minimal, calling `RevertToSelf()` **before** parsing client payloads or performing any I/O. If `RevertToSelf()` returns `FALSE`, the process **MUST** terminate immediately rather than continuing execution on a thread carrying an uncleared client impersonation token.
- **Dynamic tracking requires a read before impersonation (`[API]` / `[OBSERVED]`):**
  When clients omit `SECURITY_SQOS_PRESENT` or set `SECURITY_CONTEXT_TRACKING` (`0x00040000`), `npfs.sys` captures the client security context on the first data transfer; calling `ImpersonateNamedPipeClient` before reading at least one message or byte returns **`ERROR_CANNOT_IMPERSONATE (1368)`**. Servers **SHOULD** expect `1368` pre-read and either read the initial handshake frame first or require static `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.

### 3.2 Server-Side Client Verification & PID-Reuse Immunity (`TSA://ProcUnique`)

**Contract (`[API]` / `[OBSERVED]`):** `GetNamedPipeClientProcessId(hPipe, &client_pid)` returns the connecting client's exact local Process Identifier from `npfs.sys` without impersonation (`[API]`). However, resolving a PID via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, client_pid)` is vulnerable to a **PID-reuse TOCTOU race** if the client exits before `OpenProcess` executes, and fails with `ERROR_ACCESS_DENIED (5)` if the client runs at a higher Integrity Level or under another account.

**Authoritative Token-Inspection & Per-Process Attribution Pipeline (`advapi32.dll` / `advapi32.lib`, `[API]` / `[SDK]` / `[OBSERVED]`):**
Note that `ImpersonateNamedPipeClient` is declared in `um\namedpipeapi.h` alongside `kernel32.dll` pipe APIs but is exported by **`advapi32.dll`** (`[SDK]`) together with `OpenThreadToken`, `RevertToSelf`, and `GetTokenInformation`.

1. Call `ImpersonateNamedPipeClient(hPipe)` (`um\namedpipeapi.h:150`, `[SDK]` / `[API]`). (If dynamic tracking yields `1368`, read the client's first handshake message first, then retry.)
2. Call `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken)` (`TOKEN_QUERY = 0x0008`, `um\winnt.h:12376`, `[SDK]`; **`OpenAsSelf = TRUE`** mandatory, `[RECOMMENDED]`).
3. Immediately call `RevertToSelf()` (`[API]`) and check that it returns `TRUE` (fail-fast via `TerminateProcess` if `FALSE`).
4. Query `GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength)` (`[API]`) strictly on the captured `hToken` handle (never while impersonating), using the standard two-call buffer-size pattern (first call returns `FALSE` with **`ERROR_INSUFFICIENT_BUFFER = 122`** and sets `*ReturnLength`):
   - **`TokenImpersonationLevel` (`9`, `um\winnt.h:12465`, `[SDK]` / `[API]`):** Returns a 32-bit `SECURITY_IMPERSONATION_LEVEL` (`SecurityAnonymous = 0`, `SecurityIdentification = 1`, `SecurityImpersonation = 2`, `SecurityDelegation = 3`, `um\winnt.h:12347-12352`, `[SDK]`).
   - **`TokenUser` (`1`) / `TokenIntegrityLevel` (`25`) / `TokenIsAppContainer` (`29`) / `TokenAppContainerSid` (`31`) / `TokenCapabilities` (`30`) (`[API]` / `[SDK]`):** Enforce caller authorization policies directly from the kernel token without `OpenProcess`. **`[API]` Caveat (`GetTokenInformation(TokenIsAppContainer)`):** Callers that observe `TokenIsAppContainer == 0` **SHOULD** also verify the token is **not** an identification-level impersonation token (`TokenImpersonationLevel != SecurityIdentification`) before granting non-AppContainer privileges—returning **`ERROR_ACCESS_DENIED (5)`** (`AccessDenied`) if it is. *(Note: `ImpersonateNamedPipeClient` on a `SECURITY_IDENTIFICATION` pipe produces a `SecurityIdentification` thread token; when enforcing AppContainer separation under `SECURITY_IDENTIFICATION`, evaluate `TokenAppContainerSid` and `TokenIntegrityLevel` explicitly rather than relying solely on `TokenIsAppContainer == 0` to grant elevated non-AppContainer privileges.)*
   - **`TokenSecurityAttributes` (`39`, `um\winnt.h:12495`, `[SDK]`):** Documented as **`Reserved`** in Microsoft Learn's `TOKEN_INFORMATION_CLASS` (`[API]`), with output structures omitted from user-mode headers (not a formally documented public user-mode struct contract). **`[OBSERVED]` (Windows 11 Build `26300`):** Extracts **`TSA://ProcUnique`** (`ValueType = 0x02`, `ValueCount = 2`, 128-bit `uint64_t[2]`) as a **PID-reuse-immune per-process identity key** for connection quotas and rate limiting (`[RECOMMENDED]`).
5. Close `hToken` with `CloseHandle`.

**Anti-Tamper Process Isolation (Outside-In Protection) & Two-Token Verification (`[SDK]` / `[OBSERVED]` Build `26300` / `[RECOMMENDED]`):**
- **MACL scope & `S-1-20-*` DACL mismatch:** `PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION` (`SECURITY_ISOLATION_CONFIGURATION`, `um\winnt.h:13338`, `[SDK]`) attaches its hard-coded kernel MACL (`0x16`/`0x17`, `0x200`) **only to Process and Thread objects**—never to Token objects (`aceCount = 0`), Named Pipes, Events, or Sections (`[OBSERVED]`). Same-user unprotected processes can still connect to and spawn rogue instance #2 on an anti-tamper process's `D:(A;;GA;;;<UserSid>)` pipe (`0`); manual user-mode `0x16`/`0x17` SACL ACEs fail with `ERROR_PRIVILEGE_NOT_HELD (1314)` (single-SID `0x16`: `ERROR_INVALID_ACL = 1336`); and `S-1-20-*` SIDs (`TokenAppIdentitySid`: `S-1-20-1-*` packaged `WIN://SYSAPPID` or `S-1-20-2-*` unpackaged PE-hash; `TokenAppInstanceSid`: `S-1-20-3-*`; `TokenAppSuiteSid`: `S-1-20-5-*` packaged-only) are not in `TokenGroups`, so standard DACL `SeAccessCheck` **never** matches them (`ERROR_ACCESS_DENIED = 5`, `[OBSERVED]`).
- **Impersonation strips anti-tamper attributes → Two-Token `TSA://ProcUnique` Binding:** Under both `SECURITY_IDENTIFICATION` and `SECURITY_IMPERSONATION`, `ImpersonateNamedPipeClient` → `OpenThreadToken(..., OpenAsSelf = TRUE)` yields **`TokenHasTamperProtection == 0`** and **`TokenAppIdentitySid` / `TokenAppInstanceSid` fail with `ERROR_INVALID_PARAMETER (87)`**, while preserving **`TSA://ProcUnique`** (`[OBSERVED]`). Because the Process MACL preserves `PROCESS_QUERY_LIMITED_INFORMATION (0x1000)` (`0x00101C01` same-user / `0x00101000` Everyone) and tokens have no MACL, authenticate an anti-tamper client TOCTOU-free by correlating `TSA://ProcUnique` from `hImpTok` (post-revert) against `hPrimaryTok` opened via `GetNamedPipeClientProcessId` → `OpenProcess(0x1000)` → `OpenProcessToken(TOKEN_QUERY)`, then verifying `TokenHasTamperProtection == 1` and `TokenAppIdentitySid` (`S-1-20-1-*` / `S-1-20-2-*`) on `hPrimaryTok`. *(Note: `TokenIsLessPrivilegedAppContainer` returns `87` on Build `26300`; verify LPAC status via `WIN://NOALLAPPPKG` in `TokenSecurityAttributes`.)*

**M:N Thread-Pinning & Memory-Checked Foreign Function Interface (FFI) Rules (`[RECOMMENDED]`):**
- In green-thread or M:N scheduled runtimes *(many user-space tasks multiplexed onto fewer OS threads, such as Go goroutines via `runtime.LockOSThread()`)*, callers **MUST** pin the task to its OS thread across the entire `ImpersonateNamedPipeClient` → `OpenThreadToken` → `RevertToSelf` bracket so scheduler migration cannot strand an impersonated token on an unrelated worker thread.
- Because `GetTokenInformation(TokenSecurityAttributes)` packs `TOKEN_SECURITY_ATTRIBUTES_INFORMATION`, its `TOKEN_SECURITY_ATTRIBUTE_V1` array, `Name.Buffer`, and `Values.pUint64` inside one contiguous caller buffer (`[OBSERVED]`), memory-checked FFI runtimes *(such as Go's `-d=checkptr` pointer-provenance verifier)* **SHOULD** compute each embedded pointer's byte offset relative to the allocation base and slice within the returned buffer rather than converting arbitrary raw integers directly into language pointers.

**Empirical Properties of `TSA://ProcUnique` vs. `TokenStatistics.TokenId` (`[OBSERVED]`, Windows 11 Build `26300`):**
- `TSA://ProcUnique` is present and **strictly constant across every connection** opened by a given process instance—across Medium-IL, High-IL, AppContainer, `SecurityImpersonation (2)`, and `SecurityIdentification (1)`—and changes on every new process creation (even when Windows recycles the numeric PID).
- `TokenStatistics.TokenId` (a 64-bit Locally Unique Identifier [LUID]) **rotates on every named pipe connection** (each `npfs.sys` security context copy allocates a fresh `TokenId`, while `AuthenticationId` *(the user's logon-session LUID)* remains constant across all processes in the same logon session). Servers **MUST NOT** key per-process quotas on `TokenStatistics.TokenId` (`[RECOMMENDED]`).

**C99 ABI Layout for `TokenSecurityAttributes` (Headerless FFI Reference — `[OBSERVED]` Build `26300` / WDK):**
Windows SDK `10.0.28000.0` declares the `TokenSecurityAttributes` enum constant (`39`) in `um\winnt.h:12495` (`[SDK]`), while Microsoft Learn documents it as **`Reserved`** (`[API]`) and user-mode headers omit the output structures (they live in Windows Driver Kit [WDK] headers; not a formally documented public user-mode struct contract). Every offset and size below matches WDK definitions and Windows 11 Build `26300` runtime probing (`[OBSERVED]`) for `x86` (32-bit) and `x64`/`ARM64` (64-bit):

```c
/* [OBSERVED] TokenSecurityAttributes (39, um\winnt.h:12495 — documented as "Reserved" in
 * Learn TOKEN_INFORMATION_CLASS [API]; C99 layout omitted from user-mode um\winnt.h).
 * CRITICAL: Name is UNICODE_STRING (Length in bytes, excluding NUL), NOT PWSTR. */
#define TOKEN_SECURITY_ATTRIBUTE_TYPE_UINT64 0x02

typedef struct _TOKEN_UNICODE_STRING {           /* x86: 8 B (align 4)  | x64/ARM64: 16 B (align 8) */
    uint16_t  Length;                            /* 0x00 (2)            | 0x00 (2): byte len, no NUL */
    uint16_t  MaximumLength;                     /* 0x02 (2)            | 0x02 (2) */
    uint16_t *Buffer;                            /* 0x04 (4)            | 0x08 (8, 4 B pad before) */
} TOKEN_UNICODE_STRING;

typedef struct _TOKEN_SECURITY_ATTRIBUTE_V1 {    /* x86: 24 B (align 4) | x64/ARM64: 40 B (align 8) */
    TOKEN_UNICODE_STRING Name;                   /* 0x00 (8)            | 0x00 (16): L"TSA://ProcUnique" */
    uint16_t             ValueType;              /* 0x08 (2)            | 0x10 (2): 0x02 (UINT64) */
    uint16_t             Reserved;               /* 0x0A (2)            | 0x12 (2) */
    uint32_t             Flags;                  /* 0x0C (4)            | 0x14 (4) */
    uint32_t             ValueCount;             /* 0x10 (4)            | 0x18 (4): 2 for ProcUnique */
    union {
        int64_t              *pInt64;            /* 0x14 (4)            | 0x20 (8, 4 B pad before) */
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

| Structure | `x86` `sizeof` (Align) | `x64`/`ARM64` `sizeof` (Align) | Key ABI Notes |
|---|---:|---:|---|
| `TOKEN_UNICODE_STRING` | `8 B` (`4`) | `16 B` (`8`) | `Length` is in **bytes** (`32` for `L"TSA://ProcUnique"`, 16 UTF-16 code units), **not** a NUL-terminated `PWSTR` like `CLAIM_SECURITY_ATTRIBUTE_V1`—substituting `CLAIM_SECURITY_ATTRIBUTE_V1` causes silent struct-offset corruption. |
| `TOKEN_SECURITY_ATTRIBUTE_V1` | `24 B` (`4`) | `40 B` (`8`) | `4 B` implicit padding at `0x1C` on 64-bit before `Values` pointer union. |
| `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` | `12 B` (`4`) | `16 B` (`8`) | `Version == 1`; iterate `0..AttributeCount - 1`, match `Name == L"TSA://ProcUnique"`, verify `ValueType == 0x02` and `ValueCount == 2`. |

```c
/* Minimal token-capture sequence (safe under SecurityIdentification and AppContainer). */
HANDLE h_tok = NULL;
if (!ImpersonateNamedPipeClient(h_pipe)) { return GetLastError(); }
BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE /* OpenAsSelf */, &h_tok);
DWORD open_err = opened ? ERROR_SUCCESS : GetLastError();
if (!RevertToSelf()) { TerminateProcess(GetCurrentProcess(), ERROR_ACCESS_DENIED); }
if (!opened) { return open_err; }
/* Query TokenSecurityAttributes (two-call size probe) on h_tok, then CloseHandle(h_tok). */
```

### 3.3 Client-Side Server Verification Gap

**Contract (`[API]` / `[OBSERVED]`):** Unlike local Windows Remote Procedure Call (RPC) over `ncalrpc` *(local Advanced Local Procedure Call [ALPC]-backed RPC, which supports kernel-enforced server-SID pinning via `RPC_SECURITY_QOS_V3_W.Sid`, `[API]`)*, **Windows Named Pipes provide no kernel-native mutual authentication or server-SID pinning during `CreateFileW`**.

**Normative Rules & Limitations (`[API]` / `[OBSERVED]` / `[RECOMMENDED]`):**
- Clients **MAY** call `GetNamedPipeServerProcessId(hPipe, &server_pid)` (`[API]`) after `CreateFileW` to inspect the server's local PID.
- **Same-user, same-or-lower-IL servers (default process DACL, `[API]`):** A client can call `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid)` (`0x00001000`, `um\winnt.h:13886`, `[SDK]`) → `OpenProcessToken(TOKEN_QUERY)` → `GetTokenInformation(TokenUser)` to confirm the server runs as the expected user, while accepting a small PID-reuse TOCTOU window if the server exits before `OpenProcess`.
- **AppContainer / Low-IL client against a default-DACL Medium-IL server (or Windows Service, `[OBSERVED]` / `[API]`):** Under a process's **default** kernel object DACL, an AppContainer or Low-IL client calling `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION /* 0x00001000 */, FALSE, server_pid)` against a Medium-IL server fails with **`ERROR_ACCESS_DENIED (5)`** because the server's default process DACL lacks an `AC` (`S-1-15-2-1`) or `RC` (`S-1-5-12`) ACE—**not** because of an unbypassable Mandatory Integrity Control (MIC) wall (`PROCESS_QUERY_LIMITED_INFORMATION` is exempt from `NO_READ_UP` and `NO_WRITE_UP` integrity checks, `[API]`). This holds **even for Medium-IL (`0x2000`) AppContainers/LPACs** launched via `PROC_THREAD_ATTRIBUTE_CONTAINMENT_CONFIGURATION` (`[OBSERVED]` Build `26300`). Against a differently owned Windows Service (`LOCAL SYSTEM` or `NT SERVICE\<Name>`), `OpenProcess` likewise fails with `ERROR_ACCESS_DENIED (5)` under the service's default process DACL (`[OBSERVED]`).
- **Hardened Server-Verification Architectures (`[RECOMMENDED]` / `[OBSERVED]`):** Deployments defending clients against spoofed or squatting pipe servers **MUST** select one of three architectures:
  1. **Boot-claimed privileged Windows Service:** Start the privileged service (`LOCAL SYSTEM` or `NT SERVICE\<Name>`) before interactive user logon with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and the hardened `0x0012019B` DACL, while clients connect with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (or `SECURITY_ANONYMOUS`);
  2. **Pre-connected private handle handoff (§4.2):** Eliminate public `\Device\NamedPipe\` lookup completely by letting a trusted broker or parent process create, connect, and pass the client pipe handle directly into the target process; OR
  3. **Unbrokered non-service Medium-IL server relaxing ONLY `PROCESS_QUERY_LIMITED_INFORMATION (0x00001000)` on its process DACL — and `TOKEN_QUERY (0x0008)` on its primary token DACL when defending against same-binary Low-IL / AppContainer decoys (`[API]` / `[OBSERVED]` on Windows 11 Build `26300`):** When an unbrokered non-service Medium-IL server must allow AppContainer (or restricted-token) clients to verify its identity across the sandbox boundary without lowering the server's integrity level:
     - Grant strictly **`PROCESS_QUERY_LIMITED_INFORMATION (0x00001000)`** (`um\winnt.h:13888`, `[SDK]`) to **`S-1-15-2-1`** (`AC`, plus **`S-1-5-12`** `RC` when serving `CreateRestrictedToken` clients) on the server's **own process kernel object DACL** via `GetSecurityInfo` (`um\aclapi.h:194`, `[SDK]`) + `SetEntriesInAclW` (`um\aclapi.h:65`, `[SDK]`) + `SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, ...)` (`um\aclapi.h:238`, `advapi32.dll`; `SE_KERNEL_OBJECT = 6` at `um\accctrl.h:54`, `DACL_SECURITY_INFORMATION = 0x00000004` at `um\winnt.h:13026`, `[SDK]`). Servers **MUST NOT** grant broader process rights (such as `PROCESS_VM_READ = 0x0010` or `PROCESS_DUP_HANDLE = 0x0040`) to `AC` or `RC`.
     - **Primary Token DACL for Token/IL Verification (`[API]` / `[OBSERVED]`):** Process DACL `0x1000` alone allows `QueryFullProcessImageNameW` (path check), **but `OpenProcessToken(h_srv_proc, TOKEN_QUERY, ...)` still fails with `ERROR_ACCESS_DENIED (5)`** from a Zero-Capability AppContainer under default token DACLs—leaving path-only clients unable to reject a Low-IL or AppContainer decoy running the *exact same* server binary. Because the default primary token SACL (`S:AI(ML;;NW;;;ME)`) sets `NO_WRITE_UP` only (no `NO_READ_UP`) and a Medium-IL server owns `WRITE_DAC` on its primary token, the server can additionally open `OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | READ_CONTROL | WRITE_DAC, &h_self_tok)` and grant strictly **`TOKEN_QUERY (0x0008)`** (`um\winnt.h:12378`, `[SDK]`) to `S-1-15-2-1` (and `S-1-5-12` if serving `RC`, omitting `AU`/`WD` so other users' AppContainers remain blocked in Pass 1) while keeping Medium IL unchanged. Clients can then verify `TokenUser == own_user_sid`, `TokenIntegrityLevel >= Medium (0x2000)`, and `TokenIsAppContainer == 0` before calling `WriteFile`.
- **Mandatory WoW64-Safe Binary Path Check, Zero-Cap AC Reparse-Point Normalization, & Abort-Before-Write (`[API]` / `[OBSERVED]` / `[RECOMMENDED]`):**
  - Clients verifying a server executable via `GetNamedPipeServerProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid)` **MUST** query the image path using **`QueryFullProcessImageNameW(hProc, 0, path_buf, &chars)`** (and optionally `PROCESS_NAME_NATIVE = 0x1`, `um\winbase.h:3467`, `[SDK]`), which requires only `0x00001000` and succeeds across both `x86`→`x64` WoW64 and `x64`→`x64` boundaries (`[OBSERVED]`, Build `26300`). Clients **MUST NOT** use `GetModuleFileNameExW`, which requires `PROCESS_VM_READ (0x0010, um\winnt.h:13878, [SDK])` and fails with **`ERROR_PARTIAL_COPY (299)`** (`shared\winerror.h:2017`, `[SDK]` / `[OBSERVED]`) when an `x86` WoW64 client queries an `x64` server.
  - **Zero-Cap AppContainer Reparse-Point & Normalization Rule (`[API]` / `[OBSERVED]`):** Do **not** walk ancestor directories with `GetFileAttributesW` inside a Zero-Capability AppContainer—ancestor directories above the `S-1-15-2-1:(RX)`-granted folder fail with **`ERROR_ACCESS_DENIED (5)`**. Instead, open the leaf binary directly with `FILE_READ_ATTRIBUTES | FILE_FLAG_OPEN_REPARSE_POINT` (`0x00200000`, `um\winbase.h:148`, `[SDK]`) to reject leaf `FILE_ATTRIBUTE_REPARSE_POINT (0x0400)`, then open it normally (`FILE_READ_ATTRIBUTES`, wrapping with `Wow64DisableWow64FsRedirection` on `x86`) and call **`GetFinalPathNameByHandleW(..., FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)`** (and `VOLUME_NAME_NT`)—which succeeds inside Zero-Cap AC even when ancestor directories deny `GetFileAttributesW`—asserting exact case-insensitive equality against the canonical expected path and against `QueryFullProcessImageNameW(..., PROCESS_NAME_NATIVE)`.
  - **Liveness / TOCTOU Mitigation Without `SYNCHRONIZE` (`[API]` / `[OBSERVED]`):** Because `0x00001000` omits `SYNCHRONIZE`, `WaitForSingleObject(h_srv_proc, 0)` cannot be used; confirm the process has not exited and recycled its PID via **`GetExitCodeProcess(h_srv_proc, &code)`** (`code == STILL_ACTIVE`, requires only `0x00001000`) plus a second `GetNamedPipeServerProcessId(h_client, &pid_after) == server_pid` check immediately before `WriteFile`. If any check fails, close the pipe handle and abort **BEFORE** calling `WriteFile`.

```c
/* Server side (unbrokered Medium-IL): grant ONLY 0x1000 to AC (S-1-15-2-1) on own process DACL. */
PACL old_dacl = NULL, new_dacl = NULL;
PSECURITY_DESCRIPTOR proc_sd = NULL;
PSID ac_sid = NULL; /* ConvertStringSidToSidW(L"S-1-15-2-1", &ac_sid); add S-1-5-12 if serving RC */
if (GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                    NULL, NULL, &old_dacl, NULL, &proc_sd) == ERROR_SUCCESS) {
    if (ConvertStringSidToSidW(L"S-1-15-2-1", &ac_sid)) {
        EXPLICIT_ACCESS_W ea = { 0 };
        ea.grfAccessPermissions = PROCESS_QUERY_LIMITED_INFORMATION; /* 0x00001000 ONLY */
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = (LPWSTR)ac_sid;
        if (SetEntriesInAclW(1, &ea, old_dacl, &new_dacl) == ERROR_SUCCESS) {
            SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                            NULL, NULL, new_dacl, NULL); /* Medium IL remains unchanged */
            LocalFree(new_dacl);
        }
        LocalFree(ac_sid);
    }
    LocalFree(proc_sd);
}

/* Client side (x64 or x86 WoW64 AppContainer): verify server image BEFORE any WriteFile. */
ULONG server_pid = 0;
WCHAR exe_path[MAX_PATH];
DWORD chars = MAX_PATH;
if (!GetNamedPipeServerProcessId(h_client, &server_pid)) { CloseHandle(h_client); return ERROR_ACCESS_DENIED; }
HANDLE h_srv_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid);
BOOL ok = (h_srv_proc != NULL) && QueryFullProcessImageNameW(h_srv_proc, 0, exe_path, &chars);
if (h_srv_proc != NULL) { CloseHandle(h_srv_proc); }
if (!ok || _wcsicmp(exe_path, expected_server_exe) != 0) {
    CloseHandle(h_client); /* Abort BEFORE WriteFile: zero payload bytes sent to decoy */
    return ERROR_ACCESS_DENIED;
}
```

**Failure Modes & Traps:**
- *Calling `OpenThreadToken(..., OpenAsSelf = FALSE)` under `SECURITY_IDENTIFICATION`:* Fails with `1346` (`ERROR_BAD_IMPERSONATION_LEVEL`) whenever broader rights (`TOKEN_DUPLICATE`, `TOKEN_IMPERSONATE`) are requested or a restrictive client token DACL applies (even though `TOKEN_QUERY` alone can succeed on standard tokens); always pass `OpenAsSelf = TRUE`.
- *Calling `OpenThreadToken` under `SECURITY_ANONYMOUS`:* Fails with `1347` (`ERROR_CANT_OPEN_ANONYMOUS`) regardless of `OpenAsSelf`.
- *Using `GetModuleFileNameExW` instead of `QueryFullProcessImageNameW`:* Requires `PROCESS_VM_READ (0x0010)` (blocked across MIC/AppContainer boundaries) and fails with **`ERROR_PARTIAL_COPY (299)`** from `x86` WoW64 clients inspecting `x64` servers.
- *Relying on `GetSecurityInfo(h_pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, ...)` alone:* Inspects the pipe object's owner SID (set by instance #1) rather than the connected server instance's process or integrity level, so it cannot detect a same-user rogue instance #2 created via `GRGW` or same-user Low-IL `Owner GA`.
- *Walking ancestor directories with `GetFileAttributesW` or relying solely on Process DACL `0x1000` inside Zero-Cap AppContainer:* Ancestor `GetFileAttributesW` fails with `ERROR_ACCESS_DENIED (5)` above the `S-1-15-2-1:(RX)` directory (use leaf `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED)` instead), and `OpenProcessToken(TOKEN_QUERY)` fails with `5` unless the server also grants `TOKEN_QUERY (0x0008)` on its primary token DACL.
- *Treating server-side `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW` as an inbound security boundary:* On the *server* authenticating untrusted *clients*, executable path lookup is advisory only—vulnerable to PID reuse and same-user Dynamic-Link Library (DLL) injection; prefer token SID, Integrity Level, AppContainer SID, capability checks, and `TSA://ProcUnique` (§3.2).

---

## 4. AppContainer Pipe Namespaces & Pre-Connected / Anonymous Handle-Handoff Pipes

### 4.1 Zero-Capability AppContainer Pipe Namespace Rules

**Contract (`[API]` / `[OBSERVED]`):** `npfs.sys` enforces strict namespace isolation on AppContainer processes so sandboxed processes cannot squat global pipe names while still permitting intra-container and broker-mediated communication.

| Operation & Pipe Path | Caller Context | Observed Result (`[OBSERVED]`, Build `26300`) | Kernel Object Path / Notes |
|---|---|---|---|
| `CreateFileW(L"\\\\.\\pipe\\HardenedSvc")` | Zero-Capability AC | **Succeeds (`0`)** | Connects to global pipe when DACL grants `AC` (`0x0012019B`) and `S:(ML;;NW;;;LW)`. |
| `CreateNamedPipeW(L"\\\\.\\pipe\\NewGlobal")` | Zero-Capability AC | **Denied (`5`)** | AppContainer **cannot** create a *new* global pipe (with or without `FILE_FLAG_FIRST_PIPE_INSTANCE`). |
| `CreateNamedPipeW(L"\\\\.\\pipe\\LOCAL\\MyPipe")` | Zero-Capability AC | **Succeeds (`0`)** | Redirected to `\Device\NamedPipe\Sessions\<SessionId>\AppContainerNamedObjects\<AppContainerSid>\MyPipe`. |
| `CreateFileW(L"\\\\.\\pipe\\LOCAL\\MyPipe")` | Medium-IL (outside AC) | **Fails (`2`)** (`ERROR_FILE_NOT_FOUND`) | `LOCAL\` resolves relative to caller's namespace, not the target AppContainer. |
| `CreateFileW(L"\\\\.\\pipe\\AppContainerNamedObjects\\<AC-SID>\\MyPipe")` | Medium-IL (outside AC) | **Fails (`2`)** (`ERROR_FILE_NOT_FOUND`) | Session prefix is mandatory from outside the container. |
| `CreateFileW(L"\\\\.\\pipe\\Sessions\\<SessionId>\\AppContainerNamedObjects\\<AC-SID>\\MyPipe")` | Medium-IL (outside AC) | **Succeeds (`0`)** | Reaches the AppContainer-hosted pipe directly when DACL permits caller. |

**Default SD of an AppContainer `LOCAL\` Pipe (`[OBSERVED]`, Windows 11 Build `26300`):**
When an AppContainer calls `CreateNamedPipeW(L"\\\\.\\pipe\\LOCAL\\<Name>", ..., NULL)` without an explicit Security Descriptor, `npfs.sys` assigns a default descriptor equivalent to:
`D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<AppContainerSid>)(A;;FA;;;<OwnerSid>)(A;;FR;;;WD)(A;;FR;;;AN)S:(ML;;NW;;;LW)`

**Normative Rules (`[RECOMMENDED]`):**
- **Never trust an AppContainer-hosted pipe with default `SQOS`:** If a higher-privilege Medium-IL or High-IL broker connects into an AppContainer's `Sessions\<N>\AppContainerNamedObjects\<AC-SID>\<Name>` pipe, the broker **MUST** pass **`SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`** (`0x00100000`) (or `SECURITY_IDENTIFICATION` if strictly needed). Omitting `SECURITY_SQOS_PRESENT` grants the sandboxed AppContainer a `SecurityImpersonation (2)` token of the higher-privilege broker!
- **Explicit SD on `LOCAL\` pipes:** AppContainers hosting `LOCAL\` pipes **SHOULD** pass an explicit DACL omitting `WD`/`AN` and granting `0x0012019B` only to the intended peer SIDs.

#### Spawning & Resolving a Zero-Capability AppContainer Peer

- **Profile lifecycle (`userenv.dll` / `userenv.lib`, `[API]` / `[SDK]`):** Create a profile via `CreateAppContainerProfile(name, display_name, desc, NULL, 0, &ac_sid)` (`um\userenv.h:1403`); if it returns **`0x800700B7`** (`HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`), resolve the existing SID via `DeriveAppContainerSidFromAppContainerName(name, &ac_sid)` (`um\userenv.h:1555`). Free `ac_sid` via **`FreeSid(ac_sid)`** (not `LocalFree`) and remove temporary profiles with `DeleteAppContainerProfile(name)` (`um\userenv.h:1434`).
- **Process launch attributes (`kernel32.dll`, `[API]` / `[SDK]`):** Populate `SECURITY_CAPABILITIES` (`um\winnt.h:13084-13094`; `x86`: `16 B / align 4`, `x64`/`ARM64`: `24 B / align 8`: `AppContainerSid = ac_sid`, `Capabilities = NULL`, `CapabilityCount = 0`, `Reserved = 0`). Allocate an attribute list via the two-call `InitializeProcThreadAttributeList` pattern (first call returns `FALSE` with `ERROR_INSUFFICIENT_BUFFER = 122`), attach **`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (`0x00020009`)** via `UpdateProcThreadAttribute`, set `STARTUPINFOEXW.StartupInfo.cb = sizeof(STARTUPINFOEXW)` and `lpAttributeList`, and launch with `CreateProcessW(..., EXTENDED_STARTUPINFO_PRESENT = 0x00080000, ...)`. Every attribute value buffer (including `SECURITY_CAPABILITIES` and any handle array) **MUST remain alive** until `DeleteProcThreadAttributeList` completes.
- **External path resolution (`[API]`):** Resolve `<SessionId>` via `ProcessIdToSessionId(child_pid, &session_id)` (`kernel32.dll`) and `<AC-SID>` via `ConvertSidToStringSidW(ac_sid, &sid_str)` (`advapi32.dll`; free `sid_str` via `LocalFree`) to construct `\\.\pipe\Sessions\<SessionId>\AppContainerNamedObjects\<AC-SID>\<Name>`.
- **Binary & DLL file permissions (`[API]` / `[RECOMMENDED]`):** New Technology File System (NTFS) permissions on the AppContainer child executable and any non-system DLLs it loads **MUST** grant `S-1-15-2-1:(RX)` (Read and Execute to ALL APPLICATION PACKAGES), or the binary **SHOULD** statically link its runtime library (for example, MSVC `/MT`, Rust `+crt-static`, or static Go/Zig builds) so it depends strictly on OS system DLLs.

| `SECURITY_CAPABILITIES` Field (`um\winnt.h:13084`, `[SDK]`) | C Type | `x86` Offset (Size) | `x64`/`ARM64` Offset (Size) | Zero-Capability AC Value |
|---|---|---:|---:|---|
| `AppContainerSid` | `void *` (`PSID`) | `0x00` (`4`) | `0x00` (`8`) | Returned by `CreateAppContainerProfile` (freed with `FreeSid`) |
| `Capabilities` | `void *` (`PSID_AND_ATTRIBUTES`) | `0x04` (`4`) | `0x08` (`8`) | `NULL` (`0`) |
| `CapabilityCount` | `uint32_t` | `0x08` (`4`) | `0x10` (`4`) | `0` |
| `Reserved` | `uint32_t` | `0x0C` (`4`) | `0x14` (`4`) | `0` |
| **Total `sizeof`** | — | **`16 B` (align `4`)** | **`24 B` (align `8`)** | Must remain alive until `DeleteProcThreadAttributeList` |

```c
/* Spawning a Zero-Capability AppContainer child (userenv.lib + kernel32.lib). */
PSID ac_sid = NULL;
HRESULT hr = CreateAppContainerProfile(profile_name, L"Worker", L"Sandbox", NULL, 0, &ac_sid);
if (hr == (HRESULT)0x800700B7) { DeriveAppContainerSidFromAppContainerName(profile_name, &ac_sid); }
SECURITY_CAPABILITIES caps = { ac_sid, NULL, 0, 0 };
SIZE_T list_bytes = 0;
InitializeProcThreadAttributeList(NULL, 1, 0, &list_bytes); /* Fails ERROR_INSUFFICIENT_BUFFER (122) */
LPPROC_THREAD_ATTRIBUTE_LIST attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, list_bytes);
InitializeProcThreadAttributeList(attr_list, 1, 0, &list_bytes);
UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), NULL, NULL);
STARTUPINFOEXW si = { 0 };
si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
si.lpAttributeList = attr_list;
PROCESS_INFORMATION pi = { 0 };
CreateProcessW(exe_path, cmd_line, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi);
DeleteProcThreadAttributeList(attr_list); /* caps must stay alive until after this call */
HeapFree(GetProcessHeap(), 0, attr_list);
FreeSid(ac_sid); /* FreeSid (NOT LocalFree); call DeleteAppContainerProfile on teardown */
```

### 4.2 Eliminating the Public Namespace: `CreatePipe` vs. Pre-Connected Private Named Pipe Pair

**Contract (`[RECOMMENDED]` / `[API]`):** For parent-child workers, brokered plugins, and AppContainer / LPAC sandboxes, the strongest named pipe security posture is to **never expose a public `\Device\NamedPipe\` endpoint at all**.

| Property | `CreatePipe` (Anonymous Pipe, `um\namedpipeapi.h:27`) | Pre-Connected Private Named Pipe Pair |
|---|---|---|
| **Directionality** | Unidirectional only (`hReadPipe` + `hWritePipe`) | Full-duplex (`PIPE_ACCESS_DUPLEX`) or unidirectional |
| **Framing Mode** | Byte stream only (`PIPE_TYPE_BYTE`) | Message-framed (`PIPE_TYPE_MESSAGE \| PIPE_READMODE_MESSAGE`) or byte stream |
| **Async / Overlapped I/O** | **Unsupported** (no `FILE_FLAG_OVERLAPPED`; incompatible with I/O Completion Port [IOCP] async loops — see [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md)) | **Full `FILE_FLAG_OVERLAPPED`** (IOCP, thread pool I/O, and IoRing compatible) |
| **Public Squatting Surface** | Zero (unnamed kernel object) | **Zero** (random 128-bit name + `FIRST_PIPE_INSTANCE` + `nMaxInstances = 1` + self-only DACL, consumed before handoff) |
| **Client `SQOS` Exposure** | Zero | **Zero** (broker opens client end internally with `SECURITY_ANONYMOUS`) |
| **AppContainer / LPAC Reachability** | Works via handle inheritance / duplication | **Works identically** via handle inheritance / `DuplicateHandle` / broker IPC with zero global DACL relaxation |

```c
/* Pre-connected private Named Pipe pair (broker side; zero public squatting surface). */
HANDLE h_srv = CreateNamedPipeW(
    random_128bit_pipe_name,
    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
    1 /* nMaxInstances = 1 */, 65536, 65536, 0, &sa_self_only_non_inheritable);

SECURITY_ATTRIBUTES sa_child = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE /* for HANDLE_LIST */ };
HANDLE h_cli = CreateFileW(
    random_128bit_pipe_name, GENERIC_READ | GENERIC_WRITE, 0, &sa_child, OPEN_EXISTING,
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
/* h_srv is now directly connected (ConnectNamedPipe is unnecessary and returns 535). */
DWORD rd_mode = PIPE_READMODE_MESSAGE;
SetNamedPipeHandleState(h_cli, &rd_mode, NULL, NULL);
/* Hand off h_cli via PROC_THREAD_ATTRIBUTE_HANDLE_LIST (pass numeric (uintptr_t)h_cli to child), then: */
CloseHandle(h_cli); /* MANDATORY in broker so child exit triggers ERROR_BROKEN_PIPE (109) */
```

**Normative Pre-Connected Handle-Handoff Protocol (`[RECOMMENDED]` / `[API]` / `[OBSERVED]`):**
1. **Generate unguessable name:** Broker generates 16 bytes from the OS Cryptographically Secure Pseudorandom Number Generator (CSPRNG) via `BCryptGenRandom(NULL, raw16, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG)` (`0x00000002`, `shared\bcrypt.h:1683`, `[SDK]`, `bcrypt.dll` / `bcrypt.lib`) and formats a 32-character hex suffix (`\\.\pipe\priv-<32-hex-chars>`).
2. **Create single-instance self-only server end:** Broker calls `CreateNamedPipeW` with `PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS`, **`nMaxInstances = 1`**, and a self-only DACL **`D:(A;;GA;;;<BrokerSid>)`** (`bInheritHandle = FALSE`).
3. **Connect internally before spawning or handing off (`[OBSERVED]`):** Broker immediately calls `CreateFileW` on the same pipe name with `GENERIC_READ | GENERIC_WRITE`, `OPEN_EXISTING`, and `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`. This internal open transitions `h_srv` **directly into the connected state**—calling `ConnectNamedPipe(h_srv, ...)` is unnecessary and returns **`ERROR_PIPE_CONNECTED (535)`**. Call `SetNamedPipeHandleState(h_cli, &readmode_msg, NULL, NULL)` (`PIPE_READMODE_MESSAGE = 0x2`) if using message reads. Because `nMaxInstances = 1` is saturated and the DACL allows only `<BrokerSid>`, **no other process can connect to or squat the pipe name** at any point.
4. **Transfer only the connected client handle:**
   - *Child process spawn:* Attach **`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (`0x00020002`)** containing solely `&h_cli` (optionally paired with **`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (`0x00020009`)** in the same attribute list for AppContainer / LPAC children) via `UpdateProcThreadAttribute`, launch with `CreateProcessW(..., bInheritHandles = TRUE, EXTENDED_STARTUPINFO_PRESENT = 0x00080000, ...)`, and pass the numeric `(uintptr_t)h_cli` value to the child (for example via command-line argument or environment variable). Keep the `HANDLE` array buffer alive until `DeleteProcThreadAttributeList` completes, and never set `bInheritHandles = TRUE` without `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (which leaks unrelated inheritable handles into sandboxes).
   - *Existing worker process:* Duplicate `h_cli` into the target via `DuplicateHandle` (if the broker holds `PROCESS_DUP_HANDLE`, `0x0040`, `um\winnt.h:13880`) or pass it over an out-of-band handle-transfer channel.
5. **Close the broker's local client handle copy:** Immediately call `CloseHandle(h_cli)` in the broker once transfer completes so client crash or exit reliably tears down the pipe (`ERROR_BROKEN_PIPE = 109` on the broker's server end; see [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md)).

**Failure Modes & Traps:**
- *Forgetting to close the broker's duplicate of `h_cli`:* If the broker retains an open reference to the client end after spawning the child, the child's exit will **never** signal `ERROR_BROKEN_PIPE (109)` on the broker's server handle because one client handle remains alive inside the broker itself.
- *Using `CreatePipe` for IOCP event loops:* `CreatePipe` handles cannot use `FILE_FLAG_OVERLAPPED` and block worker threads synchronously; always use the pre-connected private Named Pipe pair for asynchronous IPC.

---

## 5. Security Constants & Hardening Checklist

### 5.1 Authoritative Windows SDK `10.0.28000.0` Security Constants

*(All constant values and header line numbers below are `[SDK]` from Windows SDK `10.0.28000.0` unless explicitly tagged `[API]`/`[OBSERVED]`/`[RECOMMENDED]`. For the complete DLL-to-symbol export map and import libraries, see [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §4.2 and [`03_specifications_and_references.md`](03_specifications_and_references.md) §1.4.)*

#### Access Masks & Pipe Policy

| Constant | Hex Value | SDK Header & Line | Security Role |
|---|---:|---|---|
| `FILE_READ_DATA` | `0x00000001` | `um\winnt.h:16618` | Read pipe data |
| `FILE_WRITE_DATA` | `0x00000002` | `um\winnt.h:16621` | Write pipe data |
| `FILE_CREATE_PIPE_INSTANCE` | `0x00000004` | `um\winnt.h:16626` | Create additional server instances (aliased to `FILE_APPEND_DATA`) |
| `FILE_READ_ATTRIBUTES` | `0x00000080` | `um\winnt.h:16638` | Query pipe handle state / attributes |
| `FILE_WRITE_ATTRIBUTES` | `0x00000100` | `um\winnt.h:16640` | Required for `SetNamedPipeHandleState` (e.g., `PIPE_READMODE_MESSAGE`) |
| Minimal Explicit Client Mask | `0x00000183` | Composite (`0x01\|0x02\|0x80\|0x100`) | Smallest explicit client `DesiredAccess` supporting `SetNamedPipeHandleState` |
| `FILE_GENERIC_READ` (`GR`) | `0x00120089` | `um\winnt.h:16644` | Standard read access (`READ_CONTROL \| SYNCHRONIZE \| 0x0089`) |
| `FILE_GENERIC_WRITE` (`GW`) | `0x00120116` | `um\winnt.h:16651` | Standard write access — **includes `0x0004` (`FILE_CREATE_PIPE_INSTANCE`)** |
| **Hardened Client Mask** | **`0x0012019B`** | Composite (`GRGW & ~0x0004`) | Blocks rogue `CreateNamedPipeW` (`5`); permits `CreateFileW(GR\|GW)` (`0`) |
| `GRGW` (`GR \| GW`) | `0x0012019F` | Composite | **Unsafe** for untrusted pipe clients (grants `0x0004`) |
| `FILE_ALL_ACCESS` (`FA` / `GA`) | `0x001F01FF` | `um\winnt.h:16642` | Server owner full access (includes `0x0004` + `WRITE_DAC` / `WRITE_OWNER`) |
| `FILE_FLAG_FIRST_PIPE_INSTANCE` | `0x00080000` | `um\winbase.h:150` | Fail closed (`5`) if pipe name already exists on instance #1 |
| `PIPE_ACCEPT_REMOTE_CLIENTS` | `0x00000000` | `um\winbase.h:344` | Default (unsafe for local IPC): allows SMB remote & loopback clients |
| `PIPE_REJECT_REMOTE_CLIENTS` | `0x00000008` | `um\winbase.h:345` | Pipe-wide (locked by instance #1): blocks SMB remote & loopback (`5`) |
| `SDDL_REVISION_1` | `1` (`0x00000001`) | `shared\sddl.h:41` | Revision parameter for `ConvertStringSecurityDescriptorToSecurityDescriptorW` |

#### SQOS & Token Inspection

| Constant | Value | SDK Header & Line | Security Role |
|---|---:|---|---|
| `SECURITY_ANONYMOUS` | `0x00000000` | `um\winbase.h:358` | `SecurityAnonymous (0) << 16`: server cannot open client token (`1347`) |
| `SECURITY_IDENTIFICATION` | `0x00010000` | `um\winbase.h:359` | `SecurityIdentification (1) << 16`: inspect token only; blocks object opens (`1346`) |
| `SECURITY_IMPERSONATION` | `0x00020000` | `um\winbase.h:360` | `SecurityImpersonation (2) << 16`: full local impersonation (default when SQOS omitted) |
| `SECURITY_DELEGATION` | `0x00030000` | `um\winbase.h:361` | `SecurityDelegation (3) << 16`: cross-machine delegation (avoid on local IPC) |
| `SECURITY_CONTEXT_TRACKING` | `0x00040000` | `um\winbase.h:363` | Dynamic context tracking (pre-`ReadFile` impersonation fails `1368`) |
| `SECURITY_EFFECTIVE_ONLY` | `0x00080000` | `um\winbase.h:364` | Exposes only currently enabled privileges/groups to server |
| `SECURITY_SQOS_PRESENT` | `0x00100000` | `um\winbase.h:366` | Activates `SECURITY_*` SQOS bits in `CreateFileW.dwFlagsAndAttributes` |
| `TOKEN_DUPLICATE` | `0x00000002` | `um\winnt.h:12374` | Token duplication right (fails `1346` with `OpenAsSelf = FALSE` under Identification) |
| `TOKEN_IMPERSONATE` | `0x00000004` | `um\winnt.h:12375` | Token impersonation right (fails `1346` with `OpenAsSelf = FALSE` under Identification) |
| `TOKEN_QUERY` | `0x00000008` | `um\winnt.h:12376` | Minimum access mask for `OpenThreadToken(..., OpenAsSelf = TRUE)` |
| `SECURITY_IMPERSONATION_LEVEL` | `0`..`3` | `um\winnt.h:12347` | `SecurityAnonymous = 0`, `SecurityIdentification = 1`, `SecurityImpersonation = 2`, `SecurityDelegation = 3` |
| `TokenImpersonationLevel` | `9` | `um\winnt.h:12465` | `TOKEN_INFORMATION_CLASS` returning `SECURITY_IMPERSONATION_LEVEL` |
| `TokenSecurityAttributes` | `39` | `um\winnt.h:12495` | `[SDK]` Enum constant (documented as `Reserved` in Learn `[API]`); `[OBSERVED]` returns `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` (`TSA://ProcUnique`) on Build `26300` |
| `TOKEN_SECURITY_ATTRIBUTE_TYPE_UINT64` | `0x00000002` | WDK / §3.2 ABI | `[OBSERVED]` `ValueType` for `TSA://ProcUnique` (`uint64_t[2]` under `TokenSecurityAttributes`, Build `26300`) |

#### Process DACL, Launch, AppContainer, & CSPRNG

| Constant | Hex Value | SDK Header & Line | Security Role |
|---|---:|---|---|
| `DACL_SECURITY_INFORMATION` | `0x00000004` | `um\winnt.h:13026` | `SecurityInfo` bit selecting only the object DACL in `GetSecurityInfo` / `SetSecurityInfo` |
| `SE_KERNEL_OBJECT` | `6` (`0x00000006`) | `um\accctrl.h:54` | `SE_OBJECT_TYPE` for `GetSecurityInfo` / `SetSecurityInfo` on process handles (`GetCurrentProcess()`) |
| `PROCESS_VM_READ` | `0x00000010` | `um\winnt.h:13878` | Memory-read right required by `GetModuleFileNameExW` (do **not** grant to sandboxes; fails `299` across `x86`→`x64` WoW64) |
| `PROCESS_DUP_HANDLE` | `0x00000040` | `um\winnt.h:13880` | Required for broker `DuplicateHandle` into an existing worker process |
| `PROCESS_QUERY_LIMITED_INFORMATION` | `0x00001000` | `um\winnt.h:13886` | Minimum access mask for `OpenProcess` + `QueryFullProcessImageNameW`; exempt from `NO_READ_UP`/`NO_WRITE_UP` MIC (requires `AC`/`RC` process-DACL ACE for sandboxed clients) |
| `EXTENDED_STARTUPINFO_PRESENT` | `0x00080000` | `um\winbase.h:698` | `CreateProcessW` flag enabling `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_LIST` |
| `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` | `0x00020002` | `um\winbase.h:3581` | Restricts handle inheritance strictly to an explicit `HANDLE[]` allowlist |
| `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` | `0x00020009` | `um\winbase.h:3600` | Launches child process inside an AppContainer (`SECURITY_CAPABILITIES`) |
| `BCRYPT_USE_SYSTEM_PREFERRED_RNG` | `0x00000002` | `shared\bcrypt.h:1683` | `BCryptGenRandom` flag for OS CSPRNG pipe-name generation (`bcrypt.dll`) |

### 5.2 Security-Relevant Win32 Error Codes & `HRESULT` Values

*(Numeric error codes and `HRESULT` mappings are `[SDK]` from `shared\winerror.h`; runtime triggers combine `[API]` contracts and `[OBSERVED]` Windows 11 Build `26300` behavior.)*

| Code | Symbolic Name | Trigger in Named Pipe Security Flows | Normative Handling |
|---:|---|---|---|
| `2` | `ERROR_FILE_NOT_FOUND` | Pipe does not exist, or Medium-IL client used `\\.\pipe\LOCAL\...` / sessionless path for an AppContainer pipe. | Verify pipe name and use `\\.\pipe\Sessions\<N>\AppContainerNamedObjects\<SID>\<Name>` for AppContainer pipes. |
| `5` | `ERROR_ACCESS_DENIED` | (a) `FILE_FLAG_FIRST_PIPE_INSTANCE` hit an existing/squatted pipe; (b) untrusted rogue `CreateNamedPipeW` blocked by `0x0012019B`; (c) SMB loopback blocked by `PIPE_REJECT_REMOTE_CLIENTS`; (d) `SetNamedPipeHandleState` called without `FILE_WRITE_ATTRIBUTES`; (e) AppContainer attempted global `CreateNamedPipeW`; (f) `OpenProcess(0x1000)` on a server whose process DACL lacks an `AC`/`RC` ACE (or a differently owned service); (g) restricted-token (`S-1-5-12`) client connecting to a pipe DACL missing an `RC` ACE. | On instance #1, abort (do not retry without `FIRST_PIPE_INSTANCE`). On `SetNamedPipeHandleState`, include `0x0100`. Add `(A;;0x0012019B;;;RC)` for restricted-token clients (§2.3). For client server verification, use §3.3 / §4.2. |
| `122` | `ERROR_INSUFFICIENT_BUFFER` | First size-query call to `GetTokenInformation` or `InitializeProcThreadAttributeList`. | Allocate the returned byte length and invoke the API a second time. |
| `231` | `ERROR_PIPE_BUSY` | All `nMaxInstances` slots are occupied (also blocks rogue `CreateNamedPipeW` when `nMaxInstances == 1`). | Clients back off / retry via `WaitNamedPipeW`; servers treat as pool exhaustion. |
| `299` | `ERROR_PARTIAL_COPY` | `x86` WoW64 client called `GetModuleFileNameExW` (requires `PROCESS_VM_READ`) against a 64-bit `x64` server process (`shared\winerror.h:2017`). | Use WoW64-safe `QueryFullProcessImageNameW` with `PROCESS_QUERY_LIMITED_INFORMATION (0x00001000)` (§3.3). |
| `535` | `ERROR_PIPE_CONNECTED` | Server called `ConnectNamedPipe` on an already-connected pipe (including after internal self-`CreateFileW` in §4.2). | Treat handle as connected (no IOCP completion packet is queued; see [`01_named_pipe_protocol_and_async_io.md`](01_named_pipe_protocol_and_async_io.md) §3.1). |
| `1346` | `ERROR_BAD_IMPERSONATION_LEVEL` | (a) Server called `OpenThreadToken(..., OpenAsSelf = FALSE)` under `SECURITY_IDENTIFICATION` with broader rights (`TOKEN_DUPLICATE`, `TOKEN_IMPERSONATE`) or a restrictive token DACL; (b) impersonated server attempted to open a securable object under `SECURITY_IDENTIFICATION` or `SECURITY_ANONYMOUS`. | Fix server to pass **`OpenAsSelf = TRUE`**; expected and desired defense against object-open abuse. |
| `1347` | `ERROR_CANT_OPEN_ANONYMOUS` | Server called `OpenThreadToken` while client connected with `SECURITY_SQOS_PRESENT \| SECURITY_ANONYMOUS`. | Reject unauthenticated client or require `SECURITY_IDENTIFICATION` on authenticated pipes. |
| `1368` | `ERROR_CANNOT_IMPERSONATE` | Server called `ImpersonateNamedPipeClient` before reading data on a dynamic-tracking connection (omitted `SECURITY_SQOS_PRESENT` or set `SECURITY_CONTEXT_TRACKING`). | Read at least one client frame before impersonating, or require static `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION`. |
| `0x800700B7` | `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` | `CreateAppContainerProfile` called for a profile name that already exists. | Resolve the existing SID via `DeriveAppContainerSidFromAppContainerName` (and clean up via `DeleteAppContainerProfile` on exit). |

### 5.3 Implementation & Audit Hardening Checklist

*(Consolidated `[RECOMMENDED]` hardening checklist grounded in `[SPEC]`/`[API]`/`[SDK]`/`[OBSERVED]` evidence across §1–§4.)*

1. **Instance #1 flags:** Set `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x00080000`) and `PIPE_REJECT_REMOTE_CLIENTS` (`0x00000008`) on instance #1; abort on `ERROR_ACCESS_DENIED (5)`.
2. **Authoritative instance #1 SD:** Pass the final explicit SDDL on instance #1; never expect instance #2's `lpSecurityAttributes` to restrict access.
3. **Eliminate `GRGW` (`0x0004`) on client ACEs:** Replace `GRGW` with **`0x0012019B`** for `AU`, `AC` (`S-1-15-2-1`), `RC` (`S-1-5-12`, when serving `CreateRestrictedToken` sandboxes), and any opt-in LPAC (`S-1-15-2-2`) entries; never use `(D;;0x0004;;;WD)` as a patch over `GRGW`.
4. **Isolate server owner SID for cross-IL pipes:** Run multi-instance `S:(ML;;NW;;;LW)` servers under `NT SERVICE\<Name>` (`S-1-5-80-...`) or `LOCAL SYSTEM` rather than an interactive user account with `(A;;GA;;;<OwnerSid>)` whenever unrestricted same-user Low-IL processes must be blocked from creating rogue instances.
5. **Exclude LPAC by default:** Omit `S-1-15-2-2` unless specifically required for headless sandboxes.
6. **Always pass `SECURITY_SQOS_PRESENT` on clients:** Use `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (plus optional `SECURITY_EFFECTIVE_ONLY`) when the server authenticates clients, or `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` otherwise.
7. **Always pass `OpenAsSelf = TRUE` on servers (and pin OS threads in M:N runtimes):** Use `ImpersonateNamedPipeClient` → `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken)` → `RevertToSelf()` (fail-fast if `RevertToSelf` returns `FALSE`), pinning the OS thread (e.g., Go `runtime.LockOSThread()`) across the entire bracket in M:N runtimes.
8. **Attribute quotas with `TSA://ProcUnique` & guard `TokenIsAppContainer == 0`:** Key per-process quotas on `TokenSecurityAttributes` (`[API]` `Reserved`; `[OBSERVED]` `TSA://ProcUnique`, `uint64_t[2]` on Build `26300`), never on rotating `TokenStatistics.TokenId` or TOCTOU-prone raw PIDs; whenever `TokenIsAppContainer == 0` is used to grant non-AppContainer privileges, also verify the token is not `SecurityIdentification` (`[API]`).
9. **Protect broker connections into AppContainers:** When connecting to `\\.\pipe\Sessions\<N>\AppContainerNamedObjects\<AC-SID>\<Name>`, always pass `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`.
10. **Verify unbrokered Medium-IL servers via `0x00001000` process DACL + `QueryFullProcessImageNameW`:** When AppContainer or restricted-token clients must verify an unbrokered non-service Medium-IL server by executable path, relax strictly `PROCESS_QUERY_LIMITED_INFORMATION (0x00001000)` for `S-1-15-2-1` (`AC`, plus `S-1-5-12` `RC` as needed) on the server's own process kernel object DACL via `GetSecurityInfo` + `SetEntriesInAclW` + `SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, ...)`, query the image path with WoW64-safe `QueryFullProcessImageNameW` (never `GetModuleFileNameExW`), and abort before `WriteFile` on mismatch.
11. **Prefer pre-connected private handle handoff for parent-child & sandbox IPC:** Create a `nMaxInstances = 1`, self-only DACL, `PIPE_TYPE_MESSAGE | FILE_FLAG_OVERLAPPED` pipe, connect internally with `SECURITY_ANONYMOUS`, transfer only the client handle via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` or `DuplicateHandle`, and close the broker's local client handle copy.
