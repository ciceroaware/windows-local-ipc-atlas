[← Windows Local IPC Atlas](README.md)

# Motivation

> *Many constraints discovered late in a software project were already present before the first line of code was written.*

This engineering atlas explores two foundational Windows local Inter-Process Communication (IPC) transports side by side: **Windows Local Remote Procedure Call (RPC)** over `ncalrpc` (Advanced Local Procedure Call [ALPC]) with its Distributed Computing Environment (DCE) Network Data Representation (NDR) / NDR64 stub Application Binary Interface (ABI), and **Windows Named Pipes** over the Named Pipe File System (`npfs.sys`). Rather than packaging one fixed library, it organizes the OS constraints, failure modes, architectural questions, and verification playbooks needed to design and implement either transport independently in any language.

---

## 1. Discovering Constraints Before Implementing a Solution

Establishing basic IPC between two Windows processes is straightforward. The engineering difficulty emerges when multiple system requirements must be satisfied **simultaneously**:

- **Cross-architecture and cross-boundary communication:** `x64`, `ARM64`, `ARM64EC`, and `x86` Windows 32-bit on Windows 64-bit (WoW64) clients communicating across High/Medium/Low Integrity Levels (IL), Restricted Tokens (`S-1-5-12`), and AppContainer sandboxes.
- **Mutual authentication and identity control:** Establishing both client identity and server identity without relying on spoofable Process Identifiers (PIDs), dynamic endpoint registration races, or rogue pipe-instance squatting.
- **OS handle transfer and exact access narrowing:** Passing kernel handles across process boundaries (via `[system_handle]` in `ncalrpc` or `DuplicateHandle` / pre-connected pipe handoff) without leaking write or `WRITE_DAC` escalation paths.
- **Bounded waiting on latency-sensitive threads:** Enforcing hard deadlines even when transport timeout options are ignored by the runtime (`RPC_C_OPT_CALL_TIMEOUT`) or overloaded by sentinel values (`WaitNamedPipeW`).
- **Recovery from unexpected process termination:** Reclaiming server-side sessions, parked asynchronous calls, and pipe instances deterministically when a peer crashes or is terminated.
- **Safe cancellation of stateful operations:** Avoiding use-after-free, double-completion undefined behavior, and First-In, First-Out (FIFO) wire desynchronization when cancellation races with normal completion.
- **Independent upgrades and host-process constraints:** Supporting side-by-side binary updates and in-process host-injected Dynamic-Link Libraries (DLLs) without destabilizing arbitrary third-party host processes.

An architecture that works cleanly in a two-process proof of concept can require fundamental redesign once these constraints interact. This investigation originally grew out of an interest in IPC architectures for Windows Input Method Editors (IMEs), where nearly all of these constraints converge simultaneously. Examining Windows Local RPC (`ncalrpc`) and Windows Named Pipes (`npfs.sys`) side by side reveals how each transport resolves—or relocates—those same underlying OS trade-offs.

---

## 2. Knowing What to Verify

> *Knowing what to verify is itself a form of engineering knowledge.*

Given a sufficiently specific question about Windows local IPC, an engineer can usually answer it by consulting published specifications, inspecting Windows Software Development Kit (SDK) headers, examining Microsoft Interface Definition Language (`midl.exe`) output, or running a focused probe.

**Knowing which questions to ask before committing to an architecture is considerably harder.** For example:

- *(`ncalrpc`)* What happens to a `[context_handle]` rundown when its client terminates while an `[async]` RPC is still parked on the same ALPC association?
- *(`ncalrpc`)* Does `RpcServerRegisterIf3`'s `MaxRpcSize` bound zero-copy ALPC `[in]` payloads on `ncalrpc`, or is it silently ignored?
- *(`ncalrpc`)* Can a same-user caller escalate an unnamed `"D:"` (empty Discretionary Access Control List [DACL]) shared-memory section passed as a `SECTION_MAP_READ`-only handle?
- *(Named Pipes)* Does granting `GRGW` (`FILE_GENERIC_READ | FILE_GENERIC_WRITE = 0x0012019F`) on a Named Pipe DACL allow an unprivileged AppContainer to create a rogue server instance #2 and Man-in-the-Middle (MITM) clients?
- *(Named Pipes)* On an I/O Completion Port (IOCP) handle with `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` enabled, does a synchronous `ERROR_MORE_DATA (234)` read suppress the completion packet, or does `STATUS_BUFFER_OVERFLOW` still queue one?
- *(Named Pipes)* What happens when a server calls `DisconnectNamedPipe` immediately after writing a final response, or reuses a duplex pipe after aborting an in-flight read with `CancelIoEx`?
- *(Both transports)* How does server identity (per-user process vs. per-service Virtual Account) reshape endpoint ownership, mutual authentication, Restricted Token / AppContainer access, and PID-reuse-immune peer tracking (`TSA://ProcUnique`)?

This atlas therefore aims to make four distinct contributions:

| Contribution | What It Provides |
|---|---|
| **Discovery** | Surfacing under-documented `ncalrpc` / ALPC and `npfs.sys` interactions, access-control traps, async teardown races, and ABI edge cases. |
| **Consolidation** | Bringing together facts scattered across `[MS-RPCE]`, `[MS-FSCC]`, `[MS-DTYP]`, Microsoft Learn, SDK headers, `midl.exe` output, and external security research. |
| **Problem Formulation** | Making architectural questions and failure modes explicit before code is written (see [`winrpc_ncalrpc/DESIGN_QUESTIONS.md`](winrpc_ncalrpc/DESIGN_QUESTIONS.md) and [`named_pipe/DESIGN_QUESTIONS.md`](named_pipe/DESIGN_QUESTIONS.md)). |
| **Design Space Exploration** | Mapping composable primitives and their mutual constraints across transports so engineers can choose trade-offs intentionally. |

Even where an individual build-specific observation later changes or requires correction, the **problem formulation** and **design space** retain lasting value: they tell future implementers which assumptions must be tested independently and which architectural decisions depend on the outcome.

---

## 3. Preserving Design Freedom Without Freezing Decisions

A reusable library necessarily freezes a particular set of engineering decisions: programming language, transport selection, error-handling model (Structured Exception Handling [SEH] vs. `[comm_status]`/`[fault_status]`), asynchronous I/O engine (IOCP, `PTP_IO`, `CreateIoRing`, or event multiplexing), custom memory allocator strategy, DLL unload vs. module-pinning policy, and deployment topology.

Yet the underlying OS and ABI knowledge acquired while building such a library remains valuable even when those specific library choices are unsuitable for another application—for example, a `CGO_ENABLED=0` Go CLI tool, a Rust service, a C# Native Ahead-of-Time (AOT) client, or a lean C host-injected DLL.

This atlas attempts to preserve that knowledge **at the ABI and contract layer**, keeping implementation freedom in the reader's hands while recording concrete, stress-tested reference patterns (`[RECOMMENDED]`) clearly separated from normative specifications (`[SPEC]`, `[API]`, `[SDK]`), compiler-internal output (`[MIDL]`), and build-specific observations (`[OBSERVED]`)—see [Evidence Classification](README.md#evidence-classification).

---

## 4. Coding Agents as Readers

A parallel motivation is the growing ability of automated coding agents to generate substantial systems software directly from technical documentation.

Rapid code generation changes the economics of engineering risk: an agent can assemble a working prototype in minutes while overlooking a subtle OS or security constraint that invalidates the entire architecture once integrated. Fast implementation makes it surprisingly easy to invest deeply in an unviable design.

One working hypothesis behind this project is that **supplying explicit ABI contracts, known failure modes, provenance boundaries, and independent verification playbooks up front** substantially reduces wasted exploration and silent architectural bugs—for both human engineers and coding agents.

During the preparation of this atlas, intermediate drafts were repeatedly tested by giving coding agents blind cross-language implementation and security tasks (across C, C++, Go, and C#). Their misunderstandings, missing-constant lookups, empirical discrepancies, and design hesitations directly shaped the structure, checklists, and provenance labels across both modules.

That experience leaves a broader open question that extends well beyond Windows local IPC:

> **What is the appropriate unit of reuse for software engineering knowledge in the age of coding agents?**

Is it a finished library, a formal specification, a set of falsifiable claims tagged by evidence tier, an executable verification oracle, or an organized catalog of design questions? Windows Local RPC (`ncalrpc` / ALPC) and Windows Named Pipes (`npfs.sys`) serve here as a concrete, demanding, side-by-side testbed for exploring that question.
