# Threat Model & Verification Guarantees — `binoracle`

This document states `binoracle`'s exact security boundaries, runtime hardening controls, and the honest mathematical distinction between **differential equivalence verification** and **SMT formal equivalence proofs**.

---

## 1. Security Model & Trust Boundaries

```mermaid
flowchart LR
    BIN["Untrusted Binary /<br/>Candidate JS"]
    PARSERS["Static Parsers<br/>(Forensics, Decoder,<br/>Lifter, CFG)"]
    ORACLE["Differential Oracle<br/>V8 WebAssembly.Instance +<br/>Hardened node:vm"]
    HTTP["Local Workbench HTTP<br/>127.0.0.1 + CSRF Origin Lock"]
    LLM["Optional CEGIS LLM API<br/>(Grok / Claude / GPT / Gemini)"]

    BIN -->|"Bounds-checked read"| PARSERS
    BIN -->|"Executed during<br/>differential check"| ORACLE
    HTTP -->|"Same-origin POST only<br/>(<= 5MB)"| ORACLE
    PARSERS -.->|"Disassembly + Lifted JS<br/>+ Counterexamples"| LLM
```

### A. Running Untrusted JavaScript Candidates (`node:vm` Hardening & OS Sandbox Requirement)
During differential verification (`binoracle prove`, `binoracle cegis`, `binoracle ui`, or MCP `prove_equivalence`), `src/oracle.ts` executes the JavaScript candidate against V8 `WebAssembly.Instance`.

**Controls implemented in `src/oracle.ts`:**
- Null-prototype `vm` context (`Object.create(null)`) with zero host-realm objects or handles passed in (candidates execute against VM-realm intrinsics only — no `process`, `require`, `fs`, or `fetch`).
- `vm.createContext(sandbox, { codeGeneration: { strings: false, wasm: false }, microtaskMode: "afterEvaluate" })` to block dynamic `eval()` / `new Function()` string-to-code compilation AND ensure queued `Promise` microtasks drain **inside** the evaluation timeout.
- Immutable lexical prelude binding (random per-context identifier) with captured pristine intrinsics and **zero mutable `globalThis.__bo_*` IPC**: inputs are serialized as inline JS literals and outputs cross the VM→host boundary strictly as a length-prefixed primitive string.
- Strict script compilation (`250ms`), batched evaluation (`250ms` per batch of 50 vectors), and single-vector fallback (`100ms`) timeouts to stop infinite loops.

**Honest Security Caveat (Read Before Analyzing Hostile Inputs):**
> Per the official Node.js security documentation, **`node:vm` is NOT a security boundary** against deliberately hostile or adversarial JavaScript. Prototype-chain / host-object / V8 engine escape techniques can break out of `vm` contexts. Likewise, instantiating an untrusted `.wasm` binary invokes the host V8 WebAssembly compiler/runtime.
>
> **Operational Requirement:** Whenever analyzing untrusted third-party binaries or hostile/unreviewed JavaScript candidates, run `binoracle` inside a real OS isolation boundary (e.g., rootless container with `--network=none --read-only`, gVisor/Firecracker microVM, or dedicated disposable VM).

### B. Local Workbench HTTP Server (`src/workbench-ui.ts`)
- Binds exclusively to IPv4 loopback (`127.0.0.1`), never `0.0.0.0`.
- Enforces a **CSRF `Origin` / `Host` lock** on state-changing `POST` endpoints (`/api/upload`, `/api/prove`, `/api/cegis-demo`) so arbitrary websites open in the developer's browser cannot upload binaries or trigger candidate code execution on `127.0.0.1:4848`.
- Enforces a 5 MB request body limit (HTTP `413` on overflow, HTTP `400` on invalid JSON), escapes all 5 XML/HTML metacharacters (`&`, `<`, `>`, `"`, `'`), sanitizes rendered SVG via `DOMParser`, and emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and nonce-locked `Content-Security-Policy` headers.

### C. Live Client-Side Browser Workbench (`https://907jyj-jung.github.io/binoracle/`)
- Executes 100% client-side inside the browser's native process and origin sandbox using browser-native `WebAssembly.Instance`.
- Uploaded `.wasm` binaries never leave the user's browser and are never transmitted to any remote server.

### D. Binary Parser & Decoder Resilience
- `BinaryCursor` in `src/wasm-decoder.ts` bounds-checks every byte/slice read, caps LEB128 shift widths (`<= 35` bits for `u32`/`i32`, `<= 70` bits for `i64`), caps total function locals (`MAX_TOTAL_LOCALS = 50_000`) to prevent pre-auth OOM DoS, and rejects invalid constant-expression opcodes, invalid Section 11 data segment flags (`> 2`), and invalid negative `s33` blocktypes.
- `src/forensics.ts` validates header offsets and section bounds before reading PE32/PE32+, ELF32/ELF64, or Mach-O tables.

### E. CEGIS LLM API Key Hygiene (`src/cegis.ts`)
- Provider API keys (`XAI_API_KEY`, `GROK_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`) are read only when invoking live `binoracle cegis`, transmitted solely over HTTPS to the selected provider endpoint, and never written to disk, JSON reports, or Workbench responses.

---

## 2. Verification Guarantee: Differential Testing vs. SMT Formal Proofs

`binoracle` makes an explicit, honest distinction between **Differential Equivalence Verification** and **Formal SMT Equivalence Proofs**:

| Dimension | `binoracle` Differential Oracle | SMT Formal Prover (e.g., Z3 / Alive2 / Coq) |
| :--- | :--- | :--- |
| **Method** | Executes native V8 WASM vs. JS candidate on 1,000+ adversarial corner cases + xorshift32 fuzz vectors + trap & linear-memory checks | Encodes semantics as first-order logic / bitvector constraints over the entire input domain (`2^64`, `2^128`, ...) |
| **Soundness of Counterexamples** | **100% sound concrete witness** — every reported divergence is directly observed in V8 | Sound (modulo model accuracy) |
| **Completeness ("Equivalent" Verdict)** | **Bounded empirical confidence** over tested vectors — **NOT** a mathematical proof over all `2^64` inputs | Universal mathematical proof (when solver terminates) |
| **Loops, Hashes & Ciphers** | Verifies in `<200ms` (FNV-1a, SplitMix64, ARX, XOR memory loops) | Frequently times out or requires manual loop invariants |

**What this means in practice:**
- A pathological "point bug" (for example, `if (x === 0x123456789abcdef0n) return 0n;` where the magic constant is neither in the corner-case set nor hit by the fuzz sample) can pass 1,000 differential vectors undetected.
- Conversely, real-world decompilation errors produced by LLMs (missing `Math.imul`, missing `| 0` or `BigInt.asIntN(64, ...)`, signed vs. unsigned right shift or remainder, wrong operator precedence, stack-aliasing bugs, linear-memory off-by-one writes, or asymmetric traps) manifest across wide equivalence classes and are caught, shrunk, and repaired in milliseconds.
- When universal mathematical assurance is required (e.g., safety-critical avionics or cryptographic library verification), pair `binoracle` with a dedicated SMT/formal verifier.

---

## 3. Known Limitations & Non-Goals

- **WASI / Imported Host Functions:** Differential execution targets self-contained exported WASM functions without arbitrary WASI syscalls or stateful host imports.
- **Opcode Coverage:** The decoder covers **~150+ opcodes** and the symbolic lifter covers **~85+ opcodes** (including `i32`, `i64`, `f32`/`f64`, linear memory, globals, `.rodata`, `0xfc` ops, and `br_table`). SIMD (`v128`), WebAssembly threads/atomics, reference types (`funcref`/`externref`), and GC/exception-handling proposals are not yet lifted.
- **Native Architectures (PE / ELF / Mach-O):** PE, ELF, and Mach-O binaries receive header, section, Shannon entropy, string, and hex forensics only — instruction disassembly, CFG, and differential lifting currently target WebAssembly binaries.
