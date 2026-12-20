# Architecture — `binoracle`

`binoracle` is a **zero-dependency (`"dependencies": {}`) WebAssembly reverse-engineering, binary forensics, and CEGIS differential equivalence verification engine** written in strict TypeScript. The analysis core is compiled for both **Node.js CLI / MCP / local HTTP workbench** (`dist/`) and the **100% client-side Browser WASM Workbench** deployed on GitHub Pages (`https://907jyj-jung.github.io/binoracle/`).

---

## System Pipeline

```mermaid
flowchart TD
    IN["Input Binary<br/>(.wasm / PE / ELF / Mach-O)"] --> FOR["Forensics & Entropy<br/>src/forensics.ts<br/>Format · Sections · Shannon Entropy · Strings · Hex"]
    IN --> DEC["From-Scratch WASM Decoder<br/>src/wasm-decoder.ts<br/>LEB128 · Multi-Section · Globals · .rodata · ~150+ Opcodes"]

    DEC --> LIFT["Symbolic Stack-to-JS Lifter<br/>src/wasm-lifter.ts<br/>Temp-Materialization Aliasing · ~85+ Lifted Opcodes · Fingerprints"]
    DEC --> CFG["Basic-Block CFG Engine<br/>src/cfg.ts<br/>Cyclomatic Complexity · JSON / Mermaid / DOT / SVG"]
    DEC --> DIFF["BinDiff Structural + Semantic Differ<br/>src/binary-diff.ts<br/>Opcode Bigram Jaccard + V8 Semantic Diff"]

    LIFT --> ORACLE["Differential Equivalence Oracle<br/>src/oracle.ts<br/>Native V8 WebAssembly.Instance vs Hardened node:vm<br/>1,000+ Typed Vectors · Trap Equivalence · Linear Memory Diff"]
    ORACLE --> SHRINK["Counterexample Shrinker<br/>Unit Probes + Binary-Search Delta Minimization"]

    SHRINK -->|"Shrunken Counterexamples<br/>+ Diagnostic Hints"| CEGIS["CEGIS Synthesis Loop<br/>src/cegis.ts<br/>Grok / Claude / GPT / Gemini"]
    CEGIS -->|"Repaired JS Candidate"| ORACLE

    ORACLE --> SURFACES
    CFG --> SURFACES
    DIFF --> SURFACES
    FOR --> SURFACES

    subgraph SURFACES["Runtime Interfaces"]
        CLI["CLI (src/cli.ts)"]
        MCP["5-Tool Stdio MCP (src/mcp-server.ts)"]
        LOCAL_UI["Local HTTP Workbench (src/workbench-ui.ts)<br/>127.0.0.1 + CSRF Origin Lock"]
        WEB_UI["Live Browser WASM Workbench<br/>https://907jyj-jung.github.io/binoracle/"]
    end
```

---

## Core Subsystems

### 1. Multi-Format Forensics (`src/forensics.ts`)
- Identifies `PE32`, `PE32+`, `ELF32`, `ELF64`, `Mach-O`, and `WASM` via magic headers without external parsers.
- Extracts architecture, entry point, per-section offsets/sizes, ASCII strings, canonical hex dumps, and SHA-256 digests.
- Computes per-section **Shannon entropy (`0.0–8.0 bits/byte`)** and flags suspected packed/encrypted sections (`entropy >= 7.0` and `size >= 256 bytes`).

### 2. From-Scratch WebAssembly Binary Decoder (`src/wasm-decoder.ts`)
- Implements a strict bounds-checked `BinaryCursor` supporting unsigned/signed LEB128 (`u32`, `i32`, `i64` BigInt) with overflow guards (`> 35` bits for 32-bit, `> 70` bits for 64-bit) and little-endian IEEE-754 `f32`/`f64`.
- Parses standard WebAssembly sections including `custom`, `type`, `import`, `function`, `table`, `memory`, **`global`** (mutable/immutable global declarations + constant initializers), `export`, `start`, `element`, `code`, and **`data`** (`.rodata` active linear-memory data segments).
- Disassembles **~150+ opcodes**, covering `i32`, `i64`, `f32`, `f64`, signed/unsigned loads and stores, memory sizing/growth, structured control flow (`block`, `loop`, `if`, `else`, `end`, `br`, `br_if`, **`br_table`**), globals, calls, and **`0xfc` prefix instructions** (saturating float-to-int truncations and bulk-memory operations).

### 3. Symbolic Stack-to-JS Lifter & Temp-Materialization Aliasing Rules (`src/wasm-lifter.ts`)
- Symbolically evaluates the WebAssembly operand stack into clean, readable JavaScript across **~85+ lifted opcodes**:
  - **Exact Numeric Semantics:** `Math.imul`, `| 0`, `>>> 0`, `Math.trunc` for `i32`; `BigInt.asIntN(64, ...)` / `BigInt.asUintN(64, ...)` with 63-bit shift masking for `i64`; `Math.fround` for `f32`; IEEE-754 `Number` for `f64`.
  - **Linear Memory & `.rodata`:** Emits a `mem` (`Uint8Array`) + lazy `DataView` backing buffer supporting byte/word loads and stores, initialized with active `.rodata` data segments when present.
  - **Structured Control Flow & Globals:** Lowers `block`, `loop`, `if`/`else`, `br`, `br_if`, `br_table`, and module globals into labeled JavaScript blocks/loops/switches.
  - **Algorithmic Fingerprinting:** Matches canonical constants and instruction idioms for FNV-1a, MurmurHash3, SplitMix64, ARX cipher rounds, linear-memory XOR stream ciphers, Euclidean GCD loops, conditional range clamping, and FP numerical kernels.

#### Temp-Materialization Aliasing Rules
A classic bug in naive symbolic stack lifters occurs when an expression referencing a mutable local, global, or linear-memory slot remains unevaluated on the symbolic stack while a subsequent instruction mutates that storage before the earlier value is consumed:

```wat
local.get 0          ;; pushes expression referencing p0 onto symbolic stack
i32.const 1
local.set 0          ;; MUTATES p0!
local.get 0          ;; pushes new p0
i32.add              ;; must add (OLD p0) + (NEW p0), NOT (NEW p0) + (NEW p0)!
```

`binoracle`'s lifter enforces **aliasing-safe temp materialization**:
1. Before emitting any mutating instruction (`local.set`, `local.tee`, `global.set`, `*.store*`, or `call`), the lifter scans the active symbolic operand stack for any queued expression that references the mutated local, global, or memory buffer.
2. Every aliased stack entry is immediately materialized into a fresh immutable SSA-like temporary (`const t_N = <expr>;`) emitted *before* the mutation, and its stack slot is replaced by `t_N`.
3. Subsequent consumers read `t_N` (the exact pre-mutation snapshot), preserving strict WebAssembly stack evaluation order without bloating unaffected pure expressions.

### 4. Hardened Differential Equivalence Oracle (`src/oracle.ts`)
- **Reference Execution:** Instantiates the original opaque `.wasm` binary natively in V8 (`WebAssembly.Module` + `WebAssembly.Instance`), initializing any `.rodata` segments and module globals.
- **Candidate Execution:** Compiles and invokes the JavaScript candidate inside a `node:vm` context configured with a null-prototype sandbox (zero host-realm objects passed in), **`codeGeneration: { strings: false, wasm: false }`** (blocking dynamic `eval`/`new Function` codegen inside candidates), **`microtaskMode: "afterEvaluate"`** (draining `Promise` microtasks inside the timeout), immutable prelude bindings, primitive-only length-prefixed IPC (no mutable `globalThis.__bo_*` slots), batched execution (50 vectors/batch, `250ms` timeout), and single-vector fallback (`100ms` timeout).
- **1,000+ Adversarial Typed Vectors:** Combines deterministic corner cases (`0`, `±1`, `±2`, `INT32_MIN/MAX`, `2^53 ± 1` IEEE-754 precision cliffs, `INT64_MIN/MAX`, `-0`, `NaN`) with deterministic xorshift32 fuzzing and deterministically seeded linear memory buffers.
- **Trap-Equivalence Checking:** Compares trap behavior explicitly — if WASM traps (e.g., division by zero, `INT_MIN / -1`, `unreachable`, out-of-bounds memory access) and the candidate throws a matching trap, the vector is treated as trap-equivalent; if only one side traps while the other returns a value, the oracle reports a concrete divergence counterexample.
- **QuickCheck-Style Counterexample Shrinking (`shrinkCounterexample`):** When a vector diverges, the shrinker probes unit values (`0`, `1`, `-1`, `2`, `-2`) and performs exact binary search over `i32`/`i64` ranges to isolate the smallest reproducing counterexample alongside first-byte memory divergence (`offset`, expected vs. actual byte) and diagnostic hints.

### 5. Control-Flow Graph (`src/cfg.ts`)
- Builds Basic Blocks (`entry`, `loop_header`, `branch`, `body`, `exit`) and typed edges (`fallthrough`, `branch_true`, `branch_false`, `loop_back`, `exit`) directly from decoded WASM instructions.
- Computes McCabe cyclomatic complexity (`1 + branches + loops`), nesting depth, loop/branch counts, and memory operation counts.
- Renders zero-dependency **JSON**, **Mermaid**, **Graphviz DOT**, and dark-mode **SVG** graphs.

### 6. BinDiff Structural + Semantic Binary Differ (`src/binary-diff.ts`)
- Aligns functions across two `.wasm` binaries, computes **opcode-bigram Jaccard similarity**, and executes matching exported functions differentially in V8 to classify each function as:
  - `identical`, `added`, `removed`, `modified_equivalent` (different bytecode, matching V8 semantics across fuzz vectors), or `modified_divergent` (with shrunken counterexample).

### 7. Browser Engine & Workbench Surfaces (`docs/` + `src/workbench-ui.ts`)
- **Live Client-Side Browser WASM Workbench (`https://907jyj-jung.github.io/binoracle/`):** Runs the compiled zero-dependency TypeScript decoder, symbolic lifter, CFG SVG renderer, and native browser `WebAssembly.Instance` differential oracle entirely client-side — users can inspect built-in challenges or drag-and-drop any `.wasm` binary with zero server upload.
- **Local Node HTTP Workbench (`binoracle ui`):** Serves the interactive workbench strictly on `127.0.0.1` with a **CSRF `Origin`/`Host` lock**, nonce-locked CSP and `nosniff`/`DENY` headers, `DOMParser` SVG sanitization, 5 MB payload cap (HTTP `413`), and HTTP `400` on invalid JSON.
- **5-Tool Stdio MCP Server (`binoracle mcp`):** Exposes `inspect_binary`, `disassemble_and_lift_wasm`, `prove_equivalence`, `build_wasm_cfg`, and `diff_wasm_binaries` over JSON-RPC 2.0 stdio.
