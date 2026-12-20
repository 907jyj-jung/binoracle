# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.3.x` (latest `main`) | ✅ |
| `< 0.3.0` | ❌ (please upgrade to `0.3.x`) |

## Security Architecture & Scope

We treat security issues seriously across all components of `binoracle`:

- **Binary Parsers & WASM Decoder (`src/wasm-decoder.ts`, `src/forensics.ts`):** Bounds checks, LEB128 overflow limits, and crash/OOM resistance on malformed `.wasm`, PE, ELF, and Mach-O inputs.
- **Oracle Candidate Execution (`src/oracle.ts`):** Candidates run in a `node:vm` context with a minimal global surface, `codeGeneration: { strings: false, wasm: false }` (blocking dynamic `eval`/`new Function` codegen), and strict compile/call timeouts. **Important:** `node:vm` is **not** a security sandbox against deliberately hostile JavaScript — when analyzing untrusted binaries or untrusted third-party candidates, always run `binoracle` inside an OS-level container or VM boundary (see [`THREAT_MODEL.md`](THREAT_MODEL.md)).
- **Local Workbench HTTP Server (`src/workbench-ui.ts`):** Loopback-only (`127.0.0.1`) binding, 5 MB payload cap, and CSRF `Origin`/`Host` enforcement on `POST` endpoints (`/api/upload`, `/api/prove`, `/api/cegis-demo`).
- **Live Browser Workbench (`docs/index.html`):** Client-side XSS/DOM injection hygiene and browser-local execution.
- **CEGIS API Key Handling (`src/cegis.ts`):** Ensuring provider keys are never persisted to disk, logs, or API responses.

## Reporting a Vulnerability

Please **do not** open a public GitHub Issue for undisclosed security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Security" → "Report a vulnerability") on **[907jyj-jung/binoracle](https://github.com/907jyj-jung/binoracle/security/advisories/new)**.

Please include:
1. A concise description of the issue and potential impact.
2. Minimal reproduction steps, input sample (`.wasm` / candidate JS / HTTP request), or proof-of-concept.
3. Suggested mitigation (optional).

We aim to acknowledge reports within 48 hours and publish a fix promptly once verified.
