# AGENTS.md — binoracle

> Zero-dependency binary reverse engineering engine & CEGIS differential equivalence prover: from-scratch WebAssembly 1.0 decoder/symbolic lifter, PE/ELF Shannon entropy forensics, 1,000-vector V8 equivalence oracle, and counterexample-guided AI decompilation for Grok, Claude, GPT, and Gemini.

## Build & Verification Commands
- Install: `npm ci`
- Typecheck: `npm run typecheck`
- Test: `npm test`
- Build: `npm run build`

## Repository Rules
- Run both typecheck and tests before declaring any task complete.
- Preserve strict TypeScript compilation (`strict: true`, `noUncheckedIndexedAccess: true`).
- Never delete or `.skip` failing tests to pass verification.
- Keep `llms.txt` and `README.md` accurate whenever CLI commands or exported APIs change.
