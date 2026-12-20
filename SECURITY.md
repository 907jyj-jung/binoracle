# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v0.1.0` (latest `main`) | ✅ |

## Security Scope

We treat security issues seriously, especially around:
- WASM bytecode decoder bounds checks, PE/ELF/Mach-O header parsing, isolated `node:vm` equivalence execution, Workbench HTTP endpoints, and CEGIS API key handling.

## Reporting a Vulnerability

Please **do not** open a public GitHub Issue for undisclosed security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Security" → "Report a vulnerability") on [907jyj-jung/binoracle](https://github.com/907jyj-jung/binoracle/security/advisories/new).

Include:
1. A concise description of the issue and potential impact.
2. Minimal reproduction steps, input sample, or proof-of-concept.
3. Suggested mitigation (optional).

We aim to acknowledge reports within 48 hours and publish a fix promptly once verified.
