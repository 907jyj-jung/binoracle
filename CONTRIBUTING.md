# Contributing to binoracle

Thank you for your interest in contributing to **binoracle**! Every bug report, test case, architecture proposal, and pull request helps make this project sharper and more reliable.

## Local Development Setup

```bash
git clone https://github.com/907jyj-jung/binoracle.git
cd binoracle
npm ci
npm run typecheck
npm test
npm run build
```

## Quick Verification Before Opening a PR

1. Keep changes focused and modular — avoid unrelated refactors in the same pull request.
2. Ensure strict TypeScript compilation passes cleanly: `npm run typecheck`.
3. Add or update unit/integration tests covering your fix or feature and verify `npm test` passes 100%.
4. Rebuild artifacts (`npm run build`) and verify the quick demo command (`node dist/cli.js demo`) succeeds.
5. Do not commit secrets, API keys, or local scratch artifacts.

## Pull Request Process

1. Fork the repository and create a descriptive branch (`feat/...`, `fix/...`, `docs/...`).
2. Fill out the Pull Request template with clear motivation, verification steps, and before/after behavior.
3. Reference any related issue numbers (`Closes #123`).
