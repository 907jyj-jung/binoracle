export {
  computeShannonEntropy,
  extractAsciiStrings,
  formatHexDump,
  analyzeBinaryForensics,
} from "./forensics.js";
export { decodeWasmModule, formatDisassembly } from "./wasm-decoder.js";
export { liftWasmFunction, fingerprintWasmFunction } from "./wasm-lifter.js";
export { proveWasmEquivalence } from "./oracle.js";
export { LlmCegisDriver, runCegisLoop, type CegisDriver } from "./cegis.js";
export { assembleSingleExportWasm, getDemoChallenges, type DemoChallenge } from "./demo-binaries.js";
export { createWorkbenchServer } from "./workbench-ui.js";
export { handleBinoracleMcp, startBinoracleMcp } from "./mcp-server.js";
export type * from "./types.js";
