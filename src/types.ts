export type BinaryFormat = "WASM" | "PE32" | "PE32+" | "ELF32" | "ELF64" | "MACH-O" | "UNKNOWN";

export interface BinarySectionInfo {
  name: string;
  offset: number;
  size: number;
  entropy: number;
  suspiciousPacked: boolean;
  flags?: string;
}

export interface BinaryForensicsReport {
  format: BinaryFormat;
  fileSize: number;
  sha256: string;
  overallEntropy: number;
  architecture?: string;
  entryPoint?: string;
  sections: BinarySectionInfo[];
  stringsSample: string[];
  hexPreview: string;
}

export type WasmValType = "i32" | "i64" | "f32" | "f64" | "v128" | "funcref" | "externref";

export interface WasmFuncType {
  params: WasmValType[];
  results: WasmValType[];
}

export interface WasmInstruction {
  offset: number;
  opcode: number;
  mnemonic: string;
  immediates: Array<number | string>;
}

export interface WasmFunctionBody {
  index: number;
  exportName?: string;
  typeIndex: number;
  signature: WasmFuncType;
  locals: WasmValType[];
  instructions: WasmInstruction[];
  rawCodeBytes: number;
}

export interface WasmGlobalInfo {
  index: number;
  valType: WasmValType;
  mutable: boolean;
  initValue: number | string;
}

export interface WasmDataSegmentInfo {
  offset: number;
  bytes: Uint8Array;
  passive?: boolean;
  memoryIndex?: number;
}

export interface WasmModuleInfo {
  version: number;
  types: WasmFuncType[];
  globals: WasmGlobalInfo[];
  dataSegments: WasmDataSegmentInfo[];
  exports: Array<{ name: string; kind: "func" | "table" | "memory" | "global"; index: number }>;
  functions: WasmFunctionBody[];
  sections: BinarySectionInfo[];
  hasMemory: boolean;
  memoryExportName?: string;
}

export interface AlgorithmicFingerprint {
  algorithm: string;
  confidence: "high" | "medium";
  evidence: string;
}

export interface LiftedFunction {
  exportName: string;
  params: string[];
  paramTypes: WasmValType[];
  returnType: string;
  usesMemory: boolean;
  sourceCode: string;
  disassembly: string;
  fingerprints: AlgorithmicFingerprint[];
}

export interface MemoryDivergence {
  offset: number;
  expectedByte: number;
  actualByte: number;
}

export interface EquivalenceCounterexample {
  inputs: Array<number | string>;
  expectedWasm: number | string;
  actualCandidate: number | string;
  diagnosticHint: string;
  shrunkFrom?: Array<number | string>;
  memoryDivergence?: MemoryDivergence;
}

export interface EquivalenceProof {
  functionName: string;
  vectorsTested: number;
  passedVectors: number;
  equivalent: boolean;
  durationMs: number;
  usesMemory?: boolean;
  counterexamples: EquivalenceCounterexample[];
}

export interface CfgBasicBlock {
  id: string;
  label: string;
  kind: "entry" | "body" | "loop_header" | "branch" | "exit";
  startOffset: number;
  endOffset: number;
  instructions: string[];
}

export interface CfgEdge {
  from: string;
  to: string;
  kind: "fallthrough" | "branch_true" | "branch_false" | "loop_back" | "exit";
  label?: string;
}

export interface ControlFlowGraph {
  functionName: string;
  blocks: CfgBasicBlock[];
  edges: CfgEdge[];
  cyclomaticComplexity: number;
  loopCount: number;
  branchCount: number;
  memoryOpCount: number;
  maxNestingDepth: number;
}

export interface FunctionDiffEntry {
  name: string;
  status: "identical" | "modified_equivalent" | "modified_divergent" | "added" | "removed";
  opcodeSimilarity: number;
  instructionDelta: number;
  semanticEquivalent?: boolean;
  vectorsTested?: number;
  firstDivergence?: EquivalenceCounterexample;
}

export interface BinaryDiffReport {
  leftFormat: BinaryFormat;
  rightFormat: BinaryFormat;
  leftSize: number;
  rightSize: number;
  sizeDelta: number;
  leftEntropy: number;
  rightEntropy: number;
  entropyDelta: number;
  overallSimilarity: number;
  functions: FunctionDiffEntry[];
}

export type CegisProvider = "grok" | "claude" | "openai" | "gemini";

export interface CegisIteration {
  iteration: number;
  candidateCode: string;
  proof: EquivalenceProof;
  providerNote?: string;
}

export interface CegisResult {
  functionName: string;
  provider: string;
  converged: boolean;
  totalIterations: number;
  finalCode: string;
  finalProof: EquivalenceProof;
  iterations: CegisIteration[];
}
