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

export interface WasmModuleInfo {
  version: number;
  types: WasmFuncType[];
  exports: Array<{ name: string; kind: "func" | "table" | "memory" | "global"; index: number }>;
  functions: WasmFunctionBody[];
  sections: BinarySectionInfo[];
}

export interface AlgorithmicFingerprint {
  algorithm: string;
  confidence: "high" | "medium";
  evidence: string;
}

export interface LiftedFunction {
  exportName: string;
  params: string[];
  returnType: string;
  sourceCode: string;
  disassembly: string;
  fingerprints: AlgorithmicFingerprint[];
}

export interface EquivalenceCounterexample {
  inputs: number[];
  expectedWasm: number;
  actualCandidate: number | string;
  diagnosticHint: string;
}

export interface EquivalenceProof {
  functionName: string;
  vectorsTested: number;
  passedVectors: number;
  equivalent: boolean;
  durationMs: number;
  counterexamples: EquivalenceCounterexample[];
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
