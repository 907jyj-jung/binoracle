import { proveWasmEquivalence } from "./oracle.js";
import type {
  CegisIteration,
  CegisProvider,
  CegisResult,
  EquivalenceCounterexample,
  LiftedFunction,
} from "./types.js";

export interface CegisDriver {
  providerName: string;
  synthesize(input: {
    lifted: LiftedFunction;
    iteration: number;
    previousCode?: string;
    counterexamples?: EquivalenceCounterexample[];
  }): Promise<{ code: string; note?: string }>;
}

const DEFAULT_MODELS: Record<CegisProvider, string> = {
  grok: "grok-4.7",
  claude: "claude-sonnet-4-5",
  openai: "gpt-4.1",
  gemini: "gemini-2.5-pro",
};

const ENDPOINTS: Record<CegisProvider, string> = {
  grok: "https://api.x.ai/v1/chat/completions",
  openai: "https://api.openai.com/v1/chat/completions",
  claude: "https://api.anthropic.com/v1/messages",
  gemini: "https://generativelanguage.googleapis.com/v1beta",
};

function resolveKey(provider: CegisProvider, explicit?: string): string {
  if (explicit) return explicit;
  if (provider === "grok") return process.env.XAI_API_KEY || process.env.GROK_API_KEY || "";
  if (provider === "claude") return process.env.ANTHROPIC_API_KEY || "";
  if (provider === "openai") return process.env.OPENAI_API_KEY || "";
  return process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "";
}

function stripFences(raw: string): string {
  const m = /```(?:js|javascript|ts|typescript)?\s*([\s\S]*?)\s*```/i.exec(raw.trim());
  return (m?.[1] ?? raw).trim();
}

export class LlmCegisDriver implements CegisDriver {
  public readonly providerName: string;
  private readonly provider: CegisProvider;
  private readonly model: string;
  private readonly apiKey: string;
  private readonly baseUrl?: string;

  constructor(options: {
    provider: CegisProvider;
    model?: string;
    apiKey?: string;
    baseUrl?: string;
  }) {
    this.provider = options.provider;
    this.model = options.model || DEFAULT_MODELS[options.provider];
    this.providerName = `${options.provider}:${this.model}`;
    this.apiKey = resolveKey(options.provider, options.apiKey);
    this.baseUrl = options.baseUrl;
  }

  async synthesize(input: {
    lifted: LiftedFunction;
    iteration: number;
    previousCode?: string;
    counterexamples?: EquivalenceCounterexample[];
  }): Promise<{ code: string; note?: string }> {
    if (!this.apiKey) {
      throw new Error(`Missing API key for CEGIS provider "${this.provider}".`);
    }

    const extraSemantics = [
      input.lifted.paramTypes.includes("i64") || input.lifted.returnType === "i64"
        ? "IMPORTANT (i64): Use BigInt with `BigInt.asIntN(64, ...)` for signed wraparound and `BigInt.asUintN(64, x) >> shift` for `i64.shr_u`."
        : "",
      input.lifted.usesMemory
        ? "IMPORTANT (Linear Memory): Accept `mem` (`Uint8Array`) as the final parameter and mutate it in-place identically to WASM linear memory."
        : "",
    ]
      .filter(Boolean)
      .join("\n");

    const system = [
      "You are a binary reverse-engineering synthesizer inside a CEGIS (Counterexample-Guided Inductive Synthesis) verification loop.",
      `Emit ONLY clean, idiomatic, bit-exact JavaScript defining \`function ${input.lifted.exportName}(...)\` with meaningful variable names.`,
      "CRITICAL: preserve exact WebAssembly semantics (i32: Math.imul, | 0, >>> 0, Math.trunc; i64: BigInt.asIntN/asUintN) — your code will be fuzz-tested against the original WASM binary on 1,000 vectors.",
      extraSemantics,
      "Output ONLY the JavaScript code with no surrounding prose.",
    ]
      .filter(Boolean)
      .join("\n");

    const ceBlock =
      input.counterexamples && input.counterexamples.length > 0
        ? [
            "=== ORACLE COUNTEREXAMPLES THAT FAILED YOUR PREVIOUS ATTEMPT ===",
            ...input.counterexamples.map(
              (c) =>
                `- Input (${c.inputs.join(", ")}): WASM=${c.expectedWasm}, Yours=${c.actualCandidate} | Hint: ${c.diagnosticHint}`,
            ),
            "",
            "Previous Failed Candidate:",
            input.previousCode ?? "",
          ].join("\n")
        : "";

    const user = [
      `Target Function: ${input.lifted.exportName}(${input.lifted.params.join(", ")}) -> ${input.lifted.returnType}`,
      input.lifted.fingerprints.length > 0
        ? `Detected Algorithmic Fingerprints: ${input.lifted.fingerprints.map((f) => f.algorithm).join(", ")}`
        : "",
      "=== WASM DISASSEMBLY ===",
      input.lifted.disassembly,
      "",
      "=== SYMBOLIC LIFTED REFERENCE ===",
      input.lifted.sourceCode,
      "",
      ceBlock,
    ]
      .filter(Boolean)
      .join("\n");

    let raw = "";
    if (this.provider === "claude") {
      const res = await fetch(this.baseUrl || ENDPOINTS.claude, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": this.apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model: this.model,
          max_tokens: 1200,
          temperature: 0.1,
          system,
          messages: [{ role: "user", content: user }],
        }),
        signal: AbortSignal.timeout(45_000),
      });
      if (!res.ok) throw new Error(`Claude API ${res.status}`);
      const d = (await res.json()) as { content?: Array<{ type: string; text?: string }> };
      raw = d.content?.find((c) => c.type === "text")?.text ?? "";
    } else if (this.provider === "gemini") {
      const base = (this.baseUrl || ENDPOINTS.gemini).replace(/\/$/, "");
      const res = await fetch(
        `${base}/models/${this.model}:generateContent?key=${encodeURIComponent(this.apiKey)}`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: system }] },
            contents: [{ role: "user", parts: [{ text: user }] }],
          }),
          signal: AbortSignal.timeout(45_000),
        },
      );
      if (!res.ok) throw new Error(`Gemini API ${res.status}`);
      const d = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      raw = d.candidates?.[0]?.content?.parts?.[0]?.text ?? "";
    } else {
      const res = await fetch(this.baseUrl || ENDPOINTS[this.provider], {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          model: this.model,
          temperature: 0.1,
          messages: [
            { role: "system", content: system },
            { role: "user", content: user },
          ],
        }),
        signal: AbortSignal.timeout(45_000),
      });
      if (!res.ok) throw new Error(`${this.provider} API ${res.status}`);
      const d = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      raw = d.choices?.[0]?.message?.content ?? "";
    }

    return { code: stripFences(raw) };
  }
}

/**
 * Runs a full Counterexample-Guided Inductive Synthesis (CEGIS) loop:
 * Proposer (LLM or Driver) -> 1,000-Vector Native V8 Equivalence Oracle ->
 * Feed Minimal Counterexamples back until 100.0% bit-exact equivalence is proven!
 */
export async function runCegisLoop(options: {
  wasmBytes: Uint8Array;
  lifted: LiftedFunction;
  driver: CegisDriver;
  maxIterations?: number;
  vectorCount?: number;
}): Promise<CegisResult> {
  const maxIterations = Math.max(1, options.maxIterations ?? 4);
  const iterations: CegisIteration[] = [];
  let prevCode: string | undefined;
  let prevCounterexamples: EquivalenceCounterexample[] | undefined;

  for (let iter = 1; iter <= maxIterations; iter++) {
    const { code, note } = await options.driver.synthesize({
      lifted: options.lifted,
      iteration: iter,
      previousCode: prevCode,
      counterexamples: prevCounterexamples,
    });

    const proof = proveWasmEquivalence({
      wasmBytes: options.wasmBytes,
      exportName: options.lifted.exportName,
      paramCount: options.lifted.params.length,
      paramTypes: options.lifted.paramTypes,
      candidateCode: code,
      vectorCount: options.vectorCount ?? 1000,
    });

    iterations.push({ iteration: iter, candidateCode: code, proof, providerNote: note });
    if (proof.equivalent) {
      return {
        functionName: options.lifted.exportName,
        provider: options.driver.providerName,
        converged: true,
        totalIterations: iter,
        finalCode: code,
        finalProof: proof,
        iterations,
      };
    }

    prevCode = code;
    prevCounterexamples = proof.counterexamples;
  }

  const last = iterations[iterations.length - 1]!;
  return {
    functionName: options.lifted.exportName,
    provider: options.driver.providerName,
    converged: false,
    totalIterations: iterations.length,
    finalCode: last.candidateCode,
    finalProof: last.proof,
    iterations,
  };
}
