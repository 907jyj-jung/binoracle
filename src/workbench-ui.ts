import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { runCegisLoop, type CegisDriver } from "./cegis.js";
import { buildWasmCfg, renderCfgSvg } from "./cfg.js";
import { getDemoChallenges, type DemoChallenge } from "./demo-binaries.js";
import { analyzeBinaryForensics } from "./forensics.js";
import { proveWasmEquivalence } from "./oracle.js";
import { decodeWasmModule } from "./wasm-decoder.js";
import { liftWasmFunction } from "./wasm-lifter.js";

function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c: Buffer) => {
      raw += c.toString("utf8");
      if (raw.length > 5_000_000) {
        reject(new Error("Payload too large (max 5MB)"));
      }
    });
    req.on("end", () => {
      try {
        resolve(raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {});
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(payload));
}

const WORKBENCH_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>BinOracle v0.2 — Binary Reverse Engineering & CEGIS Equivalence Workbench</title>
  <style>
    :root { --bg:#060911; --panel:#0d1424; --panel2:#121b30; --border:#1f2d49; --text:#e5edf8; --muted:#8fa3c2; --cyan:#38bdf8; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; }
    * { box-sizing: border-box; }
    body { margin:0; padding:24px 18px 56px; background: radial-gradient(circle at top right, #172554 0%, var(--bg) 50%); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif; }
    .wrap { max-width: 1220px; margin: 0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }
    h1 { margin:0; font-size:21px; letter-spacing:0.04em; }
    h1 span { color:var(--cyan); }
    .sub { font-size:12px; color:var(--muted); margin-top:2px; }
    .chips { display:flex; gap:8px; flex-wrap:wrap; }
    .chip { font-size:11.5px; padding:4px 10px; border-radius:999px; background:rgba(56,189,248,0.12); border:1px solid rgba(56,189,248,0.35); color:var(--cyan); font-family:ui-monospace,monospace; }
    .grid { display:grid; grid-template-columns: 310px minmax(0,1fr); gap:18px; align-items:start; }
    .grid > * { min-width:0; }
    @media (max-width: 920px) { .grid { grid-template-columns:1fr; } }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:16px 18px; margin-bottom:16px; min-width:0; }
    .case-btn { width:100%; text-align:left; padding:10px 12px; margin-bottom:8px; border-radius:10px; border:1px solid var(--border); background:var(--panel2); color:var(--text); cursor:pointer; }
    .case-btn.active { border-color:var(--cyan); background:rgba(56,189,248,0.14); }
    .case-btn strong { display:block; font-size:13px; }
    .case-btn span { font-size:11.5px; color:var(--muted); }
    .drop-zone { margin-top:12px; padding:12px; border:1px dashed #334155; border-radius:10px; text-align:center; font-size:12px; color:var(--muted); background:#080e1a; cursor:pointer; }
    .drop-zone:hover, .drop-zone.drag { border-color:var(--cyan); color:var(--cyan); background:rgba(56,189,248,0.08); }
    .two-col { display:grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap:14px; }
    @media (max-width: 820px) { .two-col { grid-template-columns:1fr; } }
    h2 { margin:0 0 10px; font-size:13px; text-transform:uppercase; letter-spacing:0.06em; color:var(--cyan); }
    pre { margin:0; padding:12px; border-radius:10px; background:#05080f; border:1px solid #1e293b; overflow-x:auto; max-width:100%; font-size:11.5px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; color:#cbd5e1; line-height:1.45; }
    .hex-pre { font-size:10.5px; }
    textarea { width:100%; min-height:150px; padding:12px; border-radius:10px; background:#05080f; border:1px solid var(--border); color:#e5edf8; font-size:12.5px; font-family:ui-monospace,Menlo,monospace; }
    .btn-row { display:flex; gap:8px; flex-wrap:wrap; margin-top:10px; }
    .btn { padding:9px 14px; border:none; border-radius:9px; font-weight:700; font-size:12.5px; cursor:pointer; background:linear-gradient(135deg,#38bdf8,#3b82f6); color:#060a14; }
    .btn-warn { background:rgba(245,158,11,0.18); color:#fcd34d; border:1px solid rgba(245,158,11,0.45); }
    .btn-ok { background:rgba(34,197,94,0.18); color:#86efac; border:1px solid rgba(34,197,94,0.45); }
    .proof-banner { padding:12px 14px; border-radius:10px; font-weight:700; font-size:13.5px; margin-bottom:12px; }
    .proof-ok { background:rgba(34,197,94,0.15); border:1px solid var(--green); color:#86efac; }
    .proof-fail { background:rgba(239,68,68,0.15); border:1px solid var(--red); color:#fca5a5; }
    .fp-pill { display:inline-block; padding:3px 9px; border-radius:6px; font-size:11.5px; margin:0 6px 6px 0; background:rgba(168,85,247,0.18); color:#d8b4fe; border:1px solid rgba(168,85,247,0.4); }
    .mem-pill { display:inline-block; padding:3px 9px; border-radius:6px; font-size:11.5px; margin:0 6px 6px 0; background:rgba(245,158,11,0.16); color:#fde68a; border:1px solid rgba(245,158,11,0.4); }
    .ce-item { font-family:ui-monospace,monospace; font-size:12px; padding:8px 10px; border-radius:8px; background:rgba(239,68,68,0.08); border:1px solid rgba(239,68,68,0.3); margin-top:6px; color:#fecaca; }
    .cfg-wrap { overflow-x:auto; max-width:100%; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>BIN<span>ORACLE</span> v0.2 REVERSE ENGINEERING WORKBENCH</h1>
        <div class="sub">WASM 1.0 Decoder (i32/i64/f64/Mem) · CFG Analyzer · 1,000-Vector V8 Oracle + Counterexample Shrinker · CEGIS Loop</div>
      </div>
      <div class="chips">
        <span class="chip">Zero Runtime Deps</span>
        <span class="chip">i64 &amp; Linear Memory</span>
        <span class="chip">CFG + Shrinker</span>
      </div>
    </header>

    <div class="grid">
      <aside class="card">
        <h2>Opaque .wasm Binaries</h2>
        <div id="case-list"></div>
        <div class="drop-zone" id="drop-zone">
          <strong>+ Drop or Click to Upload .wasm</strong><br/>
          <span>Analyze any real WebAssembly binary locally</span>
          <input type="file" id="wasm-file" accept=".wasm" style="display:none;" />
        </div>
      </aside>
      <main id="main-area"></main>
    </div>
  </div>
  <script>
    let challenges = [];
    let current = null;
    let loadingId = null;

    function esc(s) { return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }

    function renderSidebar() {
      const list = document.getElementById("case-list");
      list.innerHTML = challenges.map(c =>
        '<button class="case-btn' + (current && current.id === c.id ? ' active' : '') + '" data-id="' + esc(c.id) + '"><strong>' + esc(c.exportName) + '()</strong><span>' + esc(c.title) + '</span></button>'
      ).join("");
      list.querySelectorAll(".case-btn").forEach(btn => {
        btn.onclick = () => loadChallenge(btn.getAttribute("data-id"));
      });
    }

    async function loadChallenge(id) {
      if (loadingId === id) return;
      loadingId = id;
      try {
        const r = await fetch("/api/challenge?id=" + encodeURIComponent(id));
        current = await r.json();
        renderSidebar();
        renderWorkbench(current, current.liftedProof, null);
      } finally {
        loadingId = null;
      }
    }

    function renderWorkbench(data, proof, cegis) {
      const main = document.getElementById("main-area");
      const fps = (data.lifted.fingerprints || []).map(f => '<span class="fp-pill">' + esc(f.algorithm) + '</span>').join("") || '<span class="sub">No known signature</span>';
      const memBadge = data.lifted.usesMemory ? '<span class="mem-pill">Linear Memory Checked</span>' : '';
      const proofClass = proof.equivalent ? "proof-ok" : "proof-fail";
      const proofText = proof.equivalent
        ? "PROVEN EQUIVALENT — " + proof.passedVectors + "/" + proof.vectorsTested + " V8 differential fuzz vectors matched bit-for-bit (" + proof.durationMs + "ms)"
        : "EQUIVALENCE BROKEN — " + proof.passedVectors + "/" + proof.vectorsTested + " passed (" + proof.counterexamples.length + " counterexample(s) caught)";

      const ceHtml = (proof.counterexamples || []).map(c => {
        const shrunk = c.shrunkFrom ? ' <span style="color:#fde68a;">[shrunk from (' + esc(c.shrunkFrom.join(", ")) + ')]</span>' : '';
        const memNote = c.memoryDivergence ? '<br/>Memory Diff @ 0x' + c.memoryDivergence.offset.toString(16) + ': WASM=0x' + c.memoryDivergence.expectedByte.toString(16) + ' vs Candidate=0x' + c.memoryDivergence.actualByte.toString(16) : '';
        return '<div class="ce-item">Input (' + esc(c.inputs.join(", ")) + ')' + shrunk + ' => WASM=' + esc(c.expectedWasm) + ' vs Candidate=' + esc(c.actualCandidate) + memNote + '<br/>Hint: ' + esc(c.diagnosticHint) + '</div>';
      }).join("");

      const cegisHtml = cegis ? '<div class="card"><h2>CEGIS Repair Trace (' + cegis.totalIterations + ' iterations · ' + (cegis.converged ? 'CONVERGED' : 'FAILED') + ')</h2>' +
        cegis.iterations.map(it => '<div style="margin-bottom:8px;font-size:12.5px;"><strong>Iter #' + it.iteration + ':</strong> ' + (it.proof.equivalent ? '✅ PROVEN (' + it.proof.passedVectors + '/' + it.proof.vectorsTested + ')' : '❌ FAILED (' + it.proof.passedVectors + '/' + it.proof.vectorsTested + ')') + ' — ' + esc(it.providerNote || '') + '</div>').join("") + '</div>' : '';

      const demoBtns = data.isCustom ? '' :
        '<button class="btn btn-warn" id="btn-buggy">Load Naive Buggy LLM Decompilation</button>' +
        '<button class="btn btn-ok" id="btn-cegis">Run CEGIS Auto-Repair Demo</button>';

      main.innerHTML = \`
        <div class="card">
          <div class="proof-banner \${proofClass}">\${proofText}</div>
          <div style="margin-bottom:8px;">\${fps}\${memBadge}</div>
          <div class="sub">Binary: \${data.forensics.format} · \${data.forensics.fileSize} bytes · Shannon Entropy: \${data.forensics.overallEntropy} bits/byte · Sig: (\${esc((data.lifted.paramTypes || []).join(", "))}) -> \${esc(data.lifted.returnType)} · SHA256: \${data.forensics.sha256.slice(0,16)}...</div>
          \${ceHtml}
        </div>
        \${cegisHtml}
        <div class="card">
          <h2>Decompiled Candidate (Live 1,000-Vector V8 Oracle)</h2>
          <textarea id="cand-editor">\${esc(data.activeCode || data.lifted.sourceCode)}</textarea>
          <div class="btn-row">
            <button class="btn" id="btn-prove">Run 1,000-Vector Equivalence Oracle</button>
            \${demoBtns}
          </div>
        </div>
        <div class="card">
          <h2>Control-Flow Graph (Basic Blocks &amp; Cyclomatic Complexity)</h2>
          <div class="cfg-wrap">\${data.cfgSvg || ''}</div>
        </div>
        <div class="two-col">
          <div class="card">
            <h2>WASM Bytecode Disassembly</h2>
            <pre>\${esc(data.lifted.disassembly)}</pre>
          </div>
          <div class="card">
            <h2>Raw Binary Hex Dump</h2>
            <pre class="hex-pre">\${esc(data.forensics.hexPreview)}</pre>
          </div>
        </div>\`;

      document.getElementById("btn-prove").onclick = async () => {
        const code = document.getElementById("cand-editor").value;
        const res = await fetch("/api/prove", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: current.id, code }),
        });
        const p = await res.json();
        current.activeCode = code;
        renderWorkbench(current, p, null);
      };

      const btnBuggy = document.getElementById("btn-buggy");
      if (btnBuggy) {
        btnBuggy.onclick = async () => {
          current.activeCode = current.naiveBuggyDecompilation;
          const res = await fetch("/api/prove", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ id: current.id, code: current.activeCode }),
          });
          const p = await res.json();
          renderWorkbench(current, p, null);
        };
      }

      const btnCegis = document.getElementById("btn-cegis");
      if (btnCegis) {
        btnCegis.onclick = async () => {
          const res = await fetch("/api/cegis-demo", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ id: current.id }),
          });
          const out = await res.json();
          current.activeCode = out.finalCode;
          renderWorkbench(current, out.finalProof, out);
        };
      }
    }

    async function handleWasmUpload(file) {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      const res = await fetch("/api/upload", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fileName: file.name, wasmBase64: btoa(bin) }),
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || "Failed to parse WASM");
        return;
      }
      challenges.unshift({ id: data.id, exportName: data.exportName, title: data.title, description: data.description });
      current = data;
      renderSidebar();
      renderWorkbench(current, current.liftedProof, null);
    }

    const dz = document.getElementById("drop-zone");
    const fileInput = document.getElementById("wasm-file");
    dz.onclick = () => fileInput.click();
    fileInput.onchange = () => { if (fileInput.files && fileInput.files[0]) handleWasmUpload(fileInput.files[0]); };
    dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("drag"); };
    dz.ondragleave = () => dz.classList.remove("drag");
    dz.ondrop = (e) => {
      e.preventDefault();
      dz.classList.remove("drag");
      if (e.dataTransfer && e.dataTransfer.files[0]) handleWasmUpload(e.dataTransfer.files[0]);
    };

    async function boot() {
      const r = await fetch("/api/challenges");
      challenges = await r.json();
      renderSidebar();
      if (challenges.length > 0) await loadChallenge(challenges[0].id);
    }
    boot();
  </script>
</body>
</html>`;

export function createWorkbenchServer(): Server {
  const challengeMap = new Map<string, DemoChallenge & { isCustom?: boolean }>();
  for (const ch of getDemoChallenges()) {
    challengeMap.set(ch.id, ch);
  }
  let customSeq = 1;

  const buildChallengePayload = (ch: DemoChallenge & { isCustom?: boolean }) => {
    const forensics = analyzeBinaryForensics(ch.wasmBytes);
    const mod = decodeWasmModule(ch.wasmBytes);
    forensics.sections = mod.sections;
    const fn = mod.functions.find((f) => f.exportName === ch.exportName) ?? mod.functions[0]!;
    const lifted = liftWasmFunction(fn);
    const cfg = buildWasmCfg(fn);
    const cfgSvg = renderCfgSvg(cfg);
    const liftedProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: lifted.exportName,
      paramCount: lifted.params.length,
      paramTypes: lifted.paramTypes,
      candidateCode: lifted.sourceCode,
      vectorCount: 1000,
    });
    return {
      id: ch.id,
      exportName: lifted.exportName,
      title: ch.title,
      description: ch.description,
      isCustom: Boolean(ch.isCustom),
      forensics,
      lifted,
      cfg,
      cfgSvg,
      liftedProof,
      naiveBuggyDecompilation: ch.naiveBuggyDecompilation,
      repairedSemanticDecompilation: ch.repairedSemanticDecompilation,
    };
  };

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      if (req.method === "GET" && url.pathname === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(WORKBENCH_HTML);
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/challenges") {
        sendJson(
          res,
          200,
          [...challengeMap.values()].map((c) => ({
            id: c.id,
            exportName: c.exportName,
            title: c.title,
            description: c.description,
          })),
        );
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/challenge") {
        const id = url.searchParams.get("id") ?? "";
        const ch = challengeMap.get(id);
        if (!ch) {
          sendJson(res, 404, { error: "Challenge not found" });
          return;
        }
        sendJson(res, 200, buildChallengePayload(ch));
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/upload") {
        const body = await readJson(req);
        const fileName = String(body.fileName ?? "uploaded.wasm");
        const b64 = String(body.wasmBase64 ?? "");
        if (!b64) {
          sendJson(res, 400, { error: "Missing wasmBase64 payload" });
          return;
        }
        const bytes = new Uint8Array(Buffer.from(b64, "base64"));
        const mod = decodeWasmModule(bytes);
        const target = mod.functions.find((f) => Boolean(f.exportName)) ?? mod.functions[0];
        if (!target) {
          sendJson(res, 400, { error: "No functions found in uploaded WASM binary" });
          return;
        }
        const id = `custom-${customSeq++}`;
        const customCh: DemoChallenge & { isCustom?: boolean } = {
          id,
          exportName: target.exportName ?? `func_${target.index}`,
          title: `Uploaded: ${fileName} (${bytes.length}B)`,
          description: `Custom uploaded WebAssembly binary (${fileName})`,
          wasmBytes: bytes,
          naiveBuggyDecompilation: "",
          repairedSemanticDecompilation: "",
          isCustom: true,
        };
        challengeMap.set(id, customCh);
        sendJson(res, 200, buildChallengePayload(customCh));
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/prove") {
        const body = await readJson(req);
        const ch = challengeMap.get(String(body.id ?? ""));
        if (!ch) {
          sendJson(res, 404, { error: "Challenge not found" });
          return;
        }
        const mod = decodeWasmModule(ch.wasmBytes);
        const fn = mod.functions.find((f) => f.exportName === ch.exportName) ?? mod.functions[0]!;
        const proof = proveWasmEquivalence({
          wasmBytes: ch.wasmBytes,
          exportName: fn.exportName ?? ch.exportName,
          paramCount: fn.signature.params.length,
          paramTypes: fn.signature.params,
          candidateCode: String(body.code ?? ""),
          vectorCount: 1000,
        });
        sendJson(res, 200, proof);
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/cegis-demo") {
        const body = await readJson(req);
        const ch = challengeMap.get(String(body.id ?? ""));
        if (!ch) {
          sendJson(res, 404, { error: "Challenge not found" });
          return;
        }
        const mod = decodeWasmModule(ch.wasmBytes);
        const lifted = liftWasmFunction(mod.functions[0]!);
        const driver: CegisDriver = {
          providerName: "cegis-workbench-demo",
          async synthesize({ iteration, counterexamples }) {
            if (iteration === 1) {
              return {
                code: ch.naiveBuggyDecompilation,
                note: "Initial naive LLM decompilation (misses subtle WASM semantics)",
              };
            }
            const firstCe = counterexamples?.[0];
            return {
              code: ch.repairedSemanticDecompilation,
              note: firstCe
                ? `Repaired using shrunken counterexample (${firstCe.inputs.join(", ")}) -> bit-exact!`
                : "Repaired candidate -> bit-exact!",
            };
          },
        };
        const result = await runCegisLoop({
          wasmBytes: ch.wasmBytes,
          lifted,
          driver,
          maxIterations: 3,
          vectorCount: 1000,
        });
        sendJson(res, 200, result);
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });
}
