import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { runCegisLoop, type CegisDriver } from "./cegis.js";
import { getDemoChallenges } from "./demo-binaries.js";
import { analyzeBinaryForensics } from "./forensics.js";
import { proveWasmEquivalence } from "./oracle.js";
import { decodeWasmModule } from "./wasm-decoder.js";
import { liftWasmFunction } from "./wasm-lifter.js";

function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c: Buffer) => {
      raw += c.toString("utf8");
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
  <title>BinOracle — Binary Reverse Engineering & CEGIS Equivalence Workbench</title>
  <style>
    :root { --bg:#060911; --panel:#0d1424; --panel2:#121b30; --border:#1f2d49; --text:#e5edf8; --muted:#8fa3c2; --cyan:#38bdf8; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; }
    * { box-sizing: border-box; }
    body { margin:0; padding:24px 18px 56px; background: radial-gradient(circle at top right, #172554 0%, var(--bg) 50%); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif; }
    .wrap { max-width: 1180px; margin: 0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }
    h1 { margin:0; font-size:21px; letter-spacing:0.04em; }
    h1 span { color:var(--cyan); }
    .sub { font-size:12px; color:var(--muted); margin-top:2px; }
    .chips { display:flex; gap:8px; flex-wrap:wrap; }
    .chip { font-size:11.5px; padding:4px 10px; border-radius:999px; background:rgba(56,189,248,0.12); border:1px solid rgba(56,189,248,0.35); color:var(--cyan); font-family:ui-monospace,monospace; }
    .grid { display:grid; grid-template-columns: 310px minmax(0,1fr); gap:18px; align-items:start; }
    .grid > * { min-width:0; }
    @media (max-width: 920px) { .grid { grid-template-columns:1fr; } }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:16px 18px; margin-bottom:16px; }
    .case-btn { width:100%; text-align:left; padding:10px 12px; margin-bottom:8px; border-radius:10px; border:1px solid var(--border); background:var(--panel2); color:var(--text); cursor:pointer; }
    .case-btn.active { border-color:var(--cyan); background:rgba(56,189,248,0.14); }
    .case-btn strong { display:block; font-size:13px; }
    .case-btn span { font-size:11.5px; color:var(--muted); }
    .two-col { display:grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap:14px; }
    @media (max-width: 760px) { .two-col { grid-template-columns:1fr; } }
    h2 { margin:0 0 10px; font-size:13.5px; text-transform:uppercase; letter-spacing:0.06em; color:var(--cyan); }
    pre { margin:0; padding:12px; border-radius:10px; background:#05080f; border:1px solid #1e293b; overflow-x:auto; max-width:100%; font-size:12px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; color:#cbd5e1; }
    textarea { width:100%; min-height:145px; padding:12px; border-radius:10px; background:#05080f; border:1px solid var(--border); color:#e5edf8; font-size:12.5px; font-family:ui-monospace,Menlo,monospace; }
    .btn-row { display:flex; gap:8px; flex-wrap:wrap; margin-top:10px; }
    .btn { padding:9px 14px; border:none; border-radius:9px; font-weight:700; font-size:12.5px; cursor:pointer; background:linear-gradient(135deg,#38bdf8,#3b82f6); color:#060a14; }
    .btn-warn { background:rgba(245,158,11,0.18); color:#fcd34d; border:1px solid rgba(245,158,11,0.45); }
    .btn-ok { background:rgba(34,197,94,0.18); color:#86efac; border:1px solid rgba(34,197,94,0.45); }
    .proof-banner { padding:12px 14px; border-radius:10px; font-weight:700; font-size:13.5px; margin-bottom:12px; }
    .proof-ok { background:rgba(34,197,94,0.15); border:1px solid var(--green); color:#86efac; }
    .proof-fail { background:rgba(239,68,68,0.15); border:1px solid var(--red); color:#fca5a5; }
    .fp-pill { display:inline-block; padding:3px 9px; border-radius:6px; font-size:11.5px; margin:0 6px 6px 0; background:rgba(168,85,247,0.18); color:#d8b4fe; border:1px solid rgba(168,85,247,0.4); }
    .ce-item { font-family:ui-monospace,monospace; font-size:12px; padding:8px 10px; border-radius:8px; background:rgba(239,68,68,0.08); border:1px solid rgba(239,68,68,0.3); margin-top:6px; color:#fecaca; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>BIN<span>ORACLE</span> REVERSE ENGINEERING WORKBENCH</h1>
        <div class="sub">From-Scratch WASM 1.0 Decoder · Symbolic Stack Lifter · 1,000-Vector V8 Differential Equivalence Oracle · CEGIS Loop</div>
      </div>
      <div class="chips">
        <span class="chip">Zero Runtime Deps</span>
        <span class="chip">Native V8 Oracle</span>
        <span class="chip">CEGIS Ready</span>
      </div>
    </header>

    <div class="grid">
      <aside class="card">
        <h2>Opaque .wasm Binaries</h2>
        <div id="case-list"></div>
      </aside>
      <main id="main-area"></main>
    </div>
  </div>
  <script>
    let challenges = [];
    let current = null;

    function esc(s) { return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }

    async function loadChallenge(id) {
      const r = await fetch("/api/challenge?id=" + encodeURIComponent(id));
      current = await r.json();
      document.querySelectorAll(".case-btn").forEach(b => b.classList.toggle("active", b.getAttribute("data-id") === id));
      renderWorkbench(current, current.liftedProof, null);
    }

    function renderWorkbench(data, proof, cegis) {
      const main = document.getElementById("main-area");
      const fps = (data.lifted.fingerprints || []).map(f => '<span class="fp-pill">' + esc(f.algorithm) + '</span>').join("") || '<span class="sub">No known signature</span>';
      const proofClass = proof.equivalent ? "proof-ok" : "proof-fail";
      const proofText = proof.equivalent
        ? "PROVEN EQUIVALENT — " + proof.passedVectors + "/" + proof.vectorsTested + " V8 differential fuzz vectors matched bit-for-bit (" + proof.durationMs + "ms)"
        : "EQUIVALENCE BROKEN — " + proof.passedVectors + "/" + proof.vectorsTested + " passed (" + proof.counterexamples.length + " counterexample(s) caught)";

      const ceHtml = (proof.counterexamples || []).map(c =>
        '<div class="ce-item">Input (' + esc(c.inputs.join(", ")) + ') => WASM=' + esc(c.expectedWasm) + ' vs Candidate=' + esc(c.actualCandidate) + '<br/>Hint: ' + esc(c.diagnosticHint) + '</div>'
      ).join("");

      const cegisHtml = cegis ? '<div class="card"><h2>CEGIS Repair Trace (' + cegis.totalIterations + ' iterations · ' + (cegis.converged ? 'CONVERGED' : 'FAILED') + ')</h2>' +
        cegis.iterations.map(it => '<div style="margin-bottom:8px;font-size:12.5px;"><strong>Iter #' + it.iteration + ':</strong> ' + (it.proof.equivalent ? '✅ PROVEN (' + it.proof.passedVectors + '/' + it.proof.vectorsTested + ')' : '❌ FAILED (' + it.proof.passedVectors + '/' + it.proof.vectorsTested + ')') + ' — ' + esc(it.providerNote || '') + '</div>').join("") + '</div>' : '';

      main.innerHTML = \`
        <div class="card">
          <div class="proof-banner \${proofClass}">\${proofText}</div>
          <div style="margin-bottom:8px;">\${fps}</div>
          <div class="sub">Binary: \${data.forensics.format} · \${data.forensics.fileSize} bytes · Shannon Entropy: \${data.forensics.overallEntropy} bits/byte · SHA256: \${data.forensics.sha256.slice(0,16)}...</div>
          \${ceHtml}
        </div>
        \${cegisHtml}
        <div class="card">
          <h2>Decompiled Candidate (Live 1,000-Vector V8 Oracle)</h2>
          <textarea id="cand-editor">\${esc(data.activeCode || data.lifted.sourceCode)}</textarea>
          <div class="btn-row">
            <button class="btn" id="btn-prove">Run 1,000-Vector Equivalence Oracle</button>
            <button class="btn btn-warn" id="btn-buggy">Load Naive Buggy LLM Decompilation</button>
            <button class="btn btn-ok" id="btn-cegis">Run CEGIS Auto-Repair Demo</button>
          </div>
        </div>
        <div class="two-col">
          <div class="card">
            <h2>WASM Bytecode Disassembly</h2>
            <pre>\${esc(data.lifted.disassembly)}</pre>
          </div>
          <div class="card">
            <h2>Raw Binary Hex Dump</h2>
            <pre>\${esc(data.forensics.hexPreview)}</pre>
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

      document.getElementById("btn-buggy").onclick = async () => {
        const code = current.naiveBuggyDecompilation;
        const res = await fetch("/api/prove", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: current.id, code }),
        });
        const p = await res.json();
        current.activeCode = code;
        renderWorkbench(current, p, null);
      };

      document.getElementById("btn-cegis").onclick = async () => {
        const res = await fetch("/api/cegis-demo", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: current.id }),
        });
        const c = await res.json();
        current.activeCode = c.finalCode;
        renderWorkbench(current, c.finalProof, c);
      };
    }

    fetch("/api/challenges").then(r => r.json()).then(list => {
      challenges = list;
      document.getElementById("case-list").innerHTML = list.map(c =>
        '<button class="case-btn" data-id="'+c.id+'"><strong>'+esc(c.exportName)+'()</strong><span>'+esc(c.title)+'</span></button>'
      ).join("");
      document.querySelectorAll(".case-btn").forEach(b => b.onclick = () => loadChallenge(b.getAttribute("data-id")));
      if (list[0]) loadChallenge(list[0].id);
    });
  </script>
</body>
</html>`;

export function createWorkbenchServer(): Server {
  const challenges = getDemoChallenges();

  return createServer(async (req, res) => {
    const url = req.url ?? "/";
    try {
      if (req.method === "GET" && (url === "/" || url.startsWith("/?"))) {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(WORKBENCH_HTML);
        return;
      }

      if (req.method === "GET" && url === "/api/challenges") {
        sendJson(
          res,
          200,
          challenges.map((c) => ({
            id: c.id,
            exportName: c.exportName,
            title: c.title,
            description: c.description,
            byteLength: c.wasmBytes.length,
          })),
        );
        return;
      }

      if (req.method === "GET" && url.startsWith("/api/challenge?")) {
        const q = new URL(url, "http://127.0.0.1");
        const id = q.searchParams.get("id") ?? "";
        const ch = challenges.find((c) => c.id === id) ?? challenges[0]!;
        const forensics = analyzeBinaryForensics(ch.wasmBytes);
        const mod = decodeWasmModule(ch.wasmBytes);
        forensics.sections = mod.sections;
        const fn = mod.functions[0]!;
        const lifted = liftWasmFunction(fn);
        const liftedProof = proveWasmEquivalence({
          wasmBytes: ch.wasmBytes,
          exportName: ch.exportName,
          paramCount: lifted.params.length,
          candidateCode: lifted.sourceCode,
          vectorCount: 1000,
        });
        sendJson(res, 200, {
          id: ch.id,
          exportName: ch.exportName,
          title: ch.title,
          description: ch.description,
          forensics,
          lifted,
          liftedProof,
          naiveBuggyDecompilation: ch.naiveBuggyDecompilation,
        });
        return;
      }

      if (req.method === "POST" && url === "/api/prove") {
        const body = await readJson(req);
        const ch = challenges.find((c) => c.id === body.id);
        if (!ch) {
          sendJson(res, 404, { error: "Challenge not found" });
          return;
        }
        const mod = decodeWasmModule(ch.wasmBytes);
        const proof = proveWasmEquivalence({
          wasmBytes: ch.wasmBytes,
          exportName: ch.exportName,
          paramCount: mod.functions[0]!.signature.params.length,
          candidateCode: String(body.code ?? ""),
          vectorCount: 1000,
        });
        sendJson(res, 200, proof);
        return;
      }

      if (req.method === "POST" && url === "/api/cegis-demo") {
        const body = await readJson(req);
        const ch = challenges.find((c) => c.id === body.id);
        if (!ch) {
          sendJson(res, 404, { error: "Challenge not found" });
          return;
        }
        const mod = decodeWasmModule(ch.wasmBytes);
        const lifted = liftWasmFunction(mod.functions[0]!);
        const demoDriver: CegisDriver = {
          providerName: "demo-cegis-proposer",
          async synthesize({ iteration }) {
            if (iteration === 1) {
              return {
                code: ch.naiveBuggyDecompilation,
                note: "Initial naive LLM decompilation (misses subtle 32-bit WASM semantics)",
              };
            }
            return {
              code: ch.repairedSemanticDecompilation,
              note: "Repaired candidate using Oracle counterexample hint -> bit-exact!",
            };
          },
        };
        const result = await runCegisLoop({
          wasmBytes: ch.wasmBytes,
          lifted,
          driver: demoDriver,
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
