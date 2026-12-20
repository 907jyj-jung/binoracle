/**
 * Extracts a structured Control-Flow Graph (Basic Blocks, typed edges,
 * McCabe cyclomatic complexity, loop/branch/memory metrics) from any decoded WASM function.
 */
export function buildWasmCfg(fn) {
    const blocks = [];
    const edges = [];
    let bbSeq = 0;
    let loopCount = 0;
    let branchCount = 0;
    let memoryOpCount = 0;
    let depth = 0;
    let maxNestingDepth = 0;
    const newBlock = (kind, label, startOffset) => {
        const b = {
            id: `BB${bbSeq++}`,
            label,
            kind,
            startOffset,
            endOffset: startOffset,
            instructions: [],
        };
        blocks.push(b);
        return b;
    };
    let current = newBlock("entry", `entry ${fn.exportName ?? `func_${fn.index}`}`, fn.instructions[0]?.offset ?? 0);
    const frameStack = [];
    let currentTerminated = false;
    const emitBranchTarget = (fromId, relDepth, label) => {
        const targetFrame = frameStack[frameStack.length - 1 - relDepth];
        if (targetFrame) {
            if (targetFrame.kind === "loop") {
                edges.push({
                    from: fromId,
                    to: targetFrame.headerId,
                    kind: "loop_back",
                    label,
                });
            }
            else {
                targetFrame.breakSources.push({ from: fromId, label });
            }
        }
    };
    for (let i = 0; i < fn.instructions.length; i++) {
        const ins = fn.instructions[i];
        const m = ins.mnemonic;
        const imm = ins.immediates.length > 0 ? ` ${ins.immediates.join(" ")}` : "";
        const text = `${m}${imm}`;
        if (m.includes(".load") || m.includes(".store"))
            memoryOpCount += 1;
        if (m === "loop") {
            loopCount += 1;
            depth += 1;
            maxNestingDepth = Math.max(maxNestingDepth, depth);
            const header = newBlock("loop_header", `loop_header @0x${ins.offset.toString(16)}`, ins.offset);
            header.instructions.push(text);
            if (!currentTerminated) {
                edges.push({ from: current.id, to: header.id, kind: "fallthrough" });
            }
            frameStack.push({ kind: "loop", headerId: header.id, breakSources: [] });
            current = header;
            currentTerminated = false;
            continue;
        }
        if (m === "block") {
            depth += 1;
            maxNestingDepth = Math.max(maxNestingDepth, depth);
            current.instructions.push(text);
            current.endOffset = ins.offset;
            frameStack.push({ kind: "block", headerId: current.id, breakSources: [] });
            continue;
        }
        if (m === "if") {
            branchCount += 1;
            depth += 1;
            maxNestingDepth = Math.max(maxNestingDepth, depth);
            current.instructions.push(text);
            current.endOffset = ins.offset;
            const condBlock = current;
            const thenBlock = newBlock("branch", `then @0x${ins.offset.toString(16)}`, ins.offset);
            if (!currentTerminated) {
                edges.push({ from: condBlock.id, to: thenBlock.id, kind: "branch_true", label: "true" });
            }
            frameStack.push({ kind: "if", headerId: condBlock.id, breakSources: [] });
            current = thenBlock;
            currentTerminated = false;
            continue;
        }
        if (m === "else") {
            const top = frameStack[frameStack.length - 1];
            if (top && top.kind === "if") {
                top.thenEndId = currentTerminated ? undefined : current.id;
                const elseBlock = newBlock("branch", `else @0x${ins.offset.toString(16)}`, ins.offset);
                top.elseStartId = elseBlock.id;
                edges.push({ from: top.headerId, to: elseBlock.id, kind: "branch_false", label: "false" });
                current = elseBlock;
                currentTerminated = false;
            }
            continue;
        }
        if (m === "br" || m === "br_if") {
            if (m === "br_if")
                branchCount += 1;
            current.instructions.push(text);
            current.endOffset = ins.offset;
            const relDepth = Number(ins.immediates[0] ?? 0);
            emitBranchTarget(current.id, relDepth, m === "br_if" ? "br_if" : "br");
            if (m === "br_if") {
                const cont = newBlock("body", `fallthrough @0x${ins.offset.toString(16)}`, ins.offset);
                edges.push({ from: current.id, to: cont.id, kind: "fallthrough", label: "false" });
                current = cont;
                currentTerminated = false;
            }
            else {
                if (relDepth >= frameStack.length && current.kind !== "entry") {
                    current.kind = "exit";
                }
                currentTerminated = true;
            }
            continue;
        }
        if (m === "br_table") {
            current.instructions.push(text);
            current.endOffset = ins.offset;
            const targets = [];
            let defDepth = 0;
            for (const im of ins.immediates) {
                if (typeof im === "string" && im.startsWith("default=")) {
                    defDepth = Number(im.slice(8)) || 0;
                }
                else {
                    targets.push(Number(im) || 0);
                }
            }
            branchCount += Math.max(1, targets.length);
            for (let tIdx = 0; tIdx < targets.length; tIdx++) {
                emitBranchTarget(current.id, targets[tIdx], `case ${tIdx}`);
            }
            emitBranchTarget(current.id, defDepth, "default");
            currentTerminated = true;
            continue;
        }
        if (m === "return" || m === "unreachable") {
            current.instructions.push(text);
            current.endOffset = ins.offset;
            if (m === "return" && current.kind !== "entry") {
                current.kind = "exit";
            }
            currentTerminated = true;
            continue;
        }
        if (m === "end") {
            if (frameStack.length === 0) {
                current.instructions.push("end (return)");
                if (!currentTerminated) {
                    current.kind = blocks.length === 1 ? "entry" : "exit";
                }
                current.endOffset = ins.offset;
                break;
            }
            depth = Math.max(0, depth - 1);
            const closed = frameStack.pop();
            const merge = newBlock("body", `merge_${closed.kind} @0x${ins.offset.toString(16)}`, ins.offset);
            let hasIncoming = false;
            if (closed.kind === "if") {
                if (!currentTerminated) {
                    edges.push({ from: current.id, to: merge.id, kind: "fallthrough" });
                    hasIncoming = true;
                }
                if (closed.elseStartId !== undefined) {
                    if (closed.thenEndId) {
                        edges.push({ from: closed.thenEndId, to: merge.id, kind: "fallthrough" });
                        hasIncoming = true;
                    }
                }
                else {
                    edges.push({ from: closed.headerId, to: merge.id, kind: "branch_false", label: "false" });
                    hasIncoming = true;
                }
            }
            else {
                if (!currentTerminated) {
                    edges.push({ from: current.id, to: merge.id, kind: "fallthrough" });
                    hasIncoming = true;
                }
            }
            for (const src of closed.breakSources) {
                edges.push({ from: src.from, to: merge.id, kind: "exit", label: src.label ?? "break" });
                hasIncoming = true;
            }
            current = merge;
            currentTerminated = !hasIncoming;
            continue;
        }
        current.instructions.push(text);
        current.endOffset = ins.offset;
    }
    const cyclomaticComplexity = 1 + branchCount + loopCount;
    return {
        functionName: fn.exportName ?? `func_${fn.index}`,
        blocks,
        edges,
        cyclomaticComplexity,
        loopCount,
        branchCount,
        memoryOpCount,
        maxNestingDepth,
    };
}
function escMermaid(s) {
    return s.replace(/"/g, "'").replace(/\r?\n/g, " ");
}
export function renderCfgMermaid(cfg) {
    const lines = ["flowchart TD"];
    for (const b of cfg.blocks) {
        const preview = b.instructions.slice(0, 4).map(escMermaid).join("\\n");
        const more = b.instructions.length > 4 ? `\\n... (+${b.instructions.length - 4} ops)` : "";
        const safeLabel = `${escMermaid(b.id)}: ${escMermaid(b.label)}\\n${preview}${more}`;
        lines.push(`  ${b.id}["${safeLabel}"]`);
    }
    for (const e of cfg.edges) {
        const lbl = e.label ? `|${escMermaid(e.label).replace(/\|/g, "/")}|` : "";
        lines.push(`  ${e.from} -->${lbl} ${e.to}`);
    }
    return lines.join("\n");
}
function escDot(s) {
    return s
        .replace(/\\/g, "\\\\")
        .replace(/"/g, '\\"')
        .replace(/\r/g, "\\r")
        .replace(/\n/g, "\\n");
}
export function renderCfgDot(cfg) {
    const lines = [`digraph "${escDot(cfg.functionName)}" {`, '  node [shape=box, fontname="monospace"];'];
    for (const b of cfg.blocks) {
        const body = b.instructions.slice(0, 5).map(escDot).join("\\l");
        lines.push(`  ${b.id} [label="${escDot(b.id)}: ${escDot(b.label)}\\l${body}\\l"];`);
    }
    for (const e of cfg.edges) {
        const lbl = e.label ? ` [label="${escDot(e.label)}"]` : "";
        lines.push(`  ${e.from} -> ${e.to}${lbl};`);
    }
    lines.push("}");
    return lines.join("\n");
}
function escSvg(s) {
    return s
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}
/**
 * Renders a crisp, self-contained dark-mode SVG Control-Flow Graph directly embeddable
 * in the BinOracle Workbench UI or documentation pages (zero dependencies).
 */
export function renderCfgSvg(cfg) {
    const cols = cfg.blocks.length <= 2 ? cfg.blocks.length : 2;
    const nodeW = 240;
    const nodeH = 96;
    const gapX = 48;
    const gapY = 38;
    const pad = 24;
    const rows = Math.ceil(cfg.blocks.length / cols);
    const width = Math.max(540, pad * 2 + cols * nodeW + (cols - 1) * gapX);
    const height = Math.max(170, pad * 2 + 28 + rows * nodeH + Math.max(0, rows - 1) * gapY);
    const pos = new Map();
    cfg.blocks.forEach((b, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        pos.set(b.id, {
            x: pad + col * (nodeW + gapX),
            y: pad + 26 + row * (nodeH + gapY),
        });
    });
    const strokeByKind = {
        entry: "#38bdf8",
        loop_header: "#f59e0b",
        branch: "#a855f7",
        body: "#334155",
        exit: "#22c55e",
    };
    const edgeColor = {
        fallthrough: "#64748b",
        branch_true: "#22c55e",
        branch_false: "#ef4444",
        loop_back: "#f59e0b",
        exit: "#38bdf8",
    };
    const edgePaths = cfg.edges
        .map((e) => {
        const a = pos.get(e.from);
        const b = pos.get(e.to);
        if (!a || !b)
            return "";
        const x1 = a.x + nodeW / 2;
        const y1 = a.y + nodeH;
        const x2 = b.x + nodeW / 2;
        const y2 = b.y;
        const color = edgeColor[e.kind];
        if (e.kind === "loop_back") {
            const cx = Math.max(a.x, b.x) + nodeW + 22;
            return `<path d="M ${a.x + nodeW} ${a.y + nodeH / 2} C ${cx} ${a.y + nodeH / 2}, ${cx} ${b.y + nodeH / 2}, ${b.x + nodeW} ${b.y + nodeH / 2}" fill="none" stroke="${color}" stroke-width="1.8" stroke-dasharray="4 3" marker-end="url(#arr)"/>`;
        }
        const midY = (y1 + y2) / 2;
        return `<path d="M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}" fill="none" stroke="${color}" stroke-width="1.6" marker-end="url(#arr)"/>`;
    })
        .join("");
    const nodes = cfg.blocks
        .map((b) => {
        const p = pos.get(b.id);
        const stroke = strokeByKind[b.kind];
        const ops = b.instructions.slice(0, 3);
        const extra = b.instructions.length > 3 ? `+${b.instructions.length - 3} more ops` : "";
        const lines = ops
            .map((op, i) => `<text x="${p.x + 12}" y="${p.y + 42 + i * 14}" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="10.5">${escSvg(op.slice(0, 30))}</text>`)
            .join("");
        const moreLine = extra
            ? `<text x="${p.x + 12}" y="${p.y + 86}" fill="#64748b" font-family="ui-monospace,monospace" font-size="9.5">${escSvg(extra)}</text>`
            : "";
        return `<rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="9" fill="#0b1220" stroke="${stroke}" stroke-width="1.5"/>
<text x="${p.x + 12}" y="${p.y + 20}" fill="${stroke}" font-family="ui-monospace,monospace" font-size="11.5" font-weight="700">${escSvg(`${b.id} · ${b.label}`.slice(0, 30))}</text>${lines}${moreLine}`;
    })
        .join("");
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="Control Flow Graph for ${escSvg(cfg.functionName)}">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>
    </marker>
  </defs>
  <rect width="${width}" height="${height}" rx="10" fill="#05080f" stroke="#1e293b"/>
  <text x="16" y="22" fill="#38bdf8" font-family="ui-monospace,monospace" font-size="11.5" font-weight="700">CFG: ${escSvg(cfg.functionName)}  |  Blocks: ${cfg.blocks.length}  |  Cyclomatic: ${cfg.cyclomaticComplexity}  |  Loops: ${cfg.loopCount}  |  MemOps: ${cfg.memoryOpCount}</text>
  ${edgePaths}
  ${nodes}
</svg>`;
}
