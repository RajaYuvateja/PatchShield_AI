import { useMemo, useState } from "react";

export function parseDiff(text) {
  const files = [];
  let f = null;
  for (const raw of (text || "").split("\n")) {
    if (raw.startsWith("--- ")) { f = { name: "", hunks: [] }; files.push(f); }
    else if (raw.startsWith("+++ ") && f) f.name = raw.slice(4).replace(/^b\//, "");
    else if (raw.startsWith("@@") && f) f.hunks.push({ head: raw, lines: [] });
    else if (f && f.hunks.length && /^[ +-]/.test(raw)) {
      f.hunks.at(-1).lines.push({ t: raw[0] === "+" ? "add" : raw[0] === "-" ? "del" : "ctx", s: raw.slice(1) });
    }
  }
  return files;
}

const bg = { add: "bg-ok/10 text-ok", del: "bg-bad/10 text-bad", ctx: "text-dim" };
const mark = { add: "+", del: "-", ctx: " " };

function pairRows(lines) {
  const rows = [];
  for (let i = 0; i < lines.length; ) {
    if (lines[i].t === "ctx") { rows.push([lines[i], lines[i]]); i++; continue; }
    const dels = [], adds = [];
    while (i < lines.length && lines[i].t === "del") dels.push(lines[i++]);
    while (i < lines.length && lines[i].t === "add") adds.push(lines[i++]);
    for (let k = 0; k < Math.max(dels.length, adds.length); k++) rows.push([dels[k] || null, adds[k] || null]);
  }
  return rows;
}

const Cell = ({ l, side }) => (
  <div className={`px-2 py-px whitespace-pre-wrap break-all min-h-[1.4em] ${l ? bg[l.t] : "bg-raised/40"} ${side ? "border-l border-line" : ""}`}>
    {l ? l.s : ""}
  </div>
);

export default function Diff({ diff }) {
  const [mode, setMode] = useState("unified");
  const files = useMemo(() => parseDiff(diff), [diff]);
  if (!files.length) return <p className="text-dim text-sm p-4">No diff for this attempt.</p>;
  return (
    <div>
      <div className="flex gap-1 mb-3" role="group" aria-label="Diff layout">
        {["unified", "side-by-side"].map((m) => (
          <button key={m} onClick={() => setMode(m)} aria-pressed={mode === m}
            className={`px-3 py-1 text-xs rounded border ${mode === m ? "border-ember text-ember" : "border-line text-dim hover:text-fg"}`}>{m}</button>
        ))}
      </div>
      {files.map((f) => (
        <div key={f.name} className="mb-4 border border-line rounded overflow-hidden">
          <div className="px-3 py-1.5 bg-raised text-xs font-mono text-steel">{f.name}</div>
          <div className="font-mono text-[12.5px] leading-[1.5] overflow-x-auto scroll-thin">
            {f.hunks.map((h, i) => (
              <div key={i}>
                <div className="px-3 py-0.5 text-dim bg-ink/60 text-[11px]">{h.head}</div>
                {mode === "side-by-side" && (
                  <div className="grid grid-cols-2 border-b border-line bg-ink/40 text-[11px] text-dim">
                    <div className="px-2 py-0.5">Before (vulnerable)</div>
                    <div className="px-2 py-0.5 border-l border-line">After (proposed patch)</div>
                  </div>
                )}
                {mode === "unified"
                  ? h.lines.map((l, j) => (
                      <div key={j} className={`px-2 py-px whitespace-pre-wrap break-all ${bg[l.t]}`}><span className="select-none opacity-60 mr-2">{mark[l.t]}</span>{l.s}</div>
                    ))
                  : pairRows(h.lines).map(([a, b], j) => (
                      <div key={j} className="grid grid-cols-2"><Cell l={a} /><Cell l={b} side /></div>
                    ))}
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
