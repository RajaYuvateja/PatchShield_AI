import { useCallback, useEffect, useMemo, useState } from "react";
import { api, runAndWatch } from "./api.js";
import Pipeline from "./components/Pipeline.jsx";
import Inspector from "./components/Inspector.jsx";
import { Benchmark, History } from "./components/Side.jsx";

const CUSTOM_TEMPLATE = `import sqlite3\n\ndef get_item(conn, item_id):\n    q = f"SELECT * FROM items WHERE id = '{item_id}'"\n    return conn.execute(q).fetchall()\n`;

export default function App() {
  const [health, setHealth] = useState(null);
  const [healthErr, setHealthErr] = useState(false);
  const [samples, setSamples] = useState([]);
  const [sel, setSel] = useState(null);
  const [code, setCode] = useState("");
  const [job, setJob] = useState(null);
  const [running, setRunning] = useState(false);
  const [history, setHistory] = useState([]);
  const [bench, setBench] = useState(null);
  const [benchRunning, setBenchRunning] = useState(false);
  const [error, setError] = useState("");

  const refresh = useCallback(() => api.history().then((r) => setHistory(r.scans)).catch(() => {}), []);

  useEffect(() => {
    api.health().then((h) => { setHealth(h); setHealthErr(false); }).catch((e) => { setHealthErr(true); setError(`Backend unreachable: ${e.message}`); });
    api.samples().then((r) => {
      setSamples(r.samples);
      if (r.samples.length) {
        setSel(r.samples[0]);
        setCode(r.samples[0].code);
      }
    }).catch((e) => setError((prev) => prev || `Failed to load samples: ${e.message}`));
    api.benchmarksLatest().then((b) => { if (b?.summary) setBench(b); }).catch(() => {});
    refresh();
  }, [refresh]);

  const edited = useMemo(() => !sel || code !== sel.code, [sel, code]);

  const pick = (s) => { setSel(s); setCode(s.code); setError(""); };
  const pickCustom = () => { setSel(null); setCode(CUSTOM_TEMPLATE); setError(""); };
  const resetSample = () => { if (sel) { setCode(sel.code); setError(""); } };

  const run = async () => {
    setError(""); setRunning(true); setJob(null);
    try {
      await runAndWatch(edited ? { code } : { sample_id: sel.id }, setJob);
    } catch (e) { setError(e.message); }
    setRunning(false); refresh();
  };
  const bench_ = async () => {
    setError(""); setBenchRunning(true);
    try { setBench(await api.benchmark(3)); } catch (e) { setError(e.message); }
    setBenchRunning(false); refresh();
  };

  const sandbox = health?.sandbox?.active_mode;
  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-10 border-b border-line bg-ink/95 backdrop-blur px-4 sm:px-6 py-3 flex flex-wrap items-center gap-3">
        <h1 className="text-lg font-bold tracking-tight flex items-center gap-2">
          <svg width="22" height="22" viewBox="0 0 32 32" aria-hidden><path d="M6 24 L16 6 L26 24 Z" fill="#ff9a3c" /></svg>PatchShield AI
        </h1>
        <span className="text-xs text-dim hidden md:inline">Verify-Before-Merge Security Patching</span>
        <div className="ml-auto flex flex-wrap items-center gap-2 text-xs">
          <span className={`px-2 py-1 rounded border ${health ? "border-line" : healthErr ? "border-bad text-bad" : "border-line text-dim"}`}>
            {health ? <>Sandbox: <b className={sandbox === "docker" ? "text-ok" : "text-steel"}>{sandbox}</b></> : healthErr ? "Backend offline" : "Connecting…"}
          </span>
          {health && <span className="px-2 py-1 rounded border border-line">Patching: <b className={health.llm.provider ? "text-steel" : "text-ember"}>{health.llm.provider ? `live LLM (${health.llm.provider})` : "fallback templates"}</b></span>}
          {health && <span className="px-2 py-1 rounded border border-line hidden lg:inline">AST: <b className="text-fg">{health.analyzers?.context_engine}</b></span>}
          <button onClick={bench_} disabled={benchRunning || running}
            className="px-3 py-1.5 rounded bg-ember text-ink font-semibold disabled:opacity-50 hover:brightness-110 transition">
            {benchRunning ? "Running benchmark…" : "Run Full Benchmark Suite"}
          </button>
        </div>
      </header>

      {error && <div role="alert" className="mx-4 sm:mx-6 mt-4 rounded border border-bad/60 bg-bad/10 text-bad text-sm px-4 py-2 flex items-center justify-between gap-3"><span>{error}</span><button onClick={() => setError("")} className="text-xs underline opacity-80 hover:opacity-100">Dismiss</button></div>}

      <main className="p-4 sm:p-6 grid gap-4 lg:grid-cols-[320px_minmax(0,1fr)] xl:grid-cols-[340px_minmax(0,1fr)_340px]">
        <aside className="space-y-4">
          <section className="rounded-lg border border-line bg-panel" aria-label="Scenario">
            <div className="px-4 py-3 border-b border-line flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Scenario</h2>
              <button type="button" onClick={pickCustom}
                className={`px-2 py-0.5 rounded text-xs border transition ${!sel ? "border-ember text-ember bg-raised" : "border-line text-dim hover:text-fg"}`}>
                Custom Python
              </button>
            </div>
            <div role="radiogroup" className="p-2 space-y-0.5">
              {samples.map((s) => (
                <button key={s.id} role="radio" aria-checked={sel?.id === s.id} onClick={() => pick(s)}
                  className={`w-full text-left rounded px-3 py-2 text-sm transition ${sel?.id === s.id ? "bg-raised ring-1 ring-ember/60" : "hover:bg-raised/60"}`}>
                  <div className="font-medium leading-snug">{s.title}</div>
                  <div className="text-xs text-dim mt-0.5">{s.cwe} · {s.file}</div>
                </button>
              ))}
              {!samples.length && !healthErr && <div className="px-3 py-4 text-xs text-dim">Loading vulnerable scenarios…</div>}
            </div>
            <div className="p-3 border-t border-line">
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <label htmlFor="code" className="text-xs text-dim">
                  {!sel ? "Custom snippet (static re-scan)" : edited ? "Edited snippet (static re-scan only)" : "Sample source (verified with pytest)"}
                </label>
                {sel && edited && (
                  <button type="button" onClick={resetSample} className="text-[11px] text-ember hover:underline">Reset</button>
                )}
              </div>
              <textarea id="code" value={code} onChange={(e) => setCode(e.target.value)} spellCheck={false}
                placeholder="Paste Python code to scan and patch..."
                className="w-full h-56 bg-ink border border-line rounded p-2.5 font-mono text-[12px] leading-[1.5] resize-y scroll-thin" />
              <button onClick={run} disabled={running || benchRunning || !code.trim()}
                className="mt-3 w-full px-4 py-2.5 rounded bg-ember text-ink font-semibold disabled:opacity-50 hover:brightness-110 transition">
                {running ? "Running pipeline…" : "Run Verify-Before-Merge Pipeline"}
              </button>
            </div>
          </section>
        </aside>

        <div className="space-y-4 min-w-0">
          <Pipeline job={job} running={running} />
          <Inspector job={job} />
        </div>

        <aside className="space-y-4 lg:col-span-2 xl:col-span-1">
          <History items={history} activeId={job?.job_id} onOpen={(id) => api.scan(id).then(setJob).catch((e) => setError(e.message))} onRefresh={refresh} />
          <Benchmark data={bench} running={benchRunning} />
        </aside>
      </main>
    </div>
  );
}
