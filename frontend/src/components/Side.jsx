const tone = { VERIFIED_READY: "text-ok", FAILED_CLOSED: "text-bad", NO_FINDINGS: "text-dim" };
const fmt = (ms) => (ms == null ? "–" : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`);

export function History({ items, onOpen, activeId, onRefresh }) {
  return (
    <section aria-label="Scan history" className="rounded-lg border border-line bg-panel">
      <div className="px-4 py-3 border-b border-line flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">Scan history</h2>
        {onRefresh && (
          <button type="button" onClick={onRefresh} className="text-xs text-dim hover:text-fg">Refresh</button>
        )}
      </div>
      <ul className="max-h-[320px] overflow-auto scroll-thin divide-y divide-line">
        {items.map((s) => (
          <li key={s.job_id}>
            <button onClick={() => onOpen(s.job_id)} className={`w-full text-left px-4 py-2 text-sm hover:bg-raised transition ${activeId === s.job_id ? "bg-raised ring-1 ring-inset ring-ember/40" : ""}`}>
              <div className="flex justify-between gap-2"><span className="truncate font-medium">{s.source}</span><span className={`text-xs shrink-0 ${tone[s.status] || "text-ember"}`}>{s.status}</span></div>
              <div className="text-xs text-dim">{fmt(s.total_ms)} · {s.attempts} attempt(s) · {s.sandbox_mode || "–"}</div>
            </button>
          </li>
        ))}
        {!items.length && <li className="px-4 py-6 text-sm text-dim">No scans yet. Pick a scenario and run the pipeline.</li>}
      </ul>
    </section>
  );
}

export function Benchmark({ data, running }) {
  return (
    <section aria-label="Benchmark summary" className="rounded-lg border border-line bg-panel">
      <div className="px-4 py-3 border-b border-line flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">Benchmark summary</h2>
        {data?.environment?.sandbox?.active_mode && !running && (
          <span className="text-[11px] font-mono text-dim">{data.environment.sandbox.active_mode}</span>
        )}
      </div>
      {running && <p className="p-4 text-sm text-ember">Running the suite across all samples…</p>}
      {!running && !data && <p className="p-4 text-sm text-dim">Run the full benchmark suite from the top bar to see aggregate metrics.</p>}
      {data && !running && (
        <div className="p-4 text-sm">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 mb-3">
            <dt className="text-dim">Matched expected</dt><dd>{data.summary.matched_expected}/{data.summary.samples}</dd>
            <dt className="text-dim">Verified ready</dt><dd className="text-ok">{data.summary.verified_ready}</dd>
            <dt className="text-dim">Failed closed</dt><dd className="text-bad">{data.summary.failed_closed}</dd>
            <dt className="text-dim">Retry used</dt><dd>{data.summary.retry_used}</dd>
            <dt className="text-dim">Median latency</dt><dd>{fmt(data.summary.median_latency_ms)}</dd>
            <dt className="text-dim">Source untouched</dt><dd>{String(data.summary.source_never_modified)}</dd>
          </dl>
          <table className="w-full text-xs">
            <thead><tr className="text-dim text-left"><th className="py-1 font-medium">Sample</th><th className="font-medium">Status</th><th className="font-medium text-right">ms</th></tr></thead>
            <tbody>
              {data.results.map((r) => (
                <tr key={r.sample_id} className="border-t border-line">
                  <td className="py-1">{r.sample_id}</td>
                  <td className={tone[r.status]}>{r.status}{r.attempts > 1 ? ` (x${r.attempts})` : ""}</td>
                  <td className="text-right font-mono">{Math.round(r.latency_ms.median)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="text-[11px] text-dim mt-2">
            {data.repeats} repeats · {data.environment?.llm_provider || "fallback-template"}
          </p>
        </div>
      )}
    </section>
  );
}
