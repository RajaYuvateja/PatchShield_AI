import { useEffect, useState } from "react";
import Diff from "./Diff.jsx";

const TABS = ["Diff", "Context slice", "Verification", "Findings", "Audit log"];
const sev = { HIGH: "text-bad", MEDIUM: "text-ember", LOW: "text-dim" };

function Log({ entry }) {
  return (
    <div className="mb-3 border border-line rounded overflow-hidden">
      <div className="flex justify-between gap-3 px-3 py-1.5 bg-raised text-xs font-mono">
        <span className="truncate text-steel">$ {entry.command}</span>
        <span className={entry.returncode === 0 ? "text-ok" : "text-bad"}>exit {entry.returncode} · {Math.round(entry.duration_ms)} ms</span>
      </div>
      <pre className="p-3 text-[12px] leading-[1.5] font-mono whitespace-pre-wrap break-all max-h-72 overflow-auto scroll-thin text-fg/90">{entry.stdout || entry.stderr || "(no output)"}</pre>
    </div>
  );
}

export default function Inspector({ job }) {
  const [tab, setTab] = useState("Diff");
  const [att, setAtt] = useState(0);
  useEffect(() => setAtt(Math.max(0, (job?.attempts?.length || 1) - 1)), [job?.job_id, job?.attempts?.length]);
  if (!job) return <div className="rounded-lg border border-dashed border-line p-8 text-dim text-sm">Run the pipeline to inspect the diff, AST context and sandbox logs.</div>;
  const a = job.attempts?.[att];
  const v = a?.verification;
  return (
    <section aria-label="Diff and verification inspector" className="rounded-lg border border-line bg-panel">
      <div role="tablist" className="flex flex-wrap gap-1 border-b border-line px-2 pt-2">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2 text-sm rounded-t border-b-2 ${tab === t ? "border-ember text-fg" : "border-transparent text-dim hover:text-fg"}`}>{t}</button>
        ))}
        {job.attempts?.length > 1 && (
          <div className="ml-auto flex items-center gap-1 pb-1" role="group" aria-label="Attempt">
            {job.attempts.map((x, i) => (
              <button key={i} onClick={() => setAtt(i)} aria-pressed={att === i}
                className={`px-2 py-1 text-xs rounded border ${att === i ? "border-ember text-ember" : "border-line text-dim"}`}>
                attempt {x.attempt} {x.verification?.passed ? "✓" : "✗"}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="p-4">
        {tab === "Diff" && (
          <>
            {a && (
              <div className="mb-3 text-xs flex flex-wrap items-center gap-2">
                <span className={`px-2 py-0.5 rounded border ${a.patch_mode.startsWith("llm") ? "border-steel text-steel" : "border-ember text-ember"}`}>
                  {a.patch_mode.startsWith("llm") ? `Live LLM patch (${a.patch_mode.slice(4)})` : "Fallback template patch (no live LLM)"}
                </span>
                {a.notes?.map((n, i) => <span key={i} className="text-bad">{n}</span>)}
              </div>
            )}
            {a?.explanation?.map((e, i) => <p key={i} className="text-sm text-fg/90 mb-1">{e}</p>)}
            {a?.error && <p className="text-sm text-bad mb-3">{a.error}</p>}
            <div className="mt-3"><Diff diff={a?.diff} /></div>
            {job.final_diff && <p className="text-xs text-dim mt-2">Diff is a proposal only: the source repository was not modified.</p>}
          </>
        )}
        {tab === "Context slice" && (
          job.context_slices?.length ? job.context_slices.map((s) => (
            <div key={s.slice_id} className="mb-4 border border-line rounded overflow-hidden">
              <div className="flex justify-between px-3 py-1.5 bg-raised text-xs font-mono">
                <span className="text-steel">{s.file}:{s.start}-{s.end} ({s.kind})</span><span className="text-dim">{s.engine}</span>
              </div>
              {s.imports?.length > 0 && <pre className="px-3 py-2 text-[12px] font-mono text-dim border-b border-line">{s.imports.join("\n")}</pre>}
              <pre className="p-3 text-[12.5px] font-mono overflow-auto scroll-thin">{s.code}</pre>
            </div>
          )) : <p className="text-sm text-dim">No context slices.</p>
        )}
        {tab === "Verification" && (
          <>
            {job.baseline && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                  <h3 className="text-sm font-semibold">Baseline (before patch)</h3>
                  {job.baseline.tests && (
                    <span className="text-xs font-mono text-dim">
                      {job.baseline.tests.passed} passed · {job.baseline.tests.failed} failed
                    </span>
                  )}
                </div>
                <Log entry={job.baseline.log} />
              </>
            )}
            {v ? (
              <>
                <div className="flex flex-wrap items-center gap-2 my-3">
                  {Object.entries(v.checks).map(([k, ok]) => (
                    <span key={k} className={`text-xs px-2 py-1 rounded border ${ok ? "border-ok text-ok" : "border-bad text-bad"}`}>{k.replaceAll("_", " ")}: {ok ? "pass" : "fail"}</span>
                  ))}
                  {v.tests?.ran && (
                    <span className="ml-auto text-xs font-mono text-dim">
                      after patch: {v.tests.passed} passed · {v.tests.failed} failed
                    </span>
                  )}
                </div>
                {v.logs.map((l, i) => <Log key={i} entry={l} />)}
              </>
            ) : <p className="text-sm text-dim">Verification did not run for this attempt{a?.error ? `: ${a.error}` : "."}</p>}
          </>
        )}
        {tab === "Findings" && (
          <div className="space-y-2">
            {job.findings?.map((f, i) => (
              <div key={i} className="border border-line rounded p-3 text-sm">
                <div className="flex flex-wrap gap-x-3 items-baseline">
                  <b className="font-mono">{f.rule_id}</b><span className={sev[f.severity]}>{f.severity}</span>
                  <span className="text-dim">{f.cwe} · {f.owasp}</span><span className="font-mono text-steel text-xs">{f.file}:{f.line}</span>
                </div>
                <p className="text-fg/90 mt-1">{f.message}</p>
                <code className="text-xs text-dim break-all">{f.snippet}</code>
                {f.corroborated_by?.length > 0 && <p className="text-xs text-ok mt-1">Also flagged by {f.corroborated_by.join(", ")}</p>}
              </div>
            ))}
            {!job.findings?.length && <p className="text-sm text-dim">No findings.</p>}
          </div>
        )}
        {tab === "Audit log" && (
          <div className="space-y-4">
            <ol className="font-mono text-[12.5px] space-y-1">
              {job.audit_log?.map((l, i) => <li key={i} className="text-fg/90 break-words">{l}</li>)}
            </ol>
            {job.timings && Object.keys(job.timings).length > 0 && (
              <div className="border-t border-line pt-3 flex flex-wrap gap-2 text-xs font-mono">
                {Object.entries(job.timings).map(([k, val]) => (
                  <span key={k} className="px-2 py-1 rounded border border-line bg-ink text-dim">
                    {k.replace("_ms", "")}: <b className="text-fg">{Math.round(val)} ms</b>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
