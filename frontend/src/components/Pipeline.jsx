const STAGES = [
  ["SCANNING", "Scan", "Rules + bandit, AST slice"],
  ["PATCHING", "Patch", "Minimal diff"],
  ["VERIFYING", "Verify", "Sandbox: re-scan + pytest"],
];
const TIMING = { SCANNING: "scan_ms", PATCHING: "patch_ms", VERIFYING: "verify_ms" };
const fmt = (ms) => (ms == null ? "" : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`);

export default function Pipeline({ job, running }) {
  const seen = (job?.transitions || []).map((t) => t.state);
  const status = job?.status;
  const done = ["VERIFIED_READY", "FAILED_CLOSED", "NO_FINDINGS"].includes(status);
  const retried = seen.filter((s) => s === "PATCHING").length > 1;
  const attempts = job?.attempts?.length || 0;
  const lastAttempt = job?.attempts?.[attempts - 1];
  const tone = status === "VERIFIED_READY" ? "text-ok border-ok" : status === "FAILED_CLOSED" ? "text-bad border-bad" : "text-dim border-line";

  return (
    <section aria-label="Pipeline progress" className="rounded-lg border border-line bg-panel p-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        {STAGES.map(([key, label, sub]) => {
          const reached = seen.includes(key);
          const active = running && status === key;
          const color = active ? "border-ember text-ember forging" : reached ? "border-steel/60 text-fg" : "border-line text-dim";
          return (
            <div key={key} className={`rounded-md border px-3 py-2 ${color}`}>
              <div className="text-sm font-semibold">{label}</div>
              <div className="text-[11px] text-dim truncate">{reached && !active ? fmt(job?.timings?.[TIMING[key]]) || sub : sub}</div>
            </div>
          );
        })}
        <div className={`rounded-md border px-3 py-2 ${done ? tone : "border-line text-dim"}`}>
          <div className="text-sm font-semibold truncate">{done ? status : running ? status || "QUEUED" : "Result"}</div>
          <div className="text-[11px] text-dim truncate">{done ? `${fmt(job?.timings?.total_ms)} total` : "VERIFIED_READY or FAILED_CLOSED"}</div>
        </div>
      </div>
      {attempts > 0 && (
        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-dim">
          <span>Attempt {attempts} of 2 used</span>
          {retried && <span className="text-ember">First patch failed verification; failure output fed back for the single retry</span>}
          {!retried && status === "FAILED_CLOSED" && lastAttempt && !lastAttempt.synthesis_ok && (
            <span className="text-bad">No safe patch template available — failed closed before verification</span>
          )}
          {done && job?.source_untouched && (
            <span className="ml-auto px-2 py-0.5 rounded border border-ok/50 text-ok text-[11px]">Source untouched ✓</span>
          )}
        </div>
      )}
      {done && job?.message && <p className={`mt-2 text-sm ${status === "FAILED_CLOSED" ? "text-bad" : "text-fg"}`}>{job.message}</p>}
    </section>
  );
}
