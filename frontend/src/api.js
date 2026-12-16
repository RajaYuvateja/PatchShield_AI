const BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

async function req(path, opts) {
  const r = await fetch(BASE + path, { headers: { "Content-Type": "application/json" }, ...opts });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail || body));
  return body;
}

export const api = {
  health: () => req("/health"),
  samples: () => req("/api/samples"),
  history: () => req("/api/scans"),
  scan: (id) => req(`/api/scans/${id}`),
  start: (payload) => req("/api/scans/run", { method: "POST", body: JSON.stringify({ ...payload, wait: false }) }),
  benchmarksLatest: () => req("/api/benchmarks"),
  benchmark: (repeats = 3) => req("/api/benchmarks/run", { method: "POST", body: JSON.stringify({ repeats }) }),
};

export const TERMINAL = ["VERIFIED_READY", "FAILED_CLOSED", "NO_FINDINGS"];

export async function runAndWatch(payload, onUpdate) {
  const { job_id } = await api.start(payload);
  for (;;) {
    const job = await api.scan(job_id);
    onUpdate(job);
    if (TERMINAL.includes(job.status)) return job;
    await new Promise((r) => setTimeout(r, 250));
  }
}
