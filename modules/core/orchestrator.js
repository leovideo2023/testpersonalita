const path = require('path');

// Module registry — maps module id to loader path.
const MODULE_REGISTRY = {
  dns:        '../recon/dns',
  whois:      '../recon/whois',
  subdomains: '../recon/subdomains',
  headers:    '../web/headers',
  ssl:        '../web/ssl',
  tech:       '../web/tech',
  files:      '../web/files',
  cookies:    '../web/cookies',
  cors:       '../web/cors',
  email:      '../email/email',
  ports:      '../ports/scanner',
  cve:        '../vuln/cve'
};

// Execution order: recon first, web in parallel group, then ports, then cve last (depends on tech).
const PHASES = [
  ['dns','whois','subdomains'],                                 // Phase 1 recon (parallel)
  ['headers','ssl','tech','files','cookies','cors','email'],    // Phase 2 web (parallel)
  ['ports'],                                                    // Phase 3 network
  ['cve']                                                       // Phase 4 correlation (consumes tech)
];

function uuid() { return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,10); }

async function runModule(id, target, options, onFinding, isCancelled, priorResults) {
  if (isCancelled && isCancelled()) return { module: id, status: 'cancelled', startedAt: new Date().toISOString(), durationMs: 0, findings: [], metadata: {}, errors: ['cancelled'] };
  try {
    const mod = require(MODULE_REGISTRY[id]);
    const result = await mod.scan(target, { ...options, priorResults });
    // normalize
    result.module = result.module || id;
    result.findings = result.findings || [];
    // emit each finding with module tag
    for (const f of result.findings) {
      f.module = id;
      if (onFinding) try { onFinding(f); } catch {}
    }
    return result;
  } catch (err) {
    return { module: id, status: 'error', startedAt: new Date().toISOString(), durationMs: 0, findings: [{ id: `${id.toUpperCase()}-ERR`, title: `Modulo ${id} fallito`, severity: 'info', cvss: 0, description: 'Errore durante l\'esecuzione del modulo.', evidence: String(err && err.message || err), remediation: 'Riprova. Se persiste, verifica connettivita\u0300 o segnala il bug.', references: [], categories: ['Module-Error'] }], metadata: {}, errors: [String(err && err.message || err)] };
  }
}

async function run(payload, callbacks = {}) {
  const { target, modules = [], options = {}, jobId } = payload;
  const onProgress = callbacks.onProgress || (() => {});
  const onFinding = callbacks.onFinding || (() => {});
  const isCancelled = callbacks.isCancelled || (() => false);

  const id = jobId || uuid();
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const moduleResults = {};
  const allFindings = [];
  const errors = [];
  const runModules = new Set(modules);

  // Compute phases filtered by requested modules
  const plannedPhases = PHASES.map(ph => ph.filter(m => runModules.has(m))).filter(ph => ph.length);
  const totalModules = plannedPhases.reduce((a,p) => a + p.length, 0) || 1;
  let completed = 0;

  // Initial progress: queued
  for (const ph of plannedPhases) for (const m of ph) onProgress({ module: m, status: 'queued', statusText: 'in coda' });

  for (const phase of plannedPhases) {
    if (isCancelled()) break;
    for (const m of phase) onProgress({ module: m, status: 'running', statusText: 'in esecuzione' });
    const results = await Promise.all(phase.map(m => runModule(m, target, options, onFinding, isCancelled, moduleResults)));
    for (let i = 0; i < phase.length; i++) {
      const m = phase[i];
      const r = results[i];
      moduleResults[m] = r;
      allFindings.push(...(r.findings||[]));
      if (r.errors && r.errors.length) errors.push(...r.errors.map(e => {
        if (e == null) return `${m}: unknown`;
        if (typeof e === 'string') return `${m}: ${e}`;
        if (e.message) return `${m}: ${e.message}`;
        try { return `${m}: ${JSON.stringify(e)}`; } catch { return `${m}: [unserializable]`; }
      }));
      completed++;
      const statusText = r.status === 'error' ? 'errore' : r.status === 'cancelled' ? 'annullato' : r.status === 'partial' ? 'parziale' : 'completato';
      onProgress({ module: m, status: r.status === 'error' ? 'error' : 'done', statusText, totalPercent: Math.round((completed / totalModules) * 100), findings: (r.findings||[]).length });
    }
  }

  const finishedAt = new Date().toISOString();
  const summary = { critical:0, high:0, medium:0, low:0, info:0 };
  for (const f of allFindings) if (summary[f.severity] !== undefined) summary[f.severity]++;

  return { id, target, startedAt, finishedAt, durationMs: Date.now() - t0, modules: Array.from(runModules), findings: allFindings, moduleResults, summary, errors };
}

module.exports = { run };
