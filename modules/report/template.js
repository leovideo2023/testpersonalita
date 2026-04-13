// SentinelPro - Professional HTML report template renderer.
// Produces a self-contained HTML document from a scan result.

'use strict';

function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' })[c]);
}

function severityLabel(s) { return ({ critical:'CRITICO', high:'ALTO', medium:'MEDIO', low:'BASSO', info:'INFO' })[s] || String(s || '').toUpperCase(); }
function severityColor(s) { return ({ critical:'#c0392b', high:'#e67e22', medium:'#f1c40f', low:'#3498db', info:'#7f8c8d' })[s] || '#7f8c8d'; }

function riskPosture(summary = {}) {
  if (summary.critical > 0) return { level:'CRITICO', color:'#c0392b', desc:'Esposizione a rischio immediato. Richiesta azione urgente.' };
  if (summary.high > 0)     return { level:'ALTO',    color:'#e67e22', desc:'Vulnerabilita\u0300 significative. Pianificare remediation a breve.' };
  if (summary.medium > 0)   return { level:'MEDIO',   color:'#f1c40f', desc:'Postura accettabile ma migliorabile.' };
  return { level:'BASSO', color:'#27ae60', desc:'Postura solida. Continuare monitoring periodico.' };
}

function renderFinding(f) {
  const refs = (f.references || []).map(r => /^https?:/.test(r) ? `<a href="${escapeHtml(r)}">${escapeHtml(r)}</a>` : escapeHtml(r)).join(' &middot; ');
  const cats = (f.categories || []).map(c => `<span class="tag">${escapeHtml(c)}</span>`).join(' ');
  return `
  <article class="finding sev-${escapeHtml(f.severity)}">
    <header>
      <span class="sev-badge" style="background:${severityColor(f.severity)}">${severityLabel(f.severity)}</span>
      <span class="fid">${escapeHtml(f.id || '')}</span>
      <h4>${escapeHtml(f.title)}</h4>
      ${f.cvss ? `<span class="cvss">CVSS ${escapeHtml(f.cvss)}</span>` : ''}
    </header>
    <section class="desc">${escapeHtml(f.description || '')}</section>
    ${f.evidence ? `<section><h5>Evidenza</h5><pre><code>${escapeHtml(f.evidence)}</code></pre></section>` : ''}
    ${f.remediation ? `<section class="rem"><h5>Remediation</h5><p>${escapeHtml(f.remediation)}</p></section>` : ''}
    ${refs ? `<footer><h5>Riferimenti</h5><p>${refs}</p></footer>` : ''}
    ${cats ? `<footer class="cats">${cats}</footer>` : ''}
  </article>`;
}

function renderRiskMatrix(findings) {
  // Simple 5-row matrix with per-severity counts and "likelihood = certain" (since detected)
  const counts = { critical:0, high:0, medium:0, low:0, info:0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return `
  <table class="matrix">
    <thead><tr><th>Impatto</th><th>Count</th><th>Barra</th></tr></thead>
    <tbody>
      ${['critical','high','medium','low','info'].map(s => `
        <tr><td><span class="sev-dot" style="background:${severityColor(s)}"></span>${severityLabel(s)}</td>
          <td>${counts[s]}</td>
          <td><div class="bar"><div style="width:${Math.min(100, counts[s] * 10)}%;background:${severityColor(s)}"></div></div></td>
        </tr>`).join('')}
    </tbody>
  </table>`;
}

function renderRoadmap(findings) {
  const rank = f => (f.cvss || 0) * ({ critical:4, high:3, medium:2, low:1, info:0 }[f.severity] || 0);
  const sorted = [...findings].sort((a, b) => rank(b) - rank(a));
  const critical = sorted.filter(f => f.severity === 'critical').slice(0, 10);
  const high     = sorted.filter(f => f.severity === 'high').slice(0, 10);
  const medium   = sorted.filter(f => f.severity === 'medium').slice(0, 10);
  const low      = sorted.filter(f => f.severity === 'low').slice(0, 10);
  const li = arr => arr.length ? `<ul>${arr.map(f => `<li><strong>${escapeHtml(f.title)}</strong> <span class="muted">(${escapeHtml(f.id||'')})</span></li>`).join('')}</ul>` : '<p class="muted">Nessun item.</p>';
  return `
  <div class="roadmap">
    <div><h4>Quick Wins (&lt; 7 giorni)</h4>${li(critical)}</div>
    <div><h4>Breve termine (&lt; 30 giorni)</h4>${li(high)}</div>
    <div><h4>Medio termine (30-90 giorni)</h4>${li(medium)}</div>
    <div><h4>Lungo termine (&gt; 90 giorni / hardening continuo)</h4>${li(low)}</div>
  </div>`;
}

const BEST_PRACTICES = [
  'TLS 1.2+ esclusivo, cipher suite AEAD con PFS',
  'HSTS attivo con max-age \u2265 1 anno, includeSubDomains, preload',
  'Content-Security-Policy restrittiva (nessun unsafe-inline/eval, no wildcard)',
  'Header di sicurezza completi (X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP)',
  'Cookie sessione con Secure, HttpOnly, SameSite=Strict',
  'DMARC con p=reject, SPF con -all, DKIM 2048-bit',
  'MTA-STS + TLS-RPT per trasporto email sicuro',
  'Nessun file sensibile esposto (.env, .git, backup, config)',
  'DNSSEC e CAA configurati',
  'Superficie di rete minima: chiusura porte non necessarie',
  'Servizi di gestione dietro VPN + IP allow-list + 2FA',
  'Patch management automatizzato (CVE tracking, SLA aggiornamento)',
  'Backup cifrati, testati, offsite, immutable',
  'WAF e rate-limiting davanti alle API pubbliche',
  'Logging centralizzato (SIEM) con retention \u2265 90 giorni',
  'Incident Response plan documentato e testato (tabletop exercise annuale)',
  'Security awareness training periodico per tutto il personale',
  'Revisione periodica dei permessi (least privilege)',
  'Scansioni di vulnerabilita\u0300 ricorrenti (come questa) trimestrali',
  'Programma di responsible disclosure / security.txt'
];

const GLOSSARY = [
  ['CVSS','Common Vulnerability Scoring System: punteggio standardizzato 0-10 che esprime la gravit\u00E0 tecnica di una vulnerabilit\u00E0.'],
  ['CVE','Common Vulnerabilities and Exposures: identificativo univoco di una vulnerabilit\u00E0 nota (es. CVE-2024-12345).'],
  ['CWE','Common Weakness Enumeration: classificazione per categorie delle debolezze software.'],
  ['OWASP','Open Web Application Security Project: comunit\u00E0 che pubblica linee guida, top-10, ASVS.'],
  ['HSTS','HTTP Strict Transport Security (RFC 6797): forza HTTPS.'],
  ['CSP','Content Security Policy: difesa primaria contro XSS e data injection.'],
  ['SPF','Sender Policy Framework (RFC 7208): autorizza IP a inviare email per il dominio.'],
  ['DKIM','DomainKeys Identified Mail (RFC 6376): firma crittografica delle email.'],
  ['DMARC','Domain-based Message Authentication, Reporting & Conformance (RFC 7489).'],
  ['BIMI','Brand Indicators for Message Identification: logo nelle email autenticate.'],
  ['MTA-STS','Mail Transfer Agent Strict Transport Security (RFC 8461).'],
  ['CAA','Certification Authority Authorization (RFC 8659).'],
  ['DNSSEC','DNS Security Extensions: firma crittografica dei record DNS.'],
  ['OCSP','Online Certificate Status Protocol: verifica in tempo reale dello status di un certificato.']
];

function renderHTML(scan, branding = {}) {
  const brandColor   = branding.brandColor   || '#00d4ff';
  const consultantName = branding.consultantName || 'SentinelPro Security Consultant';
  const consultantLogo = branding.consultantLogo || '';
  const clientName   = branding.clientName   || scan.target;
  const summary      = scan.summary || {};
  const posture      = riskPosture(summary);
  const bySev = { critical:[], high:[], medium:[], low:[], info:[] };
  for (const f of (scan.findings || [])) (bySev[f.severity] || bySev.info).push(f);

  const css = `
  <style>
    @page { size: A4; margin: 18mm; }
    * { box-sizing: border-box; }
    body { font-family: 'Helvetica Neue', Arial, sans-serif; color:#2c3e50; line-height:1.55; margin:0; background:#fafbfc; }
    h1,h2,h3,h4,h5 { font-family: 'Helvetica Neue', Arial, sans-serif; color:#2c3e50; margin-top:0; }
    h1 { font-size: 32px; } h2 { font-size: 24px; border-bottom:2px solid ${brandColor}; padding-bottom:6px; margin-top:36px; }
    h3 { font-size: 18px; margin-top:24px; } h4 { font-size: 15px; margin:10px 0; }
    h5 { font-size: 12px; color:#7f8c8d; margin:8px 0 4px; text-transform:uppercase; letter-spacing:.5px; }
    p { margin:0 0 10px; }
    .muted { color:#95a5a6; }
    section.cover { min-height: 90vh; display:flex; flex-direction:column; justify-content:center; padding:40px; text-align:center; page-break-after: always; background:linear-gradient(135deg, #11161d, #1f2731); color:#e6edf3; }
    section.cover h1 { color:${brandColor}; letter-spacing:1px; font-size:40px; }
    section.cover .meta { margin-top:24px; color:#bdc3c7; }
    section.cover .brand-mark { width:96px; height:96px; margin: 20px auto; border:3px solid ${brandColor}; border-radius:50%; display:flex; align-items:center; justify-content:center; color:${brandColor}; font-weight:bold; font-size:36px; }
    .page { padding: 20px 32px; }
    .toc ol { font-size:14px; }
    .summary-grid { display:grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin:16px 0; }
    .kpi { padding:14px; background:#fff; border-radius:6px; box-shadow:0 1px 3px rgba(0,0,0,.08); text-align:center; }
    .kpi .n { font-size: 30px; font-weight:700; }
    .kpi .l { font-size: 11px; text-transform:uppercase; letter-spacing:.5px; color:#7f8c8d; }
    .posture { padding:16px; border-radius:6px; color:#fff; }
    table { border-collapse: collapse; width: 100%; margin:10px 0; }
    th, td { padding: 8px 12px; border-bottom: 1px solid #ecf0f1; text-align:left; font-size: 13px; }
    th { background:#f4f6f8; color:#34495e; text-transform:uppercase; letter-spacing:.4px; font-size: 11px; }
    .bar { background:#ecf0f1; border-radius:4px; height:10px; overflow:hidden; }
    .bar > div { height:100%; }
    .sev-dot { display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:8px; vertical-align:middle; }
    .finding { background:#fff; padding:14px 16px; margin:12px 0; border-left:4px solid; border-radius:4px; box-shadow:0 1px 3px rgba(0,0,0,.05); page-break-inside: avoid; }
    .finding.sev-critical { border-color:#c0392b; }
    .finding.sev-high     { border-color:#e67e22; }
    .finding.sev-medium   { border-color:#f1c40f; }
    .finding.sev-low      { border-color:#3498db; }
    .finding.sev-info     { border-color:#7f8c8d; }
    .finding header { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
    .sev-badge { display:inline-block; padding:3px 10px; border-radius:12px; color:#fff; font-size:11px; font-weight:700; letter-spacing:.5px; }
    .fid { color:#95a5a6; font-family:'SF Mono', Menlo, monospace; font-size: 11px; }
    .cvss { margin-left:auto; font-weight:700; color:#7f8c8d; font-size:13px; }
    .finding h4 { margin:4px 0; flex:1 1 100%; }
    .finding pre { background:#f8f9fa; padding: 10px; border-radius:4px; font-size: 11px; overflow-x:auto; font-family:'SF Mono', Menlo, monospace; }
    .finding .rem { background:#eefaf4; padding:10px 12px; border-left:3px solid #27ae60; border-radius:4px; margin-top:8px; font-size:13px; }
    .tag { display:inline-block; padding:2px 8px; background:#ecf0f1; color:#7f8c8d; border-radius:3px; font-size:11px; margin-right:4px; }
    .roadmap { display:grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .roadmap > div { background:#fff; padding:12px 16px; border-radius:6px; box-shadow:0 1px 3px rgba(0,0,0,.05); }
    details { background:#fff; padding:10px; border-radius:4px; box-shadow:0 1px 3px rgba(0,0,0,.05); margin:8px 0; }
    summary { cursor:pointer; font-weight:600; }
    footer.disclaimer { margin:40px 20px; padding:16px; background:#fff8e1; border-left:4px solid #f39c12; font-size:12px; color:#7f5f10; border-radius:4px; }
    .ft { text-align:center; color:#95a5a6; padding:20px; font-size:11px; }
  </style>`;

  const coverLogo = consultantLogo
    ? `<img src="${escapeHtml(consultantLogo)}" alt="logo" style="max-width:120px;margin:0 auto;" />`
    : `<div class="brand-mark">S</div>`;

  const modulesRun = Array.isArray(scan.modules) ? scan.modules.join(', ') : '';
  const startedAt  = scan.startedAt ? new Date(scan.startedAt).toLocaleString('it-IT') : '';
  const finishedAt = scan.finishedAt ? new Date(scan.finishedAt).toLocaleString('it-IT') : '';
  const durationStr = scan.durationMs ? Math.round(scan.durationMs / 1000) + 's' : 'n/d';

  const findingsHTML = ['critical','high','medium','low','info']
    .filter(s => bySev[s].length > 0)
    .map(s => `<h3>${severityLabel(s)} (${bySev[s].length})</h3>${bySev[s].map(renderFinding).join('')}`).join('');

  const appendixModules = Object.entries(scan.moduleResults || {}).map(([name, r]) => `
    <details><summary>${escapeHtml(name)}</summary>
      <p><strong>Status:</strong> ${escapeHtml(r.status)} — <strong>Durata:</strong> ${Math.round((r.durationMs||0)/1000)}s — <strong>Findings:</strong> ${(r.findings||[]).length}</p>
      <pre><code>${escapeHtml(JSON.stringify(r.metadata || {}, null, 2).slice(0, 6000))}</code></pre>
    </details>`).join('');

  return `<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><title>Report Sicurezza - ${escapeHtml(scan.target)}</title>${css}</head>
<body>
  <section class="cover">
    ${coverLogo}
    <h1>Report di Valutazione della Sicurezza</h1>
    <p class="meta"><strong>Cliente:</strong> ${escapeHtml(clientName)}</p>
    <p class="meta"><strong>Target:</strong> ${escapeHtml(scan.target)}</p>
    <p class="meta"><strong>Data scansione:</strong> ${escapeHtml(startedAt)}</p>
    <p class="meta"><strong>Consulente:</strong> ${escapeHtml(consultantName)}</p>
    <p class="meta" style="margin-top:40px;font-size:11px;">DOCUMENTO RISERVATO - non divulgare senza autorizzazione scritta</p>
  </section>

  <section class="page">
    <h2>Sommario Esecutivo</h2>
    <div class="posture" style="background:${posture.color}">
      <h3 style="color:#fff;margin:0 0 6px;">Rischio Complessivo: ${posture.level}</h3>
      <p style="color:#fff;margin:0;">${posture.desc}</p>
    </div>
    <div class="summary-grid">
      ${['critical','high','medium','low','info'].map(s => `<div class="kpi"><div class="n" style="color:${severityColor(s)}">${summary[s]||0}</div><div class="l">${severityLabel(s)}</div></div>`).join('')}
    </div>
    <p>Questa valutazione ha analizzato <strong>${escapeHtml(scan.target)}</strong> il ${escapeHtml(startedAt)} utilizzando una metodologia esclusivamente passiva e non distruttiva. Sono state identificate <strong>${(scan.findings||[]).length}</strong> osservazioni complessive, di cui <strong>${summary.critical||0}</strong> critiche e <strong>${summary.high||0}</strong> di alta priorit\u00E0.</p>
  </section>

  <section class="page">
    <h2>Metodologia</h2>
    <p>SentinelPro adotta un approccio <strong>passivo, non distruttivo, legalmente conforme</strong> che ricalca le best practice di OWASP Testing Guide, NIST SP 800-115 e PTES.</p>
    <ul>
      <li>Raccolta di informazioni pubblicamente disponibili (OSINT)</li>
      <li>Ispezione della configurazione TLS/SSL e degli header HTTP</li>
      <li>Audit del perimetro email (SPF/DKIM/DMARC/BIMI/MTA-STS)</li>
      <li>Enumerazione sottodomini tramite Certificate Transparency logs</li>
      <li>Port discovery TCP-connect (nessun SYN-scan, nessun flood)</li>
      <li>Correlazione automatica con NVD per CVE note</li>
    </ul>
    <p><strong>Limitazioni:</strong> nessun test autenticato, nessuna esecuzione di exploit, nessuna manipolazione della logica applicativa, nessuna attivita\u0300 social-engineering.</p>
    <p><strong>Moduli eseguiti:</strong> ${escapeHtml(modulesRun)}</p>
    <p><strong>Durata totale:</strong> ${escapeHtml(durationStr)} &middot; <strong>Fine:</strong> ${escapeHtml(finishedAt)}</p>
  </section>

  <section class="page">
    <h2>Matrice di Rischio</h2>
    ${renderRiskMatrix(scan.findings || [])}
  </section>

  <section class="page">
    <h2>Findings Dettagliati</h2>
    ${findingsHTML || '<p class="muted">Nessun finding.</p>'}
  </section>

  <section class="page">
    <h2>Piano di Remediation</h2>
    ${renderRoadmap(scan.findings || [])}
  </section>

  <section class="page">
    <h2>Best Practices di Riferimento</h2>
    <ul>${BEST_PRACTICES.map(b => `<li>${escapeHtml(b)}</li>`).join('')}</ul>
  </section>

  <section class="page">
    <h2>Appendice A - Output Tecnico per Modulo</h2>
    ${appendixModules}
  </section>

  <section class="page">
    <h2>Appendice B - Glossario</h2>
    <dl>${GLOSSARY.map(([t,d]) => `<dt><strong>${escapeHtml(t)}</strong></dt><dd>${escapeHtml(d)}</dd>`).join('')}</dl>
  </section>

  <footer class="disclaimer">
    <strong>Disclaimer legale:</strong> il presente report e\u0300 confidenziale e destinato esclusivamente al cliente indicato. Le attivita\u0300 svolte sono state di natura passiva e non distruttiva, eseguite previa autorizzazione scritta. La presenza di vulnerabilita\u0300 rilevate da terzi potrebbe differire. La remediation e\u0300 responsabilita\u0300 del cliente.
  </footer>

  <div class="ft">Generato da SentinelPro v1.0 &middot; ${escapeHtml(new Date().toLocaleString('it-IT'))}</div>
</body></html>`;
}

module.exports = { renderHTML };
