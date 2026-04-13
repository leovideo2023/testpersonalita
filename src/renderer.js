'use strict';

// === MODULE CATALOG ===
const MODULES_CATALOG = [
  { id:'dns', name:'DNS Intelligence', desc:'Record A/AAAA/MX/NS/TXT/CAA/SOA, DNSSEC', group:'Recon', default:true },
  { id:'whois', name:'WHOIS Lookup', desc:'Registrar, owner, scadenza', group:'Recon', default:true },
  { id:'subdomains', name:'Subdomain Enumeration', desc:'CT logs via crt.sh', group:'Recon', default:true },
  { id:'headers', name:'HTTP Security Headers', desc:'HSTS, CSP, X-Frame-Options', group:'Web', default:true },
  { id:'ssl', name:'TLS/SSL Analysis', desc:'Protocollo, cipher, cert', group:'Web', default:true },
  { id:'tech', name:'Tech Fingerprinting', desc:'CMS, framework, server', group:'Web', default:true },
  { id:'files', name:'Exposed Files', desc:'robots.txt, .git/, .env', group:'Web', default:true },
  { id:'cookies', name:'Cookie Security', desc:'Secure/HttpOnly/SameSite', group:'Web', default:true },
  { id:'cors', name:'CORS Audit', desc:'Wildcard, credentials leak', group:'Web', default:true },
  { id:'email', name:'Email Security', desc:'SPF, DKIM, DMARC, BIMI', group:'Email', default:true },
  { id:'ports', name:'Port Discovery', desc:'Top 100 TCP, banner grab', group:'Network', default:true },
  { id:'cve', name:'CVE Correlation', desc:'Match tech stack a CVE note', group:'Vuln', default:true }
];

const DOMAIN_REGEX = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

// === STATE ===
const state = {
  currentView: 'dashboard',
  currentJobId: null,
  currentScan: null,
  scans: [],
  settings: {},
  wizard: {
    step: 1,
    target: '',
    consents: { authorization:false, legal:false, nondestructive:false },
    modules: Object.fromEntries(MODULES_CATALOG.map(m => [m.id, m.default])),
    options: { rateLimit:10, timeout:8000, subDepth:'Standard' }
  }
};

// safe API wrapper in case running outside Electron for dev
const api = window.sentinel || {
  scan: { start:async()=>({findings:[]}), cancel:async()=>{}, list:async()=>[], load:async()=>null, onProgress:()=>()=>{}, onFinding:()=>()=>{} },
  report: { generate:async()=>null, exportPdf:async()=>null },
  scope: { check:async()=>({ ok:true }) },
  audit: { log:async()=>{} },
  settings: { get:async()=>({}), set:async()=>{} },
  openExternal: () => {}
};

// === UTILITIES ===
function $(sel, root = document) { return root.querySelector(sel); }
function $$(sel, root = document) { return Array.from(root.querySelectorAll(sel)); }
function escapeHtml(str) { return String(str ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]); }
function severityColor(sev) { return ({critical:'#ff4757', high:'#ff9f43', medium:'#feca57', low:'#48dbfb', info:'#8b949e'})[sev] || '#8b949e'; }
function formatDate(iso) { try { return new Date(iso).toLocaleString('it-IT'); } catch { return iso; } }
function formatDuration(ms) { const s = Math.round(ms/1000); return s < 60 ? `${s}s` : `${Math.floor(s/60)}m ${s%60}s`; }
function normalizeTarget(input) { return String(input||'').trim().replace(/^https?:\/\//i,'').replace(/\/.*$/,'').toLowerCase(); }
function uuid() { return (crypto.randomUUID && crypto.randomUUID()) || (Date.now()+'-'+Math.random().toString(36).slice(2)); }

// === TOAST ===
function toast(message, type='info', timeout=4000) {
  const c = $('#toast-container'); if (!c) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  c.appendChild(el);
  setTimeout(() => { el.style.opacity='0'; setTimeout(()=>el.remove(), 200); }, timeout);
}

// === ROUTER ===
function navigate(view) {
  state.currentView = view;
  $$('.view').forEach(v => v.classList.add('hidden'));
  const target = $(`#view-${view}`);
  if (target) target.classList.remove('hidden');
  $$('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.view === view));
  const bc = $('#breadcrumb');
  const labels = { dashboard:'Dashboard', newscan:'Nuova Scansione', 'scan-live':'Scansione in corso', 'scan-results':'Risultati', history:'Cronologia', reports:'Report', knowledge:'Knowledge Base', settings:'Impostazioni' };
  if (bc) bc.textContent = labels[view] || view;
  if (view === 'dashboard') renderDashboard();
  if (view === 'history') renderHistory();
  if (view === 'newscan') { resetWizard(); renderModuleGrid(); updateWizardStep(); }
}

// === DASHBOARD ===
async function renderDashboard() {
  try {
    const scans = (await api.scan.list()) || [];
    state.scans = scans;
    const totalFindings = scans.flatMap(s => s.findings || []);
    const counts = { critical:0, high:0, medium:0, low:0, info:0 };
    totalFindings.forEach(f => counts[f.severity] = (counts[f.severity]||0)+1);
    $('#kpi-scans').textContent = scans.length;
    const targets = new Set(scans.map(s => s.target)); $('#kpi-targets').textContent = targets.size;
    $('#kpi-critical').textContent = counts.critical;
    $('#kpi-high').textContent = counts.high;
    renderRecentScansTable(scans.slice(-5).reverse());
    renderSeverityChart('severity-chart', counts);
  } catch (e) { console.warn(e); }
}
function renderRecentScansTable(list) {
  const tbody = $('#recent-scans tbody'); if (!tbody) return;
  tbody.innerHTML = list.map(s => {
    const c = (s.findings||[]).reduce((a,f)=>{a[f.severity]=(a[f.severity]||0)+1;return a;},{});
    const worst = c.critical?'critical':c.high?'high':c.medium?'medium':c.low?'low':'info';
    return `<tr><td>${escapeHtml(s.target)}</td><td>${formatDate(s.startedAt)}</td><td>${(s.findings||[]).length}</td><td><span class="severity-badge ${worst}">${worst.toUpperCase()}</span></td><td><a href="#" data-scan-id="${escapeHtml(s.id)}" class="link-load">Apri</a></td></tr>`;
  }).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--text-dim)">Nessuna scansione ancora. Avvia la prima.</td></tr>';
  $$('.link-load').forEach(a => a.addEventListener('click', async e => { e.preventDefault(); const scan = await api.scan.load(a.dataset.scanId); if (scan) { state.currentScan = scan; renderResults(scan); navigate('scan-results'); } }));
}
function renderSeverityChart(id, counts) {
  const host = $(`#${id}`); if (!host) return;
  const items = [['critical', counts.critical||0], ['high', counts.high||0], ['medium', counts.medium||0], ['low', counts.low||0], ['info', counts.info||0]];
  const max = Math.max(1, ...items.map(i=>i[1]));
  host.innerHTML = items.map(([k,v]) => `<div style="flex:1;display:flex;flex-direction:column;align-items:center;gap:6px"><div style="width:100%;height:${Math.max(4, (v/max)*180)}px;background:${severityColor(k)};border-radius:4px"></div><div style="font-size:11px;color:var(--text-dim);text-transform:uppercase">${k}</div><div style="font-weight:600">${v}</div></div>`).join('');
}

// === WIZARD ===
function resetWizard() {
  state.wizard = {
    step: 1, target: '',
    consents: { authorization:false, legal:false, nondestructive:false },
    modules: Object.fromEntries(MODULES_CATALOG.map(m => [m.id, m.default])),
    options: { rateLimit:10, timeout:8000, subDepth:'Standard' }
  };
  const ti = $('#target-input'); if (ti) ti.value = '';
  ['consent-authorization','consent-legal','consent-nondestructive'].forEach(id => { const el = $('#'+id); if (el) el.checked = false; });
}
function renderModuleGrid() {
  const host = $('#module-grid'); if (!host) return;
  host.innerHTML = MODULES_CATALOG.map(m => `
    <div class="module-card ${state.wizard.modules[m.id] ? 'active':''}" data-id="${m.id}">
      <div class="module-group">${escapeHtml(m.group)}</div>
      <div class="module-name">${escapeHtml(m.name)}</div>
      <div class="module-desc">${escapeHtml(m.desc)}</div>
    </div>`).join('');
  $$('.module-card').forEach(c => c.addEventListener('click', () => {
    const id = c.dataset.id;
    state.wizard.modules[id] = !state.wizard.modules[id];
    c.classList.toggle('active', state.wizard.modules[id]);
  }));
}
function updateWizardStep() {
  $$('.wizard-step').forEach(s => {
    const step = Number(s.dataset.step);
    s.classList.toggle('active', step === state.wizard.step);
    s.classList.toggle('hidden', step !== state.wizard.step);
  });
  $('#wizard-prev').disabled = state.wizard.step === 1;
  $('#wizard-next').classList.toggle('hidden', state.wizard.step === 5);
  $('#wizard-start').classList.toggle('hidden', state.wizard.step !== 5);
  if (state.wizard.step === 5) renderScanSummary();
}
function validateStep(step) {
  if (step === 1) { const t = normalizeTarget($('#target-input').value); if (!DOMAIN_REGEX.test(t)) { toast('Dominio non valido', 'error'); return false; } state.wizard.target = t; return true; }
  if (step === 2) { const c = state.wizard.consents; c.authorization = $('#consent-authorization').checked; c.legal = $('#consent-legal').checked; c.nondestructive = $('#consent-nondestructive').checked; if (!(c.authorization && c.legal && c.nondestructive)) { toast('Devi accettare tutte le dichiarazioni', 'error'); return false; } return true; }
  if (step === 3) { if (!Object.values(state.wizard.modules).some(Boolean)) { toast('Seleziona almeno un modulo', 'error'); return false; } return true; }
  if (step === 4) { state.wizard.options = { rateLimit: Number($('#opt-ratelimit').value)||10, timeout: Number($('#opt-timeout').value)||8000, subDepth: $('#opt-subdepth').value }; return true; }
  return true;
}
function wizardNext() { if (!validateStep(state.wizard.step)) return; if (state.wizard.step < 5) state.wizard.step++; updateWizardStep(); }
function wizardPrev() { if (state.wizard.step > 1) state.wizard.step--; updateWizardStep(); }
function renderScanSummary() {
  const w = state.wizard;
  const active = Object.entries(w.modules).filter(([,v])=>v).map(([k])=>k);
  const names = active.map(id => MODULES_CATALOG.find(m=>m.id===id)?.name).join(', ');
  $('#scan-summary').innerHTML = `
    <div class="panel"><div class="panel-header">Riepilogo</div>
      <p><strong>Target:</strong> ${escapeHtml(w.target)}</p>
      <p><strong>Moduli (${active.length}):</strong> ${escapeHtml(names)}</p>
      <p><strong>Rate limit:</strong> ${w.options.rateLimit} req/s</p>
      <p><strong>Timeout:</strong> ${w.options.timeout} ms</p>
      <p><strong>Subdomain depth:</strong> ${escapeHtml(w.options.subDepth)}</p>
      <p class="hint">Assicurati di avere autorizzazione scritta dal cliente prima di avviare.</p>
    </div>`;
}

// === LIVE SCAN ===
async function startScan() {
  const w = state.wizard;
  const payload = { target: w.target, modules: Object.keys(w.modules).filter(k => w.modules[k]), options: w.options, jobId: uuid() };
  state.currentJobId = payload.jobId;
  await api.audit.log({ type:'scan-start', target: payload.target, at: new Date().toISOString(), modules: payload.modules });
  navigate('scan-live');
  const lt = $('#live-target'); if (lt) lt.textContent = payload.target;
  $('#progress-fill').style.width = '0%';
  $('#live-findings').innerHTML = '';
  $('#scan-modules-status').innerHTML = payload.modules.map(m => `<div class="module-status-chip queued" data-id="${m}"><span>${escapeHtml(m)}</span><span class="chip-status">in coda</span></div>`).join('');
  const unsubProgress = api.scan.onProgress(data => handleProgress(data));
  const unsubFinding = api.scan.onFinding(data => handleFinding(data));
  try {
    const result = await api.scan.start(payload);
    state.currentScan = result;
    await api.audit.log({ type:'scan-complete', target: payload.target, at: new Date().toISOString(), findings: (result.findings||[]).length });
    renderResults(result);
    navigate('scan-results');
  } catch (e) {
    toast('Errore durante la scansione: ' + (e.message||e), 'error');
    await api.audit.log({ type:'scan-error', target: payload.target, at: new Date().toISOString(), error: String(e.message||e) });
  } finally { try { unsubProgress(); unsubFinding(); } catch {} }
}
function handleProgress(data) {
  if (data.totalPercent !== undefined) $('#progress-fill').style.width = Math.max(0,Math.min(100,data.totalPercent)) + '%';
  if (data.module) {
    const chip = document.querySelector(`.module-status-chip[data-id="${CSS.escape(data.module)}"]`);
    if (chip) {
      chip.classList.remove('queued','running','done','error');
      chip.classList.add(data.status || 'running');
      const s = chip.querySelector('.chip-status'); if (s) s.textContent = data.statusText || data.status || 'running';
    }
  }
}
function handleFinding(f) {
  const ul = $('#live-findings'); if (!ul) return;
  const li = document.createElement('li');
  li.innerHTML = `<span class="severity-badge ${f.severity}">${f.severity.toUpperCase()}</span> <strong>${escapeHtml(f.title)}</strong> <span style="color:var(--text-dim)">[${escapeHtml(f.id)}]</span>`;
  ul.insertBefore(li, ul.firstChild);
  while (ul.children.length > 30) ul.removeChild(ul.lastChild);
}
async function cancelScan() { if (!state.currentJobId) return; await api.scan.cancel(state.currentJobId); toast('Scansione annullata', 'warning'); }

// === RESULTS ===
function renderResults(scan) {
  if (!scan) return;
  $('#results-target').textContent = `${scan.target} \u2014 ${formatDate(scan.startedAt)}`;
  const counts = { critical:0, high:0, medium:0, low:0, info:0 };
  (scan.findings||[]).forEach(f => counts[f.severity] = (counts[f.severity]||0) + 1);
  $('#results-summary').innerHTML = Object.entries(counts).map(([k,v]) => `<div style="text-align:center"><div class="kpi-value" style="color:${severityColor(k)}">${v}</div><div class="kpi-label">${k}</div></div>`).join('');
  const fs = $('#filter-module'); if (fs) { const modules = Array.from(new Set((scan.findings||[]).map(f => f.module || (f.id||'').split('-')[0].toLowerCase()))); fs.innerHTML = '<option value="">Tutti i moduli</option>' + modules.map(m => `<option>${escapeHtml(m)}</option>`).join(''); }
  applyFilters();
}
function applyFilters() {
  const sev = $('#filter-severity').value;
  const mod = $('#filter-module').value;
  const txt = $('#filter-text').value.toLowerCase();
  const all = (state.currentScan?.findings) || [];
  const filtered = all.filter(f => {
    if (sev && f.severity !== sev) return false;
    if (mod && !(f.module === mod || (f.id||'').toLowerCase().startsWith(mod))) return false;
    if (txt && !((f.title+' '+f.description+' '+f.evidence).toLowerCase().includes(txt))) return false;
    return true;
  });
  const host = $('#findings-list');
  host.innerHTML = filtered.length ? filtered.map(renderFindingCard).join('') : '<p style="color:var(--text-dim)">Nessun finding corrisponde ai filtri.</p>';
  $$('.finding-card').forEach(c => c.addEventListener('click', e => { if (e.target.closest('a')) return; c.classList.toggle('expanded'); }));
}
function renderFindingCard(f) {
  return `
  <div class="finding-card ${f.severity}">
    <div class="finding-header">
      <div class="finding-title">${escapeHtml(f.title)}</div>
      <div class="finding-meta"><span class="severity-badge ${f.severity}">${f.severity.toUpperCase()}</span>${f.cvss ? `<span class="cvss-score">CVSS ${f.cvss}</span>` : ''}<span style="color:var(--text-dim)">${escapeHtml(f.id||'')}</span></div>
    </div>
    <div class="finding-body">
      <p>${escapeHtml(f.description||'')}</p>
      ${f.evidence ? `<pre><code>${escapeHtml(f.evidence)}</code></pre>` : ''}
      ${f.remediation ? `<div class="remediation"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>` : ''}
      ${(f.references && f.references.length) ? `<div class="references"><strong>Riferimenti:</strong> ${f.references.map(r => /^https?:/.test(r) ? `<a href="#" data-ext="${escapeHtml(r)}">${escapeHtml(r)}</a>` : escapeHtml(r)).join(' | ')}</div>` : ''}
    </div>
  </div>`;
}

// === EXPORT / REPORT ===
async function exportJSON() {
  if (!state.currentScan) return;
  const blob = new Blob([JSON.stringify(state.currentScan, null, 2)], { type:'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `scan-${state.currentScan.id || 'report'}.json`; a.click();
}
async function exportHTML() {
  if (!state.currentScan) return;
  const path = await api.report.generate({ scanId: state.currentScan.id, format: 'html', branding: state.settings });
  if (path) toast('Report HTML salvato: ' + path, 'success');
}
async function exportPDF() {
  if (!state.currentScan) return;
  const path = await api.report.exportPdf({ scanId: state.currentScan.id });
  if (path) toast('Report PDF salvato: ' + path, 'success');
}
async function generateReport() {
  if (!state.currentScan) return;
  const path = await api.report.generate({ scanId: state.currentScan.id, format: 'html', branding: state.settings });
  if (path) { toast('Report generato', 'success'); navigate('reports'); }
}

// === HISTORY ===
async function renderHistory() {
  const list = (await api.scan.list()) || [];
  const tbody = $('#history-table tbody');
  if (!tbody) return;
  tbody.innerHTML = list.map(s => `<tr><td>${escapeHtml(s.target)}</td><td>${formatDate(s.startedAt)}</td><td>${formatDuration(s.durationMs||0)}</td><td>${(s.findings||[]).length}</td><td><button class="btn btn-primary" data-open="${escapeHtml(s.id)}">Apri</button></td></tr>`).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--text-dim)">Nessuna scansione</td></tr>';
  $$('[data-open]').forEach(b => b.addEventListener('click', async () => { const scan = await api.scan.load(b.dataset.open); if (scan) { state.currentScan = scan; renderResults(scan); navigate('scan-results'); } }));
}

// === SETTINGS ===
async function loadSettings() {
  try {
    state.settings = (await api.settings.get()) || {};
    const f = $('#settings-form'); if (!f) return;
    for (const [k,v] of Object.entries(state.settings)) { const el = f.elements[k]; if (el && v !== undefined) el.value = v; }
  } catch (e) { console.warn(e); }
}
async function saveSettings(form) {
  const data = Object.fromEntries(new FormData(form));
  await api.settings.set(data);
  state.settings = data;
  toast('Impostazioni salvate', 'success');
}

// === INITIALIZATION ===
document.addEventListener('DOMContentLoaded', async () => {
  $$('.nav-item').forEach(el => el.addEventListener('click', e => { e.preventDefault(); navigate(el.dataset.view); }));
  $('#wizard-next')?.addEventListener('click', wizardNext);
  $('#wizard-prev')?.addEventListener('click', wizardPrev);
  $('#wizard-start')?.addEventListener('click', startScan);
  $('#btn-cancel-scan')?.addEventListener('click', cancelScan);
  $('#btn-quickscan')?.addEventListener('click', () => navigate('newscan'));
  $('#btn-export-json')?.addEventListener('click', exportJSON);
  $('#btn-export-html')?.addEventListener('click', exportHTML);
  $('#btn-export-pdf')?.addEventListener('click', exportPDF);
  $('#btn-generate-report')?.addEventListener('click', generateReport);
  ['filter-severity','filter-module','filter-text'].forEach(id => $('#'+id)?.addEventListener('input', applyFilters));
  $('#settings-form')?.addEventListener('submit', e => { e.preventDefault(); saveSettings(e.target); });
  document.addEventListener('click', e => { const a = e.target.closest('a[data-ext]'); if (a) { e.preventDefault(); api.openExternal(a.dataset.ext); } });
  await loadSettings();
  await renderDashboard();
  navigate('dashboard');
});

// ============================================================================
// AUTHENTICATION + TEAM MANAGEMENT + GDPR
// ============================================================================

const SESSION_KEY = 'sentinelpro.sessionId';

const authState = { user: null, sessionId: null, roles: {} };

function setSession(sid) {
  authState.sessionId = sid;
  if (sid) sessionStorage.setItem(SESSION_KEY, sid); else sessionStorage.removeItem(SESSION_KEY);
}
function getStoredSession() { return sessionStorage.getItem(SESSION_KEY) || null; }

function showLogin(errorMsg) {
  const gate = document.getElementById('auth-gate');
  if (gate) gate.classList.remove('hidden');
  document.body.classList.add('locked');
  const err = document.getElementById('login-error');
  if (err) err.textContent = errorMsg || '';
  setTimeout(() => document.getElementById('login-email')?.focus(), 50);
}

function hideLogin() {
  const gate = document.getElementById('auth-gate');
  if (gate) gate.classList.add('hidden');
  document.body.classList.remove('locked');
}

function applyRbacVisibility() {
  const user = authState.user;
  const canManage = user && (user.role === 'owner' || user.role === 'admin');
  document.querySelectorAll('.admin-only').forEach(el => el.classList.toggle('hidden', !canManage));
  const chip = document.getElementById('user-chip');
  if (chip && user) chip.innerHTML = `<strong>${escapeHtml(user.displayName || user.email)}</strong><span>${escapeHtml(user.role)}</span>`;
}

async function handleLogin(e) {
  e.preventDefault();
  const email = document.getElementById('login-email').value.trim();
  const password = document.getElementById('login-password').value;
  const err = document.getElementById('login-error');
  if (err) err.textContent = '';
  if (!email || !password) { if (err) err.textContent = 'Inserisci email e password'; return; }
  const res = await window.sentinel.auth.login({ email, password });
  if (!res || !res.ok) { if (err) err.textContent = (res && res.reason) || 'Login fallito'; return; }
  authState.user = res.user;
  setSession(res.session.id);
  hideLogin();
  applyRbacVisibility();
  await loadRoles();
  await renderDashboard();
  navigate('dashboard');
  toast(`Benvenuto/a, ${res.user.displayName || res.user.email}`, 'success');
}

async function handleLogout() {
  if (authState.sessionId) await window.sentinel.auth.logout(authState.sessionId);
  authState.user = null;
  setSession(null);
  applyRbacVisibility();
  showLogin();
}

async function restoreSession() {
  const sid = getStoredSession();
  if (!sid) { showLogin(); return false; }
  setSession(sid);
  const res = await window.sentinel.auth.current(sid);
  if (!res || !res.user) { setSession(null); showLogin(); return false; }
  authState.user = res.user;
  hideLogin();
  applyRbacVisibility();
  return true;
}

async function loadRoles() {
  try {
    const res = await window.sentinel.team.roles();
    authState.roles = (res && res.roles) || {};
  } catch {}
}

// ===== Team view =====
async function renderTeamView() {
  const tbody = document.querySelector('#team-table tbody');
  if (!tbody) return;
  const res = await window.sentinel.team.list(authState.sessionId);
  if (!res || !res.ok) { toast((res && res.reason) || 'Errore caricamento team', 'error'); return; }
  tbody.innerHTML = res.users.map(u => `
    <tr>
      <td>${escapeHtml(u.email)}</td>
      <td>${escapeHtml(u.displayName || '')}</td>
      <td><span class="role-pill ${escapeHtml(u.role)}">${escapeHtml(u.role)}</span></td>
      <td>${u.lastLoginAt ? formatDate(u.lastLoginAt) : '<span style="color:var(--text-dim)">mai</span>'}</td>
      <td>
        <select data-change-role="${escapeHtml(u.id)}" ${u.role === 'owner' ? 'disabled' : ''}>
          <option value="admin" ${u.role==='admin'?'selected':''}>admin</option>
          <option value="analyst" ${u.role==='analyst'?'selected':''}>analyst</option>
          <option value="auditor" ${u.role==='auditor'?'selected':''}>auditor</option>
          <option value="viewer" ${u.role==='viewer'?'selected':''}>viewer</option>
        </select>
        <button class="btn btn-danger" data-remove="${escapeHtml(u.id)}" ${u.role === 'owner' ? 'disabled' : ''}>Rimuovi</button>
      </td>
    </tr>
  `).join('');

  tbody.querySelectorAll('[data-change-role]').forEach(sel => sel.addEventListener('change', async e => {
    const r = await window.sentinel.team.updateRole({ sessionId: authState.sessionId, targetUserId: sel.dataset.changeRole, role: sel.value });
    if (r && r.ok) { toast('Ruolo aggiornato', 'success'); renderTeamView(); } else toast((r && r.reason) || 'Errore', 'error');
  }));
  tbody.querySelectorAll('[data-remove]').forEach(btn => btn.addEventListener('click', async () => {
    if (!confirm('Rimuovere davvero questo utente?')) return;
    const r = await window.sentinel.team.remove({ sessionId: authState.sessionId, targetUserId: btn.dataset.remove });
    if (r && r.ok) { toast('Utente rimosso', 'success'); renderTeamView(); } else toast((r && r.reason) || 'Errore', 'error');
  }));

  // Render roles matrix
  const rm = document.getElementById('roles-matrix');
  if (rm) {
    rm.innerHTML = '<div class="role-matrix">' +
      Object.entries(authState.roles).map(([id, r]) => `
        <div><strong class="role-pill ${escapeHtml(id)}">${escapeHtml(r.label)}</strong></div>
        <div>${escapeHtml(r.desc)} <span style="color:var(--text-dim)">&middot; ${(r.permissions||[]).map(p => escapeHtml(p)).join(', ')}</span></div>
      `).join('') + '</div>';
  }
}

async function handleAddUser(e) {
  e.preventDefault();
  const payload = {
    sessionId: authState.sessionId,
    email: document.getElementById('nu-email').value.trim(),
    password: document.getElementById('nu-password').value,
    displayName: document.getElementById('nu-name').value.trim(),
    role: document.getElementById('nu-role').value
  };
  const r = await window.sentinel.team.add(payload);
  if (r && r.ok) { toast('Utente aggiunto', 'success'); e.target.reset(); renderTeamView(); }
  else toast((r && r.reason) || 'Errore', 'error');
}

// ===== GDPR view =====
async function handleGdprExport() {
  const r = await window.sentinel.gdpr.exportData({ sessionId: authState.sessionId });
  if (r && r.ok) {
    const blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `gdpr-export-${Date.now()}.json`;
    a.click();
    toast('Dati esportati', 'success');
  } else toast((r && r.reason) || 'Errore', 'error');
}

async function handleGdprRetention() {
  const days = parseInt(document.getElementById('gdpr-days').value) || 180;
  if (!confirm(`Rimuovere tutti gli scan piu\u0300 vecchi di ${days} giorni?`)) return;
  const r = await window.sentinel.gdpr.applyRetention({ sessionId: authState.sessionId, days });
  if (r && r.ok) toast(`Rimossi ${r.removed || 0} scan`, 'success');
  else toast((r && r.reason) || 'Errore', 'error');
}

// ===== Hook into router via nav-item click listener (no function re-assignment) =====
document.addEventListener('click', e => {
  const item = e.target.closest('.nav-item');
  if (!item || !item.dataset || !item.dataset.view) return;
  const view = item.dataset.view;
  // Defer so the base router has already rendered the section.
  setTimeout(() => {
    try {
      if (view === 'team' && typeof renderTeamView === 'function') renderTeamView();
    } catch (err) { console.warn('view-hook error:', err); }
  }, 0);
});

// ===== Init hooks =====
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('login-form')?.addEventListener('submit', handleLogin);
  document.getElementById('btn-logout')?.addEventListener('click', handleLogout);
  document.getElementById('add-user-form')?.addEventListener('submit', handleAddUser);
  document.getElementById('btn-gdpr-export')?.addEventListener('click', handleGdprExport);
  document.getElementById('btn-gdpr-retention')?.addEventListener('click', handleGdprRetention);
  restoreSession().then(ok => { if (ok) loadRoles(); });
});
