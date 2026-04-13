// SentinelPro - Exposed files / sensitive paths module (non-destructive)
// Probes for common sensitive paths via partial GET with Range header.
// Uses only Node.js built-ins.

'use strict';

const https = require('https');
const http = require('http');
const { URL } = require('url');

const SENSITIVE_PATHS = [
  { path:'/.env',                     severity:'critical', cvss:9.1, category:'Secret' },
  { path:'/.env.local',               severity:'critical', cvss:9.1, category:'Secret' },
  { path:'/.env.production',          severity:'critical', cvss:9.1, category:'Secret' },
  { path:'/.env.development',         severity:'high',     cvss:7.5, category:'Secret' },
  { path:'/.git/config',              severity:'high',     cvss:7.5, category:'Source-Disclosure' },
  { path:'/.git/HEAD',                severity:'high',     cvss:7.5, category:'Source-Disclosure' },
  { path:'/.git/index',               severity:'high',     cvss:7.5, category:'Source-Disclosure' },
  { path:'/.svn/entries',             severity:'high',     cvss:7.5, category:'Source-Disclosure' },
  { path:'/.svn/wc.db',               severity:'high',     cvss:7.5, category:'Source-Disclosure' },
  { path:'/.hg/store',                severity:'medium',   cvss:5.3, category:'Source-Disclosure' },
  { path:'/.DS_Store',                severity:'low',      cvss:3.7, category:'Info-Leak' },
  { path:'/backup.sql',               severity:'critical', cvss:9.0, category:'Backup' },
  { path:'/dump.sql',                 severity:'critical', cvss:9.0, category:'Backup' },
  { path:'/database.sql',             severity:'critical', cvss:9.0, category:'Backup' },
  { path:'/backup.zip',               severity:'high',     cvss:7.5, category:'Backup' },
  { path:'/www.zip',                  severity:'high',     cvss:7.5, category:'Backup' },
  { path:'/site.zip',                 severity:'high',     cvss:7.5, category:'Backup' },
  { path:'/www.tar.gz',               severity:'high',     cvss:7.5, category:'Backup' },
  { path:'/site.tar.gz',              severity:'high',     cvss:7.5, category:'Backup' },
  { path:'/backup.tar',               severity:'high',     cvss:7.5, category:'Backup' },
  { path:'/web.config',               severity:'medium',   cvss:5.3, category:'Config' },
  { path:'/wp-config.php',            severity:'high',     cvss:7.5, category:'Config' },
  { path:'/wp-config.php.bak',        severity:'critical', cvss:9.0, category:'Config' },
  { path:'/phpinfo.php',              severity:'high',     cvss:7.5, category:'Info-Leak' },
  { path:'/info.php',                 severity:'high',     cvss:7.5, category:'Info-Leak' },
  { path:'/server-status',            severity:'high',     cvss:7.5, category:'Info-Leak' },
  { path:'/server-info',              severity:'high',     cvss:7.5, category:'Info-Leak' },
  { path:'/composer.lock',            severity:'low',      cvss:3.1, category:'Dependency' },
  { path:'/package.json',             severity:'low',      cvss:3.1, category:'Dependency' },
  { path:'/package-lock.json',        severity:'low',      cvss:3.1, category:'Dependency' },
  { path:'/.htaccess',                severity:'medium',   cvss:5.3, category:'Config' },
  { path:'/.htpasswd',                severity:'critical', cvss:9.0, category:'Secret' },
  { path:'/crossdomain.xml',          severity:'info',     cvss:0,   category:'Policy' },
  { path:'/robots.txt',               severity:'info',     cvss:0,   category:'Policy' },
  { path:'/sitemap.xml',              severity:'info',     cvss:0,   category:'Policy' },
  { path:'/security.txt',             severity:'info',     cvss:0,   category:'Policy' },
  { path:'/.well-known/security.txt', severity:'info',     cvss:0,   category:'Policy' },
  { path:'/.aws/credentials',         severity:'critical', cvss:9.8, category:'Secret' },
  { path:'/.npmrc',                   severity:'high',     cvss:7.5, category:'Secret' },
  { path:'/.dockerignore',            severity:'info',     cvss:0,   category:'Config' },
  { path:'/Dockerfile',               severity:'low',      cvss:3.1, category:'Config' },
  { path:'/docker-compose.yml',       severity:'medium',   cvss:5.3, category:'Config' },
  { path:'/.vscode/settings.json',    severity:'low',      cvss:3.1, category:'Info-Leak' },
  { path:'/.idea/workspace.xml',      severity:'low',      cvss:3.1, category:'Info-Leak' }
];

function normalize(t) { return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim(); }

function probe(urlStr, timeoutMs) {
  return new Promise(resolve => {
    let u; try { u = new URL(urlStr); } catch { return resolve({ error:'invalid-url' }); }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      host: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname,
      method: 'GET',
      headers: {
        'User-Agent': 'SentinelPro/1.0 (Ethical Security Scanner)',
        'Range': 'bytes=0-1024',
        'Accept': '*/*'
      },
      rejectUnauthorized: false
    }, res => {
      const chunks = [];
      let size = 0;
      res.on('data', c => { if (size < 2048) { chunks.push(c); size += c.length; } });
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8').slice(0, 2048)
      }));
      res.on('error', () => resolve({ error:'stream-error' }));
    });
    req.on('error', () => resolve({ error:'network' }));
    req.setTimeout(timeoutMs, () => { req.destroy(); resolve({ error:'timeout' }); });
    req.end();
  });
}

function looksLikeSoft404(body, contentType) {
  const b = String(body || '').toLowerCase();
  if (!b) return true;
  if (b.includes('<!doctype html') || b.includes('<html')) {
    if (b.includes('404') || b.includes('not found') || b.includes('page not found') || b.includes('non trovata')) return true;
  }
  // If expecting a specific non-HTML file and content-type is text/html, likely soft-404
  return false;
}

function isPositiveHit(pathInfo, probeResult) {
  if (!probeResult || probeResult.error) return false;
  const s = probeResult.status;
  if (s !== 200 && s !== 206) return false;
  const ct = (probeResult.headers && probeResult.headers['content-type']) || '';
  if (pathInfo.category === 'Policy') return true; // always report policy files
  if (looksLikeSoft404(probeResult.body, ct)) return false;
  // heuristics for non-HTML files
  if (pathInfo.path.endsWith('.env') || pathInfo.path.endsWith('.sql') || pathInfo.path.endsWith('.zip') || pathInfo.path.endsWith('.tar') || pathInfo.path.endsWith('.tar.gz')) {
    if (ct && ct.includes('text/html')) return false;
  }
  if (pathInfo.path.includes('.git/') && !/ref:/i.test(probeResult.body) && !/\[core\]/i.test(probeResult.body) && !/DIRC/.test(probeResult.body)) {
    // .git/HEAD should start with "ref:", .git/config with "[core]", .git/index with "DIRC"
    if (pathInfo.path !== '/.git/index') return false;
  }
  return true;
}

function remediation(path) {
  const generic = 'Rimuovi il file dal server pubblico. Nginx: `location ~ /\\.(git|svn|hg|env|htaccess|htpasswd|DS_Store) { deny all; return 404; }`. Apache: `<FilesMatch "^\\.">Require all denied</FilesMatch>`. Ruota qualsiasi credenziale esposta.';
  if (path.endsWith('.env')) return 'File .env non deve essere servito. Aggiungi al .gitignore e blocca via web-server. Ruota TUTTE le credenziali eventualmente esposte. ' + generic;
  if (path.includes('.git/')) return 'L\'intera directory .git puo\u0300 essere clonata (git-dumper). Rimuovi dal docroot. Blocca via web-server. ' + generic;
  if (path.endsWith('.sql') || path.endsWith('.zip') || path.endsWith('.tar') || path.endsWith('.tar.gz')) return 'I backup non devono essere sotto docroot. Spostali in storage offline, cifrati. ' + generic;
  if (path === '/phpinfo.php' || path === '/info.php') return 'phpinfo() rivela configurazione e path. Rimuovi o proteggi dietro autenticazione.';
  if (path === '/server-status' || path === '/server-info') return 'Disabilita mod_status o limita a 127.0.0.1: `<Location /server-status>Require ip 127.0.0.1</Location>`.';
  return generic;
}

async function scan(target, options = {}) {
  const domain = normalize(target);
  const base = `https://${domain}`;
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const findings = [];
  const errors = [];
  const metadata = { domain, probes: [], robots: null, hasSecurityTxt: false };
  const rateLimit = options.rateLimit || 10;
  const timeout = options.timeout || 6000;

  for (let i = 0; i < SENSITIVE_PATHS.length; i += rateLimit) {
    const batch = SENSITIVE_PATHS.slice(i, i + rateLimit);
    const results = await Promise.all(batch.map(async p => ({ path: p, result: await probe(base + p.path, timeout) })));
    for (const { path: p, result } of results) {
      metadata.probes.push({ path: p.path, status: result.status || null, error: result.error || null });
      if (!isPositiveHit(p, result)) continue;
      if (p.path === '/robots.txt') {
        metadata.robots = result.body;
        const disallow = (result.body.match(/^Disallow:\s*(\S+)/gim) || []).map(l => l.split(/:\s*/)[1]).slice(0, 30);
        findings.push({
          id: 'FIL-ROBOTS',
          title: 'robots.txt presente',
          severity: disallow.length > 0 ? 'info' : 'info', cvss: 0,
          description: 'Il file robots.txt elenca path che possono indirettamente rivelare endpoint interessanti a un attaccante.',
          evidence: 'Disallow rilevati:\n' + disallow.join('\n'),
          remediation: 'robots.txt e\u0300 normale e utile per SEO. Non inserirvi path segreti, si tratta di un file pubblico. Usa autenticazione sul back-end.',
          references: ['https://www.robotstxt.org/'], categories: ['Policy','Info-Leak']
        });
        continue;
      }
      if (p.path === '/security.txt' || p.path === '/.well-known/security.txt') {
        metadata.hasSecurityTxt = true;
        findings.push({
          id: 'FIL-SECURITYTXT', title: 'security.txt presente',
          severity: 'info', cvss: 0,
          description: 'security.txt (RFC 9116) e\u0300 presente: buona pratica, facilita il responsible disclosure.',
          evidence: result.body.slice(0, 500),
          remediation: 'Assicurati che i contatti siano aggiornati e PGP key valida.',
          references: ['https://www.rfc-editor.org/rfc/rfc9116'], categories: ['Policy','Positive']
        });
        continue;
      }
      if (p.path === '/sitemap.xml') {
        findings.push({
          id: 'FIL-SITEMAP', title: 'sitemap.xml presente',
          severity: 'info', cvss: 0,
          description: 'Sitemap pubblica. Accettabile ma espone la mappa delle URL.',
          evidence: result.body.slice(0, 400),
          remediation: 'Non e\u0300 un problema di sicurezza. Revisione periodica per evitare leak di URL private.',
          references: [], categories: ['Policy']
        });
        continue;
      }
      if (p.path === '/crossdomain.xml') {
        const permissive = /<allow-access-from[^>]+domain="\*"/i.test(result.body);
        findings.push({
          id: 'FIL-CROSSDOMAIN', title: permissive ? 'crossdomain.xml permissivo (wildcard *)' : 'crossdomain.xml presente',
          severity: permissive ? 'high' : 'low', cvss: permissive ? 7.5 : 3.1,
          description: permissive ? 'La policy Flash consente accesso da qualsiasi dominio.' : 'File legacy Flash; valutare rimozione.',
          evidence: result.body.slice(0, 400),
          remediation: 'Rimuovi il file se non serve; altrimenti restringi i domini consentiti.',
          references: ['CWE-942'], categories: ['Policy']
        });
        continue;
      }
      // Generic sensitive hit
      findings.push({
        id: `FIL-${p.path.replace(/[^A-Z0-9]/gi,'').toUpperCase().slice(0,10)}`,
        title: `File sensibile esposto: ${p.path}`,
        severity: p.severity, cvss: p.cvss,
        description: 'Un file considerato sensibile risulta accessibile pubblicamente. Pu\u00F2 rivelare credenziali, codice sorgente, configurazioni o dati di backup.',
        evidence: `GET ${p.path} -> ${result.status}\nContent-Type: ${(result.headers && result.headers['content-type']) || ''}\nAnteprima: ${String(result.body).slice(0, 200).replace(/\n/g,' ')}`,
        remediation: remediation(p.path),
        references: ['CWE-200', 'CWE-538', 'OWASP:A05-Security-Misconfiguration'],
        categories: ['Exposed-File', p.category]
      });
    }
    await new Promise(r => setTimeout(r, 600));
  }

  if (!metadata.hasSecurityTxt) findings.push({
    id: 'FIL-NOSECURITYTXT', title: 'security.txt assente',
    severity: 'low', cvss: 2.6,
    description: 'Il file security.txt (RFC 9116) aiuta i ricercatori di sicurezza a segnalare vulnerabilita\u0300.',
    evidence: `Probati: /security.txt e /.well-known/security.txt`,
    remediation: 'Aggiungi /.well-known/security.txt con campi Contact, Expires, Encryption (PGP), Policy.',
    references: ['https://www.rfc-editor.org/rfc/rfc9116'], categories: ['Best-Practice']
  });

  return { module: 'files', status: 'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
