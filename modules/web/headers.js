// SentinelPro - HTTP security headers audit module (non-destructive)
// Uses only Node.js built-ins: https, http, url.

'use strict';

const https = require('https');
const http = require('http');
const { URL } = require('url');

function normalize(t) { return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim(); }

function fetch(urlStr, timeoutMs) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(urlStr); } catch (e) { return reject(e); }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      host: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search,
      method: 'GET',
      headers: { 'User-Agent':'SentinelPro/1.0 (Ethical Security Scanner)', 'Accept':'text/html,*/*;q=0.8' },
      rejectUnauthorized: false
    }, res => {
      let size = 0; const chunks = [];
      res.on('data', c => { if (size < 100000) { chunks.push(c); size += c.length; } });
      res.on('end', () => resolve({ statusCode: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => { req.destroy(new Error('timeout')); });
    req.end();
  });
}

async function fetchFollow(urlStr, timeoutMs, maxRedirects = 3) {
  let current = urlStr; const chain = [];
  for (let i = 0; i <= maxRedirects; i++) {
    const res = await fetch(current, timeoutMs);
    chain.push({ url: current, status: res.statusCode, location: res.headers.location });
    if ([301,302,303,307,308].includes(res.statusCode) && res.headers.location && i < maxRedirects) {
      current = new URL(res.headers.location, current).toString();
      continue;
    }
    return { ...res, chain };
  }
}

async function scan(target, options = {}) {
  const domain = normalize(target);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 8000;
  const findings = [];
  const errors = [];
  const metadata = { domain, https: null, http: null };

  try { metadata.https = await fetchFollow(`https://${domain}/`, timeout, 3); } catch (e) { errors.push('HTTPS: ' + e.message); }
  try { metadata.http  = await fetchFollow(`http://${domain}/`,  timeout, 3); } catch (e) { errors.push('HTTP: ' + e.message); }

  const h = (metadata.https && metadata.https.headers) || {};
  const setCookies = h['set-cookie'] || [];

  // HTTP→HTTPS redirect check
  const httpChain = (metadata.http && metadata.http.chain) || [];
  const redirectsToHttps = httpChain.some(c => c.location && c.location.startsWith('https://'));
  if (metadata.http && metadata.http.statusCode === 200 && !redirectsToHttps) findings.push({
    id:'HDR-001', title:'HTTP non viene reindirizzato a HTTPS',
    severity:'high', cvss:7.1,
    description:'Il sito accetta richieste HTTP senza forzare HTTPS. Traffico sensibile puo\u0300 essere intercettato.',
    evidence:`HTTP / -> ${metadata.http.statusCode}`,
    remediation:'Configura 301 redirect da HTTP a HTTPS per tutte le URL. Nginx: `return 301 https://$host$request_uri;`. Apache: `RewriteEngine On; RewriteCond %{HTTPS} off; RewriteRule (.*) https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]`.',
    references:['CWE-319','OWASP:A02-Cryptographic-Failures'], categories:['Transport']
  });

  // HSTS
  const hsts = h['strict-transport-security'];
  if (!hsts) findings.push({
    id:'HDR-002', title:'HSTS (Strict-Transport-Security) assente',
    severity:'high', cvss:6.5,
    description:'Senza HSTS un attaccante MITM puo\u0300 forzare downgrade a HTTP al primo visita.',
    evidence:'Header Strict-Transport-Security assente',
    remediation:'Aggiungi `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.',
    references:['CWE-319','https://hstspreload.org/'], categories:['Transport']
  }); else {
    const maxAgeMatch = String(hsts).match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1]) : 0;
    if (maxAge < 15552000) findings.push({
      id:'HDR-003', title:`HSTS max-age troppo basso (${maxAge}s)`,
      severity:'medium', cvss:4.3,
      description:'Raccomandati almeno 6 mesi (15552000s), preferibilmente 2 anni (63072000s).',
      evidence:`Header: ${hsts}`,
      remediation:'Usa `max-age=63072000; includeSubDomains; preload`.',
      references:[], categories:['Transport']
    });
    if (!/includeSubDomains/i.test(hsts)) findings.push({
      id:'HDR-004', title:'HSTS senza includeSubDomains',
      severity:'low', cvss:3.1,
      description:'includeSubDomains estende la protezione a tutti i sottodomini.',
      evidence:`Header: ${hsts}`, remediation:'Aggiungi `includeSubDomains` dopo aver verificato che tutti i sub usino HTTPS.', references:[], categories:['Transport']
    });
    if (!/preload/i.test(hsts)) findings.push({
      id:'HDR-005', title:'HSTS senza preload',
      severity:'info', cvss:0,
      description:'preload iscrive il dominio nella lista hardcoded dei browser.',
      evidence:`Header: ${hsts}`, remediation:'Aggiungi `preload` e invia il dominio a https://hstspreload.org/.', references:['https://hstspreload.org/'], categories:['Transport']
    });
  }

  // CSP
  const csp = h['content-security-policy'];
  if (!csp) findings.push({
    id:'HDR-006', title:'Content-Security-Policy assente',
    severity:'medium', cvss:5.3,
    description:'CSP e\u0300 la difesa piu\u0300 efficace contro XSS. La sua assenza facilita inject di script.',
    evidence:'Header CSP assente',
    remediation:'Configura una CSP restrittiva. Esempio base: `default-src \'self\'; script-src \'self\'; object-src \'none\'; frame-ancestors \'self\';`. Usa CSP report-only prima di enforcement.',
    references:['CWE-1021','CWE-79','https://content-security-policy.com/'], categories:['Web']
  }); else {
    const c = String(csp);
    if (/script-src[^;]*\*(\s|$)/i.test(c)) findings.push({
      id:'HDR-007', title:'CSP con script-src wildcard (*)',
      severity:'high', cvss:7.1,
      description:'`*` in script-src annulla la protezione CSP contro XSS.',
      evidence:`CSP: ${c}`,
      remediation:'Rimuovi `*`. Elenca domini fidati, usa nonce o hash.',
      references:['CWE-79','CWE-1021'], categories:['Web']
    });
    if (/unsafe-inline/i.test(c)) findings.push({
      id:'HDR-008', title:'CSP con unsafe-inline in script-src',
      severity:'medium', cvss:5.3,
      description:'unsafe-inline permette inline script, annullando gran parte della protezione.',
      evidence:`CSP: ${c}`,
      remediation:'Migra a nonce-based CSP o hash degli script inline.',
      references:[], categories:['Web']
    });
    if (/unsafe-eval/i.test(c)) findings.push({
      id:'HDR-009', title:'CSP con unsafe-eval',
      severity:'medium', cvss:5.3,
      description:'unsafe-eval permette eval() e simili, consentendo bypass CSP.',
      evidence:`CSP: ${c}`, remediation:'Evita eval(). Rimuovi unsafe-eval.', references:[], categories:['Web']
    });
  }

  // X-Frame-Options / frame-ancestors
  const xfo = h['x-frame-options'];
  const frameAncestors = csp && /frame-ancestors/i.test(String(csp));
  if (!xfo && !frameAncestors) findings.push({
    id:'HDR-010', title:'Nessuna protezione clickjacking (X-Frame-Options e CSP frame-ancestors assenti)',
    severity:'medium', cvss:4.3,
    description:'Il sito puo\u0300 essere incorporato in un iframe su dominio malevolo → clickjacking.',
    evidence:'XFO assente; CSP frame-ancestors assente',
    remediation:'Aggiungi `X-Frame-Options: DENY` o CSP `frame-ancestors \'none\';`.',
    references:['CWE-1021','OWASP:clickjacking'], categories:['Web']
  });

  // X-Content-Type-Options
  const xcto = h['x-content-type-options'];
  if (!xcto || String(xcto).toLowerCase() !== 'nosniff') findings.push({
    id:'HDR-011', title:'X-Content-Type-Options non impostato a nosniff',
    severity:'low', cvss:3.7,
    description:'Senza `nosniff` il browser puo\u0300 interpretare file come tipi diversi dal Content-Type dichiarato, facilitando XSS.',
    evidence:`Header: ${xcto || '(assente)'}`,
    remediation:'Aggiungi `X-Content-Type-Options: nosniff`.',
    references:['CWE-430'], categories:['Web']
  });

  // Referrer-Policy
  const rp = h['referrer-policy'];
  if (!rp) findings.push({
    id:'HDR-012', title:'Referrer-Policy assente',
    severity:'low', cvss:3.1,
    description:'Senza Referrer-Policy le URL interne possono essere leak via Referer.',
    evidence:'Header assente',
    remediation:'Aggiungi `Referrer-Policy: strict-origin-when-cross-origin` o `no-referrer`.',
    references:['CWE-200'], categories:['Web','Privacy']
  }); else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) findings.push({
    id:'HDR-013', title:`Referrer-Policy permissiva: ${rp}`,
    severity:'info', cvss:0,
    description:'Valori `unsafe-url`/`no-referrer-when-downgrade` sono meno protettivi.',
    evidence:`Referrer-Policy: ${rp}`,
    remediation:'Preferisci `strict-origin-when-cross-origin`.',
    references:[], categories:['Web']
  });

  // Permissions-Policy
  if (!h['permissions-policy']) findings.push({
    id:'HDR-014', title:'Permissions-Policy assente',
    severity:'low', cvss:3.1,
    description:'Permissions-Policy disabilita API browser potenzialmente sensibili.',
    evidence:'Header assente',
    remediation:'Aggiungi p.es. `Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()`.',
    references:[], categories:['Web']
  });

  // COOP/COEP/CORP
  if (!h['cross-origin-opener-policy']) findings.push({
    id:'HDR-015', title:'Cross-Origin-Opener-Policy assente',
    severity:'info', cvss:0,
    description:'COOP isola il browsing context e mitiga attacchi Spectre cross-origin.',
    evidence:'Header assente', remediation:'Aggiungi `Cross-Origin-Opener-Policy: same-origin`.', references:[], categories:['Web']
  });
  if (!h['cross-origin-embedder-policy']) findings.push({
    id:'HDR-016', title:'Cross-Origin-Embedder-Policy assente',
    severity:'info', cvss:0,
    description:'COEP consente isolamento per SharedArrayBuffer e mitigazione Spectre.',
    evidence:'Header assente', remediation:'Aggiungi `Cross-Origin-Embedder-Policy: require-corp` (attenzione a risorse third-party).', references:[], categories:['Web']
  });
  if (!h['cross-origin-resource-policy']) findings.push({
    id:'HDR-017', title:'Cross-Origin-Resource-Policy assente',
    severity:'info', cvss:0,
    description:'CORP indica quali contesti cross-origin possono caricare la risorsa.',
    evidence:'Header assente', remediation:'Aggiungi `Cross-Origin-Resource-Policy: same-origin` per contenuti sensibili.', references:[], categories:['Web']
  });

  // Server / X-Powered-By disclosure
  if (h.server && /[0-9]/.test(String(h.server))) findings.push({
    id:'HDR-018', title:`Versione server esposta: ${h.server}`,
    severity:'low', cvss:3.1,
    description:'Header Server rivela versione esatta.',
    evidence:`Server: ${h.server}`,
    remediation:'Nginx: `server_tokens off;`. Apache: `ServerTokens Prod`.',
    references:['CWE-200'], categories:['Information-Disclosure']
  });
  if (h['x-powered-by']) findings.push({
    id:'HDR-019', title:`X-Powered-By esposto: ${h['x-powered-by']}`,
    severity:'low', cvss:3.1,
    description:'Header X-Powered-By rivela lo stack.',
    evidence:`X-Powered-By: ${h['x-powered-by']}`,
    remediation:'Rimuovi l\'header. PHP: `expose_php=Off`. Express: `app.disable("x-powered-by")`.',
    references:['CWE-200'], categories:['Information-Disclosure']
  });
  if (h['x-aspnet-version'] || h['x-aspnetmvc-version']) findings.push({
    id:'HDR-020', title:'X-AspNet-Version / X-AspNetMvc-Version esposti',
    severity:'low', cvss:3.1,
    description:'Header rivelano versione ASP.NET/MVC.',
    evidence:`X-AspNet-Version: ${h['x-aspnet-version']||''}\nX-AspNetMvc-Version: ${h['x-aspnetmvc-version']||''}`,
    remediation:'web.config: `<httpRuntime enableVersionHeader="false" />` e rimuovi MVC-Version header.',
    references:['CWE-200'], categories:['Information-Disclosure']
  });

  // Cache-Control on pages with Set-Cookie (likely authenticated)
  const cc = h['cache-control'] || '';
  if (setCookies && setCookies.length && !/(no-store|private)/i.test(cc)) findings.push({
    id:'HDR-021', title:'Cache-Control non restrittivo su risposta con Set-Cookie',
    severity:'medium', cvss:4.3,
    description:'Risposte con cookie di sessione cacheable possono leak tramite proxy condivisi.',
    evidence:`Cache-Control: ${cc || '(assente)'}\nSet-Cookie: ${setCookies.length} cookie`,
    remediation:'Imposta `Cache-Control: no-store` per risposte autenticate.',
    references:['CWE-525'], categories:['Web','Cache']
  });

  findings.unshift({
    id:'HDR-INFO', title:'Analisi header HTTP completata',
    severity:'info', cvss:0,
    description:'Ispezione dei principali header di sicurezza restituiti dal server.',
    evidence: Object.entries(h).filter(([k]) => /security|content|strict|cross|permissions|referrer|x-frame|x-content|cache|server|x-powered/i.test(k)).map(([k,v]) => `${k}: ${Array.isArray(v)?v.join(', '):v}`).join('\n'),
    remediation:'', references:['https://owasp.org/www-project-secure-headers/'], categories:['Web']
  });

  return { module:'headers', status: metadata.https ? 'success' : 'error', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
