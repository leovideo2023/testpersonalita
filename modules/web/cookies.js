'use strict';

/*
 * SentinelPro - Web Cookies Scan Module
 *
 * Fetches the target's root (and /login as fallback) and analyses every
 * Set-Cookie header returned. Emits structured findings covering the most
 * common cookie-security misconfigurations: missing Secure / HttpOnly /
 * SameSite flags, JWT-like values exposed to JavaScript, overly broad
 * Domain scopes, unreasonable expirations and __Host- / __Secure- prefix
 * misuse.
 *
 * Contract:
 *   async scan(target, options = {}) -> {
 *     module, status, startedAt, durationMs, findings, metadata, errors
 *   }
 *
 * Finding shape:
 *   { id, title, severity, cvss, description, evidence,
 *     remediation, references, categories }
 *
 * Dependencies: Node.js built-ins only (https, http, url).
 */

const https = require('https');
const http = require('http');
const { URL } = require('url');

const MODULE_NAME = 'web/cookies';
const DEFAULT_TIMEOUT = 10000;

const SESSION_RE = /session|sid|token|auth|jwt|phpsessid/i;
const JWT_RE = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

// A small, conservative list of public TLDs / SLDs that, if used alone as
// Domain attribute, would make a cookie effectively global.
const PUBLIC_TLDS = new Set([
  'com', 'net', 'org', 'io', 'co', 'it', 'eu', 'us', 'de', 'fr', 'uk',
  'es', 'nl', 'ch', 'be', 'at', 'se', 'no', 'dk', 'fi', 'pl', 'cz',
  'info', 'biz', 'dev', 'app', 'xyz', 'online', 'shop', 'site'
]);

// ---------------------------------------------------------------------------
// HTTP helper
// ---------------------------------------------------------------------------
function fetch(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = new URL(urlStr);
    } catch (e) {
      return reject(new Error('invalid url: ' + urlStr));
    }
    const lib = u.protocol === 'http:' ? http : https;
    const reqOpts = {
      method: opts.method || 'GET',
      hostname: u.hostname,
      port: u.port || (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname + (u.search || ''),
      headers: Object.assign({
        'User-Agent': 'SentinelPro/1.0 (+cookies)',
        'Accept': '*/*',
        'Connection': 'close'
      }, opts.headers || {}),
      timeout: opts.timeout || DEFAULT_TIMEOUT,
      rejectUnauthorized: false
    };
    const req = lib.request(reqOpts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          rawSetCookie: res.headers['set-cookie'] || [],
          body: Buffer.concat(chunks).toString('utf8')
        });
      });
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('request timeout'));
    });
    req.end();
  });
}

// ---------------------------------------------------------------------------
// Set-Cookie parser
// ---------------------------------------------------------------------------
function parseSetCookie(rawArr) {
  if (!Array.isArray(rawArr)) return [];
  return rawArr.map((str) => {
    const parts = str.split(';').map((p) => p.trim()).filter(Boolean);
    const head = parts[0] || '';
    const eqIdx = head.indexOf('=');
    const name = eqIdx === -1 ? head : head.slice(0, eqIdx);
    const value = eqIdx === -1 ? '' : head.slice(eqIdx + 1);

    const attrs = {
      secure: false,
      httpOnly: false,
      sameSite: null,
      domain: null,
      path: null,
      expires: null,
      maxAge: null
    };

    for (let i = 1; i < parts.length; i++) {
      const piece = parts[i];
      const idx = piece.indexOf('=');
      const k = (idx === -1 ? piece : piece.slice(0, idx)).toLowerCase();
      const v = idx === -1 ? '' : piece.slice(idx + 1);
      if (k === 'secure') attrs.secure = true;
      else if (k === 'httponly') attrs.httpOnly = true;
      else if (k === 'samesite') attrs.sameSite = v.toLowerCase();
      else if (k === 'domain') attrs.domain = v;
      else if (k === 'path') attrs.path = v;
      else if (k === 'expires') attrs.expires = v;
      else if (k === 'max-age') attrs.maxAge = Number(v);
    }

    return {
      name: (name || '').trim(),
      valueLength: (value || '').length,
      value: value,
      raw: str,
      secure: attrs.secure,
      httpOnly: attrs.httpOnly,
      sameSite: attrs.sameSite,
      domain: attrs.domain,
      path: attrs.path,
      expires: attrs.expires,
      maxAge: attrs.maxAge
    };
  });
}

// ---------------------------------------------------------------------------
// Heuristics
// ---------------------------------------------------------------------------
function isSessionLike(cookie) {
  return SESSION_RE.test(cookie.name);
}

function looksLikeJwt(value) {
  if (!value) return false;
  if (!value.startsWith('eyJ')) return false;
  const dots = (value.match(/\./g) || []).length;
  if (dots < 2) return false;
  return JWT_RE.test(value) || value.split('.').length === 3;
}

function isOverlyBroadDomain(domain) {
  if (!domain) return false;
  let d = domain.trim();
  if (d.startsWith('.')) d = d.slice(1);
  const labels = d.split('.').filter(Boolean);
  if (labels.length === 0) return false;
  // A bare TLD is always wrong
  if (labels.length === 1) return true;
  const tld = labels[labels.length - 1].toLowerCase();
  if (labels.length === 2 && PUBLIC_TLDS.has(tld)) {
    const sld = labels[0].toLowerCase();
    // Very short SLDs next to a public TLD are suspicious
    if (sld.length <= 3 || sld === 'co' || sld === 'com') return true;
  }
  return false;
}

function parseExpiresToMs(expiresStr) {
  if (!expiresStr) return null;
  const t = Date.parse(expiresStr);
  if (Number.isNaN(t)) return null;
  return t;
}

// ---------------------------------------------------------------------------
// Finding factory
// ---------------------------------------------------------------------------
function makeFinding(id, title, severity, cvss, description, evidence, remediation, references, categories) {
  return {
    id: id,
    title: title,
    severity: severity,
    cvss: cvss,
    description: description,
    evidence: evidence,
    remediation: remediation,
    references: references || [],
    categories: categories || []
  };
}

// ---------------------------------------------------------------------------
// Try / then /login
// ---------------------------------------------------------------------------
async function fetchCookieSource(domain, timeoutMs) {
  const attempts = ['/', '/login'];
  const results = [];
  for (const path of attempts) {
    const url = `https://${domain}${path}`;
    try {
      const res = await fetch(url, { timeout: timeoutMs });
      results.push({ url, status: res.statusCode, setCookieCount: (res.rawSetCookie || []).length });
      if (res.rawSetCookie && res.rawSetCookie.length > 0) {
        return { used: url, results, setCookie: res.rawSetCookie };
      }
    } catch (e) {
      results.push({ url, error: e.message });
    }
  }
  return { used: null, results, setCookie: [] };
}

// ---------------------------------------------------------------------------
// Main scan
// ---------------------------------------------------------------------------
async function scan(target, options = {}) {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const errors = [];
  const findings = [];
  const metadata = {
    target: target,
    attempts: [],
    source: null,
    cookiesParsed: 0,
    cookieNames: []
  };

  const domain = (target || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();
  if (!domain) {
    errors.push('invalid target');
    return {
      module: MODULE_NAME,
      status: 'error',
      startedAt,
      durationMs: Date.now() - t0,
      findings,
      metadata,
      errors
    };
  }

  const timeoutMs = options.timeout || DEFAULT_TIMEOUT;

  let source;
  try {
    source = await fetchCookieSource(domain, timeoutMs);
    metadata.attempts = source.results;
    metadata.source = source.used;
  } catch (e) {
    errors.push('fetch failed: ' + e.message);
    return {
      module: MODULE_NAME,
      status: 'error',
      startedAt,
      durationMs: Date.now() - t0,
      findings,
      metadata,
      errors
    };
  }

  const cookies = parseSetCookie(source.setCookie);
  metadata.cookiesParsed = cookies.length;
  metadata.cookieNames = cookies.map((c) => c.name);

  // COOK-001: informational summary (names only, never values)
  findings.push(makeFinding(
    'COOK-001',
    `Rilevati ${cookies.length} cookie impostati dal target`,
    'info',
    0.0,
    `Il server ha impostato ${cookies.length} cookie tramite header Set-Cookie sull'endpoint ${source.used || 'nessuno (nessun cookie trovato)'}. Viene riportato solo il nome per motivi di privacy.`,
    { source: source.used, names: cookies.map((c) => c.name) },
    'Nessuna azione richiesta. Questa voce e\' informativa: elenca i cookie osservati per riferimento.',
    ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie'],
    ['web', 'cookies', 'info']
  ));

  if (cookies.length === 0) {
    return {
      module: MODULE_NAME,
      status: 'ok',
      startedAt,
      durationMs: Date.now() - t0,
      findings,
      metadata,
      errors
    };
  }

  // COOK-002: session-like cookie missing Secure
  const missingSecure = cookies.filter((c) => isSessionLike(c) && !c.secure);
  if (missingSecure.length > 0) {
    findings.push(makeFinding(
      'COOK-002',
      'Cookie di sessione privo del flag Secure',
      'high',
      6.5,
      'Uno o piu\' cookie che sembrano identificativi di sessione non hanno il flag Secure. In questo modo possono essere trasmessi su canali HTTP non cifrati ed essere intercettati da un attaccante in posizione man-in-the-middle.',
      { cookies: missingSecure.map((c) => ({ name: c.name, attrs: c.raw })) },
      'Imposta il flag Secure su tutti i cookie sensibili. Esempio: Set-Cookie: ' + missingSecure[0].name + '=...; Secure; HttpOnly; SameSite=Strict; Path=/',
      ['https://cwe.mitre.org/data/definitions/614.html', 'https://owasp.org/www-community/controls/SecureCookieAttribute'],
      ['web', 'cookies', 'session', 'CWE-614']
    ));
  }

  // COOK-003: session-like cookie missing HttpOnly
  const missingHttpOnly = cookies.filter((c) => isSessionLike(c) && !c.httpOnly);
  if (missingHttpOnly.length > 0) {
    findings.push(makeFinding(
      'COOK-003',
      'Cookie di sessione privo del flag HttpOnly',
      'high',
      6.1,
      'Uno o piu\' cookie di sessione sono accessibili via JavaScript (document.cookie). Una vulnerabilita\' XSS permetterebbe all\'attaccante di rubare l\'identificativo di sessione.',
      { cookies: missingHttpOnly.map((c) => ({ name: c.name, attrs: c.raw })) },
      'Aggiungi il flag HttpOnly a tutti i cookie che non devono essere letti da JavaScript. Esempio: Set-Cookie: ' + missingHttpOnly[0].name + '=...; Secure; HttpOnly; SameSite=Strict; Path=/',
      ['https://cwe.mitre.org/data/definitions/1004.html', 'https://owasp.org/www-community/HttpOnly'],
      ['web', 'cookies', 'xss', 'CWE-1004']
    ));
  }

  // COOK-004: SameSite=None without Secure
  const noneWithoutSecure = cookies.filter((c) => isSessionLike(c) && c.sameSite === 'none' && !c.secure);
  if (noneWithoutSecure.length > 0) {
    findings.push(makeFinding(
      'COOK-004',
      'Cookie con SameSite=None ma senza Secure',
      'medium',
      5.4,
      'La combinazione SameSite=None richiede obbligatoriamente il flag Secure. Senza di esso, i browser moderni rifiutano il cookie, ma la configurazione e\' comunque errata e puo\' portare a comportamenti non intenzionali.',
      { cookies: noneWithoutSecure.map((c) => ({ name: c.name, attrs: c.raw })) },
      'Aggiungi sempre Secure quando usi SameSite=None. Esempio: Set-Cookie: ' + noneWithoutSecure[0].name + '=...; Secure; HttpOnly; SameSite=None; Path=/',
      ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite'],
      ['web', 'cookies', 'samesite']
    ));
  }

  // COOK-005: SameSite missing entirely
  const missingSameSite = cookies.filter((c) => c.sameSite === null);
  if (missingSameSite.length > 0) {
    findings.push(makeFinding(
      'COOK-005',
      'Cookie senza attributo SameSite esplicito',
      'medium',
      4.3,
      'Uno o piu\' cookie non specificano l\'attributo SameSite. Sebbene i browser moderni applichino di default Lax, rendere esplicito il valore riduce ambiguita\' e previene regressioni future.',
      { cookies: missingSameSite.map((c) => ({ name: c.name, attrs: c.raw })) },
      'Imposta sempre SameSite esplicitamente. Per sessioni: SameSite=Strict o Lax. Esempio: Set-Cookie: ' + missingSameSite[0].name + '=...; Secure; HttpOnly; SameSite=Lax; Path=/',
      ['https://cwe.mitre.org/data/definitions/1275.html', 'https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis'],
      ['web', 'cookies', 'csrf', 'CWE-1275']
    ));
  }

  // COOK-006: overly broad Domain attribute
  const broadDomain = cookies.filter((c) => isOverlyBroadDomain(c.domain));
  if (broadDomain.length > 0) {
    findings.push(makeFinding(
      'COOK-006',
      'Cookie con attributo Domain troppo ampio',
      'low',
      3.1,
      'Uno o piu\' cookie usano un attributo Domain che include un livello TLD troppo ampio o un dominio di secondo livello non specifico. Questo puo\' esporre i cookie a sottodomini non controllati.',
      { cookies: broadDomain.map((c) => ({ name: c.name, domain: c.domain })) },
      'Restringi l\'attributo Domain al sottodominio specifico che deve accedere al cookie. Se non necessario, ometti Domain: il cookie sara\' limitato all\'host corrente.',
      ['https://datatracker.ietf.org/doc/html/rfc6265#section-4.1.2.3'],
      ['web', 'cookies', 'scope']
    ));
  }

  // COOK-007: Expires far in future (>10 years)
  const TEN_YEARS_MS = 10 * 365 * 24 * 3600 * 1000;
  const farFuture = cookies.filter((c) => {
    if (c.maxAge && c.maxAge > TEN_YEARS_MS / 1000) return true;
    const t = parseExpiresToMs(c.expires);
    if (t && t - Date.now() > TEN_YEARS_MS) return true;
    return false;
  });
  if (farFuture.length > 0) {
    findings.push(makeFinding(
      'COOK-007',
      'Cookie con scadenza troppo lontana nel futuro',
      'low',
      3.1,
      'Uno o piu\' cookie hanno una scadenza superiore a 10 anni. Questo puo\' rappresentare un problema di privacy (tracciamento a lungo termine) e viola diverse normative (GDPR, ePrivacy).',
      { cookies: farFuture.map((c) => ({ name: c.name, expires: c.expires, maxAge: c.maxAge })) },
      'Riduci la durata dei cookie a un intervallo ragionevole (es. 30-365 giorni). Per cookie di preferenza non essenziali, considera 12 mesi come limite ragionevole.',
      ['https://gdpr.eu/cookies/'],
      ['web', 'cookies', 'privacy']
    ));
  }

  // COOK-008: JWT-like value in non-HttpOnly cookie
  const jwtExposed = cookies.filter((c) => looksLikeJwt(c.value) && !c.httpOnly);
  if (jwtExposed.length > 0) {
    findings.push(makeFinding(
      'COOK-008',
      'Token JWT esposto in cookie non HttpOnly',
      'medium',
      5.9,
      'Un cookie contiene un valore che sembra un JSON Web Token (prefisso eyJ con tre segmenti separati da punto) e non ha il flag HttpOnly. Qualsiasi XSS puo\' esfiltrare il token e impersonare l\'utente.',
      { cookies: jwtExposed.map((c) => ({ name: c.name, valueLength: c.valueLength })) },
      'Memorizza i JWT in cookie HttpOnly, Secure, SameSite=Strict/Lax. Evita di esporre token a JavaScript; usa invece endpoint lato server per operazioni autenticate. Esempio: Set-Cookie: ' + jwtExposed[0].name + '=...; Secure; HttpOnly; SameSite=Strict; Path=/',
      ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/10-Testing_JSON_Web_Tokens'],
      ['web', 'cookies', 'jwt', 'xss']
    ));
  }

  // COOK-009: __Host- prefix rules not respected
  const hostPrefixIssues = cookies.filter((c) => {
    if (!c.name.startsWith('__Host-')) return false;
    if (!c.secure) return true;
    if (c.path !== '/') return true;
    if (c.domain) return true;
    return false;
  });
  if (hostPrefixIssues.length > 0) {
    findings.push(makeFinding(
      'COOK-009',
      'Cookie __Host- non conforme alle regole del prefisso',
      'low',
      3.7,
      'Un cookie con prefisso __Host- non rispetta i requisiti: deve avere Secure, Path=/ e non deve specificare Domain. I browser rifiuteranno il cookie non conforme.',
      { cookies: hostPrefixIssues.map((c) => ({ name: c.name, secure: c.secure, path: c.path, domain: c.domain })) },
      'Configura i cookie __Host- con: Secure, Path=/, senza Domain. Esempio: Set-Cookie: __Host-session=...; Secure; HttpOnly; SameSite=Strict; Path=/',
      ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#cookie_prefixes'],
      ['web', 'cookies', 'prefix']
    ));
  }

  // COOK-010: __Secure- prefix without Secure flag
  const securePrefixIssues = cookies.filter((c) => c.name.startsWith('__Secure-') && !c.secure);
  if (securePrefixIssues.length > 0) {
    findings.push(makeFinding(
      'COOK-010',
      'Cookie __Secure- senza flag Secure',
      'low',
      3.7,
      'Un cookie con prefisso __Secure- non specifica il flag Secure. I browser rifiuteranno il cookie e la funzionalita\' associata potrebbe non funzionare correttamente.',
      { cookies: securePrefixIssues.map((c) => ({ name: c.name, raw: c.raw })) },
      'Aggiungi sempre il flag Secure a qualsiasi cookie con prefisso __Secure-. Esempio: Set-Cookie: __Secure-pref=...; Secure; SameSite=Lax; Path=/',
      ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#cookie_prefixes'],
      ['web', 'cookies', 'prefix']
    ));
  }

  return {
    module: MODULE_NAME,
    status: 'ok',
    startedAt,
    durationMs: Date.now() - t0,
    findings,
    metadata,
    errors
  };
}

module.exports = { scan, parseSetCookie };
