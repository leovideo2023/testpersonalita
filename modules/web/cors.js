'use strict';

/*
 * SentinelPro - Web CORS Scan Module
 *
 * Probes the target's Cross-Origin Resource Sharing policy by issuing a
 * sequence of requests with different Origin headers (none, arbitrary
 * attacker, subdomain spoof, null, self-reflection, trailing-suffix spoof)
 * plus a pre-flight OPTIONS request. The collected Access-Control-* headers
 * are analysed against the most common CORS misconfigurations and translated
 * into structured findings.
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

const MODULE_NAME = 'web/cors';
const DEFAULT_TIMEOUT = 10000;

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
        'User-Agent': 'SentinelPro/1.0 (+cors)',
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
// Single probe wrapper
// ---------------------------------------------------------------------------
async function testOrigin(domain, origin, timeoutMs, extra = {}) {
  const headers = Object.assign({}, extra.headers || {});
  if (origin !== null && origin !== undefined) {
    headers.Origin = origin;
  }
  const res = await fetch(`https://${domain}/`, {
    method: extra.method || 'GET',
    headers,
    timeout: timeoutMs
  });
  return {
    origin: origin === undefined ? null : origin,
    method: extra.method || 'GET',
    status: res.statusCode,
    acao: res.headers['access-control-allow-origin'] || null,
    acac: res.headers['access-control-allow-credentials'] || null,
    acam: res.headers['access-control-allow-methods'] || null,
    acah: res.headers['access-control-allow-headers'] || null,
    aceh: res.headers['access-control-expose-headers'] || null,
    maxAge: res.headers['access-control-max-age'] || null,
    vary: res.headers['vary'] || null
  };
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
// Small helpers
// ---------------------------------------------------------------------------
function hasAnyCorsHeader(p) {
  return !!(p.acao || p.acac || p.acam || p.acah || p.aceh || p.maxAge);
}

function isCredTrue(val) {
  return typeof val === 'string' && val.trim().toLowerCase() === 'true';
}

function normalizeMethods(s) {
  if (!s) return [];
  return s.split(',').map((m) => m.trim().toUpperCase()).filter(Boolean);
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
    probes: [],
    hasCors: false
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
  const self = `https://${domain}`;
  const attackerOrigin = 'https://evil.attacker.example';
  const subdomainSpoof = `https://sub-${domain}`;       // naive prefix spoof
  const trailingSpoof = `https://${domain}-attacker.com`; // trailing suffix spoof
  const nullOrigin = 'null';

  const probeDefs = [
    { label: 'baseline', origin: undefined },
    { label: 'arbitrary', origin: attackerOrigin },
    { label: 'subdomain-spoof', origin: subdomainSpoof },
    { label: 'trailing-spoof', origin: trailingSpoof },
    { label: 'null-origin', origin: nullOrigin },
    { label: 'self', origin: self },
    {
      label: 'preflight',
      origin: attackerOrigin,
      extra: {
        method: 'OPTIONS',
        headers: {
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers': 'Authorization'
        }
      }
    }
  ];

  const probes = [];
  for (const def of probeDefs) {
    try {
      const p = await testOrigin(domain, def.origin, timeoutMs, def.extra || {});
      p.label = def.label;
      probes.push(p);
    } catch (e) {
      probes.push({
        label: def.label,
        origin: def.origin || null,
        error: e.message
      });
      errors.push(`probe ${def.label} failed: ${e.message}`);
    }
  }
  metadata.probes = probes;
  metadata.hasCors = probes.some((p) => !p.error && hasAnyCorsHeader(p));

  // -------------------------------------------------------------------------
  // CORS-001: no CORS headers anywhere
  // -------------------------------------------------------------------------
  if (!metadata.hasCors) {
    findings.push(makeFinding(
      'CORS-001',
      'Nessun header CORS rilevato nelle risposte',
      'info',
      0.0,
      'Nessuna delle richieste effettuate (baseline, origin arbitraria, sottodominio, null, self, preflight OPTIONS) ha ricevuto header Access-Control-*. Il servizio non autorizza richieste cross-origin: comportamento sicuro per default.',
      { probes: probes.map((p) => ({ label: p.label, origin: p.origin, acao: p.acao || null, status: p.status || null, error: p.error || null })) },
      'Nessuna azione richiesta. Se in futuro occorresse abilitare CORS, utilizzare una allow-list esplicita di origin fidate e non la riflessione cieca dell\'header Origin.',
      ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS'],
      ['web', 'cors', 'info']
    ));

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

  // Lookup individual probes by label
  const byLabel = {};
  for (const p of probes) byLabel[p.label] = p;

  const arbitrary = byLabel['arbitrary'] || {};
  const subSpoof = byLabel['subdomain-spoof'] || {};
  const trailing = byLabel['trailing-spoof'] || {};
  const nullP = byLabel['null-origin'] || {};
  const preflight = byLabel['preflight'] || {};

  // -------------------------------------------------------------------------
  // CORS-002: wildcard ACAO + credentials: true
  // -------------------------------------------------------------------------
  const wildcardWithCreds = probes.filter((p) => !p.error && p.acao === '*' && isCredTrue(p.acac));
  if (wildcardWithCreds.length > 0) {
    findings.push(makeFinding(
      'CORS-002',
      'ACAO: * combinato con Access-Control-Allow-Credentials: true',
      'critical',
      9.0,
      'Il server risponde con Access-Control-Allow-Origin: * e contemporaneamente Access-Control-Allow-Credentials: true. Sebbene i browser rifiutino questa combinazione, la sua presenza indica un errore di configurazione grave: un attaccante potrebbe sfruttare header parsing inconsistenti o proxy intermedi.',
      { probes: wildcardWithCreds.map((p) => ({ label: p.label, origin: p.origin, acao: p.acao, acac: p.acac })) },
      'Non usare mai "*" insieme a credentials: true. Configura una allow-list esplicita di origin fidate e rifletti solo quelle. Esempio nginx: if ($http_origin ~* ^https://(app|admin)\\.example\\.com$) { add_header Access-Control-Allow-Origin $http_origin; add_header Access-Control-Allow-Credentials true; }',
      ['https://cwe.mitre.org/data/definitions/942.html', 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSNotSupportingCredentials'],
      ['web', 'cors', 'CWE-942', 'critical']
    ));
  }

  // -------------------------------------------------------------------------
  // CORS-003: reflection of arbitrary origin + credentials
  // -------------------------------------------------------------------------
  if (arbitrary && !arbitrary.error && arbitrary.acao === attackerOrigin && isCredTrue(arbitrary.acac)) {
    findings.push(makeFinding(
      'CORS-003',
      'Riflessione dell\'header Origin arbitraria con credenziali abilitate',
      'high',
      8.1,
      `Il server ha accettato l'header Origin: ${attackerOrigin} e l'ha riflettuto in Access-Control-Allow-Origin con Access-Control-Allow-Credentials: true. Qualsiasi sito attaccante puo\' quindi leggere risposte autenticate via fetch/XHR dal browser della vittima.`,
      { origin: attackerOrigin, acao: arbitrary.acao, acac: arbitrary.acac, status: arbitrary.status },
      'Non riflettere ciecamente l\'header Origin. Definisci una allow-list esplicita di origin fidate lato server. Esempio nginx: if ($http_origin ~* ^https://(app|admin)\\.example\\.com$) { add_header Access-Control-Allow-Origin $http_origin; add_header Access-Control-Allow-Credentials true; add_header Vary Origin; }',
      ['https://cwe.mitre.org/data/definitions/942.html', 'https://portswigger.net/web-security/cors'],
      ['web', 'cors', 'CWE-942', 'reflection']
    ));
  }

  // -------------------------------------------------------------------------
  // CORS-004: ACAO: null with credentials
  // -------------------------------------------------------------------------
  if (nullP && !nullP.error && nullP.acao && nullP.acao.trim().toLowerCase() === 'null' && isCredTrue(nullP.acac)) {
    findings.push(makeFinding(
      'CORS-004',
      'ACAO: null accettato con credenziali abilitate',
      'high',
      7.5,
      'Il server accetta l\'origin "null" con Access-Control-Allow-Credentials: true. Iframe sandboxati, documenti aperti da file://, data: URI e redirect cross-origin hanno Origin: null e potrebbero quindi eseguire richieste autenticate contro il servizio.',
      { origin: nullOrigin, acao: nullP.acao, acac: nullP.acac, status: nullP.status },
      'Rimuovi "null" dalla lista di origin accettate. Gli iframe sandbox e i documenti locali non devono mai poter effettuare richieste autenticate. Mantieni una allow-list esplicita di origin HTTPS fidate.',
      ['https://portswigger.net/web-security/cors/lab-null-origin-whitelisted-attack', 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Origin'],
      ['web', 'cors', 'null-origin']
    ));
  }

  // -------------------------------------------------------------------------
  // CORS-005: ACAO: * without credentials
  // -------------------------------------------------------------------------
  const wildcardNoCreds = probes.filter((p) => !p.error && p.acao === '*' && !isCredTrue(p.acac));
  if (wildcardNoCreds.length > 0 && wildcardWithCreds.length === 0) {
    findings.push(makeFinding(
      'CORS-005',
      'ACAO: * senza credenziali (possibile esposizione di dati)',
      'medium',
      5.3,
      'Il server risponde con Access-Control-Allow-Origin: * senza credenziali. Per endpoint pubblici (asset statici, API completamente pubbliche) questo e\' accettabile, ma se l\'endpoint restituisce dati sensibili - anche senza cookie di autenticazione - potrebbe permettere leak cross-origin (es. risposte filtrate per IP, contenuti interni).',
      { probes: wildcardNoCreds.map((p) => ({ label: p.label, origin: p.origin, acao: p.acao, status: p.status })) },
      'Usa "*" solo per endpoint esplicitamente pubblici (CDN, font, asset statici). Per qualsiasi API che restituisca dati specifici della rete/utente, configura una allow-list esplicita di origin.',
      ['https://cwe.mitre.org/data/definitions/346.html', 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS'],
      ['web', 'cors', 'CWE-346', 'data-leak']
    ));
  }

  // -------------------------------------------------------------------------
  // CORS-006: trailing / prefix suffix spoof accepted (regex-based allow-list)
  // -------------------------------------------------------------------------
  const laxMatches = [];
  if (subSpoof && !subSpoof.error && subSpoof.acao === subdomainSpoof) {
    laxMatches.push({ kind: 'subdomain-prefix', origin: subdomainSpoof, acao: subSpoof.acao, acac: subSpoof.acac });
  }
  if (trailing && !trailing.error && trailing.acao === trailingSpoof) {
    laxMatches.push({ kind: 'trailing-suffix', origin: trailingSpoof, acao: trailing.acao, acac: trailing.acac });
  }
  if (laxMatches.length > 0) {
    findings.push(makeFinding(
      'CORS-006',
      'Validazione Origin lassa: spoof di sottodominio / suffisso accettato',
      'medium',
      6.5,
      'Il server accetta origin che sembrano manipolazioni dell\'hostname legittimo (prefisso tipo sub-<domain> o suffisso <domain>-attacker.com). Questo e\' un tipico effetto di un controllo basato su substring o regex troppo permissiva (es. ^https://.*example\\.com$ senza ancoraggio del separatore). Un attaccante puo\' registrare un dominio simile e ottenere accesso cross-origin.',
      { matches: laxMatches.map((m) => ({ kind: m.kind, origin: m.origin, acao: m.acao, acac: m.acac })) },
      'Esegui matching esatto dell\'intero hostname, non substring. Se usi regex, ancora l\'inizio e la fine e delimita i separatori. Esempio sicuro: ^https://(app|admin)\\.example\\.com(:[0-9]+)?$. Meglio ancora: allow-list statica di stringhe complete.',
      ['https://portswigger.net/web-security/cors', 'https://cwe.mitre.org/data/definitions/346.html'],
      ['web', 'cors', 'validation', 'CWE-346']
    ));
  }

  // -------------------------------------------------------------------------
  // CORS-007: excessive Access-Control-Max-Age
  // -------------------------------------------------------------------------
  const maxAgeHits = probes
    .filter((p) => !p.error && p.maxAge)
    .map((p) => ({ label: p.label, maxAge: Number(p.maxAge) }))
    .filter((m) => Number.isFinite(m.maxAge) && m.maxAge > 86400);
  if (maxAgeHits.length > 0) {
    findings.push(makeFinding(
      'CORS-007',
      'Access-Control-Max-Age eccessivo',
      'low',
      3.1,
      'Il server imposta Access-Control-Max-Age superiore a 86400 secondi (24 ore). Un valore troppo alto impedisce al browser di rilevare rapidamente cambi nella policy CORS e aumenta la finestra di sfruttabilita\' di eventuali misconfigurazioni temporanee.',
      { probes: maxAgeHits },
      'Limita Access-Control-Max-Age a un valore ragionevole (tipicamente 600-86400 secondi). In ambienti in evoluzione, valori bassi (60-600) facilitano il rollout di fix.',
      ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Max-Age'],
      ['web', 'cors', 'cache']
    ));
  }

  // -------------------------------------------------------------------------
  // CORS-008: dangerous methods allowed for arbitrary origin
  // -------------------------------------------------------------------------
  const dangerousForArbitrary = [];
  for (const p of probes) {
    if (p.error) continue;
    if (!p.acam) continue;
    const methods = normalizeMethods(p.acam);
    const dangerous = methods.filter((m) => m === 'DELETE' || m === 'PUT' || m === 'PATCH');
    if (dangerous.length === 0) continue;
    // Only consider this dangerous when the ACAO is wildcard, the attacker
    // origin, or null -- i.e. the methods are effectively exposed to untrusted
    // origins.
    const acao = (p.acao || '').trim();
    if (
      acao === '*' ||
      acao === attackerOrigin ||
      acao === subdomainSpoof ||
      acao === trailingSpoof ||
      acao.toLowerCase() === 'null'
    ) {
      dangerousForArbitrary.push({
        label: p.label,
        origin: p.origin,
        acao: p.acao,
        acac: p.acac,
        methods: methods,
        dangerous: dangerous
      });
    }
  }
  if (dangerousForArbitrary.length > 0) {
    findings.push(makeFinding(
      'CORS-008',
      'Metodi pericolosi (DELETE/PUT/PATCH) esposti a origin non fidate',
      'medium',
      5.4,
      'Il server consente metodi mutazionali come DELETE, PUT o PATCH tramite Access-Control-Allow-Methods a origin non fidate (wildcard, origin arbitraria, null o suffissi spoof). In combinazione con credentials: true o con autenticazione basata su IP/rete, questo puo\' abilitare CSRF verso endpoint mutazionali.',
      { matches: dangerousForArbitrary },
      'Restringi Access-Control-Allow-Methods ai soli metodi necessari per ciascun endpoint e limita le origin ammesse a una allow-list esplicita. Implementa token CSRF lato server per ogni mutazione, non affidarti solamente a CORS come protezione.',
      ['https://owasp.org/www-community/attacks/csrf', 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Methods'],
      ['web', 'cors', 'csrf', 'methods']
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

module.exports = { scan, testOrigin };
