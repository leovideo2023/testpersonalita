'use strict';

const https = require('https');
const dns = require('dns').promises;

function httpsGetJson(url, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        headers: {
          'User-Agent': 'SentinelPro/1.0 (Ethical Security Scanner)',
          'Accept': 'application/json'
        }
      },
      res => {
        let data = '';
        res.on('data', c => { data += c; });
        res.on('end', () => {
          try { resolve({ statusCode: res.statusCode, body: data }); }
          catch (e) { reject(e); }
        });
      }
    );
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => { req.destroy(new Error('timeout')); });
  });
}

const TAKEOVER_FINGERPRINTS = [
  { service: 'GitHub Pages',   cname: /\.github\.io$/i,             body: /There isn't a GitHub Pages site here/i },
  { service: 'Heroku',         cname: /\.herokuapp\.com$/i,         body: /No such app/i },
  { service: 'AWS S3',         cname: /\.s3[-.].*amazonaws\.com$/i, body: /NoSuchBucket/i },
  { service: 'Azure Web',      cname: /\.azurewebsites\.net$/i,     body: /404 Web Site not found/i },
  { service: 'Netlify',        cname: /\.netlify\.app$/i,           body: /Not Found/i },
  { service: 'CloudFront',     cname: /\.cloudfront\.net$/i,        body: /Bad request/i },
  { service: 'Shopify',        cname: /\.myshopify\.com$/i,         body: /Sorry, this shop is currently unavailable/i },
  { service: 'Fastly',         cname: /\.fastly\.net$/i,            body: /Fastly error: unknown domain/i },
  { service: 'Surge',          cname: /\.surge\.sh$/i,              body: /project not found/i },
  { service: 'Tumblr',         cname: /\.tumblr\.com$/i,            body: /doesn't currently exist/i },
  { service: 'Bitbucket',      cname: /\.bitbucket\.io$/i,          body: /Repository not found/i },
  { service: 'Pantheon',       cname: /\.pantheonsite\.io$/i,       body: /The gods are wise/i },
  { service: 'WordPress.com',  cname: /\.wordpress\.com$/i,         body: /Do you want to register/i },
  { service: 'Readme.io',      cname: /\.readme\.io$/i,             body: /Project doesnt exist/i },
  { service: 'UnbounceSpace',  cname: /\.unbouncepages\.com$/i,     body: /page not found/i }
];

const COMMON_SUBS = [
  'www', 'mail', 'ftp', 'smtp', 'imap', 'webmail', 'admin', 'api', 'dev',
  'staging', 'test', 'vpn', 'portal', 'blog', 'shop', 'app', 'cdn', 'static',
  'assets', 'media', 'docs', 'support', 'help', 'status', 'monitoring',
  'grafana', 'jenkins', 'git', 'gitlab', 'jira', 'confluence', 'wiki',
  'intranet', 'extranet', 'secure', 'login', 'auth', 'sso', 'ns1', 'ns2'
];

const SENSITIVE = [/^admin/i, /^staging/i, /^dev/i, /^test/i, /^internal/i, /^intranet/i, /^uat/i, /^preprod/i, /^qa/i];
const SERVICES  = [/^jenkins/i, /^gitlab/i, /^grafana/i, /^kibana/i, /^phpmyadmin/i, /^redmine/i, /^nexus/i, /^sonar/i, /^jira/i, /^confluence/i];

function normalize(s) {
  return String(s || '')
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase()
    .trim();
}

function withTimeout(p, ms) {
  return Promise.race([
    p,
    new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))
  ]);
}

async function fromCrtSh(domain, timeout) {
  const url = `https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`;
  const res = await httpsGetJson(url, timeout);
  if (res.statusCode !== 200 || !res.body) return [];
  try {
    const arr = JSON.parse(res.body);
    const names = new Set();
    for (const r of arr) {
      for (const line of String(r.name_value || '').split(/\s+/)) {
        const n = line.replace(/^\*\./, '').toLowerCase().trim();
        if (n && (n === domain || n.endsWith('.' + domain))) names.add(n);
      }
    }
    return Array.from(names);
  } catch {
    return [];
  }
}

async function fromHackerTarget(domain, timeout) {
  const url = `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`;
  try {
    const res = await httpsGetJson(url, timeout);
    if (res.statusCode !== 200 || !res.body || /API count exceeded|error/i.test(res.body)) return [];
    return res.body
      .split('\n')
      .map(l => (l.split(',')[0] || '').toLowerCase().trim())
      .filter(n => n && (n === domain || n.endsWith('.' + domain)));
  } catch {
    return [];
  }
}

async function resolveBoth(host, timeout) {
  const both = await Promise.allSettled([
    withTimeout(dns.resolve4(host), timeout),
    withTimeout(dns.resolveCname(host), timeout)
  ]);
  return {
    a: both[0].status === 'fulfilled' ? both[0].value : [],
    cname: both[1].status === 'fulfilled' ? both[1].value : []
  };
}

async function checkTakeover(host, cnames) {
  for (const cname of cnames) {
    for (const fp of TAKEOVER_FINGERPRINTS) {
      if (fp.cname.test(cname)) {
        try {
          await dns.resolve4(cname);
          return null;
        } catch {
          return { host, cname, service: fp.service };
        }
      }
    }
  }
  return null;
}

async function scan(target, options = {}) {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 10000;
  const offline = options.offline === true;
  const depth = options.subDepth || 'Standard';
  const domain = normalize(target);
  const findings = [];
  const errors = [];
  const metadata = {
    domain,
    subdomains: [],
    sources: { crtSh: 0, hackerTarget: 0, dns: 0 },
    wildcardCertSeen: false,
    takeoverCandidates: [],
    sensitive: [],
    services: []
  };
  const status = 'success';

  const discovered = new Set();

  if (!offline) {
    try {
      const ct = await fromCrtSh(domain, timeout * 2);
      metadata.sources.crtSh = ct.length;
      for (const n of ct) discovered.add(n);
      if (ct.some(n => n.includes('*'))) metadata.wildcardCertSeen = true;
    } catch (e) {
      errors.push('crt.sh: ' + e.message);
    }
    try {
      const ht = await fromHackerTarget(domain, timeout);
      metadata.sources.hackerTarget = ht.length;
      for (const n of ht) discovered.add(n);
    } catch (e) {
      errors.push('hackertarget: ' + e.message);
    }
  }

  if (depth === 'Esaustiva' || depth === 'Standard') {
    const subs = COMMON_SUBS.map(s => `${s}.${domain}`);
    const rate = options.rateLimit || 10;
    for (let i = 0; i < subs.length; i += rate) {
      const batch = subs.slice(i, i + rate);
      const results = await Promise.allSettled(
        batch.map(h => dns.resolve4(h).then(v => (v && v.length ? h : null)).catch(() => null))
      );
      for (const r of results) {
        if (r.status === 'fulfilled' && r.value) {
          discovered.add(r.value);
          metadata.sources.dns++;
        }
      }
      await new Promise(r => setTimeout(r, 200));
    }
  }

  const list = Array.from(discovered).sort();
  metadata.subdomains = list;

  for (const host of list) {
    const sub = host.replace(new RegExp('\\.' + domain.replace(/[.]/g, '\\.') + '$'), '').toLowerCase();
    if (SENSITIVE.some(r => r.test(sub))) metadata.sensitive.push(host);
    if (SERVICES.some(r => r.test(sub))) metadata.services.push(host);
  }

  const toCheck = list.slice(0, 20);
  for (let i = 0; i < toCheck.length; i += 5) {
    const batch = toCheck.slice(i, i + 5);
    const results = await Promise.allSettled(batch.map(async h => {
      const r = await resolveBoth(h, timeout);
      if (r.cname.length) return await checkTakeover(h, r.cname);
      return null;
    }));
    for (const r of results) {
      if (r.status === 'fulfilled' && r.value) metadata.takeoverCandidates.push(r.value);
    }
  }

  findings.push({
    id: 'SUB-001',
    title: `${list.length} sottodomini individuati`,
    severity: list.length === 0 ? 'low' : 'info',
    cvss: list.length === 0 ? 2.0 : 0,
    description: list.length === 0
      ? 'Nessun sottodominio trovato tramite fonti passive. Potrebbe indicare dominio nuovo o scarsa esposizione.'
      : 'L\'attacker ha visibilita\u0300 della superficie di attacco costituita dai sottodomini.',
    evidence: list.slice(0, 30).join('\n') + (list.length > 30 ? `\n... e altri ${list.length - 30}` : ''),
    remediation: 'Mantieni un inventario aggiornato. Disattiva o rimuovi sottodomini non pi\u00F9 utilizzati. Monitora i Certificate Transparency logs.',
    references: ['https://crt.sh', 'CWE-200', 'OWASP:A04-Insecure-Design'],
    categories: ['Recon', 'Attack-Surface']
  });

  if (metadata.sensitive.length) findings.push({
    id: 'SUB-002',
    title: `Sottodomini sensibili esposti: ${metadata.sensitive.length}`,
    severity: 'medium',
    cvss: 5.3,
    description: 'Endpoints come admin/staging/dev/test sono spesso meno protetti e costituiscono un target primario.',
    evidence: metadata.sensitive.join('\n'),
    remediation: 'Proteggi questi endpoint con autenticazione forte, IP allowlisting, o rimuovili se non in uso.',
    references: ['CWE-284', 'OWASP:A01-Broken-Access-Control'],
    categories: ['Attack-Surface']
  });

  if (metadata.services.length) findings.push({
    id: 'SUB-003',
    title: `Servizi CVE-prone esposti pubblicamente: ${metadata.services.length}`,
    severity: 'high',
    cvss: 7.5,
    description: 'Servizi come Jenkins/GitLab/Grafana esposti pubblicamente sono frequenti bersagli di exploit noti.',
    evidence: metadata.services.join('\n'),
    remediation: 'Posizionali dietro VPN o reverse proxy autenticato. Aggiorna sempre all\'ultima versione.',
    references: ['CWE-1026', 'OWASP:A06-Vulnerable-Components'],
    categories: ['Attack-Surface']
  });

  if (metadata.takeoverCandidates.length) findings.push({
    id: 'SUB-004',
    title: `Potenziali subdomain takeover: ${metadata.takeoverCandidates.length}`,
    severity: 'high',
    cvss: 8.1,
    description: 'Sottodomini con CNAME verso servizi cloud non pi\u00F9 attivi possono essere rivendicati da un attaccante.',
    evidence: metadata.takeoverCandidates.map(c => `${c.host} -> ${c.cname} (${c.service})`).join('\n'),
    remediation: 'Rimuovi i record DNS orfani. Verifica periodicamente integrit\u00E0 di CNAME verso provider cloud.',
    references: ['CWE-350', 'https://owasp.org/www-community/attacks/Subdomain_Takeover'],
    categories: ['Takeover']
  });

  if (metadata.wildcardCertSeen) findings.push({
    id: 'SUB-005',
    title: 'Wildcard certificate in uso',
    severity: 'low',
    cvss: 3.1,
    description: 'Un wildcard cert compromesso permette impersonation di qualsiasi sottodominio.',
    evidence: 'Certificato *.' + domain + ' osservato nei CT logs.',
    remediation: 'Preferisci certificati specifici per dominio dove possibile.',
    references: ['CWE-295'],
    categories: ['Crypto']
  });

  return {
    module: 'subdomains',
    status,
    startedAt,
    durationMs: Date.now() - t0,
    findings,
    metadata,
    errors
  };
}

module.exports = { scan };
