// SentinelPro - DNS intelligence module (passive)
// Uses only Node.js built-ins: dns/promises.

'use strict';

const dns = require('dns').promises;

function normalize(t) { return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim(); }

function withTimeout(p, ms) {
  return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]);
}

async function resolveType(name, type, timeoutMs) {
  try {
    return await withTimeout(dns.resolve(name, type), timeoutMs);
  } catch (err) {
    if (err && (err.code === 'ENOTFOUND' || err.code === 'ENODATA')) return [];
    throw err;
  }
}

function detectNsProvider(ns) {
  const host = String(ns).toLowerCase();
  if (host.includes('cloudflare')) return 'Cloudflare';
  if (host.includes('awsdns')) return 'AWS Route53';
  if (host.includes('googledomains') || host.includes('google.com')) return 'Google DNS';
  if (host.includes('azure-dns') || host.includes('azure')) return 'Azure DNS';
  if (host.includes('domaincontrol')) return 'GoDaddy';
  if (host.includes('name.com')) return 'Name.com';
  if (host.includes('registrar-servers')) return 'Namecheap';
  if (host.includes('dnsimple')) return 'DNSimple';
  if (host.includes('digitalocean')) return 'DigitalOcean';
  if (host.includes('linode')) return 'Linode';
  if (host.includes('hetzner')) return 'Hetzner';
  if (host.includes('ovh')) return 'OVH';
  return null;
}

async function scan(target, options = {}) {
  const domain = normalize(target);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 5000;
  const findings = [];
  const errors = [];
  const metadata = { domain, records: {}, wildcardDns: false, dnssec: false, nsProvider: null };

  const types = ['A','AAAA','MX','NS','TXT','CAA','SOA'];
  const results = await Promise.allSettled(types.map(t => resolveType(domain, t, timeout)));
  types.forEach((t, i) => {
    if (results[i].status === 'fulfilled') metadata.records[t] = results[i].value;
    else errors.push(`${t}: ${results[i].reason && results[i].reason.message || results[i].reason}`);
  });

  // DNSSEC check: presence of DS or DNSKEY records
  const [ds, dnskey] = await Promise.all([
    resolveType(domain, 'DS', timeout).catch(() => []),
    resolveType(domain, 'DNSKEY', timeout).catch(() => [])
  ]);
  metadata.dnssec = (ds && ds.length > 0) || (dnskey && dnskey.length > 0);
  metadata.records.DS = ds || [];
  metadata.records.DNSKEY = dnskey || [];

  // Wildcard DNS detection
  try {
    const randomSub = `sentinel-nope-${Date.now()}-${Math.random().toString(36).slice(2,8)}.${domain}`;
    const wildcardAns = await withTimeout(dns.resolve4(randomSub), timeout);
    if (wildcardAns && wildcardAns.length) metadata.wildcardDns = true;
  } catch {}

  // Findings
  findings.push({
    id:'DNS-001', title:'Record DNS principali',
    severity:'info', cvss:0,
    description:'Inventario dei record DNS pubblici. Riflette la struttura base della presenza online.',
    evidence: Object.entries(metadata.records).map(([t,v]) => `${t}: ${Array.isArray(v) ? v.map(x => typeof x==='string'? x : JSON.stringify(x)).join(', ') : v}`).filter(s => !s.endsWith(': ')).join('\n'),
    remediation: 'Verifica che ogni record sia necessario. Rimuovi record obsoleti.',
    references: ['https://www.rfc-editor.org/rfc/rfc1035'], categories:['Recon','DNS']
  });

  const ns = metadata.records.NS || [];
  if (ns.length < 2) findings.push({
    id:'DNS-002', title:`Solo ${ns.length} nameserver configurati`,
    severity:'low', cvss:3.1,
    description:'Best practice RFC 1034: almeno 2 nameserver distinti per ridondanza.',
    evidence: ns.join(', ') || '(nessuno)',
    remediation:'Aggiungi un secondo nameserver, possibilmente su AS diverso.',
    references:['https://www.rfc-editor.org/rfc/rfc1034'], categories:['DNS','Availability']
  });

  if (ns.length) {
    const providers = Array.from(new Set(ns.map(detectNsProvider).filter(Boolean)));
    metadata.nsProvider = providers.join(', ') || null;
  }

  const aaaa = metadata.records.AAAA || [];
  if (aaaa.length === 0) findings.push({
    id:'DNS-003', title:'Nessun record IPv6 (AAAA)',
    severity:'low', cvss:2.0,
    description:'Internet si sta muovendo verso IPv6. Assenza AAAA puo\u0300 penalizzare accessibilita\u0300.',
    evidence:'Nessun record AAAA',
    remediation:'Configura AAAA dove supportato dall\'infrastruttura.',
    references:[], categories:['DNS','IPv6']
  });

  const caa = metadata.records.CAA || [];
  if (caa.length === 0) findings.push({
    id:'DNS-004', title:'CAA non configurato',
    severity:'medium', cvss:4.3,
    description:'Senza CAA, qualsiasi CA pubblica pu\u00F2 emettere certificati per il dominio. Rischio di mis-issuance.',
    evidence:'Nessun record CAA',
    remediation:'Pubblica CAA: es. `0 issue "letsencrypt.org"` per limitare le CA autorizzate.',
    references:['CWE-295','https://www.rfc-editor.org/rfc/rfc8659'], categories:['DNS','Certificate']
  });

  if (!metadata.dnssec) findings.push({
    id:'DNS-005', title:'DNSSEC non abilitato',
    severity:'medium', cvss:5.0,
    description:'Senza DNSSEC il dominio e\u0300 piu\u0300 vulnerabile a DNS spoofing e cache poisoning.',
    evidence:'Nessun DS/DNSKEY',
    remediation:'Abilita DNSSEC dal registrar. Pubblica DS nel TLD e DNSKEY nel dominio.',
    references:['CWE-300','CWE-350','https://www.rfc-editor.org/rfc/rfc4033'], categories:['DNS','Integrity']
  });

  if (metadata.wildcardDns) findings.push({
    id:'DNS-006', title:'Wildcard DNS attivo',
    severity:'info', cvss:0,
    description:'Qualsiasi sottodominio risolve. Comune per CDN/SaaS, ma rende subdomain enumeration meno affidabile e puo\u0300 mascherare errori di config.',
    evidence:`Query random ha restituito A record`,
    remediation:'Se non intenzionale, rimuovi il wildcard A/AAAA. Aggiungi solo i sub-domini necessari.',
    references:[], categories:['DNS']
  });

  const mx = metadata.records.MX || [];
  if (mx.length === 0) findings.push({
    id:'DNS-007', title:'Nessun MX configurato',
    severity:'info', cvss:0,
    description:'Il dominio non riceve email. Se intenzionale, valuta SPF -all per evitare spoofing.',
    evidence:'Nessun MX', remediation:'Se il dominio non deve ricevere email, pubblica SPF `v=spf1 -all` e DMARC `p=reject`.', references:[], categories:['Email','DNS']
  });

  const txts = metadata.records.TXT || [];
  const spf = (txts.find(t => Array.isArray(t) ? t.join('').startsWith('v=spf1') : String(t).startsWith('v=spf1')));
  if (spf) findings.push({
    id:'DNS-008', title:'Record SPF presente',
    severity:'info', cvss:0,
    description:'Verifica dettagliata SPF viene effettuata dal modulo Email.',
    evidence: Array.isArray(spf) ? spf.join('') : spf,
    remediation:'', references:[], categories:['DNS','Email']
  });

  return { module:'dns', status:'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
