/*
 * SentinelPro - WHOIS Reconnaissance Module
 *
 * Performs a minimal WHOIS lookup over TCP port 43 using only Node.js
 * built-in modules (net). Parses the resulting WHOIS record and emits
 * structured findings consistent with the SentinelPro module contract.
 *
 * Contract:
 *   async scan(target, options = {}) -> {
 *     module, status, startedAt, durationMs, findings, metadata, errors
 *   }
 */

'use strict';

const net = require('net');

// ---------------------------------------------------------------------------
// TLD -> WHOIS server mapping. Covers most common ccTLDs / gTLDs encountered
// during reconnaissance. Multi-label ccTLDs (e.g. co.uk) are keyed by their
// full suffix; single-label TLDs use the rightmost label.
// ---------------------------------------------------------------------------
const TLD_SERVERS = {
  // Legacy gTLDs
  'com': 'whois.verisign-grs.com',
  'net': 'whois.verisign-grs.com',
  'org': 'whois.pir.org',
  'info': 'whois.afilias.net',
  'biz': 'whois.biz',
  'name': 'whois.nic.name',
  'pro': 'whois.afilias.net',

  // Common new gTLDs
  'io': 'whois.nic.io',
  'co': 'whois.nic.co',
  'me': 'whois.nic.me',
  'tv': 'whois.nic.tv',
  'app': 'whois.nic.google',
  'dev': 'whois.nic.google',
  'ai': 'whois.nic.ai',
  'tech': 'whois.nic.tech',
  'online': 'whois.nic.online',
  'shop': 'whois.nic.shop',
  'xyz': 'whois.nic.xyz',
  'site': 'whois.nic.site',
  'cloud': 'whois.nic.cloud',
  'store': 'whois.nic.store',
  'blog': 'whois.nic.blog',

  // European ccTLDs
  'eu': 'whois.eu',
  'de': 'whois.denic.de',
  'fr': 'whois.nic.fr',
  'it': 'whois.nic.it',
  'es': 'whois.nic.es',
  'nl': 'whois.domain-registry.nl',
  'pl': 'whois.dns.pl',
  'ch': 'whois.nic.ch',
  'at': 'whois.nic.at',
  'be': 'whois.dns.be',
  'se': 'whois.iis.se',
  'no': 'whois.norid.no',
  'fi': 'whois.fi',
  'dk': 'whois.dk-hostmaster.dk',
  'cz': 'whois.nic.cz',
  'ru': 'whois.tcinet.ru',
  'uk': 'whois.nic.uk',
  'co.uk': 'whois.nic.uk',
  'org.uk': 'whois.nic.uk',

  // APAC ccTLDs
  'jp': 'whois.jprs.jp',
  'cn': 'whois.cnnic.cn',
  'au': 'whois.auda.org.au',
  'com.au': 'whois.auda.org.au',
  'in': 'whois.registry.in',
  'kr': 'whois.kr',
  'hk': 'whois.hkirc.hk',
  'sg': 'whois.sgnic.sg',

  // Americas ccTLDs
  'ca': 'whois.cira.ca',
  'br': 'whois.registro.br',
  'mx': 'whois.mx',
  'us': 'whois.nic.us',
  'ar': 'whois.nic.ar',
  'cl': 'whois.nic.cl',
};

// Regional IP WHOIS servers for basic IP queries.
const IP_WHOIS_SERVERS = [
  'whois.arin.net',
  'whois.ripe.net',
  'whois.apnic.net',
  'whois.lacnic.net',
  'whois.afrinic.net',
];

const DAY_MS = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

function isIpAddress(target) {
  if (net.isIP(target) !== 0) return true;
  // Strip CIDR and recheck.
  const [host] = target.split('/');
  return net.isIP(host) !== 0;
}

function normalizeDomain(target) {
  if (!target || typeof target !== 'string') return '';
  let out = target.trim().toLowerCase();
  // Remove scheme / path / port.
  out = out.replace(/^[a-z]+:\/\//, '');
  out = out.split('/')[0];
  out = out.split(':')[0];
  // Strip leading wildcard or "www." for root-domain lookup.
  out = out.replace(/^\*\./, '');
  return out;
}

function getWhoisServer(domain) {
  const parts = domain.split('.');
  if (parts.length >= 2) {
    const twoLabel = parts.slice(-2).join('.');
    if (TLD_SERVERS[twoLabel]) return TLD_SERVERS[twoLabel];
  }
  const last = parts[parts.length - 1];
  if (TLD_SERVERS[last]) return TLD_SERVERS[last];
  return 'whois.iana.org';
}

// ---------------------------------------------------------------------------
// Raw WHOIS query over TCP/43
// ---------------------------------------------------------------------------

function queryWhois(server, query, timeoutMs) {
  return new Promise((resolve, reject) => {
    let data = '';
    let finished = false;
    const client = net.createConnection({ host: server, port: 43 });

    const timer = setTimeout(() => {
      if (finished) return;
      finished = true;
      client.destroy();
      reject(new Error(`WHOIS timeout after ${timeoutMs}ms (${server})`));
    }, timeoutMs);

    client.on('connect', () => {
      client.write(query + '\r\n');
    });

    client.on('data', (chunk) => {
      data += chunk.toString('utf8');
    });

    client.on('end', () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve(data);
    });

    client.on('close', () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve(data);
    });

    client.on('error', (err) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

function firstMatch(raw, regex) {
  const m = raw.match(regex);
  if (!m) return null;
  // Return the last captured group (some regexes have multiple groups).
  return (m[m.length - 1] || '').trim();
}

function allMatches(raw, regex) {
  const out = [];
  let m;
  while ((m = regex.exec(raw)) !== null) {
    out.push(m[1].trim());
  }
  return Array.from(new Set(out));
}

function parseWhois(raw) {
  const parsed = {
    registrar: firstMatch(raw, /Registrar:\s*(.+)/i),
    registrarUrl: firstMatch(raw, /Registrar URL:\s*(.+)/i),
    registrarAbuseEmail: firstMatch(raw, /Registrar Abuse Contact Email:\s*(.+)/i),
    registrarAbusePhone: firstMatch(raw, /Registrar Abuse Contact Phone:\s*(.+)/i),
    registrant: firstMatch(raw, /(?:Registrant Name|Registrant Organization|Registrant):\s*(.+)/i),
    registrantEmail: firstMatch(raw, /Registrant Email:\s*(.+)/i),
    creationDate: firstMatch(raw, /(?:Creation Date|Created On|Created|Registered On|Registered|Registration Time):\s*(.+)/i),
    expirationDate: firstMatch(raw, /(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiration Time|Expiry Date|paid-till):\s*(.+)/i),
    updatedDate: firstMatch(raw, /(?:Updated Date|Last Modified|Last Updated|changed):\s*(.+)/i),
    dnssec: firstMatch(raw, /DNSSEC:\s*(\S+)/i),
    nameServers: allMatches(raw, /Name Server:\s*(\S+)/gi),
    statuses: allMatches(raw, /(?:Domain Status|Status):\s*([^\r\n]+)/gi),
    referral: firstMatch(raw, /refer:\s*(\S+)/i),
  };

  // Heuristic: look for privacy/redaction markers.
  const privacyMarkers = [
    'redacted for privacy',
    'data redacted',
    'privacy',
    'whoisguard',
    'domains by proxy',
    'contact privacy',
    'withheld for privacy',
  ];
  const lower = raw.toLowerCase();
  parsed.privacyEnabled = privacyMarkers.some((marker) => lower.includes(marker));

  return parsed;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

function makeFinding({
  id,
  title,
  severity,
  cvss = 0,
  description,
  evidence,
  remediation,
  references = [],
  categories = ['recon', 'whois'],
}) {
  return {
    id,
    title,
    severity,
    cvss,
    description,
    evidence,
    remediation,
    references,
    categories,
  };
}

function safeDate(input) {
  if (!input) return null;
  const cleaned = String(input).replace(/\s+\(.*\)$/, '').trim();
  const d = new Date(cleaned);
  return isNaN(d.getTime()) ? null : d;
}

function buildFindings(parsed, target) {
  const findings = [];
  const now = new Date();

  // WHOIS-001: basic record retrieved
  if (parsed.registrar || parsed.creationDate || parsed.expirationDate) {
    findings.push(makeFinding({
      id: 'WHOIS-001',
      title: 'WHOIS record retrieved',
      severity: 'info',
      description: `Basic WHOIS metadata obtained for ${target}.`,
      evidence: {
        registrar: parsed.registrar || 'unknown',
        creationDate: parsed.creationDate || 'unknown',
        expirationDate: parsed.expirationDate || 'unknown',
        updatedDate: parsed.updatedDate || 'unknown',
      },
      remediation: 'No action required. Informational.',
      references: ['https://www.icann.org/resources/pages/whois-2018-01-17-en'],
    }));
  }

  // WHOIS-002 / WHOIS-003: expiration horizon
  const expDate = safeDate(parsed.expirationDate);
  if (expDate) {
    const diffDays = Math.floor((expDate.getTime() - now.getTime()) / DAY_MS);
    if (diffDays >= 0 && diffDays < 30) {
      findings.push(makeFinding({
        id: 'WHOIS-002',
        title: 'Domain expiring in under 30 days',
        severity: 'high',
        cvss: 7.0,
        description: 'The domain registration expires in less than 30 days. If it lapses, an attacker can re-register it and hijack services, email, and trust.',
        evidence: { expirationDate: parsed.expirationDate, daysUntilExpiry: diffDays },
        remediation: 'Renew the domain immediately and enable auto-renew with the registrar. Ensure billing contact email is current.',
        references: [
          'https://www.icann.org/resources/pages/registrar-ra-agreement-2013-09-17-en',
          'https://owasp.org/www-community/attacks/Domain_hijacking',
        ],
      }));
    } else if (diffDays >= 30 && diffDays < 90) {
      findings.push(makeFinding({
        id: 'WHOIS-003',
        title: 'Domain expiring within 30-90 days',
        severity: 'medium',
        cvss: 4.3,
        description: 'The domain registration expires within 30 to 90 days. Schedule renewal to avoid lapse.',
        evidence: { expirationDate: parsed.expirationDate, daysUntilExpiry: diffDays },
        remediation: 'Renew the domain and enable auto-renew.',
        references: ['https://www.icann.org/resources/pages/registrar-ra-agreement-2013-09-17-en'],
      }));
    }
  }

  // WHOIS-004: recently registered
  const createdDate = safeDate(parsed.creationDate);
  if (createdDate) {
    const ageDays = Math.floor((now.getTime() - createdDate.getTime()) / DAY_MS);
    if (ageDays >= 0 && ageDays < 180) {
      findings.push(makeFinding({
        id: 'WHOIS-004',
        title: 'Domain registered recently (under 180 days)',
        severity: 'info',
        description: 'Recently registered domains are statistically more likely to be associated with phishing or low-reputation infrastructure. This is informational only.',
        evidence: { creationDate: parsed.creationDate, ageDays },
        remediation: 'If this is a trusted domain, no action is required. If evaluating third-party infrastructure, factor domain age into risk scoring.',
        references: ['https://unit42.paloaltonetworks.com/newly-registered-domains-malicious-abuse-by-bad-actors/'],
      }));
    }
  }

  // WHOIS-005: registrar lock absent
  const statusBlob = (parsed.statuses || []).join(' ').toLowerCase();
  const hasTransferProhibited = /client ?transfer ?prohibited|server ?transfer ?prohibited/.test(statusBlob);
  if (parsed.statuses && parsed.statuses.length > 0 && !hasTransferProhibited) {
    findings.push(makeFinding({
      id: 'WHOIS-005',
      title: 'Registrar transfer lock not set',
      severity: 'medium',
      cvss: 5.3,
      description: 'The domain does not report clientTransferProhibited or serverTransferProhibited status, meaning an attacker with registrar credentials (or via social engineering) could initiate an unauthorized transfer.',
      evidence: { statuses: parsed.statuses },
      remediation: 'Enable the registrar lock (Transfer Lock) in the registrar control panel. For high-value domains, also request registry lock (serverTransferProhibited).',
      references: [
        'https://www.icann.org/resources/pages/transfers-2014-02-19-en',
        'https://cwe.mitre.org/data/definitions/284.html',
      ],
    }));
  }

  // WHOIS-006: DNSSEC unsigned
  if (parsed.dnssec && /unsigned|no|none/i.test(parsed.dnssec)) {
    findings.push(makeFinding({
      id: 'WHOIS-006',
      title: 'DNSSEC reported as unsigned by WHOIS',
      severity: 'low',
      cvss: 3.1,
      description: 'The WHOIS record indicates DNSSEC is unsigned for this zone. Without DNSSEC, DNS responses cannot be cryptographically validated by resolvers.',
      evidence: { dnssec: parsed.dnssec },
      remediation: 'Deploy DNSSEC for the zone and ensure DS records are published at the parent zone. Cross-reference with DNS module output.',
      references: ['https://datatracker.ietf.org/doc/html/rfc4033'],
    }));
  }

  // WHOIS-007: privacy proxy
  if (parsed.privacyEnabled) {
    findings.push(makeFinding({
      id: 'WHOIS-007',
      title: 'WHOIS privacy / redaction in effect',
      severity: 'info',
      description: 'Registrant contact information is redacted or hidden behind a privacy service. This is not a vulnerability but reduces attribution data during incident response.',
      evidence: {
        registrant: parsed.registrant || 'redacted',
        registrantEmail: parsed.registrantEmail || 'redacted',
      },
      remediation: 'No action required. Note for IR: use registrar abuse contact for takedown requests.',
      references: ['https://www.icann.org/resources/pages/gtld-registration-data-specs-en'],
    }));
  }

  // WHOIS-008: missing abuse contact
  if (!parsed.registrarAbuseEmail && !parsed.registrarAbusePhone) {
    findings.push(makeFinding({
      id: 'WHOIS-008',
      title: 'Registrar abuse contact not published in WHOIS',
      severity: 'medium',
      cvss: 4.0,
      description: 'ICANN policy requires registrars to publish an abuse contact email and phone number in WHOIS output. Missing contact data hampers abuse reporting and incident response.',
      evidence: {
        registrarAbuseEmail: parsed.registrarAbuseEmail || null,
        registrarAbusePhone: parsed.registrarAbusePhone || null,
      },
      remediation: 'If you operate this domain, contact your registrar and verify abuse contact publication. If investigating a third party, escalate to ICANN compliance.',
      references: [
        'https://www.icann.org/resources/pages/approved-with-specs-2013-09-17-en',
        'https://cwe.mitre.org/data/definitions/778.html',
      ],
    }));
  }

  // WHOIS-009: name servers listed
  if (parsed.nameServers && parsed.nameServers.length > 0) {
    findings.push(makeFinding({
      id: 'WHOIS-009',
      title: 'Authoritative name servers listed in WHOIS',
      severity: 'info',
      description: 'WHOIS reports authoritative name servers for this domain. Cross-check against DNS module NS records for consistency.',
      evidence: { nameServers: parsed.nameServers },
      remediation: 'Verify WHOIS name servers match the live DNS NS records; mismatches may indicate misconfiguration or hijack.',
      references: ['https://datatracker.ietf.org/doc/html/rfc1035'],
    }));
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

async function scan(target, options = {}) {
  const timeout = options.timeout || 10000;
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const errors = [];
  const findings = [];
  let raw = '';
  let parsed = {};
  let status = 'success';

  if (!target || typeof target !== 'string') {
    return {
      module: 'whois',
      status: 'error',
      startedAt,
      durationMs: Date.now() - t0,
      findings: [],
      metadata: {},
      errors: [{ message: 'Invalid target: expected a non-empty string' }],
    };
  }

  const isIp = isIpAddress(target);
  const query = isIp ? target.split('/')[0] : normalizeDomain(target);

  // Choose initial WHOIS server.
  let server;
  if (isIp) {
    server = options.whoisServer || IP_WHOIS_SERVERS[0];
  } else {
    server = options.whoisServer || getWhoisServer(query);
  }

  try {
    raw = await queryWhois(server, query, timeout);

    // Follow IANA referral (common for IP queries and unknown TLDs).
    const referMatch = raw.match(/refer:\s*(\S+)/i) || raw.match(/whois:\s*(\S+)/i);
    if (referMatch && referMatch[1] && referMatch[1] !== server) {
      try {
        const referred = await queryWhois(referMatch[1], query, timeout);
        if (referred && referred.length > 0) {
          raw = referred;
          server = referMatch[1];
        }
      } catch (err) {
        errors.push({
          stage: 'referral',
          server: referMatch[1],
          message: err && err.message ? err.message : String(err),
        });
        status = 'partial';
      }
    }

    parsed = parseWhois(raw);
    findings.push(...buildFindings(parsed, query));
  } catch (err) {
    errors.push({
      stage: 'query',
      server,
      message: err && err.message ? err.message : String(err),
    });
    status = 'error';
  }

  if (status === 'success' && errors.length > 0) {
    status = 'partial';
  }

  return {
    module: 'whois',
    status,
    startedAt,
    durationMs: Date.now() - t0,
    findings,
    metadata: {
      target: query,
      isIp,
      whoisServer: server,
      raw,
      parsed,
    },
    errors,
  };
}

module.exports = { scan };
