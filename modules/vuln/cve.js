// SentinelPro - CVE correlation module (consumes tech module output)
// Queries public NVD API v2. Uses only Node.js built-ins.

'use strict';

const https = require('https');

function httpsGetJson(url, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent':'SentinelPro/1.0 (Ethical Security Scanner)', 'Accept':'application/json' } }, res => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try { resolve({ statusCode: res.statusCode, body: JSON.parse(data) }); }
        catch { resolve({ statusCode: res.statusCode, body: null, raw: data.slice(0, 500) }); }
      });
    });
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => { req.destroy(new Error('timeout')); });
  });
}

const CPE_MAP = {
  'Apache':        { vendor:'apache',      product:'http_server' },
  'nginx':         { vendor:'nginx',       product:'nginx' },
  'IIS':           { vendor:'microsoft',   product:'internet_information_services' },
  'PHP':           { vendor:'php',         product:'php' },
  'Node.js':       { vendor:'nodejs',      product:'node.js' },
  'Tomcat':        { vendor:'apache',      product:'tomcat' },
  'WordPress':     { vendor:'wordpress',   product:'wordpress' },
  'Drupal':        { vendor:'drupal',      product:'drupal' },
  'Joomla':        { vendor:'joomla',      product:'joomla!' },
  'Laravel':       { vendor:'laravel',     product:'laravel' },
  'Django':        { vendor:'djangoproject', product:'django' },
  'Rails':         { vendor:'rubyonrails', product:'rails' },
  'Express':       { vendor:'openjsf',     product:'express' },
  'jQuery':        { vendor:'jquery',      product:'jquery' },
  'Bootstrap':     { vendor:'getbootstrap', product:'bootstrap' },
  'OpenSSH':       { vendor:'openbsd',     product:'openssh' },
  'MySQL':         { vendor:'oracle',      product:'mysql' },
  'PostgreSQL':    { vendor:'postgresql',  product:'postgresql' },
  'MongoDB':       { vendor:'mongodb',     product:'mongodb' },
  'Redis':         { vendor:'redislabs',   product:'redis' },
  'Elasticsearch': { vendor:'elastic',     product:'elasticsearch' }
};

const CVE_SEVERITY = score => score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'info';

async function queryNVDByCPE(vendor, product, version, timeoutMs) {
  const cpe = `cpe:2.3:a:${vendor}:${product}:${version}:*:*:*:*:*:*:*`;
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpe)}&resultsPerPage=20`;
  return httpsGetJson(url, timeoutMs);
}

async function queryNVDByKeyword(keyword, timeoutMs) {
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=20`;
  return httpsGetJson(url, timeoutMs);
}

function extractFinding(cveItem, tech) {
  const cve = cveItem.cve || cveItem;
  const id = cve.id || cve.CVE_ID || 'CVE-UNKNOWN';
  const desc = ((cve.descriptions || []).find(d => d.lang === 'en') || {}).value || '';
  const metrics = cve.metrics || {};
  const cvssV31 = metrics.cvssMetricV31 && metrics.cvssMetricV31[0] && metrics.cvssMetricV31[0].cvssData;
  const cvssV30 = metrics.cvssMetricV30 && metrics.cvssMetricV30[0] && metrics.cvssMetricV30[0].cvssData;
  const cvssV2  = metrics.cvssMetricV2  && metrics.cvssMetricV2[0]  && metrics.cvssMetricV2[0].cvssData;
  const score = (cvssV31 && cvssV31.baseScore) || (cvssV30 && cvssV30.baseScore) || (cvssV2 && cvssV2.baseScore) || 0;
  const vector = (cvssV31 && cvssV31.vectorString) || (cvssV30 && cvssV30.vectorString) || (cvssV2 && cvssV2.vectorString) || '';
  const cwes = (cve.weaknesses || []).flatMap(w => (w.description || []).map(d => d.value)).filter(v => v && v !== 'NVD-CWE-noinfo').slice(0, 3);
  return {
    id: `CVE-REF-${id}`,
    title: `${tech.name}${tech.version ? ' ' + tech.version : ''} — ${id}`,
    severity: CVE_SEVERITY(score),
    cvss: Number(Number(score).toFixed(1)),
    description: desc.slice(0, 400) || `CVE correlato a ${tech.name} ${tech.version || ''}.`,
    evidence: `CVE: ${id}\nCVSS: ${score} (${vector})\nPublished: ${cve.published || 'n/a'}\nCWE: ${cwes.join(', ') || 'n/a'}`,
    remediation: `Aggiorna ${tech.name} all'ultima versione patchata. Consulta https://nvd.nist.gov/vuln/detail/${id} per dettagli tecnici e fix disponibili.`,
    references: [
      `https://nvd.nist.gov/vuln/detail/${id}`,
      `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${id}`,
      ...cwes.map(c => `https://cwe.mitre.org/data/definitions/${String(c).replace(/^CWE-/,'')}.html`)
    ],
    categories: ['CVE', ...cwes]
  };
}

async function scan(target, options = {}) {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 20000;
  const delay = options.nvdDelay != null ? options.nvdDelay : 6500;
  const findings = [];
  const errors = [];
  const metadata = { queried: [], cvesByTech: {} };

  if (options.offline) {
    findings.push({
      id:'CVE-000', title:'Offline mode — correlazione CVE disabilitata',
      severity:'info', cvss:0,
      description:'Abilita connessione Internet e riavvia la scansione per la correlazione CVE.',
      evidence:'', remediation:'', references:['https://nvd.nist.gov/'], categories:['CVE']
    });
    return { module:'cve', status:'partial', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
  }

  const techList = (options.priorResults && options.priorResults.tech && options.priorResults.tech.metadata && options.priorResults.tech.metadata.technologies) || [];
  const versioned = techList.filter(t => t.version);

  if (versioned.length === 0) {
    findings.push({
      id:'CVE-001', title:'Nessuna tecnologia con versione nota da correlare',
      severity:'info', cvss:0,
      description:'Il modulo tech non ha estratto versioni precise. Nessuna correlazione CVE possibile.',
      evidence: `Tecnologie note: ${techList.map(t=>t.name).join(', ') || '(vuoto)'}`,
      remediation:'Verifica manualmente le versioni. Considera strumenti autenticati dove autorizzato.',
      references:['https://nvd.nist.gov/'], categories:['CVE']
    });
    return { module:'cve', status:'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
  }

  for (const tech of versioned) {
    const map = CPE_MAP[tech.name];
    metadata.queried.push({ name: tech.name, version: tech.version });
    let cves = [];
    try {
      if (map) {
        const res = await queryNVDByCPE(map.vendor, map.product, tech.version, timeout);
        if (res.statusCode === 200 && res.body && Array.isArray(res.body.vulnerabilities)) cves = res.body.vulnerabilities;
      }
      if (cves.length === 0) {
        await new Promise(r => setTimeout(r, delay));
        const res = await queryNVDByKeyword(`${tech.name} ${tech.version}`, timeout);
        if (res.statusCode === 200 && res.body && Array.isArray(res.body.vulnerabilities)) cves = res.body.vulnerabilities;
      }
    } catch (e) { errors.push(`${tech.name} ${tech.version}: ${e.message}`); }

    metadata.cvesByTech[`${tech.name}@${tech.version}`] = cves.length;
    for (const c of cves) findings.push(extractFinding(c, tech));
    await new Promise(r => setTimeout(r, delay));
  }

  const counts = { critical:0, high:0, medium:0, low:0, info:0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  findings.unshift({
    id:'CVE-SUMMARY', title:`Correlazione CVE: ${findings.length} match`,
    severity: counts.critical ? 'critical' : counts.high ? 'high' : counts.medium ? 'medium' : 'info',
    cvss: 0,
    description:'Confronto automatico fra tecnologie rilevate e National Vulnerability Database.',
    evidence:`Critical: ${counts.critical} - High: ${counts.high} - Medium: ${counts.medium} - Low: ${counts.low}`,
    remediation:'Pianifica aggiornamenti prioritari per Critical/High. Consulta i change-log di sicurezza dei vendor.',
    references:['https://nvd.nist.gov/', 'https://cve.mitre.org/'],
    categories:['CVE-Summary']
  });

  return { module:'cve', status:'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
