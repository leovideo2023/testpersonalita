// SentinelPro - Email security module (SPF / DKIM / DMARC / BIMI / MTA-STS / TLS-RPT)
// Uses only Node.js built-ins: dns/promises.

'use strict';

const dns = require('dns').promises;

function normalize(t) { return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim(); }

function withTimeout(p, ms) {
  return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]);
}

async function resolveTxt(name, timeoutMs) {
  try {
    const records = await withTimeout(dns.resolveTxt(name), timeoutMs);
    return records.map(r => r.join(''));
  } catch (err) {
    if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') return [];
    throw err;
  }
}

function parseSPF(record) {
  const tokens = record.trim().split(/\s+/);
  const mechanisms = tokens.slice(1);
  const all = mechanisms.find(m => /^[+\-~?]all$/i.test(m)) || null;
  const includes = mechanisms.filter(m => /^include:/i.test(m)).map(m => m.split(':')[1]);
  const redirect = mechanisms.find(m => /^redirect=/i.test(m));
  return { tokens, mechanisms, all, includes, redirect };
}

async function countSPFLookups(record, visited = new Set(), depth = 0) {
  if (depth > 8) return 0;
  const { includes, redirect } = parseSPF(record);
  let count = includes.length + (redirect ? 1 : 0);
  for (const inc of includes) {
    if (visited.has(inc)) continue;
    visited.add(inc);
    try {
      const txts = await dns.resolveTxt(inc);
      const spf = txts.map(t => t.join('')).find(s => /^v=spf1/i.test(s));
      if (spf) count += await countSPFLookups(spf, visited, depth + 1);
    } catch {}
  }
  return count;
}

function parseDMARC(record) {
  const obj = {};
  for (const pair of record.split(';')) {
    const [k, ...vParts] = pair.trim().split('=');
    if (k && vParts.length) obj[k.toLowerCase().trim()] = vParts.join('=').trim();
  }
  return obj;
}

const DKIM_SELECTORS = ['default','google','selector1','selector2','mail','dkim','k1','k2','s1','s2','mandrill','sendgrid','mailjet','zoho','m1','m2','fd','fd1','fd2','mxvault','pm','postmark','key1','key2','dk','dk1','dk2'];

async function scan(target, options = {}) {
  const domain = normalize(target);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 5000;
  const findings = [];
  const metadata = { domain, spf:null, dmarc:null, dkim:{ selectors:{} }, bimi:null, mtaSts:null, tlsRpt:null };
  const errors = [];

  // SPF
  try {
    const root = await resolveTxt(domain, timeout);
    const spfs = root.filter(t => /^v=spf1/i.test(t));
    if (spfs.length === 0) {
      findings.push({
        id: 'SPF-001', title: 'SPF assente',
        severity: 'high', cvss: 6.5,
        description: 'Senza SPF chiunque puo\u0300 inviare email impersonando il tuo dominio (spoofing). Impatto: phishing, reputation damage.',
        evidence: `Nessun record "v=spf1" per ${domain}`,
        remediation: 'Pubblica un TXT al root del dominio: `v=spf1 include:_spf.tuoprovider.com -all`. Usa `-all` per hard-fail.',
        references: ['CWE-290', 'https://www.rfc-editor.org/rfc/rfc7208'],
        categories: ['Email','SPF']
      });
    } else if (spfs.length > 1) {
      findings.push({
        id: 'SPF-002', title: `Record SPF multipli (${spfs.length})`,
        severity: 'high', cvss: 7.0,
        description: 'RFC 7208 proibisce piu\u0300 record SPF. I resolver li rifiutano → SPF inefficace.',
        evidence: spfs.join('\n'),
        remediation: 'Unifica in un singolo TXT `v=spf1 ...`.',
        references: ['https://www.rfc-editor.org/rfc/rfc7208'], categories: ['Email','SPF']
      });
    } else {
      const spf = spfs[0];
      const parsed = parseSPF(spf);
      let lookups = 0;
      try { lookups = await countSPFLookups(spf); } catch {}
      metadata.spf = { record: spf, parsed, lookups };

      if (parsed.all && /^\+all$/i.test(parsed.all)) findings.push({
        id: 'SPF-003', title: 'SPF con +all (policy permissiva totale)',
        severity: 'critical', cvss: 8.8,
        description: '+all permette a QUALSIASI server di inviare email a nome del tuo dominio. Pratica estremamente pericolosa.',
        evidence: spf,
        remediation: 'Sostituisci con `-all`.',
        references: ['https://www.rfc-editor.org/rfc/rfc7208'], categories: ['Email','SPF']
      });
      else if (parsed.all && /^\?all$/i.test(parsed.all)) findings.push({
        id: 'SPF-004', title: 'SPF con ?all (neutral)',
        severity: 'high', cvss: 6.1,
        description: '?all non restringe nessun sender. Equivale a non avere SPF.',
        evidence: spf,
        remediation: 'Usa `-all`.',
        references: [], categories: ['Email','SPF']
      });
      else if (parsed.all && /^~all$/i.test(parsed.all)) findings.push({
        id: 'SPF-005', title: 'SPF con ~all (soft-fail)',
        severity: 'low', cvss: 3.1,
        description: 'Soft-fail permette consegna con tag sospetto. Accettabile per rollout, poi passare a `-all`.',
        evidence: spf,
        remediation: 'Una volta validato il dominio, passa a `-all`.',
        references: [], categories: ['Email','SPF']
      });
      else if (parsed.all && /^-all$/i.test(parsed.all)) findings.push({
        id: 'SPF-006', title: 'SPF con -all (hard-fail)',
        severity: 'info', cvss: 0,
        description: 'Configurazione SPF corretta.',
        evidence: spf, remediation: '', references: [], categories: ['Email','SPF','Positive']
      });

      if (lookups > 10) findings.push({
        id: 'SPF-007', title: `SPF supera il limite RFC di 10 lookup DNS (${lookups})`,
        severity: 'medium', cvss: 5.3,
        description: 'RFC 7208 §4.6.4 limita a 10 lookup DNS. Oltre, i resolver rifiutano il record.',
        evidence: `Lookup: ${lookups}\n${spf}`,
        remediation: 'Riduci include chain. Consolida fornitori. Usa flattening SPF se necessario.',
        references: ['https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4'], categories: ['Email','SPF']
      });
    }
  } catch (e) { errors.push('SPF: ' + e.message); }

  // DMARC
  try {
    const txts = await resolveTxt('_dmarc.' + domain, timeout);
    const dmarc = txts.find(t => /^v=DMARC1/i.test(t));
    if (!dmarc) {
      findings.push({
        id: 'DMARC-001', title: 'DMARC assente',
        severity: 'high', cvss: 6.5,
        description: 'DMARC coordina SPF+DKIM e definisce cosa fare dei messaggi non conformi. Senza, lo spoofing e\u0300 facilitato.',
        evidence: `Nessun record v=DMARC1 su _dmarc.${domain}`,
        remediation: 'Inizia con `v=DMARC1; p=none; rua=mailto:dmarc@tuodominio.it` per monitoring, poi evolvi a quarantine → reject.',
        references: ['CWE-290', 'https://www.rfc-editor.org/rfc/rfc7489'], categories: ['Email','DMARC']
      });
    } else {
      const parsed = parseDMARC(dmarc);
      metadata.dmarc = { record: dmarc, parsed };
      if ((parsed.p || '').toLowerCase() === 'none') findings.push({
        id: 'DMARC-002', title: 'DMARC policy = none (solo monitoraggio)',
        severity: 'medium', cvss: 5.3,
        description: 'La policy `none` non blocca nulla; serve solo per monitoring.',
        evidence: dmarc,
        remediation: 'Dopo 2-4 settimane di monitoring, passa a `p=quarantine` e poi `p=reject`.',
        references: ['https://www.rfc-editor.org/rfc/rfc7489'], categories: ['Email','DMARC']
      });
      else if ((parsed.p || '').toLowerCase() === 'reject' && (!parsed.pct || parseInt(parsed.pct) === 100)) findings.push({
        id: 'DMARC-003', title: 'DMARC p=reject configurato correttamente',
        severity: 'info', cvss: 0,
        description: 'Best practice: rifiuto completo dei messaggi non conformi.',
        evidence: dmarc, remediation: '', references: [], categories: ['Email','DMARC','Positive']
      });
      else if ((parsed.p || '').toLowerCase() === 'quarantine') findings.push({
        id: 'DMARC-004', title: 'DMARC p=quarantine',
        severity: 'low', cvss: 2.7,
        description: 'Buona postura intermedia. Obiettivo finale: p=reject.',
        evidence: dmarc, remediation: 'Dopo validazione, passa a `p=reject`.', references: [], categories: ['Email','DMARC']
      });
      if (!parsed.rua) findings.push({
        id: 'DMARC-005', title: 'Assente tag rua (aggregate reports)',
        severity: 'medium', cvss: 4.3,
        description: 'Senza rua non ricevi report aggregati per monitorare deliverability e tentativi di spoofing.',
        evidence: dmarc,
        remediation: 'Aggiungi `rua=mailto:dmarc-reports@tuodominio.it` (valuta servizi di processing: dmarcian, Valimail, Postmark).',
        references: [], categories: ['Email','DMARC']
      });
    }
  } catch (e) { errors.push('DMARC: ' + e.message); }

  // DKIM
  const dkimResults = await Promise.allSettled(DKIM_SELECTORS.map(async s => {
    const txts = await resolveTxt(`${s}._domainkey.${domain}`, timeout).catch(() => []);
    const dkim = txts.find(t => /v=DKIM1/i.test(t) || /p=/i.test(t));
    return dkim ? { selector: s, record: dkim } : null;
  }));
  for (const r of dkimResults) if (r.status === 'fulfilled' && r.value) metadata.dkim.selectors[r.value.selector] = r.value.record;
  const selectorCount = Object.keys(metadata.dkim.selectors).length;
  if (selectorCount === 0) findings.push({
    id: 'DKIM-001', title: 'Nessun record DKIM trovato (selettori comuni)',
    severity: 'high', cvss: 6.5,
    description: 'Non risultano selettori DKIM attivi nei selettori comuni. DKIM firma crittograficamente le email e previene alterazioni e spoofing.',
    evidence: `Provati: ${DKIM_SELECTORS.join(', ')}`,
    remediation: 'Abilita DKIM dal tuo provider email e pubblica la chiave pubblica nel DNS come `<selector>._domainkey.tuodominio`. Chiave minima 2048 bit.',
    references: ['https://www.rfc-editor.org/rfc/rfc6376'], categories: ['Email','DKIM']
  });
  else {
    findings.push({
      id: 'DKIM-002', title: `DKIM attivo: ${selectorCount} selettore/i`,
      severity: 'info', cvss: 0,
      description: 'DKIM configurato. Verifica rotazione periodica chiavi.',
      evidence: Object.keys(metadata.dkim.selectors).join(', '),
      remediation: 'Ruota le chiavi DKIM almeno annualmente. Usa chiavi 2048 bit.',
      references: [], categories: ['Email','DKIM','Positive']
    });
    for (const [sel, rec] of Object.entries(metadata.dkim.selectors)) {
      const pMatch = rec.match(/p=([A-Za-z0-9+\/=]+)/);
      if (pMatch) {
        const keyLen = pMatch[1].length;
        if (keyLen < 300) findings.push({
          id: `DKIM-WEAK-${sel}`, title: `DKIM key debole per selettore ${sel}`,
          severity: 'medium', cvss: 5.3,
          description: 'La chiave DKIM sembra essere inferiore a 2048 bit (stima basata su lunghezza base64).',
          evidence: `Selector: ${sel}\nRecord length: ${keyLen} chars`,
          remediation: 'Rigenera la chiave DKIM a 2048 bit.',
          references: ['CWE-326'], categories: ['Email','DKIM','Crypto']
        });
      }
    }
  }

  // BIMI
  try {
    const txts = await resolveTxt('default._bimi.' + domain, timeout);
    const bimi = txts.find(t => /v=BIMI1/i.test(t));
    metadata.bimi = bimi || null;
    if (bimi) findings.push({
      id: 'BIMI-001', title: 'BIMI configurato',
      severity: 'info', cvss: 0,
      description: 'Brand Indicators for Message Identification attivo. Il logo aziendale pu\u00F2 comparire nelle email.',
      evidence: bimi, remediation: '', references: ['https://bimigroup.org/'], categories: ['Email','BIMI','Positive']
    });
    else findings.push({
      id: 'BIMI-002', title: 'BIMI non configurato',
      severity: 'info', cvss: 0,
      description: 'Opzionale. Richiede DMARC p=quarantine/reject e VMC (Verified Mark Certificate).',
      evidence: '',
      remediation: 'Considera BIMI per aumentare la fiducia e riconoscibilita\u0300 del brand nelle caselle dei destinatari.',
      references: ['https://bimigroup.org/'], categories: ['Email','BIMI']
    });
  } catch (e) { errors.push('BIMI: ' + e.message); }

  // MTA-STS
  try {
    const txts = await resolveTxt('_mta-sts.' + domain, timeout);
    metadata.mtaSts = txts.find(t => /v=STSv1/i.test(t)) || null;
    if (!metadata.mtaSts) findings.push({
      id: 'MTASTS-001', title: 'MTA-STS non configurato',
      severity: 'low', cvss: 3.1,
      description: 'MTA-STS (RFC 8461) aggiunge sicurezza del trasporto SMTP tra server. Senza, il traffico email pu\u00F2 essere intercettato in downgrade TLS.',
      evidence: `Nessun record _mta-sts.${domain}`,
      remediation: 'Pubblica un TXT `v=STSv1; id=YYYYMMDD01` e ospita la policy a `https://mta-sts.tuodominio/.well-known/mta-sts.txt`.',
      references: ['https://www.rfc-editor.org/rfc/rfc8461'], categories: ['Email','Transport']
    });
  } catch (e) { errors.push('MTA-STS: ' + e.message); }

  // TLS-RPT
  try {
    const txts = await resolveTxt('_smtp._tls.' + domain, timeout);
    metadata.tlsRpt = txts.find(t => /v=TLSRPTv1/i.test(t)) || null;
    if (!metadata.tlsRpt) findings.push({
      id: 'TLSRPT-001', title: 'TLS-RPT non configurato',
      severity: 'info', cvss: 0,
      description: 'TLS-RPT (RFC 8460) consente report sui fallimenti di connessione TLS sulle email in entrata.',
      evidence: `Nessun record _smtp._tls.${domain}`,
      remediation: 'Pubblica `v=TLSRPTv1; rua=mailto:tlsrpt@tuodominio.it`.',
      references: ['https://www.rfc-editor.org/rfc/rfc8460'], categories: ['Email','Transport']
    });
  } catch (e) { errors.push('TLS-RPT: ' + e.message); }

  return { module: 'email', status: 'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
