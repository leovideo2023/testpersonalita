// SentinelPro - TLS/SSL analysis module (non-destructive)
// Connects to port 443, inspects cert, cipher, protocol; also probes protocol support matrix.
// Uses only Node.js built-ins: tls, crypto.

'use strict';

const tls = require('tls');

function normalize(t) {
  return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim();
}

function connect(host, port, opts, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host, port, servername: opts.servername || host,
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      ...opts
    }, () => {
      const cipher = socket.getCipher();
      const cert = socket.getPeerCertificate(true);
      const protocol = socket.getProtocol();
      const authorized = socket.authorized;
      const authorizationError = socket.authorizationError;
      const ocspResponse = cert && cert.ocspResponse ? true : false;
      socket.end();
      resolve({ cipher, cert, protocol, authorized, authorizationError, ocspResponse });
    });
    socket.on('error', err => reject(err));
    socket.setTimeout(timeoutMs, () => { socket.destroy(new Error('timeout')); });
  });
}

async function tryVersion(host, version, timeoutMs) {
  try {
    await connect(host, 443, { minVersion: version, maxVersion: version }, timeoutMs);
    return true;
  } catch { return false; }
}

function extractCertSummary(cert) {
  if (!cert || !cert.subject) return null;
  const chainLength = (function count(c, n = 0, seen = new Set()) {
    if (!c || !c.issuerCertificate || seen.has(c)) return n + 1;
    seen.add(c);
    if (c.issuerCertificate === c) return n + 1;
    return count(c.issuerCertificate, n + 1, seen);
  })(cert);
  return {
    subject: cert.subject,
    issuer: cert.issuer,
    subjectaltname: cert.subjectaltname || '',
    valid_from: cert.valid_from,
    valid_to: cert.valid_to,
    fingerprint256: cert.fingerprint256,
    pubkey: {
      asymmetricKeyType: cert.asymmetricKeyType || null,
      bits: cert.bits || null
    },
    signatureAlgorithm: cert.asn1Curve || cert.sigalg || cert.signatureAlgorithm || null,
    selfSigned: JSON.stringify(cert.subject || {}) === JSON.stringify(cert.issuer || {}),
    chainLength
  };
}

function daysUntil(dateStr) {
  const d = new Date(dateStr);
  if (isNaN(d)) return null;
  return Math.floor((d.getTime() - Date.now()) / 86400000);
}

function checkHostnameMatch(host, cert) {
  if (!cert) return false;
  const names = new Set();
  if (cert.subjectaltname) {
    for (const p of cert.subjectaltname.split(',')) {
      const m = p.trim().match(/^DNS:(.+)$/);
      if (m) names.add(m[1].toLowerCase());
    }
  }
  if (cert.subject && cert.subject.CN) names.add(String(cert.subject.CN).toLowerCase());
  for (const n of names) {
    if (n === host) return true;
    if (n.startsWith('*.') && host.endsWith(n.slice(1)) && host.split('.').length === n.split('.').length) return true;
  }
  return false;
}

const WEAK_CIPHER_RE = /(RC4|DES|3DES|EXPORT|NULL|MD5|anon)/i;
const CBC_RE = /CBC/i;
const GCM_OR_CHACHA = /(GCM|CHACHA20)/i;
const PFS_RE = /(ECDHE|DHE)/i;

async function scan(target, options = {}) {
  const host = normalize(target);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 10000;
  const findings = [];
  const errors = [];
  const metadata = { host, protocols: {}, cert: null, cipher: null, protocol: null, authorized: null, authorizationError: null, ocspStapled: false, hostnameMatch: null };

  try {
    const info = await connect(host, 443, {}, timeout);
    metadata.cert = extractCertSummary(info.cert);
    metadata.cipher = info.cipher;
    metadata.protocol = info.protocol;
    metadata.authorized = info.authorized;
    metadata.authorizationError = info.authorizationError || null;
    metadata.ocspStapled = info.ocspResponse;
    metadata.hostnameMatch = checkHostnameMatch(host, info.cert);
  } catch (e) {
    errors.push('TLS connect failed: ' + e.message);
    findings.push({
      id: 'SSL-000',
      title: 'Impossibile stabilire connessione TLS su porta 443',
      severity: 'info', cvss: 0,
      description: 'Impossibile connettersi alla porta 443. Il servizio HTTPS potrebbe non essere disponibile o bloccato da firewall.',
      evidence: String(e.message),
      remediation: 'Verifica che il dominio esponga HTTPS su 443. Se il servizio e\u0300 solo HTTP, abilita HTTPS (RFC 7540, RFC 8446) con certificato pubblico gratuito (Let\'s Encrypt).',
      references: ['https://www.rfc-editor.org/rfc/rfc8446', 'CWE-319'],
      categories: ['TLS']
    });
    return { module: 'ssl', status: 'error', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
  }

  metadata.protocols['TLSv1']   = await tryVersion(host, 'TLSv1',   timeout);
  metadata.protocols['TLSv1.1'] = await tryVersion(host, 'TLSv1.1', timeout);
  metadata.protocols['TLSv1.2'] = await tryVersion(host, 'TLSv1.2', timeout);
  metadata.protocols['TLSv1.3'] = await tryVersion(host, 'TLSv1.3', timeout);

  if (metadata.protocols['TLSv1']) findings.push({
    id: 'SSL-001', title: 'TLS 1.0 supportato (deprecato)',
    severity: 'critical', cvss: 7.4,
    description: 'TLS 1.0 e\u0300 deprecato dal 2020 (RFC 8996) ed e\u0300 vulnerabile ad attacchi noti (BEAST, POODLE). I moderni browser e PCI-DSS 3.2.1 lo vietano.',
    evidence: 'Connessione TLS 1.0 accettata dal server.',
    remediation: 'Disabilita TLS 1.0 nel server. Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`. Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. IIS: disabilita via registro SCHANNEL.',
    references: ['CWE-327', 'https://www.rfc-editor.org/rfc/rfc8996', 'OWASP:A02-Cryptographic-Failures'],
    categories: ['TLS', 'Protocol']
  });

  if (metadata.protocols['TLSv1.1']) findings.push({
    id: 'SSL-002', title: 'TLS 1.1 supportato (deprecato)',
    severity: 'high', cvss: 6.5,
    description: 'TLS 1.1 e\u0300 deprecato (RFC 8996). Usa solo TLS 1.2 e 1.3.',
    evidence: 'Connessione TLS 1.1 accettata dal server.',
    remediation: 'Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`.',
    references: ['CWE-327', 'https://www.rfc-editor.org/rfc/rfc8996'],
    categories: ['TLS', 'Protocol']
  });

  if (!metadata.protocols['TLSv1.2']) findings.push({
    id: 'SSL-003', title: 'TLS 1.2 non supportato',
    severity: 'high', cvss: 7.0,
    description: 'TLS 1.2 e\u0300 il minimo moderno. Senza di esso molti client non possono connettersi in sicurezza.',
    evidence: 'Negoziazione TLS 1.2 fallita.',
    remediation: 'Abilita TLS 1.2 nel server. Combinalo con TLS 1.3 come preferito.',
    references: ['https://www.rfc-editor.org/rfc/rfc5246'],
    categories: ['TLS', 'Protocol']
  });

  if (!metadata.protocols['TLSv1.3']) findings.push({
    id: 'SSL-004', title: 'TLS 1.3 non supportato',
    severity: 'low', cvss: 3.1,
    description: 'TLS 1.3 (RFC 8446) offre miglioramenti di sicurezza (handshake piu\u0300 rapido, forward secrecy obbligatoria, rimozione cipher deboli).',
    evidence: 'Negoziazione TLS 1.3 fallita.',
    remediation: 'Aggiorna OpenSSL 1.1.1+ / nginx 1.13+ / Apache 2.4.37+ e abilita TLSv1.3.',
    references: ['https://www.rfc-editor.org/rfc/rfc8446'],
    categories: ['TLS', 'Protocol']
  });

  if (metadata.cipher && WEAK_CIPHER_RE.test(metadata.cipher.name)) findings.push({
    id: 'SSL-005', title: `Cipher debole negoziato: ${metadata.cipher.name}`,
    severity: 'critical', cvss: 7.5,
    description: 'Il cipher suite negoziato include primitive crittografiche deboli (RC4/DES/3DES/EXPORT/NULL/MD5) vulnerabili a decifratura o downgrade.',
    evidence: JSON.stringify(metadata.cipher),
    remediation: 'Limita la cipher list a GCM/CHACHA20 con PFS. Nginx: `ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;`',
    references: ['CWE-327', 'https://wiki.mozilla.org/Security/Server_Side_TLS'],
    categories: ['TLS', 'Cipher']
  });

  if (metadata.cipher && !PFS_RE.test(metadata.cipher.name)) findings.push({
    id: 'SSL-006', title: 'Forward secrecy non garantita',
    severity: 'medium', cvss: 5.0,
    description: 'Il cipher in uso non offre Perfect Forward Secrecy. La compromissione della chiave privata del server consentirebbe decifratura retroattiva del traffico.',
    evidence: `Cipher: ${metadata.cipher.name}`,
    remediation: 'Preferisci suite ECDHE o DHE. Rimuovi static RSA key exchange.',
    references: ['CWE-310', 'https://wiki.mozilla.org/Security/Server_Side_TLS'],
    categories: ['TLS', 'PFS']
  });

  if (metadata.cipher && CBC_RE.test(metadata.cipher.name) && !GCM_OR_CHACHA.test(metadata.cipher.name)) findings.push({
    id: 'SSL-007', title: 'Modalita\u0300 CBC usata (preferire AEAD)',
    severity: 'low', cvss: 3.7,
    description: 'Le suite CBC sono storicamente vulnerabili a padding oracle attacks (Lucky13). Le suite AEAD (GCM/CHACHA20-POLY1305) sono preferite.',
    evidence: `Cipher: ${metadata.cipher.name}`,
    remediation: 'Aggiorna la preferenza server verso AES-GCM o ChaCha20-Poly1305.',
    references: ['CWE-327'],
    categories: ['TLS', 'Cipher']
  });

  if (metadata.cert) {
    const c = metadata.cert;
    const daysLeft = daysUntil(c.valid_to);
    if (daysLeft !== null) {
      if (daysLeft < 0) findings.push({
        id: 'SSL-008', title: 'Certificato SCADUTO',
        severity: 'critical', cvss: 9.1,
        description: 'Il certificato TLS e\u0300 gia\u0300 scaduto. I browser bloccheranno l\'accesso con errore di sicurezza.',
        evidence: `Scaduto il ${c.valid_to} (${Math.abs(daysLeft)} giorni fa)`,
        remediation: 'Rinnova immediatamente. Automatizza con certbot o ACME.',
        references: ['CWE-295'], categories: ['TLS', 'Certificate']
      });
      else if (daysLeft < 7) findings.push({
        id: 'SSL-009', title: `Certificato in scadenza fra ${daysLeft} giorni`,
        severity: 'critical', cvss: 7.5,
        description: 'Certificato in scadenza imminente. Rischio di downtime del servizio HTTPS.',
        evidence: `Scade il ${c.valid_to}`,
        remediation: 'Rinnova subito. Configura rinnovo automatico (certbot, acme.sh).',
        references: ['CWE-295'], categories: ['TLS', 'Certificate']
      });
      else if (daysLeft < 30) findings.push({
        id: 'SSL-010', title: `Certificato in scadenza fra ${daysLeft} giorni`,
        severity: 'high', cvss: 5.3,
        description: 'Rinnovo necessario entro breve.',
        evidence: `Scade il ${c.valid_to}`,
        remediation: 'Pianifica rinnovo. Considera automazione ACME.',
        references: ['CWE-295'], categories: ['TLS', 'Certificate']
      });
      else if (daysLeft < 90) findings.push({
        id: 'SSL-011', title: `Certificato scade fra ${daysLeft} giorni`,
        severity: 'medium', cvss: 3.7,
        description: 'Certificato valido ma con scadenza a medio termine.',
        evidence: `Scade il ${c.valid_to}`,
        remediation: 'Considera automazione rinnovo.',
        references: [], categories: ['TLS', 'Certificate']
      });
    }

    if (c.selfSigned) findings.push({
      id: 'SSL-012', title: 'Certificato self-signed',
      severity: 'high', cvss: 7.4,
      description: 'Il certificato non e\u0300 firmato da una CA pubblica. I client mostreranno avvisi di sicurezza; l\'identita\u0300 del server non e\u0300 verificabile.',
      evidence: `Subject === Issuer (${JSON.stringify(c.subject)})`,
      remediation: 'Usa un certificato emesso da una CA pubblica (Let\'s Encrypt gratuito).',
      references: ['CWE-295'], categories: ['TLS', 'Certificate']
    });

    if (c.chainLength <= 1) findings.push({
      id: 'SSL-013', title: 'Catena di certificati incompleta',
      severity: 'medium', cvss: 4.3,
      description: 'Manca il certificato intermedio. Alcuni client (Android vecchi, curl embedded) falliranno la validazione.',
      evidence: `Chain length: ${c.chainLength}`,
      remediation: 'Servi la catena completa (server + intermediate). Verifica con `openssl s_client -connect host:443 -showcerts`.',
      references: [], categories: ['TLS', 'Certificate']
    });

    if (metadata.hostnameMatch === false) findings.push({
      id: 'SSL-014', title: 'Hostname non corrisponde al certificato',
      severity: 'high', cvss: 7.0,
      description: 'Il certificato presentato non e\u0300 valido per l\'hostname richiesto. I browser bloccheranno con NET::ERR_CERT_COMMON_NAME_INVALID.',
      evidence: `SAN: ${c.subjectaltname}\nCN: ${c.subject && c.subject.CN}`,
      remediation: 'Emetti un certificato con SAN corrispondente al dominio, o correggi il vhost.',
      references: ['CWE-297'], categories: ['TLS', 'Certificate']
    });

    if (c.pubkey && c.pubkey.asymmetricKeyType === 'rsa' && c.pubkey.bits && c.pubkey.bits < 2048) findings.push({
      id: 'SSL-015', title: `Chiave RSA debole (${c.pubkey.bits} bit)`,
      severity: 'high', cvss: 7.5,
      description: 'Chiavi RSA sotto 2048 bit sono considerate deboli (NIST SP 800-131A).',
      evidence: `Asymmetric: ${c.pubkey.asymmetricKeyType}, bits: ${c.pubkey.bits}`,
      remediation: 'Rigenera la chiave con almeno 2048 bit (RSA) o 256 bit (ECDSA P-256).',
      references: ['CWE-326', 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf'],
      categories: ['TLS', 'Crypto']
    });

    const sigAlg = String(c.signatureAlgorithm || '').toLowerCase();
    if (sigAlg.includes('sha1') || sigAlg.includes('md5')) findings.push({
      id: 'SSL-016', title: `Algoritmo di firma debole: ${c.signatureAlgorithm}`,
      severity: 'high', cvss: 7.0,
      description: 'SHA-1 e MD5 sono deprecati per firma certificati (collisioni dimostrate).',
      evidence: `Signature: ${c.signatureAlgorithm}`,
      remediation: 'Rigenera il certificato con SHA-256 o superiore.',
      references: ['CWE-327'], categories: ['TLS', 'Crypto']
    });
  }

  if (!metadata.ocspStapled) findings.push({
    id: 'SSL-017', title: 'OCSP stapling non configurato',
    severity: 'low', cvss: 2.6,
    description: 'Senza OCSP stapling, i client devono contattare la CA per verificare la revoca, con impatto su privacy e performance.',
    evidence: 'Risposta OCSP assente nell\'handshake.',
    remediation: 'Abilita OCSP stapling. Nginx: `ssl_stapling on; ssl_stapling_verify on;`. Apache: `SSLUseStapling on`.',
    references: ['https://www.rfc-editor.org/rfc/rfc6066#section-8'],
    categories: ['TLS', 'OCSP']
  });

  findings.unshift({
    id: 'SSL-INFO', title: `TLS analysis: protocollo ${metadata.protocol}, cipher ${metadata.cipher && metadata.cipher.name}`,
    severity: 'info', cvss: 0,
    description: 'Sintesi della configurazione TLS/SSL osservata.',
    evidence: `Protocollo: ${metadata.protocol}\nCipher: ${metadata.cipher && metadata.cipher.name}\nAuthorized: ${metadata.authorized}\nAuthError: ${metadata.authorizationError || 'none'}`,
    remediation: 'Rivedi le raccomandazioni Mozilla Server-Side TLS.',
    references: ['https://ssl-config.mozilla.org/'],
    categories: ['TLS']
  });

  return { module: 'ssl', status: 'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
