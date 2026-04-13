// SentinelPro - Port discovery module (non-destructive TCP connect scan)
// Uses only Node.js built-ins: net, dns.

'use strict';

const net = require('net');
const dns = require('dns').promises;

const TOP_PORTS = [
  21,22,23,25,53,80,81,88,110,111,123,135,139,143,161,179,194,199,
  389,443,445,465,514,515,548,554,587,631,636,873,902,990,993,995,1025,1080,1194,1433,1521,1723,
  2049,2082,2083,2086,2087,2095,2096,2181,2375,2376,2525,3000,3128,3306,3389,3690,4000,4369,4443,4500,
  4567,4848,5000,5353,5357,5432,5555,5601,5672,5900,5984,6000,6379,6443,6667,7001,7070,7474,7687,7777,
  8000,8008,8080,8081,8088,8090,8161,8443,8500,8600,8888,9000,9042,9090,9092,9100,9200,9300,9418,9443,
  9999,10000,10250,11211,15672,15984,27017,27018,28017,32400,50000
];

const PORT_SERVICES = {
  21:'FTP', 22:'SSH', 23:'Telnet', 25:'SMTP', 53:'DNS', 80:'HTTP', 81:'HTTP-Alt', 88:'Kerberos',
  110:'POP3', 111:'RPC', 123:'NTP', 135:'MSRPC', 139:'NetBIOS-SSN', 143:'IMAP', 161:'SNMP',
  179:'BGP', 194:'IRC', 199:'SNMP-Mux',
  389:'LDAP', 443:'HTTPS', 445:'SMB', 465:'SMTPS', 514:'Syslog', 515:'Printer', 548:'AFP',
  554:'RTSP', 587:'SMTP-Submission', 631:'IPP', 636:'LDAPS', 873:'rsync', 902:'VMware-Auth',
  990:'FTPS', 993:'IMAPS', 995:'POP3S',
  1025:'NFS', 1080:'SOCKS', 1194:'OpenVPN', 1433:'MSSQL', 1521:'Oracle', 1723:'PPTP',
  2049:'NFS', 2082:'cPanel', 2083:'cPanel-SSL', 2086:'WHM', 2087:'WHM-SSL', 2095:'Webmail', 2096:'Webmail-SSL',
  2181:'Zookeeper', 2375:'Docker-API', 2376:'Docker-API-TLS', 2525:'SMTP-Alt',
  3000:'HTTP-Alt', 3128:'Squid', 3306:'MySQL', 3389:'RDP', 3690:'SVN',
  4000:'HTTP-Alt', 4369:'Erlang-EPMD', 4443:'HTTPS-Alt', 4500:'IPsec',
  4567:'HTTP-Alt', 4848:'GlassFish',
  5000:'HTTP-Alt', 5353:'mDNS', 5357:'WSD', 5432:'PostgreSQL', 5555:'FreeCiv',
  5601:'Kibana', 5672:'AMQP', 5900:'VNC', 5984:'CouchDB',
  6000:'X11', 6379:'Redis', 6443:'Kubernetes-API', 6667:'IRC',
  7001:'WebLogic', 7070:'RealServer', 7474:'Neo4j-HTTP', 7687:'Neo4j-Bolt', 7777:'HTTP-Alt',
  8000:'HTTP-Alt', 8008:'HTTP-Alt', 8080:'HTTP-Proxy', 8081:'HTTP-Alt', 8088:'HTTP-Alt',
  8090:'HTTP-Alt', 8161:'ActiveMQ', 8443:'HTTPS-Alt', 8500:'Consul', 8600:'Consul-DNS',
  8888:'HTTP-Alt', 9000:'SonarQube', 9042:'Cassandra', 9090:'Prometheus', 9092:'Kafka',
  9100:'Printer', 9200:'Elasticsearch', 9300:'Elasticsearch-Transport', 9418:'Git', 9443:'HTTPS-Alt',
  9999:'HTTP-Alt', 10000:'Webmin', 10250:'Kubelet', 11211:'Memcached',
  15672:'RabbitMQ-Mgmt', 15984:'CouchDB-Mgmt',
  27017:'MongoDB', 27018:'MongoDB-Shard', 28017:'MongoDB-Status', 32400:'Plex', 50000:'SAP'
};

const HIGH_RISK = {
  21:   { sev:'medium',   cvss:5.3, why:'FTP trasmette credenziali in chiaro.' },
  23:   { sev:'critical', cvss:9.8, why:'Telnet: credenziali e sessioni in chiaro.' },
  139:  { sev:'high',     cvss:7.5, why:'SMB esposto: rischio EternalBlue/SMBGhost e enumerazione share.' },
  445:  { sev:'high',     cvss:7.5, why:'SMB esposto pubblicamente: rischio ransomware e exploit storici.' },
  1433: { sev:'high',     cvss:7.5, why:'MSSQL pubblico: brute-force e SQL injection su management endpoint.' },
  1521: { sev:'high',     cvss:7.5, why:'Oracle TNS pubblico: CVE storiche e brute-force.' },
  2049: { sev:'high',     cvss:7.5, why:'NFS pubblico: rischio di accesso non autenticato a share.' },
  2375: { sev:'critical', cvss:9.8, why:'Docker API senza TLS: takeover host.' },
  2376: { sev:'high',     cvss:7.5, why:'Docker API TLS: se senza mutual auth, rischio takeover.' },
  3306: { sev:'high',     cvss:7.5, why:'MySQL pubblico: brute-force e CVE note.' },
  3389: { sev:'high',     cvss:8.1, why:'RDP pubblico: BlueKeep e credential stuffing.' },
  5432: { sev:'high',     cvss:7.5, why:'PostgreSQL pubblico: brute-force e trust misconfig.' },
  5900: { sev:'high',     cvss:7.5, why:'VNC pubblico: password deboli/assenti.' },
  5984: { sev:'high',     cvss:7.5, why:'CouchDB esposto: default admin nelle vecchie versioni.' },
  6379: { sev:'critical', cvss:9.1, why:'Redis spesso senza auth: RCE via module load.' },
  6443: { sev:'high',     cvss:7.5, why:'Kubernetes API pubblica: takeover cluster.' },
  9200: { sev:'critical', cvss:9.1, why:'Elasticsearch pubblico: accesso indici dati senza auth.' },
  9300: { sev:'high',     cvss:7.5, why:'Elasticsearch transport: leak cluster.' },
  10250:{ sev:'critical', cvss:9.1, why:'Kubelet API pubblica: RCE sui node.' },
  11211:{ sev:'high',     cvss:7.5, why:'Memcached pubblico: amplificazione DDoS.' },
  27017:{ sev:'critical', cvss:9.1, why:'MongoDB pubblico: spesso senza auth.' }
};

function normalize(t) { return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim(); }

function connectProbe(ip, port, timeoutMs, bannerTimeoutMs, bannerRequest) {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let banner = '';
    let open = false;
    let bannerTimer;
    const connectTimer = setTimeout(() => { socket.destroy(); resolve({ port, open:false }); }, timeoutMs);

    socket.connect(port, ip, () => {
      open = true;
      clearTimeout(connectTimer);
      try { if (bannerRequest) socket.write(bannerRequest); } catch {}
      bannerTimer = setTimeout(() => { try { socket.end(); } catch {} }, bannerTimeoutMs);
    });
    socket.on('data', chunk => {
      if (banner.length < 512) banner += chunk.toString('utf8', 0, Math.min(chunk.length, 512 - banner.length));
    });
    socket.on('end', () => { clearTimeout(bannerTimer); resolve({ port, open, banner: banner.trim().slice(0, 512) }); });
    socket.on('close', () => { clearTimeout(connectTimer); clearTimeout(bannerTimer); resolve({ port, open, banner: banner.trim().slice(0, 512) }); });
    socket.on('error', () => { clearTimeout(connectTimer); clearTimeout(bannerTimer); resolve({ port, open:false }); });
  });
}

function probeForPort(port, domain) {
  if ([80, 81, 3000, 4000, 5000, 7777, 8000, 8008, 8080, 8081, 8088, 8090, 8161, 8888, 9000, 9999].includes(port)) {
    return `HEAD / HTTP/1.0\r\nHost: ${domain}\r\nUser-Agent: SentinelPro/1.0 (Ethical Security Scanner)\r\nConnection: close\r\n\r\n`;
  }
  return null;
}

function versionFromBanner(banner, port) {
  if (!banner) return null;
  const m1 = banner.match(/SSH-[0-9.]+-(\S+)/i);           if (m1) return m1[1];
  const m2 = banner.match(/Server:\s*([^\r\n]+)/i);         if (m2) return m2[1].trim();
  const m3 = banner.match(/^220\s+\S+\s+(ESMTP|SMTP)\s+(\S+)/i); if (m3) return m3[2];
  const m4 = banner.match(/^220\s+(?:\S+\s+)?FTP\s+server\s+\(([^)]+)\)/i); if (m4) return m4[1];
  return null;
}

async function scan(target, options = {}) {
  const domain = normalize(target);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 2500;
  const bannerTimeout = 1500;
  const concurrency = Math.min(options.concurrency || 20, 30);
  const findings = [];
  const metadata = { domain, ip:null, scanned: TOP_PORTS.length, openPorts: [], results: [] };
  const errors = [];

  try {
    const ips = await dns.resolve4(domain);
    metadata.ip = ips[0];
  } catch (e) {
    errors.push('DNS resolve: ' + e.message);
    return { module:'ports', status:'error', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
  }

  for (let i = 0; i < TOP_PORTS.length; i += concurrency) {
    const batch = TOP_PORTS.slice(i, i + concurrency);
    const results = await Promise.all(batch.map(p => connectProbe(metadata.ip, p, timeout, bannerTimeout, probeForPort(p, domain))));
    for (const r of results) {
      if (r.open) {
        metadata.openPorts.push(r.port);
        metadata.results.push({ port: r.port, service: PORT_SERVICES[r.port] || 'unknown', banner: r.banner || '', version: versionFromBanner(r.banner || '', r.port) });
      }
    }
    await new Promise(r => setTimeout(r, 200));
  }

  findings.push({
    id: 'PRT-001', title: `${metadata.openPorts.length} porte aperte su ${TOP_PORTS.length} testate`,
    severity: metadata.openPorts.length > 10 ? 'medium' : 'info',
    cvss: metadata.openPorts.length > 10 ? 4.3 : 0,
    description: 'Inventario della superficie di attacco di rete esposta pubblicamente.',
    evidence: metadata.results.map(r => `${r.port}/tcp  ${r.service}${r.version ? '  ('+r.version+')' : ''}${r.banner ? '\n  > ' + r.banner.replace(/\r?\n/g,' ').slice(0,120) : ''}`).join('\n') || '(nessuna porta aperta)',
    remediation: 'Riduci al minimo la superficie esposta. Chiudi servizi non necessari, usa firewall/NACL, posiziona servizi di gestione dietro VPN.',
    references: ['CWE-1327', 'CIS-Controls v8 - 12'],
    categories: ['Network','Attack-Surface']
  });

  for (const r of metadata.results) {
    const hr = HIGH_RISK[r.port];
    if (hr) {
      findings.push({
        id: `PRT-${r.port}`, title: `Porta ${r.port}/tcp (${r.service}) esposta pubblicamente`,
        severity: hr.sev, cvss: hr.cvss,
        description: hr.why,
        evidence: `Porta ${r.port} aperta su ${metadata.ip}${r.version ? '\nVersione rilevata: ' + r.version : ''}${r.banner ? '\nBanner: ' + r.banner.slice(0,200) : ''}`,
        remediation: `Chiudi la porta ${r.port} se non necessaria: iptables -A INPUT -p tcp --dport ${r.port} -j DROP. Se serve, posizionala dietro VPN + IP allowlist + autenticazione forte + 2FA.`,
        references: ['CWE-284', 'CWE-306'], categories: ['Network','High-Risk-Port', r.service]
      });
    }
    if (r.version) {
      findings.push({
        id: `PRT-VER-${r.port}`, title: `Versione servizio disclosa su porta ${r.port}`,
        severity: 'low', cvss: 3.1,
        description: 'Il banner del servizio rivela versione esatta, utile per attacchi CVE mirati.',
        evidence: `Port ${r.port} (${r.service})\nVersion: ${r.version}\nBanner: ${r.banner.slice(0,200)}`,
        remediation: 'Riconfigura il servizio per non esporre la versione. Esempi: OpenSSH `DebianBanner no`; Apache `ServerTokens Prod`; nginx `server_tokens off;`.',
        references: ['CWE-200'], categories: ['Network','Information-Disclosure']
      });
    }
  }

  const nonStandardHttp = metadata.results.filter(r => [3000,4000,5000,7777,8000,8008,8080,8081,8088,8090,8161,8443,8888,9000,9443,9999,10000].includes(r.port));
  if (nonStandardHttp.length) findings.push({
    id: 'PRT-WEB-ALT', title: `Pannelli/servizi web su porte non-standard: ${nonStandardHttp.length}`,
    severity: 'medium', cvss: 5.3,
    description: 'Porte HTTP/HTTPS non standard spesso ospitano pannelli admin, strumenti di build, dashboard interne.',
    evidence: nonStandardHttp.map(r => `${r.port}/tcp ${r.banner.slice(0,120)}`).join('\n'),
    remediation: 'Rendi accessibili questi endpoint solo via VPN/IP allowlist. Verifica che abbiano auth forte + 2FA.',
    references: ['CWE-284'], categories: ['Network','Management-Panel']
  });

  return { module:'ports', status:'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
