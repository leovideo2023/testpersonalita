// SentinelPro - Technology fingerprinting module
// Fetches the target, inspects headers + HTML + cookies, matches against a signature DB.
// Uses only Node.js built-ins: https, http, url.

'use strict';

const https = require('https');
const http = require('http');
const { URL } = require('url');

function normalize(t) {
  return String(t || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase().trim();
}

function fetch(urlStr, timeoutMs) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(urlStr); } catch (e) { return reject(e); }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      host: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'GET',
      headers: {
        'User-Agent': 'SentinelPro/1.0 (Ethical Security Scanner)',
        'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
        'Accept-Language': 'it,en;q=0.8'
      },
      rejectUnauthorized: false
    }, res => {
      const chunks = [];
      let size = 0;
      res.on('data', c => { if (size < 200000) { chunks.push(c); size += c.length; } });
      res.on('end', () => resolve({
        statusCode: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
        url: urlStr
      }));
    });
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => { req.destroy(new Error('timeout')); });
    req.end();
  });
}

const SIGNATURES = [
  // CMS
  { name:'WordPress', category:'CMS', headers:[/x-pingback/i], body:[/wp-content\//i, /wp-includes\//i], version:[/<meta name="generator" content="WordPress ([0-9.]+)"/i] },
  { name:'Drupal', category:'CMS', headers:[/x-drupal-cache/i, /x-generator.*drupal/i], body:[/drupal\.settings/i, /Drupal\.behaviors/i], version:[/Drupal ([0-9.]+)/i] },
  { name:'Joomla', category:'CMS', body:[/<meta name="generator" content="Joomla!/i], version:[/Joomla! ([0-9.]+)/i] },
  { name:'Magento', category:'CMS', body:[/\/skin\/frontend\//i, /Mage\.Cookies/i], cookies:[/^frontend$/i] },
  { name:'Shopify', category:'CMS', headers:[/x-shopid/i, /x-shardid/i], body:[/cdn\.shopify\.com/i] },
  { name:'Squarespace', category:'CMS', body:[/static1\.squarespace\.com/i] },
  { name:'Wix', category:'CMS', body:[/static\.wixstatic\.com/i, /wix\.com/i] },
  { name:'Ghost', category:'CMS', body:[/content="Ghost ([0-9.]+)"/i], version:[/content="Ghost ([0-9.]+)"/i] },
  { name:'TYPO3', category:'CMS', body:[/typo3temp\//i, /typo3conf\//i] },
  // Frameworks back-end
  { name:'Laravel', category:'Framework', cookies:[/^laravel_session$/i, /^XSRF-TOKEN$/i] },
  { name:'Django', category:'Framework', cookies:[/^csrftoken$/i, /^sessionid$/i, /^djdt$/i] },
  { name:'Rails', category:'Framework', cookies:[/^_rails_session/i, /_session_id$/i], headers:[/x-request-id/i] },
  { name:'Express', category:'Framework', headers:[/x-powered-by.*express/i] },
  { name:'Flask', category:'Framework', cookies:[/^session$/i], headers:[/werkzeug/i] },
  { name:'Spring', category:'Framework', headers:[/x-application-context/i], body:[/Whitelabel Error Page/i] },
  { name:'CodeIgniter', category:'Framework', cookies:[/^ci_session$/i] },
  { name:'Symfony', category:'Framework', cookies:[/^sf_redirect$/i], body:[/sf-toolbar/i] },
  { name:'ASP.NET', category:'Framework', headers:[/x-aspnet-version/i, /x-aspnetmvc-version/i, /x-powered-by.*asp\.net/i], cookies:[/ASP\.NET_SessionId/i] },
  // Front-end frameworks
  { name:'Next.js', category:'Framework', body:[/\/_next\/static\//i, /__NEXT_DATA__/i], version:[/"buildId":"([^"]+)"/i] },
  { name:'Nuxt.js', category:'Framework', body:[/\/_nuxt\//i, /__NUXT__/i] },
  { name:'React', category:'Library', body:[/react(-dom)?(\.production|\.development)?(\.min)?\.js/i, /__REACT_DEVTOOLS/i] },
  { name:'Angular', category:'Framework', body:[/ng-version="([0-9.]+)"/i, /angular(\.min)?\.js/i], version:[/ng-version="([0-9.]+)"/i] },
  { name:'Vue.js', category:'Framework', body:[/vue(\.min)?\.js/i, /__VUE__/i, /data-v-[a-f0-9]{8}/i] },
  { name:'Svelte', category:'Framework', body:[/__svelte/i, /svelte-[a-z0-9]{4,}/i] },
  { name:'Ember.js', category:'Framework', body:[/ember(\.min)?\.js/i] },
  // Libraries
  { name:'jQuery', category:'Library', body:[/jquery[-\.]([0-9]+\.[0-9]+\.[0-9]+)/i, /jquery(\.min)?\.js/i], version:[/jquery[-\.]([0-9]+\.[0-9]+\.[0-9]+)/i] },
  { name:'Bootstrap', category:'Library', body:[/bootstrap(\.min)?\.css/i, /bootstrap[-\.]([0-9.]+)/i], version:[/bootstrap[-\.]([0-9.]+)/i] },
  { name:'Tailwind CSS', category:'Library', body:[/tailwindcss/i, /class="[^"]*tw-/i] },
  { name:'Font Awesome', category:'Library', body:[/fontawesome(-free)?\/([0-9.]+)/i, /font-awesome/i] },
  { name:'Lodash', category:'Library', body:[/lodash(\.min)?\.js/i] },
  // Languages / servers
  { name:'PHP', category:'Language', headers:[/x-powered-by.*php\/([0-9.]+)/i], version:[/x-powered-by.*php\/([0-9.]+)/i] },
  { name:'Node.js', category:'Language', headers:[/x-powered-by.*node/i] },
  { name:'Apache', category:'Server', headers:[/server.*apache\/([0-9.]+)/i], version:[/apache\/([0-9.]+)/i] },
  { name:'nginx', category:'Server', headers:[/server.*nginx\/([0-9.]+)/i], version:[/nginx\/([0-9.]+)/i] },
  { name:'IIS', category:'Server', headers:[/server.*microsoft-iis\/([0-9.]+)/i], version:[/microsoft-iis\/([0-9.]+)/i] },
  { name:'LiteSpeed', category:'Server', headers:[/server.*litespeed/i] },
  { name:'OpenResty', category:'Server', headers:[/server.*openresty/i] },
  { name:'Tomcat', category:'Server', headers:[/server.*apache-coyote/i], cookies:[/^JSESSIONID$/i] },
  { name:'Caddy', category:'Server', headers:[/server.*caddy/i] },
  // CDN / WAF
  { name:'Cloudflare', category:'CDN', headers:[/^cf-ray$/i, /server.*cloudflare/i] },
  { name:'Akamai', category:'CDN', headers:[/^x-akamai-/i, /server.*akamaighost/i] },
  { name:'AWS CloudFront', category:'CDN', headers:[/^x-amz-cf-id$/i, /via.*cloudfront/i] },
  { name:'Fastly', category:'CDN', headers:[/^x-served-by.*cache-/i, /fastly-debug/i] },
  { name:'Imperva', category:'WAF', headers:[/x-cdn.*incapsula/i], cookies:[/^visid_incap/i, /^incap_ses/i] },
  { name:'Sucuri', category:'WAF', headers:[/x-sucuri-id/i, /server.*sucuri/i] },
  { name:'AWS WAF', category:'WAF', headers:[/x-amzn-requestid/i] },
  // Analytics
  { name:'Google Analytics', category:'Analytics', body:[/google-analytics\.com\/(ga|analytics)\.js/i, /googletagmanager\.com\/gtag/i, /GoogleAnalyticsObject/i] },
  { name:'Google Tag Manager', category:'Analytics', body:[/googletagmanager\.com\/gtm\.js/i, /GTM-[A-Z0-9]{6,}/i] },
  { name:'Mixpanel', category:'Analytics', body:[/cdn\.mxpnl\.com/i, /mixpanel/i] },
  { name:'Segment', category:'Analytics', body:[/cdn\.segment\.com/i, /analytics\.js/i] },
  { name:'Hotjar', category:'Analytics', body:[/static\.hotjar\.com/i, /hj\(/i] },
  { name:'Intercom', category:'Widget', body:[/intercomcdn\.com/i, /widget\.intercom\.io/i] },
  { name:'Zendesk', category:'Widget', body:[/static\.zdassets\.com/i, /zdchat/i] }
];

// Rough EOL/min-version thresholds (illustrative, can be extended via configuration)
const EOL_THRESHOLDS = {
  'PHP':          v => semverLT(v, '7.4.0'),
  'Node.js':      v => semverLT(v, '16.0.0'),
  'WordPress':    v => semverLT(v, '6.0.0'),
  'Drupal':       v => semverLT(v, '9.4.0'),
  'Joomla':       v => semverLT(v, '4.0.0'),
  'jQuery':       v => semverLT(v, '3.6.0'),
  'Apache':       v => semverLT(v, '2.4.54'),
  'nginx':        v => semverLT(v, '1.22.0'),
  'IIS':          v => semverLT(v, '10.0'),
  'Bootstrap':    v => semverLT(v, '5.0.0')
};

function semverLT(a, b) {
  const pa = String(a).split('.').map(n => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x !== y) return x < y;
  }
  return false;
}

function detect(headers, body, cookies) {
  const detected = [];
  const headerStr = Object.entries(headers || {}).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(',') : v}`).join('\n');
  for (const sig of SIGNATURES) {
    let match = false;
    let version = null;
    let confidence = 'low';
    if (sig.headers) for (const re of sig.headers) if (re.test(headerStr)) { match = true; confidence = 'high'; }
    if (sig.body)    for (const re of sig.body)    if (re.test(body || '')) { match = true; if (confidence !== 'high') confidence = 'medium'; }
    if (sig.cookies) for (const re of sig.cookies) for (const c of cookies) if (re.test(c)) { match = true; confidence = 'high'; }
    if (sig.version) {
      for (const re of sig.version) {
        const m = (body || '').match(re) || (headerStr).match(re);
        if (m && m[1]) { version = m[1]; break; }
      }
    }
    if (match) detected.push({ name: sig.name, category: sig.category, version, confidence });
  }
  // Dedupe by name (keep highest confidence + version if present)
  const byName = new Map();
  for (const t of detected) {
    const prev = byName.get(t.name);
    if (!prev) byName.set(t.name, t);
    else {
      const pick = { ...prev };
      if (t.version && !prev.version) pick.version = t.version;
      if (t.confidence === 'high') pick.confidence = 'high';
      byName.set(t.name, pick);
    }
  }
  return Array.from(byName.values());
}

async function scan(target, options = {}) {
  const domain = normalize(target);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const timeout = options.timeout || 8000;
  const findings = [];
  const errors = [];
  const metadata = { domain, technologies: [] };

  let res;
  try { res = await fetch(`https://${domain}/`, timeout); }
  catch (e1) {
    try { res = await fetch(`http://${domain}/`, timeout); }
    catch (e2) { errors.push('HTTP(S) fetch failed: ' + e2.message);
      return { module: 'tech', status: 'error', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
    }
  }

  const cookies = [];
  const sc = res.headers['set-cookie'];
  if (Array.isArray(sc)) for (const s of sc) cookies.push(String(s).split('=')[0]);

  const techs = detect(res.headers, res.body, cookies);
  metadata.technologies = techs;

  // TECH-001 inventory
  findings.push({
    id: 'TECH-001',
    title: `${techs.length} tecnologie rilevate`,
    severity: 'info', cvss: 0,
    description: 'Fingerprinting passivo delle tecnologie server, framework, librerie e CDN.',
    evidence: techs.map(t => `- ${t.name}${t.version ? ' v' + t.version : ''} [${t.category}] (${t.confidence})`).join('\n') || '(nessuna)',
    remediation: 'Mantieni aggiornate tutte le componenti. Minimizza l\'esposizione pubblica della versione.',
    references: ['CWE-200', 'OWASP:A06-Vulnerable-Components'],
    categories: ['Recon', 'Fingerprint']
  });

  // TECH-002 server version disclosure
  const server = res.headers['server'] || res.headers['Server'];
  const xpb = res.headers['x-powered-by'];
  if (server && /[0-9]/.test(String(server))) findings.push({
    id: 'TECH-002', title: `Versione Server esposta nell'header: ${server}`,
    severity: 'low', cvss: 3.1,
    description: 'L\'header Server rivela versione esatta del software. Utile a un attaccante per scegliere exploit mirati.',
    evidence: `Server: ${server}`,
    remediation: 'Nginx: `server_tokens off;`. Apache: `ServerTokens Prod` + `ServerSignature Off`. IIS: rimuovi header via URL Rewrite.',
    references: ['CWE-200'], categories: ['Information-Disclosure']
  });

  if (xpb) findings.push({
    id: 'TECH-003', title: `Header X-Powered-By esposto: ${xpb}`,
    severity: 'low', cvss: 3.1,
    description: 'L\'header X-Powered-By rivela lo stack applicativo. Rimuovilo per information hygiene.',
    evidence: `X-Powered-By: ${xpb}`,
    remediation: 'PHP: `expose_php=Off` in php.ini. Express: `app.disable("x-powered-by")`. Nginx: `more_clear_headers X-Powered-By;`.',
    references: ['CWE-200'], categories: ['Information-Disclosure']
  });

  // TECH-004 EOL / outdated
  for (const t of techs) {
    if (t.version && EOL_THRESHOLDS[t.name] && EOL_THRESHOLDS[t.name](t.version)) {
      findings.push({
        id: `TECH-EOL-${t.name.toUpperCase().replace(/[^A-Z0-9]/g,'')}`,
        title: `${t.name} obsoleto: versione ${t.version}`,
        severity: 'medium', cvss: 5.3,
        description: `La versione rilevata di ${t.name} e\u0300 sotto la soglia raccomandata. Potrebbe contenere vulnerabilita\u0300 note (CVE).`,
        evidence: `${t.name} v${t.version}`,
        remediation: `Aggiorna ${t.name} all'ultima release stabile supportata dal vendor.`,
        references: ['CWE-1104', 'OWASP:A06-Vulnerable-Components'],
        categories: ['Outdated-Component']
      });
    }
  }

  // TECH-005 guessable admin paths
  const adminHints = [];
  if (techs.find(t => t.name === 'WordPress')) adminHints.push('/wp-admin/');
  if (techs.find(t => t.name === 'Joomla'))    adminHints.push('/administrator/');
  if (techs.find(t => t.name === 'Drupal'))    adminHints.push('/user/login');
  if (techs.find(t => t.name === 'Magento'))   adminHints.push('/admin/');
  if (adminHints.length) findings.push({
    id: 'TECH-005', title: 'Pagine di amministrazione raggiungibili a path noti',
    severity: 'low', cvss: 3.7,
    description: 'Le CMS usano path di amministrazione standard, spesso bersaglio di brute-force e credential stuffing.',
    evidence: adminHints.join(', '),
    remediation: 'Limita l\'accesso al back-office via VPN/IP allowlist + 2FA. Valuta path customizzato.',
    references: ['CWE-284'], categories: ['Attack-Surface']
  });

  // TECH-006 analytics (GDPR note)
  if (techs.find(t => ['Google Analytics','Google Tag Manager','Mixpanel','Segment','Hotjar','Intercom','Zendesk'].includes(t.name))) {
    findings.push({
      id: 'TECH-006', title: 'Tracker analytics di terze parti rilevati',
      severity: 'info', cvss: 0,
      description: 'La presenza di tracker richiede banner cookie conforme GDPR/ePrivacy per i visitatori UE (consenso esplicito preventivo).',
      evidence: techs.filter(t => ['Google Analytics','Google Tag Manager','Mixpanel','Segment','Hotjar','Intercom','Zendesk'].includes(t.name)).map(t=>t.name).join(', '),
      remediation: 'Implementa un CMP (Consent Management Platform) e non caricare script tracker prima del consenso.',
      references: ['https://gdpr-info.eu/', 'Regolamento UE 2016/679'],
      categories: ['GDPR', 'Privacy']
    });
  }

  return { module: 'tech', status: 'success', startedAt, durationMs: Date.now() - t0, findings, metadata, errors };
}

module.exports = { scan };
