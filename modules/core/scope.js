const { URL } = require('url');

function normalize(input) {
  let host = String(input||'').trim().toLowerCase();
  if (/^https?:\/\//i.test(host)) { try { host = new URL(host).hostname; } catch {} }
  host = host.replace(/\/.*$/,'').replace(/:\d+$/,'').replace(/\.$/,'');
  return host;
}

/**
 * @param {string} target - domain/URL to check
 * @param {string[]} allowedScope - list of allowed domains (inclusive of subdomains)
 * @returns {{ ok: boolean, reason?: string, normalized: string }}
 */
function check(target, allowedScope = []) {
  const normalized = normalize(target);
  if (!normalized) return { ok: false, reason: 'Target vuoto', normalized: '' };
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(normalized)) return { ok: false, reason: 'Dominio non valido', normalized };
  if (!allowedScope || allowedScope.length === 0) return { ok: true, reason: 'Scope non configurato (permissivo)', normalized };
  for (const allowed of allowedScope) {
    const a = normalize(allowed);
    if (normalized === a || normalized.endsWith('.' + a)) return { ok: true, normalized };
  }
  return { ok: false, reason: `Target ${normalized} fuori dallo scope dichiarato`, normalized };
}

module.exports = { check, normalize };
