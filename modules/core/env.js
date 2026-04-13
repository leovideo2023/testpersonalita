// SentinelPro - Minimal .env loader (no external dependencies).
// Reads /path/to/.env into process.env if not already set.

'use strict';

const fs = require('fs');
const path = require('path');

function parseEnv(content) {
  const out = {};
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

function load(filePath) {
  const p = filePath || path.join(process.cwd(), '.env');
  try {
    const content = fs.readFileSync(p, 'utf8');
    const parsed = parseEnv(content);
    for (const [k, v] of Object.entries(parsed)) {
      if (process.env[k] === undefined) process.env[k] = v;
    }
    // Generate strong secrets if still using defaults.
    ensureStrongSecret('SESSION_SECRET', 48);
    ensureStrongSecret('ENCRYPTION_KEY', 32);
    return parsed;
  } catch {
    ensureStrongSecret('SESSION_SECRET', 48);
    ensureStrongSecret('ENCRYPTION_KEY', 32);
    return {};
  }
}

function ensureStrongSecret(name, bytes) {
  const v = process.env[name] || '';
  if (!v || /^(dev-|replace-me|changeme)/i.test(v)) {
    try {
      const crypto = require('crypto');
      process.env[name] = crypto.randomBytes(bytes).toString('hex');
    } catch {}
  }
}

module.exports = { load, parseEnv, ensureStrongSecret };
