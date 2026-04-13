const fs = require('fs');
const path = require('path');

const LOG_PATH = path.join(process.cwd(), 'data', 'audit.log');

function ensureDir() {
  try { fs.mkdirSync(path.dirname(LOG_PATH), { recursive: true }); } catch {}
}

function log(entry) {
  ensureDir();
  const line = JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n';
  try {
    fs.appendFileSync(LOG_PATH, line, 'utf8');
    // Restrict audit log permissions on POSIX systems (0640).
    try { fs.chmodSync(LOG_PATH, 0o640); } catch {}
  } catch {}
}

async function tail(n = 200) {
  try {
    const data = fs.readFileSync(LOG_PATH, 'utf8');
    return data.trim().split('\n').slice(-n).map(l => { try { return JSON.parse(l); } catch { return { raw: l }; } });
  } catch { return []; }
}

module.exports = { log, tail, LOG_PATH };
