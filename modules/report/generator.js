'use strict';

const fs = require('fs');
const path = require('path');
const { renderHTML } = require('./template');

const REPORTS_DIR = path.join(process.cwd(), 'data', 'reports');

function ensureDir() {
  try {
    fs.mkdirSync(REPORTS_DIR, { recursive: true });
  } catch (_e) {
    // directory may already exist or be inaccessible; fall through
  }
}

/**
 * Generate a professional security report from a scan result.
 *
 * @param {object} scan - scan result from orchestrator
 * @param {object} branding - { consultantName, consultantLogo, brandColor, clientName }
 * @param {object} options - { format: 'html'|'json' }
 * @returns {Promise<{ path: string, format: string }>}
 */
async function generate(scan, branding = {}, options = {}) {
  ensureDir();

  const fmt = (options && options.format) || 'html';
  const id = (scan && scan.id) || 'report';
  const safeId = String(id).replace(/[^a-z0-9_-]/gi, '_');
  const outPath = path.join(REPORTS_DIR, `${safeId}.${fmt}`);

  if (fmt === 'json') {
    fs.writeFileSync(outPath, JSON.stringify(scan, null, 2), 'utf8');
  } else {
    const html = renderHTML(scan || {}, branding || {});
    fs.writeFileSync(outPath, html, 'utf8');
  }

  return { path: outPath, format: fmt };
}

module.exports = { generate };
