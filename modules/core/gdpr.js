// SentinelPro - GDPR compliance utilities.
// - Data subject access request (export)
// - Right to be forgotten (erasure)
// - Data retention pruning
// - Consent tracking

'use strict';

const fs = require('fs');
const path = require('path');
const { log: auditLog } = require('./audit');

const DATA_DIR = path.join(process.cwd(), 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.db.json');
const SCANS_DIR = path.join(DATA_DIR, 'scans');
const REPORTS_DIR = path.join(DATA_DIR, 'reports');

function readJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } }
function writeJsonAtomic(file, obj) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function listScans() {
  try {
    return fs.readdirSync(SCANS_DIR).filter(f => f.endsWith('.json')).map(f => path.join(SCANS_DIR, f));
  } catch { return []; }
}

/**
 * Export all personal data related to a user (GDPR Art. 15 - Right of access).
 * Returns a plain object with user profile + their scans/reports, ready to be
 * serialized and delivered to the data subject.
 */
function exportUserData(userId) {
  const users = readJson(USERS_FILE, { users: [] });
  const user = users.users.find(u => u.id === userId);
  if (!user) return { ok: false, reason: 'Utente non trovato' };

  const sanitized = { ...user };
  delete sanitized.credentials; // never export password hashes

  const scans = [];
  for (const file of listScans()) {
    try {
      const scan = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (scan.createdBy === userId || scan.ownerId === userId) scans.push({ id: scan.id, target: scan.target, startedAt: scan.startedAt, findings: (scan.findings||[]).length });
    } catch {}
  }

  const exportObj = {
    generatedAt: new Date().toISOString(),
    dataSubject: sanitized,
    scans,
    note: 'Questo export contiene tutti i dati personali associati all\'account (GDPR art. 15).',
    legalBasis: 'Regolamento UE 2016/679 (GDPR)'
  };

  auditLog({ type:'gdpr.data-export', userId });
  return { ok: true, data: exportObj };
}

/**
 * Delete (erase) all personal data of a user (GDPR Art. 17 - Right to erasure).
 * Does NOT remove audit logs (legitimate interest in security record-keeping).
 */
function eraseUserData(actingUserId, targetUserId) {
  const users = readJson(USERS_FILE, { users: [] });
  const user = users.users.find(u => u.id === targetUserId);
  if (!user) return { ok: false, reason: 'Utente non trovato' };
  if (user.role === 'owner') return { ok: false, reason: 'Impossibile cancellare owner' };

  // Pseudonymize user record instead of deleting (keeps referential integrity for audit trails)
  user.email = `erased-${user.id}@anon.local`;
  user.displayName = 'Utente Cancellato';
  user.credentials = null;
  user.erasedAt = new Date().toISOString();
  user.erasedBy = actingUserId;
  user.role = 'viewer';
  users.users = users.users.map(u => u.id === user.id ? user : u);
  writeJsonAtomic(USERS_FILE, users);

  // Anonymize scans attributed to the user
  for (const file of listScans()) {
    try {
      const scan = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (scan.createdBy === targetUserId || scan.ownerId === targetUserId) {
        scan.createdBy = 'erased';
        scan.ownerId = 'erased';
        fs.writeFileSync(file, JSON.stringify(scan, null, 2));
      }
    } catch {}
  }

  auditLog({ type:'gdpr.erasure', actor: actingUserId, targetUserId });
  return { ok: true };
}

/**
 * Apply retention policy: remove scan files older than DATA_RETENTION_DAYS.
 */
function applyRetention(days) {
  const cutoff = Date.now() - (Number(days) || 180) * 86400000;
  let removed = 0;
  for (const file of listScans()) {
    try {
      const stat = fs.statSync(file);
      if (stat.mtimeMs < cutoff) { fs.unlinkSync(file); removed++; }
    } catch {}
  }
  auditLog({ type:'gdpr.retention-applied', days, removedFiles: removed });
  return { ok: true, removed };
}

function recordConsent(userId, consentType, granted, metadata) {
  const users = readJson(USERS_FILE, { users: [] });
  const user = users.users.find(u => u.id === userId);
  if (!user) return { ok: false, reason: 'Utente non trovato' };
  user.gdpr = user.gdpr || {};
  user.gdpr.consents = user.gdpr.consents || [];
  user.gdpr.consents.push({ type: consentType, granted: !!granted, at: new Date().toISOString(), metadata: metadata || null });
  writeJsonAtomic(USERS_FILE, users);
  auditLog({ type:'gdpr.consent', userId, consentType, granted });
  return { ok: true };
}

module.exports = { exportUserData, eraseUserData, applyRetention, recordConsent };
