// SentinelPro - Authentication and team management.
// Uses scrypt (RFC 7914) for password hashing. Node.js built-ins only.
// Users are stored in data/users.db.json (append-safe via atomic write).

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { log: auditLog } = require('./audit');

const DATA_DIR = path.join(process.cwd(), 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.db.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.db.json');

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SALT_LEN = 16;

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

// ===== Role definitions and permissions =====
const ROLES = {
  owner:       { label:'Owner',         desc:'Controllo totale', permissions:['*'] },
  admin:       { label:'Administrator', desc:'Gestione team e scan', permissions:['users.manage','scan.run','scan.view','report.generate','settings.edit','audit.view','gdpr.manage'] },
  analyst:     { label:'Security Analyst', desc:'Esegue scan e genera report', permissions:['scan.run','scan.view','report.generate','audit.view'] },
  auditor:     { label:'Auditor',       desc:'Solo lettura',     permissions:['scan.view','audit.view','report.view'] },
  viewer:      { label:'Viewer',        desc:'Sola visualizzazione dashboard', permissions:['scan.view','report.view'] }
};

// ===== Helpers =====
function ensureDir() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {} }

function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}

function writeJsonAtomic(file, obj) {
  ensureDir();
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

function constantTimeEqual(a, b) {
  try {
    const ba = Buffer.from(a, 'hex');
    const bb = Buffer.from(b, 'hex');
    if (ba.length !== bb.length) return false;
    return crypto.timingSafeEqual(ba, bb);
  } catch { return false; }
}

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(SALT_LEN).toString('hex');
  const derived = crypto.scryptSync(String(password), s, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return { salt: s, hash: derived.toString('hex'), algo: 'scrypt', params: { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, keylen: SCRYPT_KEYLEN } };
}

function verifyPassword(password, stored) {
  if (!stored || !stored.salt || !stored.hash) return false;
  try {
    const derived = crypto.scryptSync(String(password), stored.salt, stored.params && stored.params.keylen ? stored.params.keylen : SCRYPT_KEYLEN,
      { N: (stored.params && stored.params.N) || SCRYPT_N, r: (stored.params && stored.params.r) || SCRYPT_R, p: (stored.params && stored.params.p) || SCRYPT_P });
    return constantTimeEqual(derived.toString('hex'), stored.hash);
  } catch { return false; }
}

function isValidEmail(e) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(e || '').trim()); }

function passwordStrength(p) {
  const pw = String(p || '');
  const score =
    (pw.length >= 10 ? 1 : 0) +
    (/[a-z]/.test(pw) ? 1 : 0) +
    (/[A-Z]/.test(pw) ? 1 : 0) +
    (/[0-9]/.test(pw) ? 1 : 0) +
    (/[^A-Za-z0-9]/.test(pw) ? 1 : 0);
  return { score, ok: score >= 4 && pw.length >= 10 };
}

function newUserId() { return 'usr_' + crypto.randomBytes(8).toString('hex'); }
function newSessionId() { return 'sess_' + crypto.randomBytes(24).toString('hex'); }

// ===== User store =====
function loadUsers() { return readJson(USERS_FILE, { version: 1, users: [] }); }
function saveUsers(db) { writeJsonAtomic(USERS_FILE, db); }

function findUserByEmail(db, email) {
  const target = String(email || '').trim().toLowerCase();
  return db.users.find(u => u.email.toLowerCase() === target) || null;
}

function ensureAdminBootstrap() {
  ensureDir();
  const db = loadUsers();
  if (db.users && db.users.length > 0) return { bootstrapped: false, db };

  const email = process.env.ADMIN_EMAIL || 'admin@example.com';
  const password = process.env.ADMIN_PASSWORD || 'ChangeMeOnFirstLogin!';
  if (!isValidEmail(email)) throw new Error('ADMIN_EMAIL in .env non e\u0300 un email valido');

  const creds = hashPassword(password);
  const now = new Date().toISOString();
  const owner = {
    id: newUserId(),
    email: email.toLowerCase().trim(),
    displayName: email.split('@')[0],
    role: 'owner',
    credentials: creds,
    createdAt: now,
    updatedAt: now,
    lastLoginAt: null,
    failedAttempts: 0,
    lockedUntil: null,
    mfaEnabled: false,
    gdpr: { consentGiven: true, consentAt: now, dataRegion: 'EU' }
  };
  db.users = [owner];
  saveUsers(db);
  auditLog({ type:'auth.bootstrap', userId: owner.id, email: owner.email, at: now });
  return { bootstrapped: true, db, owner };
}

// ===== Sessions =====
function loadSessions() { return readJson(SESSIONS_FILE, { version: 1, sessions: [] }); }
function saveSessions(db) { writeJsonAtomic(SESSIONS_FILE, db); }

function pruneSessions(db) {
  const now = Date.now();
  db.sessions = (db.sessions || []).filter(s => new Date(s.expiresAt).getTime() > now);
  return db;
}

function createSession(userId) {
  const db = pruneSessions(loadSessions());
  const id = newSessionId();
  const now = Date.now();
  const session = { id, userId, createdAt: new Date(now).toISOString(), expiresAt: new Date(now + SESSION_TTL_MS).toISOString(), ua: 'electron' };
  db.sessions.push(session);
  saveSessions(db);
  return session;
}

function getSession(sessionId) {
  const db = pruneSessions(loadSessions());
  return db.sessions.find(s => s.id === sessionId) || null;
}

function destroySession(sessionId) {
  const db = loadSessions();
  const before = db.sessions.length;
  db.sessions = db.sessions.filter(s => s.id !== sessionId);
  saveSessions(db);
  return { removed: before - db.sessions.length };
}

// ===== Auth flows =====
async function login({ email, password }) {
  ensureAdminBootstrap();
  const db = loadUsers();
  const user = findUserByEmail(db, email);
  const now = Date.now();

  if (!user) {
    auditLog({ type:'auth.login.failed', reason:'no-user', email, at: new Date().toISOString() });
    return { ok: false, reason: 'Credenziali non valide' };
  }

  if (user.lockedUntil && new Date(user.lockedUntil).getTime() > now) {
    auditLog({ type:'auth.login.locked', userId: user.id, at: new Date().toISOString() });
    return { ok: false, reason: `Account bloccato fino a ${user.lockedUntil}` };
  }

  const ok = verifyPassword(password, user.credentials);
  if (!ok) {
    user.failedAttempts = (user.failedAttempts || 0) + 1;
    if (user.failedAttempts >= MAX_FAILED_ATTEMPTS) {
      user.lockedUntil = new Date(now + LOCKOUT_MS).toISOString();
      user.failedAttempts = 0;
      auditLog({ type:'auth.lockout', userId: user.id, until: user.lockedUntil });
    }
    saveUsers(db);
    auditLog({ type:'auth.login.failed', reason:'bad-password', userId: user.id });
    return { ok: false, reason: 'Credenziali non valide' };
  }

  user.failedAttempts = 0;
  user.lockedUntil = null;
  user.lastLoginAt = new Date(now).toISOString();
  saveUsers(db);

  const session = createSession(user.id);
  auditLog({ type:'auth.login.success', userId: user.id, sessionId: session.id });
  return { ok: true, session, user: publicUser(user) };
}

function logout(sessionId) {
  const { removed } = destroySession(sessionId);
  if (removed) auditLog({ type:'auth.logout', sessionId });
  return { ok: true };
}

function currentUser(sessionId) {
  const s = getSession(sessionId);
  if (!s) return null;
  const db = loadUsers();
  const u = db.users.find(x => x.id === s.userId);
  return u ? publicUser(u) : null;
}

function publicUser(u) {
  return { id: u.id, email: u.email, displayName: u.displayName, role: u.role, mfaEnabled: !!u.mfaEnabled, createdAt: u.createdAt, lastLoginAt: u.lastLoginAt };
}

function hasPermission(user, permission) {
  if (!user || !user.role) return false;
  const role = ROLES[user.role];
  if (!role) return false;
  if (role.permissions.includes('*')) return true;
  return role.permissions.includes(permission);
}

// ===== Team management =====
function listUsers(actingUserId) {
  const db = loadUsers();
  const acting = db.users.find(u => u.id === actingUserId);
  if (!acting) return { ok: false, reason: 'Utente chiamante non trovato' };
  if (!hasPermission(acting, 'users.manage') && acting.role !== 'owner') return { ok: false, reason: 'Permesso negato' };
  return { ok: true, users: db.users.map(publicUser) };
}

function addUser(actingUserId, payload) {
  const db = loadUsers();
  const acting = db.users.find(u => u.id === actingUserId);
  if (!hasPermission(acting, 'users.manage')) return { ok: false, reason: 'Permesso negato' };
  const { email, password, displayName, role } = payload || {};
  if (!isValidEmail(email)) return { ok: false, reason: 'Email non valida' };
  if (findUserByEmail(db, email)) return { ok: false, reason: 'Email gia\u0300 registrata' };
  if (!ROLES[role] || role === 'owner') return { ok: false, reason: 'Ruolo non valido' };
  const strength = passwordStrength(password);
  if (!strength.ok) return { ok: false, reason: 'Password debole: minimo 10 caratteri, con maiuscole, minuscole, numeri e simboli' };

  const now = new Date().toISOString();
  const newUser = {
    id: newUserId(),
    email: email.toLowerCase().trim(),
    displayName: displayName || email.split('@')[0],
    role,
    credentials: hashPassword(password),
    createdAt: now,
    updatedAt: now,
    lastLoginAt: null,
    failedAttempts: 0,
    lockedUntil: null,
    mfaEnabled: false,
    gdpr: { consentGiven: false, consentAt: null, dataRegion: 'EU', invitedBy: actingUserId }
  };
  db.users.push(newUser);
  saveUsers(db);
  auditLog({ type:'users.add', actor: actingUserId, targetUserId: newUser.id, role });
  return { ok: true, user: publicUser(newUser) };
}

function updateUserRole(actingUserId, targetUserId, newRole) {
  const db = loadUsers();
  const acting = db.users.find(u => u.id === actingUserId);
  const target = db.users.find(u => u.id === targetUserId);
  if (!hasPermission(acting, 'users.manage')) return { ok: false, reason: 'Permesso negato' };
  if (!target) return { ok: false, reason: 'Utente non trovato' };
  if (target.role === 'owner' && acting.role !== 'owner') return { ok: false, reason: 'Solo l\'owner puo\u0300 modificare un owner' };
  if (!ROLES[newRole]) return { ok: false, reason: 'Ruolo non valido' };
  if (newRole === 'owner' && acting.role !== 'owner') return { ok: false, reason: 'Solo l\'owner puo\u0300 promuovere a owner' };
  target.role = newRole;
  target.updatedAt = new Date().toISOString();
  saveUsers(db);
  auditLog({ type:'users.role-update', actor: actingUserId, targetUserId, newRole });
  return { ok: true, user: publicUser(target) };
}

function removeUser(actingUserId, targetUserId) {
  const db = loadUsers();
  const acting = db.users.find(u => u.id === actingUserId);
  const target = db.users.find(u => u.id === targetUserId);
  if (!hasPermission(acting, 'users.manage')) return { ok: false, reason: 'Permesso negato' };
  if (!target) return { ok: false, reason: 'Utente non trovato' };
  if (target.role === 'owner') return { ok: false, reason: 'Impossibile rimuovere owner' };
  db.users = db.users.filter(u => u.id !== targetUserId);
  saveUsers(db);
  // Kill all sessions of removed user
  const sdb = loadSessions();
  sdb.sessions = (sdb.sessions || []).filter(s => s.userId !== targetUserId);
  saveSessions(sdb);
  auditLog({ type:'users.remove', actor: actingUserId, targetUserId });
  return { ok: true };
}

function changePassword(userId, currentPassword, newPassword) {
  const db = loadUsers();
  const u = db.users.find(x => x.id === userId);
  if (!u) return { ok: false, reason: 'Utente non trovato' };
  if (!verifyPassword(currentPassword, u.credentials)) return { ok: false, reason: 'Password corrente errata' };
  const s = passwordStrength(newPassword);
  if (!s.ok) return { ok: false, reason: 'Password debole' };
  u.credentials = hashPassword(newPassword);
  u.updatedAt = new Date().toISOString();
  saveUsers(db);
  auditLog({ type:'users.password-change', userId });
  return { ok: true };
}

function resetPassword(actingUserId, targetUserId, newPassword) {
  const db = loadUsers();
  const acting = db.users.find(u => u.id === actingUserId);
  const target = db.users.find(u => u.id === targetUserId);
  if (!hasPermission(acting, 'users.manage')) return { ok: false, reason: 'Permesso negato' };
  if (!target) return { ok: false, reason: 'Utente non trovato' };
  const s = passwordStrength(newPassword);
  if (!s.ok) return { ok: false, reason: 'Password debole' };
  target.credentials = hashPassword(newPassword);
  target.updatedAt = new Date().toISOString();
  target.failedAttempts = 0;
  target.lockedUntil = null;
  saveUsers(db);
  auditLog({ type:'users.reset-password', actor: actingUserId, targetUserId });
  return { ok: true };
}

module.exports = {
  ROLES,
  ensureAdminBootstrap,
  login, logout, currentUser,
  getSession, destroySession,
  hasPermission,
  listUsers, addUser, updateUserRole, removeUser,
  changePassword, resetPassword,
  hashPassword, verifyPassword,
  passwordStrength, isValidEmail,
  publicUser
};
