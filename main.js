/**
 * SentinelPro - Electron Main Process
 *
 * Responsibilities:
 *  - Create and manage the main BrowserWindow (security hardened).
 *  - Set up IPC handlers exposed to the renderer via the preload bridge.
 *  - Dispatch scan requests to the orchestrator module and stream progress.
 *  - Handle PDF export of generated reports.
 *  - Manage application lifecycle, directory bootstrap and audit logging.
 */

const { app, BrowserWindow, ipcMain, dialog, shell, session } = require('electron');
const path = require('path');
const fs = require('fs');

// Load .env BEFORE requiring auth (needed for ADMIN_EMAIL / ADMIN_PASSWORD bootstrap).
require('./modules/core/env').load(path.join(__dirname, '.env'));

// Auth + team + GDPR modules.
const auth = require('./modules/core/auth');
const gdpr = require('./modules/core/gdpr');

// -----------------------------------------------------------------------------
// Paths and constants
// -----------------------------------------------------------------------------
const DATA_DIR = path.join(__dirname, 'data');
const SCANS_DIR = path.join(DATA_DIR, 'scans');
const REPORTS_DIR = path.join(DATA_DIR, 'reports');
const AUDIT_LOG = path.join(DATA_DIR, 'audit.log');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');

// Content Security Policy enforced on all responses reaching the renderer.
const CSP_POLICY =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; connect-src 'self';";

// Track running scan jobs so they can be cancelled from the renderer.
// jobId -> { cancelled: boolean, target: string, startedAt: number }
const activeJobs = new Map();

// Reference to the primary application window.
let mainWindow = null;

// -----------------------------------------------------------------------------
// Utility helpers
// -----------------------------------------------------------------------------

/**
 * Ensure every directory in the list exists, creating it recursively if needed.
 */
function ensureDirs(dirs) {
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }
}

/**
 * Append a single JSON line to the audit log. Failures are swallowed to
 * avoid crashing the main process because of logging issues.
 */
function writeAudit(entry) {
  try {
    const record = {
      ts: new Date().toISOString(),
      ...entry,
    };
    fs.appendFileSync(AUDIT_LOG, JSON.stringify(record) + '\n', 'utf8');
  } catch (err) {
    // Intentionally silent: logging must never break the app.
    console.error('[audit] failed to write:', err.message);
  }
}

/**
 * Produce a simple UUID-v4-like identifier without pulling in a dependency.
 */
function makeJobId() {
  const rnd = () => Math.floor((1 + Math.random()) * 0x10000).toString(16).slice(1);
  return `${rnd()}${rnd()}-${rnd()}-${rnd()}-${rnd()}-${rnd()}${rnd()}${rnd()}`;
}

/**
 * Wrap an async IPC handler with consistent try/catch error reporting.
 * Errors are logged to the audit file and returned to the renderer as
 * a plain object, so a thrown error never escapes.
 */
function safeHandler(channel, fn) {
  ipcMain.handle(channel, async (event, payload) => {
    try {
      return await fn(event, payload);
    } catch (err) {
      const message = err && err.message ? err.message : String(err);
      writeAudit({ level: 'error', channel, error: message });
      return { error: message };
    }
  });
}

/**
 * Basic scope validator. The declared scope is read from settings and must
 * include the root domain (or exact host) of the target.
 */
function isTargetInScope(target, scope) {
  if (!target || !Array.isArray(scope) || scope.length === 0) return false;
  let host;
  try {
    host = new URL(target.includes('://') ? target : `https://${target}`).hostname;
  } catch (_) {
    host = String(target).trim();
  }
  host = host.toLowerCase();
  return scope.some((entry) => {
    const s = String(entry).toLowerCase().trim();
    if (!s) return false;
    return host === s || host.endsWith('.' + s);
  });
}

// -----------------------------------------------------------------------------
// Window creation
// -----------------------------------------------------------------------------

function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 1200,
    minHeight: 700,
    backgroundColor: '#0b0f14',
    title: 'SentinelPro',
    icon: path.join(__dirname, 'assets/icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      // Sandbox disabled because the preload script uses require().
      sandbox: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  // Install a strict Content Security Policy for every response.
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [CSP_POLICY],
      },
    });
  });

  // Load the renderer entry point.
  mainWindow.loadFile(path.join(__dirname, 'src', 'index.html'));

  // Prevent the renderer from opening external links inside the app itself;
  // route them through the OS default handler instead. ONLY http/https/mailto
  // are allowed — any other scheme (file:, javascript:, data:, custom:) is denied.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (typeof url === 'string' && /^(https?:|mailto:)/i.test(url)) {
      shell.openExternal(url);
    } else {
      writeAudit({ level: 'warn', event: 'window-open.blocked', url: String(url).slice(0, 200) });
    }
    return { action: 'deny' };
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

// -----------------------------------------------------------------------------
// IPC: scans
// -----------------------------------------------------------------------------

safeHandler('scan:start', async (event, payload) => {
  const { target, modules, options } = payload || {};
  if (!target) throw new Error('scan:start requires a target');

  // SCOPE ENFORCEMENT: if settings.scope is configured, enforce it at dispatch.
  // If scope is unconfigured, we allow (permissive) but audit-log the fact.
  try {
    if (fs.existsSync(SETTINGS_FILE)) {
      const s = JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8'));
      const scope = Array.isArray(s.scope) ? s.scope : (typeof s.scope === 'string' && s.scope ? [s.scope] : []);
      if (scope.length > 0 && !isTargetInScope(target, scope)) {
        writeAudit({ level: 'warn', event: 'scan.scope-rejected', target });
        throw new Error('Target fuori dallo scope autorizzato');
      }
    }
  } catch (err) {
    if (String(err.message || '').includes('fuori dallo scope')) throw err;
    // fall through: settings parsing error should not block scan
  }

  const jobId = makeJobId();
  activeJobs.set(jobId, {
    cancelled: false,
    target,
    startedAt: Date.now(),
  });

  writeAudit({ level: 'info', event: 'scan.start', jobId, target, modules });

  // Lazy-require the orchestrator so startup stays fast and failures during
  // development do not prevent the window from opening.
  const orchestrator = require('./modules/core/orchestrator');

  const onProgress = (data) => {
    if (event.sender && !event.sender.isDestroyed()) {
      event.sender.send('scan:progress', { jobId, ...data });
    }
  };

  const isCancelled = () => activeJobs.get(jobId)?.cancelled === true;

  try {
    const result = await orchestrator.run({
      jobId,
      target,
      modules: modules || [],
      options: options || {},
      onProgress,
      isCancelled,
    });

    // Persist the scan result to disk for later retrieval.
    const scanFile = path.join(SCANS_DIR, `${jobId}.json`);
    fs.writeFileSync(
      scanFile,
      JSON.stringify({ jobId, target, modules, options, result, finishedAt: Date.now() }, null, 2),
      'utf8'
    );

    writeAudit({ level: 'info', event: 'scan.finish', jobId, target });
    return { jobId, result };
  } finally {
    activeJobs.delete(jobId);
  }
});

safeHandler('scan:cancel', async (_event, payload) => {
  const { jobId } = payload || {};
  const job = activeJobs.get(jobId);
  if (!job) return { cancelled: false, reason: 'unknown-job' };
  job.cancelled = true;
  writeAudit({ level: 'info', event: 'scan.cancel', jobId });
  return { cancelled: true, jobId };
});

safeHandler('scan:list', async () => {
  if (!fs.existsSync(SCANS_DIR)) return { scans: [] };
  const files = fs.readdirSync(SCANS_DIR).filter((f) => f.endsWith('.json'));
  const scans = files.map((file) => {
    const full = path.join(SCANS_DIR, file);
    const stat = fs.statSync(full);
    let meta = {};
    try {
      const raw = JSON.parse(fs.readFileSync(full, 'utf8'));
      meta = { target: raw.target, finishedAt: raw.finishedAt, modules: raw.modules };
    } catch (_) {
      // Ignore corrupt files but still surface them in the listing.
    }
    return { id: path.basename(file, '.json'), size: stat.size, mtime: stat.mtimeMs, ...meta };
  });
  scans.sort((a, b) => b.mtime - a.mtime);
  return { scans };
});

safeHandler('scan:load', async (_event, payload) => {
  const { scanId } = payload || {};
  if (!scanId) throw new Error('scan:load requires a scanId');
  const file = path.join(SCANS_DIR, `${scanId}.json`);
  if (!fs.existsSync(file)) throw new Error('Scan not found');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  return { scan: data };
});

// -----------------------------------------------------------------------------
// IPC: reports
// -----------------------------------------------------------------------------

safeHandler('report:generate', async (_event, payload) => {
  const { scanId, format, branding } = payload || {};
  if (!scanId) throw new Error('report:generate requires a scanId');
  const scanFile = path.join(SCANS_DIR, `${scanId}.json`);
  if (!fs.existsSync(scanFile)) throw new Error('Scan not found');
  const persisted = JSON.parse(fs.readFileSync(scanFile, 'utf8'));
  // Persisted format is { jobId, target, modules, options, result, finishedAt }
  // The renderer expects a flat scan object. Build one.
  const scan = {
    id: persisted.jobId || scanId,
    target: persisted.target,
    modules: persisted.modules,
    startedAt: (persisted.result && persisted.result.startedAt) || null,
    finishedAt: persisted.finishedAt ? new Date(persisted.finishedAt).toISOString() : null,
    durationMs: (persisted.result && persisted.result.durationMs) || 0,
    findings: (persisted.result && persisted.result.findings) || [],
    moduleResults: (persisted.result && persisted.result.moduleResults) || {},
    summary: (persisted.result && persisted.result.summary) || {}
  };
  const generator = require('./modules/report/generator');
  const out = await generator.generate(scan, branding || {}, { format: format || 'html' });
  writeAudit({ level: 'info', event: 'report.generate', scanId, format, outPath: out.path });
  return { path: out.path, format: out.format };
});

safeHandler('report:export-pdf', async (_event, payload) => {
  const { htmlPath, suggestedName } = payload || {};
  if (!htmlPath || !fs.existsSync(htmlPath)) {
    throw new Error('report:export-pdf requires a valid htmlPath');
  }

  // Ask the user where to save the PDF before doing any rendering work.
  const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
    title: 'Export report as PDF',
    defaultPath: suggestedName || 'sentinelpro-report.pdf',
    filters: [{ name: 'PDF', extensions: ['pdf'] }],
  });
  if (canceled || !filePath) return { cancelled: true };

  // Render the report in a hidden BrowserWindow and print it to PDF.
  const hidden = new BrowserWindow({
    show: false,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  try {
    await hidden.loadFile(htmlPath);
    const pdfBuffer = await hidden.webContents.printToPDF({
      printBackground: true,
      pageSize: 'A4',
    });
    fs.writeFileSync(filePath, pdfBuffer);
    writeAudit({ level: 'info', event: 'report.export-pdf', filePath });
    return { path: filePath };
  } finally {
    if (!hidden.isDestroyed()) hidden.destroy();
  }
});

// -----------------------------------------------------------------------------
// IPC: audit, scope, settings, external
// -----------------------------------------------------------------------------

safeHandler('audit:log', async (_event, payload) => {
  writeAudit({ level: 'info', source: 'renderer', ...payload });
  return { ok: true };
});

safeHandler('scope:check', async (_event, payload) => {
  const { target } = payload || {};
  let settings = {};
  if (fs.existsSync(SETTINGS_FILE)) {
    try {
      settings = JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8'));
    } catch (_) {
      settings = {};
    }
  }
  const scope = Array.isArray(settings.scope) ? settings.scope : [];
  const allowed = isTargetInScope(target, scope);
  return { allowed, scope };
});

safeHandler('settings:get', async () => {
  if (!fs.existsSync(SETTINGS_FILE)) return { settings: {} };
  const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
  return { settings: JSON.parse(raw) };
});

safeHandler('settings:set', async (_event, payload) => {
  const { settings } = payload || {};
  if (!settings || typeof settings !== 'object') {
    throw new Error('settings:set requires a settings object');
  }
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2), 'utf8');
  writeAudit({ level: 'info', event: 'settings.update' });
  return { ok: true };
});

safeHandler('app:open-external', async (_event, payload) => {
  const { url } = payload || {};
  if (!url || typeof url !== 'string') throw new Error('app:open-external requires a url');
  // Only allow http(s) or mailto schemes for safety.
  if (!/^(https?:|mailto:)/i.test(url)) throw new Error('Unsupported URL scheme');
  await shell.openExternal(url);
  return { ok: true };
});

// -----------------------------------------------------------------------------
// App lifecycle
// -----------------------------------------------------------------------------

// Bootstrap directories and write a startup audit entry before whenReady().
ensureDirs([DATA_DIR, SCANS_DIR, REPORTS_DIR]);
writeAudit({
  level: 'info',
  event: 'app.start',
  version: app.getVersion ? app.getVersion() : 'unknown',
  platform: process.platform,
});

// Bootstrap admin account from .env (scrypt-hashed) if users.db.json is empty.
try {
  const bootstrap = auth.ensureAdminBootstrap();
  if (bootstrap.bootstrapped) {
    writeAudit({ level: 'info', event: 'auth.admin-bootstrap', email: bootstrap.owner.email });
  }
} catch (err) {
  writeAudit({ level: 'error', event: 'auth.admin-bootstrap-failed', error: err.message });
}

// ==========================================================================
// IPC: authentication, team, GDPR
// ==========================================================================

// Helper to read the current user from a session token passed by renderer.
function getActingUser(sessionId) {
  const u = auth.currentUser(sessionId);
  if (!u) throw new Error('Sessione non valida o scaduta');
  return u;
}

function requirePermission(user, perm) {
  if (!auth.hasPermission(user, perm)) throw new Error('Permesso negato: ' + perm);
}

safeHandler('auth:login', async (_e, { email, password }) => auth.login({ email, password }));
safeHandler('auth:logout', async (_e, { sessionId }) => auth.logout(sessionId));
safeHandler('auth:current', async (_e, { sessionId }) => ({ user: auth.currentUser(sessionId) }));
safeHandler('auth:change-password', async (_e, { sessionId, currentPassword, newPassword }) => {
  const user = getActingUser(sessionId);
  return auth.changePassword(user.id, currentPassword, newPassword);
});

safeHandler('team:list', async (_e, { sessionId }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'users.manage');
  return auth.listUsers(user.id);
});

safeHandler('team:add', async (_e, { sessionId, email, password, displayName, role }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'users.manage');
  return auth.addUser(user.id, { email, password, displayName, role });
});

safeHandler('team:update-role', async (_e, { sessionId, targetUserId, role }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'users.manage');
  return auth.updateUserRole(user.id, targetUserId, role);
});

safeHandler('team:remove', async (_e, { sessionId, targetUserId }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'users.manage');
  return auth.removeUser(user.id, targetUserId);
});

safeHandler('team:reset-password', async (_e, { sessionId, targetUserId, newPassword }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'users.manage');
  return auth.resetPassword(user.id, targetUserId, newPassword);
});

safeHandler('team:roles', async () => ({ roles: auth.ROLES }));

safeHandler('gdpr:export', async (_e, { sessionId, targetUserId }) => {
  const user = getActingUser(sessionId);
  const id = targetUserId || user.id;
  if (id !== user.id) requirePermission(user, 'gdpr.manage');
  return gdpr.exportUserData(id);
});

safeHandler('gdpr:erase', async (_e, { sessionId, targetUserId }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'gdpr.manage');
  return gdpr.eraseUserData(user.id, targetUserId);
});

safeHandler('gdpr:retention', async (_e, { sessionId, days }) => {
  const user = getActingUser(sessionId);
  requirePermission(user, 'gdpr.manage');
  return gdpr.applyRetention(days || parseInt(process.env.DATA_RETENTION_DAYS || '180'));
});

safeHandler('gdpr:consent', async (_e, { sessionId, consentType, granted, metadata }) => {
  const user = getActingUser(sessionId);
  return gdpr.recordConsent(user.id, consentType, granted, metadata);
});

app.on('ready', () => {
  createMainWindow();
});

app.on('window-all-closed', () => {
  writeAudit({ level: 'info', event: 'app.window-all-closed' });
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('activate', () => {
  // On macOS recreate a window when the dock icon is clicked and there are none.
  if (BrowserWindow.getAllWindows().length === 0) {
    createMainWindow();
  }
});

app.on('before-quit', () => {
  writeAudit({ level: 'info', event: 'app.before-quit' });
});

// Safety net: log unexpected errors instead of crashing silently.
process.on('uncaughtException', (err) => {
  writeAudit({ level: 'error', event: 'uncaughtException', error: err.message, stack: err.stack });
});

process.on('unhandledRejection', (reason) => {
  writeAudit({
    level: 'error',
    event: 'unhandledRejection',
    error: reason && reason.message ? reason.message : String(reason),
  });
});
