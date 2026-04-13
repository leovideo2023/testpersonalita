// SentinelPro preload script
// Secure bridge between the sandboxed renderer and the main process.
// Exposes a minimal, typed API on window.sentinel via contextBridge.

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('sentinel', {
  // Scan lifecycle
  scan: {
    /**
     * Start a new scan job.
     * @param {object} payload - Scan configuration (target, profile, options).
     * @returns {Promise<{jobId: string}>} Identifier of the created scan job.
     */
    start: (payload) => ipcRenderer.invoke('scan:start', payload),

    /**
     * Cancel an in-flight scan job.
     * @param {string} jobId - Identifier of the scan job to cancel.
     * @returns {Promise<{ok: boolean}>} Cancellation result.
     */
    cancel: (jobId) => ipcRenderer.invoke('scan:cancel', { jobId }),

    /**
     * List all stored scans (completed and in-progress).
     * @returns {Promise<Array<object>>} Collection of scan summaries.
     */
    list: () => ipcRenderer.invoke('scan:list'),

    /**
     * Load a persisted scan by its identifier.
     * @param {string} scanId - Identifier of the scan to load.
     * @returns {Promise<object>} Full scan record including findings.
     */
    load: (scanId) => ipcRenderer.invoke('scan:load', { scanId }),

    /**
     * Subscribe to scan progress updates.
     * @param {(data: object) => void} cb - Callback invoked with progress payloads.
     * @returns {() => void} Unsubscribe function that removes the listener.
     */
    onProgress: (cb) => {
      const listener = (_, data) => cb(data);
      ipcRenderer.on('scan:progress', listener);
      return () => ipcRenderer.removeListener('scan:progress', listener);
    },

    /**
     * Subscribe to incremental finding events emitted by running scans.
     * @param {(data: object) => void} cb - Callback invoked with finding payloads.
     * @returns {() => void} Unsubscribe function that removes the listener.
     */
    onFinding: (cb) => {
      const listener = (_, data) => cb(data);
      ipcRenderer.on('scan:finding', listener);
      return () => ipcRenderer.removeListener('scan:finding', listener);
    }
  },

  // Reporting
  report: {
    /**
     * Generate an in-app report for a given scan.
     * @param {object} payload - Report options (scanId, template, filters).
     * @returns {Promise<object>} Generated report metadata and content.
     */
    generate: (payload) => ipcRenderer.invoke('report:generate', payload),

    /**
     * Export a report to PDF on disk.
     * @param {object} payload - Export options (scanId, destination, template).
     * @returns {Promise<{path: string}>} Absolute path to the written PDF.
     */
    exportPdf: (payload) => ipcRenderer.invoke('report:export-pdf', payload)
  },

  // Scope & audit
  scope: {
    /**
     * Verify that a target is within the authorized engagement scope.
     * @param {string} target - Hostname, IP, URL or CIDR to validate.
     * @returns {Promise<{allowed: boolean, reason?: string}>} Scope decision.
     */
    check: (target) => ipcRenderer.invoke('scope:check', { target })
  },

  audit: {
    /**
     * Append an entry to the tamper-evident audit log.
     * @param {object} entry - Structured audit entry (actor, action, context).
     * @returns {Promise<{id: string}>} Identifier of the persisted audit entry.
     */
    log: (entry) => ipcRenderer.invoke('audit:log', entry)
  },

  // Settings
  settings: {
    /**
     * Read the current application settings.
     * @returns {Promise<object>} Persisted settings object.
     */
    get: () => ipcRenderer.invoke('settings:get'),

    /**
     * Persist application settings.
     * @param {object} settings - Partial or full settings object to save.
     * @returns {Promise<object>} Stored settings after merge.
     */
    set: (settings) => ipcRenderer.invoke('settings:set', settings)
  },

  // ===== Authentication =====
  auth: {
    /** Login with email + password. */
    login: (payload) => ipcRenderer.invoke('auth:login', payload),
    /** Invalidate the current session. */
    logout: (sessionId) => ipcRenderer.invoke('auth:logout', { sessionId }),
    /** Fetch the user attached to a session id. */
    current: (sessionId) => ipcRenderer.invoke('auth:current', { sessionId }),
    /** Change current user's password. */
    changePassword: (payload) => ipcRenderer.invoke('auth:change-password', payload)
  },

  // ===== Team management (admin only) =====
  team: {
    list: (sessionId) => ipcRenderer.invoke('team:list', { sessionId }),
    add: (payload) => ipcRenderer.invoke('team:add', payload),
    updateRole: (payload) => ipcRenderer.invoke('team:update-role', payload),
    remove: (payload) => ipcRenderer.invoke('team:remove', payload),
    resetPassword: (payload) => ipcRenderer.invoke('team:reset-password', payload),
    roles: () => ipcRenderer.invoke('team:roles')
  },

  // ===== GDPR tools =====
  gdpr: {
    exportData: (payload) => ipcRenderer.invoke('gdpr:export', payload),
    eraseUser: (payload) => ipcRenderer.invoke('gdpr:erase', payload),
    applyRetention: (payload) => ipcRenderer.invoke('gdpr:retention', payload),
    recordConsent: (payload) => ipcRenderer.invoke('gdpr:consent', payload)
  },

  // External links
  /**
   * Open an external URL using the operating system's default handler.
   * @param {string} url - Absolute URL to open.
   * @returns {Promise<{ok: boolean}>} Result of the open operation.
   */
  openExternal: (url) => ipcRenderer.invoke('app:open-external', { url }),

  // Metadata
  /**
   * Electron runtime version powering the host application.
   * @returns {string} Electron version string.
   */
  version: () => process.versions.electron,

  /**
   * Host operating system platform identifier.
   * @returns {NodeJS.Platform} Platform string (e.g. "linux", "darwin", "win32").
   */
  platform: () => process.platform
});
