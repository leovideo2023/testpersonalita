# PRD - SentinelPro v1.0

**Product Requirements Document — Desktop Penetration Testing Platform**
Documento versione 1.0 · Linguaggio: Italiano · Aggiornato: 2026-04-13

---

## 1. Executive Summary

SentinelPro e\u0300 un'applicazione desktop cross-platform (Electron) dedicata a **consulenti di cybersecurity, DPO, auditor e team IT** che devono eseguire valutazioni **passive, non distruttive e legalmente difendibili** della postura di sicurezza di domini e servizi web. L'utente inserisce un dominio, sceglie i moduli da eseguire e riceve un report professionale brandizzabile (PDF/HTML/DOCX/JSON) pronto per il cliente.

Valore di business:
- Ridurre del 70% il tempo medio per un audit esterno base (da ~8h a ~15 minuti).
- Ridurre la soglia d'ingresso per PMI che oggi non possono permettersi audit ricorrenti.
- Fornire un **legal shield** integrato (consenso, scope, audit log) contro rischi di contestazione.

## 2. Obiettivi di Business (KPI)

| KPI | Target anno 1 |
|---|---|
| Scansioni generate/mese (media utente) | \u2265 20 |
| Tempo medio end-to-end scan + report | < 20 min |
| NPS utenti professionali | \u2265 50 |
| Report accettati senza rework dal cliente | \u2265 85% |
| Findings falsi positivi segnalati | < 10% |
| Downtime cliente dovuto a scan SentinelPro | 0 |
| Incidenti di data-breach sulla piattaforma | 0 |

## 3. Scope

### In-Scope (v1.0)
- Reconnaissance passiva (DNS, WHOIS, CT logs, ASN)
- Audit HTTP security headers, TLS/SSL, cookies, CORS
- Tech fingerprinting + CVE correlation (NVD)
- Email security (SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT)
- Port discovery TCP-connect top-100 con banner grab
- Exposed files check (RFC 9116, .git, .env, backup)
- Reporting professionale (HTML, PDF, JSON)
- Dashboard dedicata con autenticazione admin
- Team management con RBAC (owner/admin/analyst/auditor/viewer)
- GDPR data export, erasure, retention, consent tracking
- Audit log append-only con JSON-Lines

### Out-of-Scope (v1.0)
- Exploit attivi (SQLi, XSS live, RCE)
- Brute-force credentials
- Denial of Service / stress-test
- Social engineering / phishing simulati
- Modifica/upload su target
- Test interni autenticati (futura v2.0)

## 4. User Stories (core)

| # | Come (persona) | voglio | per (beneficio) |
|---|---|---|---|
| US-01 | Consulente | inserire un dominio e ottenere un report in 15 min | massimizzare margine sui progetti |
| US-02 | IT Manager PMI | capire se il mio sito ha vulnerabilita\u0300 note | evitare incidenti senza assumere esperti |
| US-03 | Red Team Junior | imparare cosa cercare in un audit | crescere professionalmente senza rompere target reali |
| US-04 | DPO | dimostrare due-diligence GDPR | documentare compliance in audit interno |
| US-05 | MSP | offrire audit ricorrenti a clienti | generare revenue ricorrente |
| US-06 | Admin | creare account per analisti | gestire il team in sicurezza |
| US-07 | Admin | revocare un account | applicare offboarding rapido |
| US-08 | Analyst | avviare scan autorizzata | eseguire il proprio lavoro |
| US-09 | Auditor | consultare storico senza modificare | attivita\u0300 di verifica indipendente |
| US-10 | Utente | esportare i miei dati personali | esercitare diritto GDPR art. 15 |
| US-11 | Utente | richiedere cancellazione dati | esercitare diritto GDPR art. 17 |
| US-12 | Owner | vedere audit log completo | rispondere a richieste di compliance |
| US-13 | Consulente | personalizzare logo sul report | consegnare output brandizzato |
| US-14 | Consulente | confrontare scan nel tempo | mostrare miglioramenti al cliente |
| US-15 | Consulente | filtrare findings per severity | prioritizzare remediation |

## 5. Requisiti Funzionali (estratto)

### Autenticazione (FR-AUTH)
- FR-AUTH-01: login email + password con hashing scrypt (N=16384, r=8, p=1, keylen=64)
- FR-AUTH-02: bootstrap admin al primo avvio da variabili `.env` `ADMIN_EMAIL`, `ADMIN_PASSWORD`
- FR-AUTH-03: session token random 24 byte, TTL 8h
- FR-AUTH-04: lockout dopo 5 tentativi falliti, per 15 minuti
- FR-AUTH-05: password policy minimo 10 caratteri con 4 classi su 5
- FR-AUTH-06: change password con verifica della password corrente
- FR-AUTH-07: invalidazione sessioni utente su remove

### Team & RBAC (FR-TEAM)
- FR-TEAM-01: ruoli owner, admin, analyst, auditor, viewer
- FR-TEAM-02: permessi granulari (scan.run, scan.view, report.generate, users.manage, audit.view, gdpr.manage)
- FR-TEAM-03: solo owner puo\u0300 promuovere/demote owner
- FR-TEAM-04: owner non puo\u0300 essere eliminato
- FR-TEAM-05: reset password da parte di admin
- FR-TEAM-06: ogni variazione tracciata su audit log

### Scansione (FR-SCAN)
- FR-SCAN-01..12: vedi CONCEPT.md per l'elenco moduli
- FR-SCAN-13: dichiarazione di autorizzazione obbligatoria prima dello scan
- FR-SCAN-14: rate limit configurabile, default 10 req/s
- FR-SCAN-15: cancel in-flight
- FR-SCAN-16: persist su disco in formato JSON

### Reporting (FR-REP)
- FR-REP-01: HTML self-contained stampa-ready (A4)
- FR-REP-02: PDF via `webContents.printToPDF`
- FR-REP-03: JSON export machine-readable
- FR-REP-04: branding (logo, colore, consulente, cliente)
- FR-REP-05: executive summary + risk matrix + roadmap + glossario

### GDPR (FR-GDPR)
- FR-GDPR-01: export dati personali art. 15
- FR-GDPR-02: erasure art. 17 (pseudonymization)
- FR-GDPR-03: consent tracking con timestamp
- FR-GDPR-04: retention policy applicabile in batch
- FR-GDPR-05: audit log conservato per legitimate interest

## 6. Requisiti Non Funzionali

- **Performance**: scan completa 12 moduli < 5 min su target medio
- **Affidabilita\u0300**: resilienza a API esterna (crt.sh, NVD) non disponibile
- **Sicurezza**: sandbox Electron con contextIsolation=true, nodeIntegration=false, CSP restrittiva
- **Usabilita\u0300**: wizard guidato per primo utilizzo, linguaggio non-tecnico nei report executive
- **Localizzazione**: IT/EN
- **Accessibilita\u0300**: WCAG 2.1 AA (skip-link, focus-visible, ARIA roles, prefers-reduced-motion, prefers-contrast)

## 7. Requisiti di Sicurezza

- Hashing password: scrypt con salt per-utente
- Session token: 24 byte random da `crypto.randomBytes`
- Timing-safe compare per hash verification
- Write atomici `.tmp` + rename su users.db.json
- File permissions 0600 su dati sensibili
- CSP: `default-src 'self'` ovunque
- Nessuna telemetria esterna
- .env escluso da git

## 8. UX/UI Requirements

- Dark theme SOC-style, alta densita\u0300 informativa
- Sidebar navigation con 8 view principali
- Wizard a 5 step per nuova scansione
- Live progress con finding in tempo reale
- Filtri severity / module / testo sui risultati
- Tastiera-first navigation (WCAG)

## 9. Architettura

- **Electron main**: lifecycle, IPC, file I/O, orchestrator
- **Preload**: bridge sicuro `window.sentinel.*`
- **Renderer**: vanilla JS, nessun framework
- **Moduli scan**: 12 + core (orchestrator/audit/scope/env/auth/gdpr)
- **Report engine**: template.js + generator.js
- **Storage**: JSON files (users, sessions, scans, settings) + audit.log JSONL

## 10. Integrazioni Esterne

| Servizio | Scopo | Opt-in |
|---|---|---|
| crt.sh | Subdomain via CT logs | si\u0300 |
| hackertarget.com | Passive DNS fallback | si\u0300 |
| NVD API v2 | CVE correlation | si\u0300 |
| HIBP (opz.) | Email breach check | si\u0300 |

Nessun servizio esterno viene chiamato senza azione utente esplicita.

## 11. Data Model

- **User**: id, email, displayName, role, credentials {salt, hash, algo, params}, createdAt, lastLoginAt, failedAttempts, lockedUntil, mfaEnabled, gdpr {consents[], dataRegion}
- **Session**: id, userId, createdAt, expiresAt, ua
- **Scan**: jobId, target, modules[], options{}, result{findings[], moduleResults{}, summary{}, errors[]}, finishedAt
- **Finding**: id, module, title, severity, cvss, description, evidence, remediation, references[], categories[]
- **Report**: path, format, scanId, generatedAt, branding{}

## 12. Compliance

- **GDPR**: art. 15 (accesso), art. 17 (oblio), art. 25 (privacy by design), art. 32 (sicurezza)
- **NIS2**: logging, incident response, risk assessment
- **ISO 27001/27002**: access control (A.9), crittografia (A.10), logging (A.12.4)
- **OWASP ASVS L2**: applicable controls
- **MITRE ATT&CK**: tecniche mappabili nella knowledge base

## 13. Modello di Licenza

- **Free/Community**: moduli base, 1 utente, 10 scan/mese
- **Pro**: tutti i moduli, multi-utente, scan illimitate, branding
- **Enterprise**: SSO/SAML, on-prem, SLA

## 14. Metriche di Successo (Acceptance)

- [ ] Scan end-to-end < 5 min su dominio standard
- [ ] Report PDF renderizzato senza errori su Chromium
- [ ] Login + CRUD utenti + logout senza errori
- [ ] Tutti i moduli producono almeno 1 finding su target di test
- [ ] .env bootstrap idempotente

## 15. Piano di Rilascio

- **v1.0 (MVP)**: tutto il sopra
- **v1.1**: MFA TOTP, SSO via OIDC
- **v1.5**: scheduling + alert email
- **v2.0**: scan autenticato, cloud sync E2E
- **v2.5**: AI-assisted remediation

## 16. Rischi e Mitigazioni

| Rischio | Impatto | Mitigazione |
|---|---|---|
| Uso improprio (scan senza autorizzazione) | Legale | Consent form + audit log + scope gate |
| Rate limit da API pubblica | Funzionale | Cache locale + throttling + fallback |
| Falsi positivi | Reputazione | Verifica heuristica + soft-404 detection |
| Leak .env | Sicurezza | .gitignore + permessi 0600 + messaggistica |
| Vulnerabilita\u0300 in Electron | Sicurezza | auto-update, dipendenze minime |

## 17. Glossario

Vedi Appendice B dei report generati.
