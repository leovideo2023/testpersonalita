# CONCEPT - SentinelPro

## Nome del Prodotto
**SentinelPro** — Piattaforma Desktop per Penetration Testing e Consulenza Cybersecurity

## Vision
Creare la **migliore app desktop al mondo** per professionisti della cybersecurity, consulenti, auditor e team IT che hanno bisogno di uno strumento **all-in-one, non distruttivo e legalmente sicuro** per:
- Analizzare la postura di sicurezza di un dominio/sito web
- Identificare vulnerabilità reali senza danneggiare il target
- Generare report professionali per i clienti
- Fornire best practice attuabili per prevenire attacchi

## Mission
Democratizzare il penetration testing etico rendendolo:
- **Accessibile**: basta inserire un dominio, SentinelPro fa il resto
- **Sicuro**: solo tecniche passive, OSINT e probing RFC-compliant — nessun exploit, nessun DoS, nessun payload malevolo
- **Professionale**: report in stile enterprise (PDF/HTML/DOCX) pronti per essere consegnati al cliente
- **Educativo**: per ogni finding, spiega il rischio, la CWE/CVE correlata e la remediation

## Principi Fondamentali (Pilastri)

### 1. NON-DESTRUCTIVE BY DESIGN
Ogni modulo è progettato per NON causare danni:
- Nessun flood, nessun brute-force, nessun exploit attivo
- Solo richieste HTTP/DNS/TLS standard (indistinguibili da traffico legittimo)
- Rate limiting integrato (max N req/s configurabile, default conservativo)
- Blacklist automatica di endpoint sensibili (login, admin, API write)

### 2. ETHICAL & LEGAL FIRST
- Scope explicit: l'utente deve dichiarare di avere autorizzazione
- Audit log di ogni azione intrapresa (per catena di custodia)
- Warning chiari prima di ogni scansione
- Compliance con GDPR, NIS2, ISO 27001

### 3. ENTERPRISE-GRADE REPORTING
- Report brandizzabili con logo del consulente
- Classificazione severity CVSS 3.1
- Executive summary + technical deep-dive
- Remediation roadmap prioritizzata
- Export PDF / HTML / DOCX / JSON

### 4. KNOWLEDGE-DRIVEN
- Database CVE/CWE integrato (NVD, MITRE)
- Mapping OWASP Top 10, SANS 25, MITRE ATT&CK
- Best practices CIS, NIST CSF 2.0, ISO 27002

## Target Audience

| Persona | Pain Point | Valore SentinelPro |
|---------|-----------|--------------------|
| **Consulente Freelance Cybersec** | Perde tempo tra 10+ tool separati | Tutto in un'app, report pronto in 15 min |
| **IT Manager PMI** | Non sa da dove iniziare | Wizard guidato + linguaggio chiaro |
| **Red Team Junior** | Vuole imparare senza rompere | Sandbox sicura con spiegazioni |
| **DPO / Compliance Officer** | Deve dimostrare due-diligence | Report ISO/NIST-aligned |
| **MSP (Managed Service Provider)** | Offre audit ricorrenti | Scan schedulate + diff storico |

## Funzionalità Core (MVP)

### A. RECONNAISSANCE (Passive)
1. **DNS Intelligence**: A, AAAA, MX, NS, TXT, CAA, SRV, SOA
2. **WHOIS Lookup**: owner, registrar, scadenza, privacy status
3. **Subdomain Enumeration**: via CT logs (crt.sh), passive DNS
4. **Reverse DNS**: range IP dell'organizzazione
5. **ASN & BGP Info**: provider, peering
6. **OSINT**: email pubbliche, tecnologie esposte, leak noti

### B. WEB SECURITY AUDIT
7. **HTTP Security Headers**: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
8. **TLS/SSL Analysis**: versione protocollo, cipher suite, forward secrecy, cert chain, HPKP, OCSP stapling, scadenza
9. **Cookie Security**: Secure, HttpOnly, SameSite, scope
10. **CORS Misconfiguration**: origin wildcard, credentials leak
11. **Tech Stack Fingerprinting**: CMS, framework, server, librerie (con versioni → match CVE)
12. **Exposed Files**: robots.txt, sitemap.xml, .git/, .env, backup files, .DS_Store
13. **Directory Listing**: detection passive
14. **Clickjacking**: verifica X-Frame-Options/CSP frame-ancestors
15. **Mixed Content**: HTTP resources on HTTPS pages

### C. EMAIL SECURITY
16. **SPF Record Audit**: presence, syntax, include chain, soft/hard fail
17. **DKIM Verification**: selettori comuni
18. **DMARC Policy**: p=none/quarantine/reject, rua/ruf, aspect align
19. **BIMI Record**: branding email
20. **MTA-STS & TLS-RPT**: trasporto sicuro

### D. NETWORK SURFACE
21. **Port Discovery (light)**: top 100 TCP via banner grabbing non-intrusivo
22. **Service Fingerprinting**: versione servizio → match CVE
23. **IPv6 Reachability**
24. **CDN / WAF Detection**: Cloudflare, Akamai, AWS Shield, etc.

### E. COMPLIANCE & BEST PRACTICES
25. **GDPR Checklist**: cookie banner, privacy policy link, data retention hints
26. **Accessibility (WCAG)**: quick check (correlato a sicurezza UX)
27. **Performance Hints** (security-relevant: es. mancanza CDN = rischio DDoS)

### F. VULNERABILITY CORRELATION
28. **CVE Matching**: per ogni tecnologia rilevata → lista CVE con CVSS
29. **Known Breach DB** (Have I Been Pwned API): email aziendali compromesse
30. **Typosquatting Domain Check**: domini simili registrati

### G. REPORTING ENGINE
31. **Executive Summary** (1 pagina, business language)
32. **Technical Findings** (dettagliato, con evidenze/screenshot)
33. **Risk Matrix** (Likelihood × Impact)
34. **Remediation Roadmap** (priorità Critical/High/Medium/Low + effort estimate)
35. **Appendix**: raw scan output, timeline, metodologia

## Tecnologia & Architettura

### Stack
- **Framework Desktop**: Electron (Windows / macOS / Linux)
- **UI**: HTML5 + CSS3 moderno (dark theme professionale) + vanilla JS reattivo
- **Backend locale**: Node.js (nessun dato esce dalla macchina salvo chiamate API pubbliche esplicite)
- **Storage**: SQLite locale per cronologia scan e delta
- **Report**: HTML → PDF tramite stampa nativa Electron

### Security by Design
- Sandbox renderer (contextIsolation: true, nodeIntegration: false)
- Preload bridge tipizzato (IPC sicuro)
- CSP restrittiva sulla UI
- Nessuna telemetria
- Nessun dato inviato a server remoti (eccetto API pubbliche opt-in: crt.sh, HIBP, NVD)

## Differentiators — Perché SentinelPro è "la migliore app al mondo"

1. **ZERO-CONFIG**: inserisci dominio, clicca Scan. Nessun setup di tool esterni.
2. **LEGAL SHIELD**: consent form integrato, audit log, scope enforcement
3. **BEAUTIFUL UX**: dashboard stile SOC (Security Operations Center)
4. **SMART CORRELATION**: non elenca findings, li **correla** (es. "tecnologia X versione Y → CVE-2024-ZZZZ → exploit pubblico → rischio CRITICAL")
5. **DELTA SCANNING**: confronta scan storici ("cosa è cambiato dal mese scorso?")
6. **BRANDABLE REPORTS**: il consulente mette logo, colori e consegna al cliente
7. **KNOWLEDGE EMBEDDED**: ogni finding spiega *cosa*, *perché*, *come risolvere*
8. **OFFLINE-FIRST**: funziona senza internet per analisi di dati già raccolti
9. **MULTI-LINGUA**: IT, EN (espandibile)
10. **OPEN STANDARDS**: export JSON per integrazione con SIEM/GRC

## Roadmap (Vision)

- **v1.0 (MVP)**: moduli A-G sopra elencati
- **v1.5**: scan scheduling, notifiche email, multi-target portfolio
- **v2.0**: collaboration (team), cloud sync opzionale E2E encrypted
- **v2.5**: AI-assisted remediation (suggerimenti config specifici)
- **v3.0**: integrazione con ticketing (Jira, ServiceNow)

## Slogan
> **"Vedi quello che vedono gli attaccanti. Prima di loro."**
