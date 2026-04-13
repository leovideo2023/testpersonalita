# SentinelPro - Manuale Utente

## 1. Introduzione
SentinelPro e\u0300 una piattaforma desktop di **Penetration Testing passivo** e consulenza di cybersecurity. Inserisci un dominio, esegui la scansione e consegna un report professionale al cliente.

## 2. Requisiti di Sistema
- Node.js 18+ (solo per sviluppo da sorgente)
- Windows 10/11, macOS 12+, Linux (X11/Wayland)
- 4 GB RAM minimi, 8 GB consigliati
- Connessione Internet per moduli crt.sh, NVD, passive DNS

## 3. Installazione
```bash
git clone https://github.com/leovideo2023/testpersonalita.git
cd testpersonalita
npm install
cp .env.example .env   # modifica credenziali admin
npm start              # sviluppo
npm run build          # pacchetti .exe / .dmg / .AppImage
```

## 4. Primo Avvio
1. Copia `.env.example` in `.env`
2. Imposta `ADMIN_EMAIL` e `ADMIN_PASSWORD`
3. Avvia l'app
4. Inserisci le credenziali nella schermata di login
5. Sei dentro come **Owner** con pieni poteri

Dopo il primo login, ti consigliamo di svuotare la password in chiaro dal `.env` (l'hash e\u0300 salvato in `data/users.db.json`).

## 5. Come eseguire un Penetration Test
1. **Login** con le tue credenziali
2. Clicca **Nuova Scansione**
3. **Step 1** - Inserisci il dominio (es. `example.com`)
4. **Step 2** - Conferma le 3 dichiarazioni di autorizzazione (obbligatorio)
5. **Step 3** - Seleziona i moduli (default: tutti)
6. **Step 4** - Configura rate limit (default 10 req/s, conservativo)
7. **Step 5** - Revisione e conferma
8. Monitora progress in tempo reale
9. Rivedi findings, applica filtri
10. Genera report (HTML/PDF/JSON)

## 6. Moduli disponibili
- **DNS Intelligence**: A/AAAA/MX/NS/TXT/CAA/SOA/DNSSEC, wildcard detection
- **WHOIS**: registrar, scadenza, lock, abuse contact
- **Subdomain Enumeration**: CT logs (crt.sh) + passive DNS + takeover detection
- **HTTP Security Headers**: HSTS, CSP, X-Frame, X-Content-Type, Referrer-Policy, Permissions-Policy, COOP/COEP
- **TLS/SSL Analysis**: protocolli, cipher, certificato, OCSP, hostname match
- **Tech Fingerprinting**: CMS, framework, server, librerie, CDN, WAF, analytics
- **Exposed Files**: .env, .git, backup, robots.txt, security.txt
- **Cookie Security**: Secure, HttpOnly, SameSite, __Host-/__Secure- prefix
- **CORS Audit**: origin reflection, wildcard, null, method permissivi
- **Email Security**: SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT
- **Port Discovery**: top-100 TCP, banner grab, high-risk ports
- **CVE Correlation**: NVD match su tecnologie con versione

## 7. Interpretazione Severity
- **CRITICAL (CVSS 9-10)**: rischio immediato, fix in 7 giorni
- **HIGH (CVSS 7-8.9)**: fix in 30 giorni
- **MEDIUM (CVSS 4-6.9)**: fix in 90 giorni
- **LOW (CVSS 0.1-3.9)**: miglioramento continuo
- **INFO**: informativa, nessuna azione richiesta

## 8. Gestione Team (Admin)
1. Vai su **Team & Permessi** (solo admin/owner)
2. Compila il form **Aggiungi Membro**
3. Scegli il ruolo:
   - **Admin**: gestisce team, scan, report, impostazioni
   - **Analyst**: esegue scan, genera report
   - **Auditor**: sola lettura scan + audit
   - **Viewer**: solo dashboard
4. Comunica la password temporanea al nuovo membro (raccomandato reset al primo login)
5. Puoi **cambiare ruolo** via dropdown o **rimuovere** utenti non-owner

## 9. Credenziali e .env
- Le credenziali admin vivono in `.env` solo come seed al primo avvio
- Dopo il bootstrap, l'hash scrypt sta in `data/users.db.json` (0600 permissions)
- `.env` e `data/*.json` sono in `.gitignore`

## 10. GDPR
- **Art. 15 (Accesso)**: sezione GDPR → "Esporta i miei dati"
- **Art. 17 (Oblio)**: sezione GDPR → lista utenti → "Cancella" (pseudonimizza)
- **Retention**: imposta giorni e premi "Applica retention" per eliminare scan vecchi
- **Consent**: ogni login/scan e\u0300 tracciato nel consent log

## 11. Best Practices
- Ottieni sempre **autorizzazione scritta** dal cliente prima dello scan (template in appendice al report)
- Definisci **scope** preciso (domini/sottodomini)
- Comunica **finestra temporale** al cliente
- Conserva audit log per almeno 12 mesi

## 12. FAQ
**Q: Posso danneggiare il sito?**  A: No. Solo tecniche passive, nessun exploit, nessun flood.
**Q: E\u0300 legale?**  A: Solo con autorizzazione esplicita. La piattaforma e\u0300 uno strumento; l'uso e\u0300 responsabilita\u0300 dell'operatore.
**Q: Trova tutte le vulnerabilita\u0300?**  A: No. Solo quelle rilevabili passivamente. Test autenticati e grey-box sono out-of-scope.
**Q: Posso scansionare piu\u0300 domini insieme?**  A: v1.0: uno alla volta. v1.5: multi-target.
**Q: I dati escono dalla mia macchina?**  A: Solo verso API pubbliche opt-in (crt.sh, NVD). Nessuna telemetria.
**Q: Serve root/admin?**  A: No.
**Q: E\u0300 open source?**  A: Licenza MIT.
**Q: Posso integrare con SIEM?**  A: Si\u0300, export JSON.
**Q: Password persa?**  A: Cancella `data/users.db.json` e riavvia (ricrea dall'`.env`).
**Q: Come aggiorno?**  A: `git pull && npm install`.

## 13. Troubleshooting
- **Scan bloccata su DNS**: verifica resolver locale
- **Crt.sh lento**: ritenta dopo qualche minuto, crt.sh ha rate limit
- **Errore di TLS**: il target forse usa certificato self-signed, e\u0300 normale per ambienti di test
- **Report non generato**: controlla `data/reports/` writable

## 14. Aspetti Legali & Etici
- Uso consentito solo su sistemi per cui hai autorizzazione scritta
- Viola l'art. 615-ter c.p. italiano scansionare sistemi senza consenso
- Responsible disclosure: segnala vulnerabilita\u0300 trovate secondo RFC 9116 (security.txt) o email dedicata

## 15. Template lettera di autorizzazione
```
Spett.le [Consulente],
con la presente autorizzo [Nome Consulente] ad effettuare attivita\u0300 di valutazione
di sicurezza di tipo passivo sui seguenti asset:
- Dominio: [example.com]
- Sottodomini: [elenco]
- Periodo: dal [data] al [data]

Dichiaro di essere [proprietario/amministratore] dei suddetti asset. Autorizzo
esclusivamente attivita\u0300 non-distruttive (reconnaissance, analisi configurazione,
verifica superficie esterna). Nessun exploit, nessun DoS, nessun test social.

Luogo, Data
Firma del rappresentante legale
```

## 16. Supporto
GitHub issues: https://github.com/leovideo2023/testpersonalita/issues
