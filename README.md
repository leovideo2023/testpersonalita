# SentinelPro - Desktop Penetration Testing Platform

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20macos%20%7C%20linux-lightgrey.svg)
![Version](https://img.shields.io/badge/version-1.0.0-green.svg)
![Electron](https://img.shields.io/badge/electron-28.x-47848F.svg)

Piattaforma desktop modulare per penetration testing non distruttivo e consulenza in cybersecurity. Progettata per professionisti della sicurezza informatica, audit etici e attivita di consulenza autorizzate.

## Screenshot

![SentinelPro Dashboard](assets/screenshot-placeholder.png)

> _Screenshot placeholder - sostituire con immagine reale dell'applicazione_

## Caratteristiche principali

- **Ricognizione passiva**: raccolta informazioni OSINT senza contatto diretto con il target
- **Scansione di rete non invasiva**: discovery host, fingerprinting servizi, analisi banner
- **Valutazione vulnerabilita**: controlli basati su database CVE aggiornati
- **Audit di configurazione**: verifica best practice su sistemi e applicazioni
- **Report professionali**: generazione automatica in formato PDF e HTML
- **Logging e tracciabilita**: audit trail completo di ogni azione eseguita
- **Architettura modulare**: estendibile tramite plugin personalizzati
- **100% offline**: funziona in ambienti air-gapped senza dipendenze cloud

## Installazione

### Prerequisiti

- Node.js >= 18
- npm >= 9

### Quick start

```bash
# Clona il repository
git clone https://github.com/sentinelpro/sentinelpro.git
cd sentinelpro

# Installa le dipendenze
npm install

# Avvia l'applicazione in modalita sviluppo
npm run dev
```

### Build distribuibile

```bash
# Build per la piattaforma corrente
npm run build

# Build specifico per piattaforma
npm run build:win    # Windows (NSIS installer)
npm run build:mac    # macOS (DMG)
npm run build:linux  # Linux (AppImage)
```

Gli artefatti di build saranno disponibili nella cartella `dist/`.

## Utilizzo

1. **Crea un nuovo progetto**: apri SentinelPro e seleziona "Nuovo progetto", inserisci il nome del cliente e carica la lettera di autorizzazione al test.
2. **Configura lo scope**: definisci il perimetro di indagine (IP, domini, asset) e seleziona i moduli di analisi da eseguire.
3. **Esegui e revisiona**: avvia la scansione, monitora l'avanzamento in tempo reale e genera il report finale in formato PDF.

## Documentazione

Per approfondimenti consultare la documentazione di progetto:

- [CONCEPT.md](CONCEPT.md) - Visione, obiettivi e filosofia del progetto
- [PRD.md](PRD.md) - Product Requirements Document dettagliato
- [INSTRUCTIONS.md](INSTRUCTIONS.md) - Guida tecnica di sviluppo e contribuzione

## Disclaimer legale

**IMPORTANTE - LEGGERE ATTENTAMENTE PRIMA DELL'USO**

SentinelPro e uno strumento professionale destinato esclusivamente ad attivita di penetration testing, security assessment e consulenza **autorizzate**. L'utilizzo di questo software e consentito **unicamente**:

- Su sistemi e reti di proprieta dell'utente
- Su infrastrutture per le quali si dispone di **autorizzazione scritta esplicita** del legittimo proprietario
- Nel rispetto delle normative vigenti nel paese di utilizzo (tra cui, in Italia, gli articoli 615-ter e seguenti del Codice Penale)

L'uso di SentinelPro per accedere, analizzare o testare sistemi senza autorizzazione costituisce reato ed e severamente vietato.

Gli autori e i contributori di SentinelPro **declinano ogni responsabilita** per usi impropri, illeciti o non autorizzati del software. L'utente e l'unico responsabile dell'utilizzo conforme alla legge.

**Usa SentinelPro solo in modo etico, legale e autorizzato.**

## Licenza

Distribuito con licenza MIT. Vedere il file [LICENSE](LICENSE) per i dettagli completi.

---

Copyright (c) 2026 SentinelPro Team
