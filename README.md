# ctsub

Alternativa a **crt.sh** per enumerare sottodomini e certificati. Interroga in
parallelo 14 sorgenti pubbliche, unisce e deduplica i risultati, e ti dice
sempre **quali sorgenti hanno risposto** — così sai se il risultato è affidabile
o parziale.

Nessuna dipendenza esotica: Python 3.11+, `httpx`, e `dnspython` solo per
`--resolve`.

```bash
pip install httpx dnspython
./ctsub.py example.com
```

## Perché non basta una sola alternativa

crt.sh è l'unico servizio pubblico che indicizza *tutti* i log Certificate
Transparency con query SQL libere, ed è gestito da Sectigo come cortesia: va in
502 spesso, e anche il suo Postgres pubblico (`crt.sh:5432`) rifiuta le
connessioni nei periodi di sovraccarico.

Non esiste un rimpiazzo 1:1 gratuito. La strategia che funziona è unire più
sorgenti: le sorgenti marcate **CT** leggono davvero i log dei certificati (come
crt.sh), le altre sono passive DNS o storici di scansione che spesso trovano host
che i certificati non rivelano.

## Uso

```bash
./ctsub.py example.com                      # scansione base
./ctsub.py example.com --resolve            # solo host che risolvono in DNS
./ctsub.py example.com --all                # include le sorgenti lente/instabili
./ctsub.py example.com -s certspotter -s crtsh   # solo queste sorgenti
./ctsub.py example.com --json r.json --csv r.csv --txt hosts.txt
./ctsub.py --list-sources
./ctsub.py --serve                          # UI web su http://127.0.0.1:8777
```

`--resolve` è quasi sempre quello che vuoi: gli aggregatori restituiscono molto
rumore (host mai esistiti, wildcard storiche, spazzatura da domini parcheggiati),
e la risoluzione DNS lo taglia via. Su `kernel.org`: 390 host trovati, 134
effettivamente risolvono.

### UI web

`--serve` avvia un server locale con una pagina di ricerca. Serve un backend —
non è un capriccio: quasi nessuna di queste API manda header CORS, quindi una
pagina puramente browser-side verrebbe bloccata. Ascolta solo su `127.0.0.1`;
se lo esponi in rete, mettici davanti un'autenticazione.

L'endpoint JSON è riusabile da altri script:

```bash
curl 'http://127.0.0.1:8777/api/scan?domain=example.com&resolve=1' | jq -r '.hosts[]'
```

## Sorgenti

Stato verificato il **2026-08-11**:

| Sorgente | CT | Chiave | Stato |
|---|---|---|---|
| `certspotter` | ✅ | opzionale | ✅ **la migliore senza chiave** — log CT veri, paginata |
| `merklemap` | ✅ | obbligatoria | ✅ indice CT completo, il rimpiazzo più fedele di crt.sh |
| `crtsh` | ✅ | no | ❌ 502 persistente |
| `crtsh-pg` | ✅ | no | ❌ connection refused (`--all` per riprovare) |
| `subdomain-center` | | no | ✅ molti risultati, molto rumore |
| `rapiddns` | | no | ✅ |
| `anubis` | | no | ✅ |
| `hackertarget` | | no | ✅ quota giornaliera per IP |
| `urlscan` | | opzionale | ✅ a tratti 503 |
| `wayback` | | no | ✅ lento |
| `otx` | | obbligatoria | ⚠️ anonimo dà 429 |
| `securitytrails` | | obbligatoria | non testata (serve chiave) |
| `virustotal` | | obbligatoria | non testata (serve chiave) |
| `chaos` | | obbligatoria | non testata (serve chiave) |

Quando **nessuna** sorgente CT risponde, il tool stampa un avviso esplicito: in
quel caso la copertura non equivale a crt.sh e non devi trattare il risultato
come esaustivo.

## Chiavi API

Tutte opzionali, tutte via variabili d'ambiente. In ordine di utilità:

| Variabile | Dove | Perché |
|---|---|---|
| `MERKLEMAP_API_KEY` | merklemap.com | La cosa più vicina a crt.sh. Prima priorità. |
| `CERTSPOTTER_API_KEY` | sslmate.com/certspotter | Alza il rate limit, già funziona senza. |
| `OTX_API_KEY` | otx.alienvault.com | Gratis, sblocca il passive DNS. |
| `SECURITYTRAILS_API_KEY` | securitytrails.com | Free tier limitato. |
| `VT_API_KEY` | virustotal.com | Free tier 4 req/min. |
| `CHAOS_API_KEY` | chaos.projectdiscovery.io | Dataset ProjectDiscovery. |
| `URLSCAN_API_KEY` | urlscan.io | Alza il rate limit. |

```bash
export MERKLEMAP_API_KEY=...
./ctsub.py example.com          # merklemap si attiva da sola
```

Senza chiave la sorgente viene **saltata e segnalata**, non fallisce in silenzio.

## Note

- Le sorgenti girano in parallelo, ognuna con timeout indipendente (`-t`) e un
  secondo tentativo automatico sugli errori 5xx transitori. Una sorgente rotta
  non compromette le altre.
- I nomi vengono normalizzati: wildcard `*.` rimosse, porte e path tagliati,
  email nei SAN scartate, e vengono tenuti solo gli host realmente sotto il
  dominio richiesto (`evil-example.com` non passa per `example.com`).
- Usalo su domini tuoi o per cui hai autorizzazione. I dati CT sono pubblici,
  ma la scansione DNS massiva su terzi può violare i ToS del tuo provider.

## Idee successive

- Cache su SQLite per non rinterrogare gli stessi domini.
- `certstream` per il monitoraggio live di nuovi certificati emessi.
- Censys Platform API come ulteriore sorgente CT (richiede chiave).
