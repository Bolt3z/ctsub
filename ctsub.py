#!/usr/bin/env python3
"""
ctsub - aggregatore di sorgenti Certificate Transparency / subdomain enumeration.

Sostituto di crt.sh: interroga in parallelo N sorgenti pubbliche, unisce e
deduplica i risultati, e mostra esattamente quali sorgenti hanno risposto.

Uso:
    ./ctsub.py example.com
    ./ctsub.py example.com --resolve --json out.json
    ./ctsub.py --serve                  # UI web su http://127.0.0.1:8777
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import csv
import getpass
import hashlib
import hmac
import http.cookies
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Iterable

try:
    import httpx
except ImportError:
    sys.exit("Manca httpx.  Installa con:  pip install httpx")

UA = "Mozilla/5.0 (X11; Linux x86_64) ctsub/1.0"
LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
TLD_RE = re.compile(r"^[a-z]{2,63}$")


def valid_hostname(h: str) -> bool:
    """Hostname DNS plausibile: label non vuote, 1-63 char, senza '-' ai bordi."""
    if not h or len(h) > 253 or ".." in h:
        return False
    labels = h.split(".")
    return len(labels) >= 2 and all(LABEL_RE.match(lb) for lb in labels)


def valid_domain(d: str) -> bool:
    """Come valid_hostname ma pretende anche un TLD alfabetico."""
    return valid_hostname(d) and bool(TLD_RE.match(d.rsplit(".", 1)[-1]))

# ---------------------------------------------------------------------------
# normalizzazione
# ---------------------------------------------------------------------------


def html_escape(text: str) -> str:
    for char, ent in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;")):
        text = text.replace(char, ent)
    return text


def clip_error(msg: str, limit: int = 150) -> str:
    """Accorcia i messaggi di errore: httpx allega URL e link a MDN."""
    msg = msg.split("For more information check")[0]
    msg = re.sub(r"\s+for url\s+'[^']*'", "", msg)
    msg = " ".join(msg.split())
    return msg[:limit]


def clean_hosts(raw: Iterable[str], domain: str) -> set[str]:
    """Normalizza nomi grezzi e tiene solo quelli sotto `domain`."""
    domain = domain.lower().strip(".")
    suffix = "." + domain
    out: set[str] = set()

    for item in raw:
        if not item:
            continue
        # una singola voce puo' contenere piu' nomi (crt.sh NAME_VALUE)
        for chunk in re.split(r"[\s,;]+", str(item)):
            h = chunk.strip().lower()
            if not h:
                continue
            if "://" in h:
                try:
                    h = urllib.parse.urlsplit(h).netloc or h.split("://", 1)[1]
                except ValueError:
                    # urlsplit solleva su URL malformati (es. "Invalid IPv6 URL"),
                    # frequenti nei dump di archive.org
                    h = h.split("://", 1)[1]
            h = h.split("/", 1)[0].split("?", 1)[0]
            if "@" in h:  # indirizzi email nei SAN
                continue
            if h.startswith("[") or h.count(":") > 1:  # IPv6 letterale
                continue
            h = h.split(":", 1)[0].rstrip(".")
            while h.startswith("*."):
                h = h[2:]
            if not valid_hostname(h):
                continue
            if h != domain and not h.endswith(suffix):
                continue
            out.add(h)
    return out


# ---------------------------------------------------------------------------
# sorgenti senza chiave
# ---------------------------------------------------------------------------


def src_crtsh(c: httpx.Client, d: str, attempts: int = 3) -> set[str]:
    """crt.sh - la piu' completa quando funziona, ma spesso in 502/504."""
    last = ""
    for attempt in range(attempts):
        if attempt:
            time.sleep(2.0 * attempt)
        try:
            r = c.get("https://crt.sh/", params={"q": f"%.{d}", "output": "json"})
        except httpx.HTTPError as exc:
            last = f"{type(exc).__name__}: {exc}"
            continue
        # Quando trova zero risultati crt.sh risponde 200 con []. I 404/5xx sono
        # brownout del servizio: trattarli come "zero host" darebbe falsi negativi.
        if r.status_code in (404, 429, 502, 503, 504):
            last = f"HTTP {r.status_code} (crt.sh non disponibile)"
            continue
        r.raise_for_status()
        rows = r.json()
        return clean_hosts(
            [row.get("name_value", "") for row in rows]
            + [row.get("common_name", "") for row in rows],
            d,
        )
    raise RuntimeError(f"{attempts} tentativi falliti — {last}")


def src_certspotter(c: httpx.Client, d: str, max_pages: int = 40) -> set[str]:
    """Cert Spotter di SSLMate - dati CT veri, paginato via `after`."""
    token = os.environ.get("CERTSPOTTER_API_KEY", "")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    names: list[str] = []
    after: str | None = None

    for _ in range(max_pages):
        params = {
            "domain": d,
            "include_subdomains": "true",
            "expand": "dns_names",
        }
        if after:
            params["after"] = after
        r = c.get(
            "https://api.certspotter.com/v1/issuances",
            params=params,
            headers=headers,
        )
        if r.status_code == 429:
            if names:
                break  # rate limit a meta' strada: teniamo il parziale
            raise RuntimeError("rate limit (imposta CERTSPOTTER_API_KEY)")
        r.raise_for_status()
        batch = r.json()
        if not batch:
            break
        for issuance in batch:
            names.extend(issuance.get("dns_names") or [])
        after = str(batch[-1].get("id", ""))
        if not after:
            break

    return clean_hosts(names, d)


def src_hackertarget(c: httpx.Client, d: str) -> set[str]:
    r = c.get("https://api.hackertarget.com/hostsearch/", params={"q": d})
    r.raise_for_status()
    if "error" in r.text.lower() or "api count exceeded" in r.text.lower():
        raise RuntimeError(r.text.strip()[:120])
    return clean_hosts([line.split(",", 1)[0] for line in r.text.splitlines()], d)


def src_anubis(c: httpx.Client, d: str) -> set[str]:
    r = c.get(f"https://anubisdb.com/anubis/subdomains/{urllib.parse.quote(d)}")
    r.raise_for_status()
    return clean_hosts(r.json(), d)


def src_subdomain_center(c: httpx.Client, d: str) -> set[str]:
    r = c.get("https://api.subdomain.center/", params={"domain": d})
    r.raise_for_status()
    return clean_hosts(r.json(), d)


def src_urlscan(c: httpx.Client, d: str) -> set[str]:
    key = os.environ.get("URLSCAN_API_KEY", "")
    headers = {"API-Key": key} if key else {}
    found: list[str] = []
    search_after: list | None = None

    for _ in range(10):
        params = {"q": f"domain:{d}", "size": "100"}
        if search_after:
            params["search_after"] = ",".join(str(x) for x in search_after)
        r = c.get(
            "https://urlscan.io/api/v1/search/", params=params, headers=headers
        )
        if r.status_code == 429:
            break
        r.raise_for_status()
        data = r.json()
        results = data.get("results") or []
        if not results:
            break
        for hit in results:
            page = hit.get("page") or {}
            found.append(page.get("domain") or "")
            found.append(page.get("apexDomain") or "")
            task = hit.get("task") or {}
            found.append(task.get("domain") or "")
        if not data.get("has_more"):
            break
        search_after = results[-1].get("sort")
        if not search_after:
            break

    return clean_hosts(found, d)


def src_rapiddns(c: httpx.Client, d: str) -> set[str]:
    r = c.get(f"https://rapiddns.io/subdomain/{urllib.parse.quote(d)}", params={"full": "1"})
    r.raise_for_status()
    pattern = re.compile(r"[\w.*-]+\." + re.escape(d), re.I)
    return clean_hosts(pattern.findall(r.text), d)


def src_wayback(c: httpx.Client, d: str) -> set[str]:
    # matchType=domain include i sottodomini; la forma "*.dominio" manda l'API in 504.
    r = c.get(
        "https://web.archive.org/cdx/search/cdx",
        params={
            "url": d,
            "matchType": "domain",
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": "10000",
        },
        timeout=90.0,
    )
    r.raise_for_status()
    rows = r.json()
    return clean_hosts([row[0] for row in rows[1:] if row], d)


def src_crtsh_pg(_: httpx.Client, d: str, timeout: int = 150) -> set[str]:
    """Postgres pubblico di crt.sh: gli stessi dati CT del sito, e spesso su
    quando il web e' in 502. Richiede il client psql."""
    if not shutil.which("psql"):
        raise RuntimeError("psql non installato (pacchetto postgresql-client)")

    # :'var' fa fare a psql il quoting: nessuna interpolazione a mano.
    sql = (
        f"SET statement_timeout = {timeout * 1000}; "
        "SELECT DISTINCT lower(ci.NAME_VALUE) FROM certificate_and_identities ci "
        "WHERE plainto_tsquery('certwatch', :'dom') @@ identities(ci.CERTIFICATE) "
        "AND ci.NAME_VALUE ILIKE :'pat';"
    )
    env = {**os.environ, "PGCONNECT_TIMEOUT": "15", "PGPASSWORD": ""}
    try:
        # La query va su stdin, non con -c: psql interpola :'var' solo leggendo
        # da stdin o da file, e con -c passerebbe la stringa cosi' com'e'.
        proc = subprocess.run(
            ["psql", "-h", "crt.sh", "-p", "5432", "-U", "guest", "-d", "certwatch",
             "-t", "-A", "--no-psqlrc", "-v", "ON_ERROR_STOP=1",
             "-v", f"dom={d}", "-v", f"pat=%.{d}"],
            input=sql, capture_output=True, text=True,
            timeout=timeout + 30, env=env,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"nessuna risposta entro {timeout + 30}s") from None
    if proc.returncode != 0:
        err = (proc.stderr or "psql failed").strip().splitlines()
        raise RuntimeError(clip_error(err[0] if err else "psql failed"))
    return clean_hosts(proc.stdout.splitlines(), d)


# ---------------------------------------------------------------------------
# sorgenti con chiave (opzionali, via variabili d'ambiente)
# ---------------------------------------------------------------------------


def src_merklemap(c: httpx.Client, d: str) -> set[str]:
    key = os.environ["MERKLEMAP_API_KEY"]
    found: list[str] = []
    for page in range(20):
        r = c.get(
            "https://api.merklemap.com/v1/search",
            params={"query": f"*.{d}", "type": "wildcard", "page": str(page)},
            headers={"Authorization": f"Bearer {key}"},
        )
        r.raise_for_status()
        data = r.json()
        results = data.get("results") if isinstance(data, dict) else data
        if not results:
            break
        for hit in results:
            if isinstance(hit, str):
                found.append(hit)
            elif isinstance(hit, dict):
                found.append(hit.get("domain") or hit.get("hostname") or "")
                found.extend(hit.get("dns_names") or [])
    return clean_hosts(found, d)


def src_otx(c: httpx.Client, d: str) -> set[str]:
    key = os.environ["OTX_API_KEY"]
    r = c.get(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(d)}/passive_dns",
        headers={"X-OTX-API-KEY": key},
    )
    r.raise_for_status()
    return clean_hosts(
        [row.get("hostname", "") for row in r.json().get("passive_dns", [])], d
    )


def src_securitytrails(c: httpx.Client, d: str) -> set[str]:
    key = os.environ["SECURITYTRAILS_API_KEY"]
    r = c.get(
        f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(d)}/subdomains",
        params={"children_only": "false", "include_inactive": "true"},
        headers={"APIKEY": key},
    )
    r.raise_for_status()
    return clean_hosts([f"{sub}.{d}" for sub in r.json().get("subdomains", [])], d)


def src_virustotal(c: httpx.Client, d: str) -> set[str]:
    key = os.environ["VT_API_KEY"]
    url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(d)}/subdomains?limit=1000"
    found: list[str] = []
    for _ in range(10):
        r = c.get(url, headers={"x-apikey": key})
        r.raise_for_status()
        data = r.json()
        found.extend(item.get("id", "") for item in data.get("data", []))
        url = (data.get("links") or {}).get("next") or ""
        if not url:
            break
    return clean_hosts(found, d)


def src_chaos(c: httpx.Client, d: str) -> set[str]:
    key = os.environ["CHAOS_API_KEY"]
    r = c.get(
        f"https://dns.projectdiscovery.io/dns/{urllib.parse.quote(d)}/subdomains",
        headers={"Authorization": key},
    )
    r.raise_for_status()
    data = r.json()
    return clean_hosts(
        [f"{sub}.{d}" if sub else d for sub in data.get("subdomains", [])], d
    )


# ---------------------------------------------------------------------------
# registro sorgenti
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Source:
    name: str
    fn: Callable[[httpx.Client, str], set[str]]
    env_key: str | None = None      # richiede questa variabile d'ambiente
    ct_data: bool = False           # legge davvero i log Certificate Transparency
    default_on: bool = True
    note: str = ""


SOURCES: list[Source] = [
    Source("crtsh", src_crtsh, ct_data=True, note="crt.sh via web (spesso 502)"),
    Source("crtsh-pg", src_crtsh_pg, ct_data=True,
           note="crt.sh via Postgres: stessi dati, molto piu' affidabile"),
    Source("certspotter", src_certspotter, ct_data=True, note="SSLMate, CT log"),
    Source("merklemap", src_merklemap, env_key="MERKLEMAP_API_KEY", ct_data=True,
           note="indice CT completo, a pagamento"),
    Source("hackertarget", src_hackertarget, note="DNS host search"),
    Source("anubis", src_anubis, note="anubisdb.com"),
    Source("subdomain-center", src_subdomain_center),
    Source("urlscan", src_urlscan, note="storico scansioni"),
    Source("rapiddns", src_rapiddns),
    Source("wayback", src_wayback, note="archive.org CDX, lento"),
    Source("otx", src_otx, env_key="OTX_API_KEY", note="AlienVault passive DNS"),
    Source("securitytrails", src_securitytrails, env_key="SECURITYTRAILS_API_KEY"),
    Source("virustotal", src_virustotal, env_key="VT_API_KEY"),
    Source("chaos", src_chaos, env_key="CHAOS_API_KEY", note="ProjectDiscovery"),
]

BY_NAME = {s.name: s for s in SOURCES}


@dataclass
class Result:
    source: str
    hosts: set[str] = field(default_factory=set)
    error: str | None = None
    elapsed: float = 0.0
    skipped: str | None = None


def select_sources(only: list[str], all_: bool) -> tuple[list[Source], list[Result]]:
    """Ritorna (da_eseguire, saltate)."""
    if only:
        unknown = [n for n in only if n not in BY_NAME]
        if unknown:
            sys.exit(f"Sorgenti sconosciute: {', '.join(unknown)}\n"
                     f"Disponibili: {', '.join(BY_NAME)}")
        chosen = [BY_NAME[n] for n in only]
    else:
        chosen = [s for s in SOURCES if s.default_on or all_]

    run, skipped = [], []
    for s in chosen:
        if s.env_key and not os.environ.get(s.env_key):
            skipped.append(Result(s.name, skipped=f"serve ${s.env_key}"))
        else:
            run.append(s)
    return run, skipped


def scan(domain: str, sources: list[Source], timeout: float = 45.0) -> list[Result]:
    """Esegue tutte le sorgenti in parallelo."""
    results: list[Result] = []

    def run_one(s: Source) -> Result:
        started = time.monotonic()
        last_exc: Exception | None = None

        for attempt in range(2):  # un secondo tentativo copre i 5xx transitori
            if attempt:
                time.sleep(1.5)
            try:
                with httpx.Client(
                    timeout=timeout,
                    follow_redirects=True,
                    headers={"User-Agent": UA, "Accept": "application/json, */*"},
                ) as client:
                    hosts = s.fn(client, domain)
                return Result(s.name, hosts, elapsed=time.monotonic() - started)
            except Exception as exc:  # noqa: BLE001 - una sorgente rotta non ferma le altre
                last_exc = exc
                transient = (
                    isinstance(exc, httpx.HTTPStatusError)
                    and exc.response.status_code in (429, 500, 502, 503, 504)
                ) or isinstance(exc, (httpx.TimeoutException, httpx.TransportError))
                if not transient:
                    break

        msg = f"{type(last_exc).__name__}: {last_exc}".strip()
        return Result(s.name, error=clip_error(msg), elapsed=time.monotonic() - started)

    with cf.ThreadPoolExecutor(max_workers=max(len(sources), 1)) as pool:
        for res in pool.map(run_one, sources):
            results.append(res)
    return results


# ---------------------------------------------------------------------------
# risoluzione DNS
# ---------------------------------------------------------------------------


def resolve_all(hosts: Iterable[str], workers: int = 64) -> dict[str, list[str]]:
    """Risolve A/AAAA. Ritorna solo gli host che rispondono."""
    try:
        import dns.resolver
    except ImportError:
        sys.exit("Per --resolve serve dnspython:  pip install dnspython")

    resolver = dns.resolver.Resolver()
    resolver.timeout, resolver.lifetime = 3.0, 5.0
    live: dict[str, list[str]] = {}

    def one(host: str) -> tuple[str, list[str]]:
        ips: list[str] = []
        for rdtype in ("A", "AAAA"):
            try:
                ips += [r.to_text() for r in resolver.resolve(host, rdtype)]
            except Exception:  # noqa: BLE001 - NXDOMAIN/timeout = host non vivo
                pass
        return host, ips

    host_list = list(hosts)
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        for host, ips in pool.map(one, host_list):
            if ips:
                live[host] = ips
    return live


# ---------------------------------------------------------------------------
# output CLI
# ---------------------------------------------------------------------------

C = {
    "dim": "\033[2m", "red": "\033[31m", "grn": "\033[32m",
    "yel": "\033[33m", "cya": "\033[36m", "bold": "\033[1m", "off": "\033[0m",
}


def paint(enabled: bool) -> dict[str, str]:
    return C if enabled else {k: "" for k in C}


def report(domain: str, results: list[Result], merged: set[str],
           live: dict[str, list[str]] | None, color: bool) -> None:
    c = paint(color)
    ok = [r for r in results if r.error is None and r.skipped is None]
    ct_ok = [r for r in ok if BY_NAME[r.source].ct_data and r.hosts]

    print(f"\n{c['bold']}{domain}{c['off']}  "
          f"{c['dim']}({len(ok)}/{len([r for r in results if not r.skipped])} sorgenti ok){c['off']}\n")

    for r in sorted(results, key=lambda x: (-len(x.hosts), x.source)):
        tag = BY_NAME[r.source]
        label = f"  {r.source:<17}"
        if r.skipped:
            print(f"{label}{c['dim']}— saltata ({r.skipped}){c['off']}")
        elif r.error:
            print(f"{label}{c['red']}✗{c['off']} {c['dim']}{r.error}{c['off']}")
        else:
            star = f" {c['cya']}[CT]{c['off']}" if tag.ct_data else ""
            print(f"{label}{c['grn']}✓{c['off']} {len(r.hosts):>6} host  "
                  f"{c['dim']}{r.elapsed:.1f}s{c['off']}{star}")

    if not ct_ok:
        print(f"\n{c['yel']}⚠  Nessuna sorgente CT ha risposto: la copertura non "
              f"equivale a crt.sh.{c['off']}")

    print(f"\n{c['bold']}{len(merged)}{c['off']} host unici")
    if live is not None:
        print(f"{c['bold']}{len(live)}{c['off']} risolvono in DNS "
              f"{c['dim']}({len(merged) - len(live)} senza record A/AAAA){c['off']}")

    print()
    for host in sorted(merged):
        if live is None:
            print(host)
        elif host in live:
            print(f"{host}  {c['dim']}{' '.join(live[host][:4])}{c['off']}")


def write_outputs(args, domain, results, merged, live) -> None:
    if args.json:
        payload = {
            "domain": domain,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "total": len(merged),
            "hosts": sorted(merged),
            "resolved": live or {},
            "sources": [
                {"name": r.source, "count": len(r.hosts), "error": r.error,
                 "skipped": r.skipped, "elapsed": round(r.elapsed, 2),
                 "ct_data": BY_NAME[r.source].ct_data,
                 "hosts": sorted(r.hosts)}
                for r in results
            ],
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"→ {args.json}", file=sys.stderr)

    if args.txt:
        with open(args.txt, "w", encoding="utf-8") as fh:
            fh.write("\n".join(sorted(merged)) + "\n")
        print(f"→ {args.txt}", file=sys.stderr)

    if args.csv:
        with open(args.csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["host", "ips", "sources"])
            for host in sorted(merged):
                srcs = [r.source for r in results if host in r.hosts]
                w.writerow([host, " ".join((live or {}).get(host, [])), " ".join(srcs)])
        print(f"→ {args.csv}", file=sys.stderr)


# ---------------------------------------------------------------------------
# autenticazione (per l'esposizione pubblica)
# ---------------------------------------------------------------------------

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1
COOKIE_NAME = "ctsub_session"
SESSION_TTL = 12 * 3600
MAX_FAILED = 8            # tentativi falliti per IP
LOCKOUT = 15 * 60         # durata blocco in secondi


def hash_password(password: str) -> str:
    """Deriva un hash scrypt salato, in formato stringa trasportabile."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
                        p=SCRYPT_P, dklen=32)
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Confronto a tempo costante contro un hash prodotto da hash_password."""
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.strip().split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt_b64),
            n=int(n), r=int(r), p=int(p), dklen=len(base64.b64decode(hash_b64)),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, base64.b64decode(hash_b64))


class Auth:
    """Sessioni in memoria + blocco per IP dopo troppi tentativi falliti."""

    def __init__(self, password_hash: str | None, secure_cookie: bool) -> None:
        self.password_hash = password_hash
        self.secure_cookie = secure_cookie
        self._sessions: dict[str, float] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.password_hash)

    def locked_out(self, ip: str) -> int:
        """Secondi di blocco residui per questo IP (0 se libero)."""
        with self._lock:
            recent = [t for t in self._failures.get(ip, []) if time.time() - t < LOCKOUT]
            self._failures[ip] = recent
            if len(recent) < MAX_FAILED:
                return 0
            return int(LOCKOUT - (time.time() - recent[-1])) + 1

    def login(self, password: str, ip: str) -> str | None:
        """Ritorna un token di sessione, oppure None se le credenziali sono errate."""
        if not verify_password(password, self.password_hash or ""):
            with self._lock:
                self._failures.setdefault(ip, []).append(time.time())
            return None
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._failures.pop(ip, None)
            self._sessions[token] = time.time() + SESSION_TTL
            self._reap()
        return token

    def valid(self, token: str | None) -> bool:
        if not self.enabled:
            return True
        if not token:
            return False
        with self._lock:
            expiry = self._sessions.get(token)
            if expiry is None:
                return False
            if expiry < time.time():
                del self._sessions[token]
                return False
        return True

    def logout(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._sessions.pop(token, None)

    def _reap(self) -> None:
        now = time.time()
        for tok in [t for t, exp in self._sessions.items() if exp < now]:
            del self._sessions[tok]

    def cookie_header(self, token: str, clear: bool = False) -> str:
        parts = [
            f"{COOKIE_NAME}={'' if clear else token}",
            "Path=/", "HttpOnly", "SameSite=Lax",
            f"Max-Age={0 if clear else SESSION_TTL}",
        ]
        if self.secure_cookie:
            parts.append("Secure")
        return "; ".join(parts)


def read_cookie(header: str | None, name: str) -> str | None:
    if not header:
        return None
    try:
        jar = http.cookies.SimpleCookie()
        jar.load(header)
    except http.cookies.CookieError:
        return None
    morsel = jar.get(name)
    return morsel.value if morsel else None


# ---------------------------------------------------------------------------
# UI web locale
# ---------------------------------------------------------------------------

PAGE = r"""<!doctype html>
<html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ctsub — alternativa a crt.sh</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--fg:#e6e8ee;--dim:#8b93a7;--acc:#6ea8fe;
--ok:#4ade80;--err:#f87171;--warn:#fbbf24;--line:#262b36}
@media (prefers-color-scheme:light){:root{--bg:#f6f7f9;--card:#fff;--fg:#1a1d24;
--dim:#5d6577;--line:#e3e6ec}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
.wrap{max-width:1000px;margin:0 auto;padding:32px 20px 80px}
h1{font-size:22px;margin:0 0 4px}
.sub{color:var(--dim);font-size:13px;margin-bottom:24px}
form{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:20px}
input[type=text]{flex:1;min-width:240px;padding:11px 14px;border-radius:8px;
border:1px solid var(--line);background:var(--card);color:var(--fg);font-size:15px}
button{padding:11px 20px;border-radius:8px;border:0;background:var(--acc);
color:#0b1020;font-weight:600;cursor:pointer;font-size:15px}
button:disabled{opacity:.5;cursor:progress}
label.cb{display:flex;align-items:center;gap:6px;color:var(--dim);font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:16px;margin-bottom:16px}
.srcgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(215px,1fr));gap:8px}
.src{display:flex;justify-content:space-between;align-items:center;gap:8px;
padding:8px 10px;border:1px solid var(--line);border-radius:7px;font-size:13px}
.src .n{display:flex;align-items:center;gap:6px;min-width:0}
.src .n b{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ct{font-size:10px;padding:1px 5px;border-radius:4px;background:var(--acc);
color:#0b1020;font-weight:700;flex:none}
.ok{color:var(--ok)}.err{color:var(--err)}.dim{color:var(--dim)}
.stats{display:flex;gap:24px;flex-wrap:wrap;margin-bottom:12px}
.stat b{display:block;font-size:26px;line-height:1.1}
.stat span{color:var(--dim);font-size:12px}
.warn{border-left:3px solid var(--warn);padding:10px 12px;background:var(--card);
border-radius:6px;color:var(--warn);font-size:13px;margin-bottom:16px}
.hosts{max-height:60vh;overflow:auto;font-family:ui-monospace,SFMono-Regular,monospace;
font-size:13px}
.hosts div{padding:3px 6px;border-radius:4px;display:flex;justify-content:space-between;gap:12px}
.hosts div:nth-child(odd){background:rgba(127,127,127,.06)}
.hosts .ip{color:var(--dim);flex:none}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
a{color:var(--acc)}
.top{display:flex;align-items:flex-start;gap:12px}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--dim);
font-weight:500;padding:7px 14px}
</style></head><body><div class="wrap">
<div class="top"><h1>ctsub</h1>__LOGOUT__</div>
<div class="sub">Interroga in parallelo le sorgenti Certificate Transparency e
passive-DNS che funzionano davvero. Le sorgenti <span class="ct">CT</span> leggono
i log dei certificati, come crt.sh.</div>
<form id="f">
  <input type="text" id="d" placeholder="example.com" autofocus autocomplete="off">
  <label class="cb"><input type="checkbox" id="r"> risolvi DNS</label>
  <label class="cb"><input type="checkbox" id="a"> tutte le sorgenti</label>
  <button id="b">Cerca</button>
</form>
<div id="out"></div>
<script>
const $=s=>document.querySelector(s), out=$('#out');
$('#f').onsubmit=async e=>{
  e.preventDefault();
  const d=$('#d').value.trim().replace(/^https?:\/\//,'').replace(/\/.*$/,'');
  if(!d)return;
  $('#b').disabled=true; $('#b').textContent='Cerco…';
  out.innerHTML='<div class="card dim">Interrogo le sorgenti in parallelo, '+
    'può richiedere un minuto…</div>';
  try{
    const q=new URLSearchParams({domain:d,resolve:$('#r').checked?'1':'0',
      all:$('#a').checked?'1':'0'});
    const res=await fetch('/api/scan?'+q);
    const j=await res.json();
    if(j.error){out.innerHTML='<div class="warn">'+esc(j.error)+'</div>';}
    else render(j);
  }catch(err){out.innerHTML='<div class="warn">'+esc(String(err))+'</div>';}
  $('#b').disabled=false; $('#b').textContent='Cerca';
};
const esc=s=>String(s).replace(/[<>&"]/g,ch=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[ch]));
function render(j){
  const ctOk=j.sources.some(s=>s.ct_data&&!s.error&&!s.skipped&&s.count>0);
  const srcs=j.sources.slice().sort((a,b)=>b.count-a.count||a.name.localeCompare(b.name));
  const resolved=Object.keys(j.resolved||{}).length;
  out.innerHTML=
    (ctOk?'':'<div class="warn">⚠ Nessuna sorgente CT ha risposto: la copertura '+
      'non equivale a crt.sh.</div>')+
    '<div class="card"><div class="stats">'+
      '<div class="stat"><b>'+j.total+'</b><span>host unici</span></div>'+
      (j.resolve?'<div class="stat"><b>'+resolved+'</b><span>risolvono in DNS</span></div>':'')+
      '<div class="stat"><b>'+srcs.filter(s=>!s.error&&!s.skipped).length+'/'+
        srcs.filter(s=>!s.skipped).length+'</b><span>sorgenti ok</span></div>'+
      '<div class="stat"><b>'+j.elapsed.toFixed(1)+'s</b><span>durata</span></div>'+
    '</div><div class="srcgrid">'+srcs.map(s=>
      '<div class="src"><div class="n"><b>'+esc(s.name)+'</b>'+
        (s.ct_data?'<span class="ct">CT</span>':'')+'</div>'+
      (s.skipped?'<span class="dim" title="'+esc(s.skipped)+'">saltata</span>'
        :s.error?'<span class="err" title="'+esc(s.error)+'">✗</span>'
        :'<span class="ok">'+s.count+'</span>')+'</div>').join('')+
    '</div></div>'+
    '<div class="card"><div class="row"><b>Host</b>'+
      '<button onclick="cp()" style="padding:5px 12px;font-size:13px">Copia tutti</button>'+
      '<a href="/api/scan?domain='+encodeURIComponent(j.domain)+
        '&resolve='+(j.resolve?1:0)+'" target="_blank">JSON</a></div>'+
    '<div class="hosts">'+j.hosts.map(h=>{
      const ips=(j.resolved||{})[h];
      if(j.resolve&&!ips)return '';
      return '<div><span>'+esc(h)+'</span><span class="ip">'+
        esc((ips||[]).slice(0,3).join(' '))+'</span></div>';
    }).join('')+'</div></div>';
  window.__hosts=j.resolve?j.hosts.filter(h=>(j.resolved||{})[h]):j.hosts;
}
function cp(){navigator.clipboard.writeText((window.__hosts||[]).join('\n'));}
</script></div></body></html>"""


LOGIN_PAGE = r"""<!doctype html>
<html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ctsub — accesso</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--fg:#e6e8ee;--dim:#8b93a7;--acc:#6ea8fe;
--err:#f87171;--line:#262b36}
@media (prefers-color-scheme:light){:root{--bg:#f6f7f9;--card:#fff;--fg:#1a1d24;
--dim:#5d6577;--line:#e3e6ec}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);min-height:100vh;display:flex;
align-items:center;justify-content:center;padding:20px;
font:15px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
.box{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:28px;width:100%;max-width:360px}
h1{font-size:20px;margin:0 0 6px}
p.s{color:var(--dim);font-size:13px;margin:0 0 22px}
label{display:block;font-size:13px;color:var(--dim);margin-bottom:6px}
input{width:100%;padding:11px 13px;border-radius:8px;border:1px solid var(--line);
background:var(--bg);color:var(--fg);font-size:15px;margin-bottom:16px}
button{width:100%;padding:11px;border-radius:8px;border:0;background:var(--acc);
color:#0b1020;font-weight:600;font-size:15px;cursor:pointer}
.err{background:rgba(248,113,113,.12);border-left:3px solid var(--err);
color:var(--err);padding:9px 11px;border-radius:6px;font-size:13px;margin-bottom:16px}
</style></head><body>
<form class="box" method="POST" action="/login">
  <h1>ctsub</h1>
  <p class="s">Ricerca sottodomini e Certificate Transparency. Accesso riservato.</p>
  __ERROR__
  <label for="p">Password</label>
  <input type="password" id="p" name="password" autofocus autocomplete="current-password"
         required>
  <button type="submit">Entra</button>
</form></body></html>"""


def serve(host: str, port: int, timeout: float, auth: Auth) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ctsub"
        sys_version = ""

        # -- helper ---------------------------------------------------------
        def _send(self, code: int, body: bytes, ctype: str,
                  extra: list[tuple[str, str]] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if auth.secure_cookie:  # c'e' HTTPS davanti: ha senso imporlo
                self.send_header("Strict-Transport-Security",
                                 "max-age=31536000; includeSubDomains")
            for key, val in extra or []:
                self.send_header(key, val)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _redirect(self, location: str,
                      extra: list[tuple[str, str]] | None = None) -> None:
            self._send(303, b"", "text/plain", [("Location", location)] + (extra or []))

        def _token(self) -> str | None:
            return read_cookie(self.headers.get("Cookie"), COOKIE_NAME)

        def _client_ip(self) -> str:
            # dietro il reverse proxy l'IP reale arriva in X-Forwarded-For
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                return fwd.split(",")[0].strip()
            return self.client_address[0]

        def _login_page(self, error: str = "", code: int = 200) -> None:
            block = f'<div class="err">{html_escape(error)}</div>' if error else ""
            body = LOGIN_PAGE.replace("__ERROR__", block).encode()
            self._send(code, body, "text/html; charset=utf-8")

        # -- POST -----------------------------------------------------------
        def do_POST(self) -> None:  # noqa: N802 - firma di BaseHTTPRequestHandler
            path = urllib.parse.urlsplit(self.path).path
            if path == "/logout":
                auth.logout(self._token())
                self._redirect("/login", [("Set-Cookie", auth.cookie_header("", clear=True))])
                return
            if path != "/login" or not auth.enabled:
                self._send(404, b'{"error":"not found"}', "application/json")
                return

            length = min(int(self.headers.get("Content-Length") or 0), 4096)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            password = (urllib.parse.parse_qs(raw).get("password") or [""])[0]

            ip = self._client_ip()
            wait = auth.locked_out(ip)
            if wait:
                self._login_page(
                    f"Troppi tentativi falliti. Riprova tra {wait // 60 + 1} minuti.", 429)
                return

            token = auth.login(password, ip)
            if not token:
                time.sleep(1.0)  # rallenta il brute force
                self._login_page("Password errata.", 401)
                return
            self._redirect("/", [("Set-Cookie", auth.cookie_header(token))])

        # -- HEAD -----------------------------------------------------------
        def do_HEAD(self) -> None:  # noqa: N802 - firma di BaseHTTPRequestHandler
            # Senza questo BaseHTTPRequestHandler risponde 501 a `curl -I`.
            # _send omette il corpo da se' quando il metodo e' HEAD.
            if urllib.parse.urlsplit(self.path).path == "/api/scan":
                self._send(405, b"", "application/json", [("Allow", "GET")])
                return
            self.do_GET()

        # -- GET ------------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802 - firma di BaseHTTPRequestHandler
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/healthz":  # per il reverse proxy, non autenticato
                self._send(200, b'{"ok":true}', "application/json")
                return

            if path == "/login":
                if auth.valid(self._token()):
                    self._redirect("/")
                elif auth.enabled:
                    self._login_page()
                else:
                    self._redirect("/")
                return

            authed = auth.valid(self._token())

            if path in ("/", "/index.html"):
                if not authed:
                    self._redirect("/login")
                    return
                page = PAGE.replace(
                    "__LOGOUT__",
                    '<form method="POST" action="/logout" style="margin-left:auto">'
                    '<button class="ghost">Esci</button></form>' if auth.enabled else "",
                )
                self._send(200, page.encode(), "text/html; charset=utf-8")
                return

            if path != "/api/scan":
                self._send(404, b'{"error":"not found"}', "application/json")
                return

            if not authed:
                self._send(401, json.dumps({"error": "non autenticato"}).encode(),
                           "application/json")
                return

            qs = urllib.parse.parse_qs(parsed.query)
            domain = (qs.get("domain") or [""])[0].strip().lower().strip(".")
            if not valid_domain(domain):
                self._send(400, json.dumps({"error": "dominio non valido"}).encode(),
                           "application/json")
                return

            want_resolve = (qs.get("resolve") or ["0"])[0] == "1"
            want_all = (qs.get("all") or ["0"])[0] == "1"
            started = time.monotonic()
            sources, skipped = select_sources([], want_all)
            results = scan(domain, sources, timeout) + skipped
            merged: set[str] = set().union(*(r.hosts for r in results)) if results else set()
            live = resolve_all(merged) if (want_resolve and merged) else {}

            payload = {
                "domain": domain,
                "total": len(merged),
                "elapsed": time.monotonic() - started,
                "resolve": want_resolve,
                "hosts": sorted(merged),
                "resolved": live,
                "sources": [
                    {"name": r.source, "count": len(r.hosts), "error": r.error,
                     "skipped": r.skipped, "elapsed": round(r.elapsed, 2),
                     "ct_data": BY_NAME[r.source].ct_data}
                    for r in results
                ],
            }
            self._send(200, json.dumps(payload).encode(), "application/json")

        def log_message(self, fmt: str, *a) -> None:
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            sys.stderr.write(f"{stamp} {self._client_ip()} {fmt % a}\n")
            sys.stderr.flush()

    srv = ThreadingHTTPServer((host, port), Handler)
    state = "protetto da password" if auth.enabled else "APERTO, senza autenticazione"
    print(f"ctsub → http://{host}:{port}  ({state})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstop", flush=True)


# ---------------------------------------------------------------------------


def main() -> None:
    p = argparse.ArgumentParser(
        description="Aggregatore di sorgenti CT/subdomain — alternativa a crt.sh.",
        epilog="Chiavi opzionali (env): MERKLEMAP_API_KEY, CERTSPOTTER_API_KEY, "
               "OTX_API_KEY, SECURITYTRAILS_API_KEY, VT_API_KEY, CHAOS_API_KEY, "
               "URLSCAN_API_KEY",
    )
    p.add_argument("domain", nargs="?", help="dominio da interrogare")
    p.add_argument("-s", "--source", action="append", default=[], metavar="NAME",
                   help="usa solo queste sorgenti (ripetibile)")
    p.add_argument("--all", action="store_true",
                   help="includi anche le sorgenti lente/instabili (crtsh-pg)")
    p.add_argument("--list-sources", action="store_true", help="elenca le sorgenti")
    p.add_argument("-r", "--resolve", action="store_true",
                   help="risolvi in DNS e mostra solo gli host vivi")
    p.add_argument("-t", "--timeout", type=float, default=45.0,
                   help="timeout per sorgente in secondi (default 45)")
    p.add_argument("--json", metavar="FILE", help="salva report JSON completo")
    p.add_argument("--txt", metavar="FILE", help="salva lista host")
    p.add_argument("--csv", metavar="FILE", help="salva CSV host,ips,sources")
    p.add_argument("--serve", action="store_true", help="avvia la UI web locale")
    p.add_argument("--port", type=int, default=8777)
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--secure-cookie", action="store_true",
                   help="marca il cookie di sessione Secure (usalo dietro HTTPS)")
    p.add_argument("--allow-anonymous", action="store_true",
                   help="avvia --serve senza password (solo per uso locale)")
    p.add_argument("--hash-password", action="store_true",
                   help="genera un hash da mettere in CTSUB_PASSWORD_HASH ed esci")
    p.add_argument("--no-color", action="store_true")
    args = p.parse_args()

    if args.hash_password:
        pw = getpass.getpass("Password: ")
        if len(pw) < 10:
            sys.exit("Troppo corta: usa almeno 10 caratteri.")
        if pw != getpass.getpass("Conferma: "):
            sys.exit("Le password non coincidono.")
        print(hash_password(pw))
        return

    if args.list_sources:
        for s in SOURCES:
            flags = []
            if s.ct_data:
                flags.append("CT")
            if s.env_key:
                flags.append(f"${s.env_key}")
            if not s.default_on:
                flags.append("--all")
            print(f"  {s.name:<18}{('[' + ', '.join(flags) + ']') if flags else '':<34}"
                  f"{s.note}")
        return

    if args.serve:
        pw_hash = os.environ.get("CTSUB_PASSWORD_HASH", "").strip()
        if pw_hash and not verify_password("", pw_hash) and "$" not in pw_hash:
            sys.exit("CTSUB_PASSWORD_HASH malformato: rigeneralo con --hash-password")
        if not pw_hash:
            local_only = args.bind in ("127.0.0.1", "::1", "localhost")
            if not (local_only or args.allow_anonymous):
                sys.exit(
                    f"Rifiuto di ascoltare su {args.bind} senza autenticazione.\n"
                    "  Imposta CTSUB_PASSWORD_HASH (generalo con --hash-password),\n"
                    "  oppure passa --allow-anonymous se l'esposizione e' intenzionale."
                )
        serve(args.bind, args.port, args.timeout,
              Auth(pw_hash or None, args.secure_cookie))
        return

    if not args.domain:
        p.error("serve un dominio (oppure --serve / --list-sources)")

    domain = args.domain.strip().lower().removeprefix("http://") \
        .removeprefix("https://").split("/", 1)[0].strip(".")
    if not valid_domain(domain):
        sys.exit(f"Dominio non valido: {args.domain}")

    sources, skipped = select_sources(args.source, args.all)
    if not sources:
        sys.exit("Nessuna sorgente eseguibile (chiavi mancanti?)")

    print(f"Interrogo {len(sources)} sorgenti per {domain}…", file=sys.stderr)
    results = scan(domain, sources, args.timeout) + skipped
    merged: set[str] = set().union(*(r.hosts for r in results)) if results else set()
    live = resolve_all(merged) if (args.resolve and merged) else None

    color = sys.stdout.isatty() and not args.no_color
    report(domain, results, merged, live, color)
    write_outputs(args, domain, results, merged, live)


if __name__ == "__main__":
    main()
