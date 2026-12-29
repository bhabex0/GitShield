# 10 — Threat-Intel Feed Sync & Indicator Browser

Built 2026-12-29. Powers `monitor.localhost:8080` (Global Threat Map) with
**real, source-tagged threat indicators** — the platform's honesty contract
(user directive 2026-12-28): *no simulated data, ever; unconfigured sources
report their real state instead of being faked.*

## What syncs (verified live 2026-12-29)

| Feed | Key needed | Content | Cadence |
|---|---|---|---|
| **Spamhaus DROP** | no | ~1.8k malicious CIDR blocks (botnet C2, spam houses), refreshed daily | every 6h |
| **blocklist.de** (brute-force login) | no | ~1k live attack-source IPs from blocklist.de sensors | every 6h |
| **abuse.ch Feodo Tracker** | no | botnet C2 IPs + malware family + online status (CSV) | every 6h |
| **CISA KEV** | no | actively-exploited vulnerabilities (already live via `/api/threat-feed/external`) | 6h TTL cache |
| **abuse.ch ThreatFox** | free `ABUSE_CH_API_KEY` | rich IOCs: ip:port, domains, URLs, hashes + malware families | every 6h |
| **abuse.ch URLhaus** | free `ABUSE_CH_API_KEY` | malicious URLs + threat labels | every 6h |

Rejected on purpose: **abuse.ch SSL Blacklist** — deprecated/frozen since
2025-01-03; stale data presented as "live" would violate the honesty
contract.

## Enabling the key-gated pieces (both free, one-time)

1. **ThreatFox + URLhaus** — register a free account at
   `https://auth.abuse.ch/`, copy your API key into `Git Shield/.env`:
   ```
   ABUSE_CH_API_KEY=your-key-here
   ```
   Until set, both feeds report `skipped_no_key` with an actionable message —
   they are never fetched, never faked.
2. **City-level geolocation (MaxMind GeoLite2-City)** — register a free
   community account at `https://www.maxmind.com/`, then EITHER:
   - drop the downloaded `GeoLite2-City.mmdb` into `Git Shield/data/`, or
   - put credentials in `.env` for automatic download/refresh:
     ```
     GEOLITE2_ACCOUNT_ID=your-account-id
     GEOLITE2_LICENSE_KEY=your-license-key
     ```
   Until configured: indicators carry **no geo** (the browser says so; map
   plots no pins for them — coordinates are never estimated). Once
   configured, the next sync enriches IP/CIDR indicators with real
   country/city/lat-lon, and map pins appear (online C2 pulse red,
   malicious IP amber, netblock blue).

## Architecture

- `src/scanner/threat_feed_sync.py` — engine: fetchers (size-capped),
  per-format parsers, dedup-upsert into `iocs`
  (`value_hash = sha256(type|value)`; first_seen kept, last_seen advanced,
  tags merged), `threat_feed_syncs` registry (honest per-feed status),
  geo enrichment, self-healing schema (`ensure_intel_schema`).
- `src/scanner/geoip.py` — GeoLite2-City reader; lazy load, auto-download
  with credentials, atomic replace, honest `geo_status()`.
- `src/dashboard/threat_intel_api.py` — API:
  - `GET  /api/threat-feed/status` — feed registry + indicator/geo totals
  - `POST /api/threat-feed/sync` — manual sync (analyst+), audited
  - `GET  /api/threat-feed/indicators` — paginated browser
    (`type`, `source`, `search`, `limit`, `offset`)
  - `GET  /api/threat-feed/indicators/{id}` — full record + best-effort
    correlation against your own findings (explicitly labelled best-effort)
  - `GET  /api/threat-feed/map-nodes` — actors + geo-located indicator
    nodes (only real coordinates are plottable)
- `src/dashboard/app.py` — background sync thread (startup + every
  `THREAT_FEED_SYNC_HOURS`, default 6) and the `/api/dark-web/import`
  **dual-write**: MISP/STIX/CSV imports you submit are mirrored into the
  same `iocs` store (source-tagged `MISP import` / `STIX import` /
  `CSV import`), so your own intel appears beside synced feeds.
- `threat_map.html` — indicator layer (click a node → full real record:
  value, type, source, malware family, tags, first/last seen, geo or the
  honest "not configured" state, finding correlations), searchable
  Indicator Browser, Threat Feeds status card with **Sync now**.

## User intel import (option 3)

`POST /api/dark-web/import` (analyst+) accepts:
- `source_type: "misp"` + `misp_json` (event or event list, attribute
  types ip-*/domain/md5/sha1/sha256/url/email)
- `source_type: "csv"` + `content` (columns: `indicator_value`,
  `indicator_type`, `source`, `confidence`, `tags`, `source_ref`)
- `source_type: "stix"` + `content` (STIX 2.1 indicator objects:
  SHA-256 / domain-name / email-addr / ipv4-addr patterns)

Invalid types/values are skipped honestly (never guessed). The response
reports `imported` (dark-web monitor DB) and `mirrored_to_iocs`
(main indicator store) separately; a mirror failure is reported in
`mirror_error` and never fails the import.

## Self-hosted geolocation (no key needed)

`src/scanner/geo_own_db.py` builds a **self-hosted city-level geolocation
database** from the GeoLite2-City CSVs already in `data/`:

    python -m scanner.geo_own_db build     # offline, from local CSVs
    python -m scanner.geo_own_db status    # honest state + row counts

Lookup order (`src/scanner/geoip.py`): **own DB first** (offline, no
credentials), then `GeoLite2-City.mmdb` (local file or auto-download with
`GEOLITE2_ACCOUNT_ID`/`GEOLITE2_LICENSE_KEY`). ASN enrichment reads
`GeoLite2-ASN.mmdb` when present. Every stored geo carries `geo_source` —
which real database provided it. Coordinates are never estimated.

## Integration layer (2026-12-29)

`src/dashboard/intel_exports.py` — built on the unified `iocs` store:

| Endpoint | Purpose |
|---|---|
| `GET /api/threat-feed/export?format=misp\|stix\|csv\|json\|elastic` | Interoperable exports (see below) |
| `POST /api/threat-feed/export/push` (analyst+) | Push a batch to `SIEM_WEBHOOK_URL` / `SOAR_WEBHOOK_URL` — audited, honest delivery status |
| `GET /api/threat-feed/enrich?value=&type=` | Reputation + live geo/ASN + related findings/actors for any IP/domain/hash/URL |
| `GET /api/threat-feed/hunt?q=` | Threat-hunting pivot across indicators, findings, actors, campaigns |

**Export formats**
- **MISP**: event JSON (`Event.Attribute` objects; ip-dst/domain/url/hash
  types; CIDR + generic hashes honestly typed `other` with provenance
  comments — MISP has no CIDR attribute type). Tags sanitized to MISP rules.
- **STIX 2.1**: bundle with deterministic `indicator--` UUIDs (uuid5),
  standard patterns (`ipv4-addr`, `domain-name`, `url`, `file:hash`,
  `email-addr`); CIDR uses the documented `gitshield:block` extension;
  generic hashes are SKIPPED with a counted reason (a pattern would be a
  guess).
- **CSV**: round-trips back through `POST /api/dark-web/import`
  (`indicator_value,indicator_type,source,confidence,tags` + geo columns).
- **Elastic**: `_bulk` NDJSON for Elasticsearch — monthly index
  `gitshield-indicators-YYYY.MM`, ECS-ish fields (`ip`, `domain`, `url`,
  `file.hash.*`, `as.number`, `as.organization.name`, `geo.location`,
  `labels`) + `gitshield.*` provenance.
- **JSON**: full fidelity + feed-registry metadata.

**SIEM/SOAR push**: set `SIEM_WEBHOOK_URL` or `SOAR_WEBHOOK_URL` in `.env`
(collector endpoint accepting JSON POST). Unconfigured → honest 400 with
setup guidance; HTTP failures reported with the real status; every push is
audited (`threat_intel_pushed`).

**Map UI**: ⌕ Hunt button (pivot search), ⇩ Export… button (all five
formats, downloaded with auth), role-aware Sync button (viewer sessions get
a clear explanation instead of repeated 403s), geo_source shown in every
indicator's detail modal.

## Operations

- Sync schedule: `THREAT_FEED_SYNC_HOURS` (default 6). First sync runs
  ~20s after server start, then on the interval; failures are logged and
  reported per-feed (`last_status=error` + message) — the UI never hides
  them.
- SQLite concurrency: sync opens its own connection with a 30s busy
  timeout (the scan worker writes concurrently).
- Tests: `tests/unit/test_threat_feed_sync.py` (parsers, upsert
  semantics, registry honesty, geo honesty — zero network, RFC 5737
  TEST-NET fixtures only) and
  `tests/integration/test_threat_intel_api.py` (endpoints, RBAC, audit,
  geo gating).