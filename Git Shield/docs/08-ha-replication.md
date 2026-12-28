# 08 - High Availability & Replication Path

Honest status first: **GitShield ships as a single-node application** (one
FastAPI process + SQLite by default). The platform's `/api/enterprise/ha/*`
endpoints report HA *status* — they are not a clustering engine. This doc is
the production path to high availability and data durability.

## 1. Current shape (what you run today)

```
clients → (reverse proxy/WAF, docs/07) → uvicorn (127.0.0.1:8080)
                                            └─ SQLite  data/gitshield.db
```

- SQLite is atomic for a single well-provisioned node (WAL mode recommended)
- The audit ledger is hash-chained — any replication strategy must preserve
  write ordering (single-writer is the safe model)

## 2. Durability (do this FIRST — cheaper than HA)

| Control | SQLite | PostgreSQL |
|---|---|---|
| Backup | `sqlite3 data/gitshield.db ".backup backup.db"` (hot, safe) cron'd hourly + `VACUUM;` weekly | `pg_dump` / WAL archiving (PITR) |
| Restore | stop server → swap file → start; verify with `/api/health` + ledger verify | `pg_restore` / PITR to timestamp |
| Verification | `/api/evidence/ledger/verify` after every restore | same |
| Off-box copy | rclone/restic to object storage (encrypted) | same |

**Test a restore quarterly.** An untested backup is a hope, not a plan.

## 3. Scaling path (ordered by effort)

### Step 1 — PostgreSQL backend (the supported production switch)
```
DATABASE_URL=postgresql://user:pass@host:5432/gitshield
```
- The codebase treats PostgreSQL as the production option (README/tech stack);
  SQLite is the MVP default
- Note: compliance report generation currently requires the SQLite backend
  (honest 501 on PostgreSQL until ported) — track this if you generate
  reports server-side in prod

### Step 2 — Horizontal read scaling
- uvicorn `--workers N` on one host (shared PostgreSQL; SQLite multi-worker
  is NOT supported — that's why step 1 comes first)
- Read replicas for dashboards/reports; keep ONE writer (audit ledger +
  scan pipeline are write-ordered by design)

### Step 3 — Multi-node (Kubernetes)
The repo ships `k8s/` manifests + `helm/` chart:
- Replicas behind a Service; PostgreSQL as external managed DB (Cloud SQL /
  RDS / Cloud SQL) or an in-cluster operator with PDB + PVC
- **Sticky constraints:** scheduler/scan jobs must run on ONE replica
  (leader election or a dedicated Deployment with 1 replica) — duplicate
  scans waste GitHub quota and can double-alert
- Session affinity is unnecessary (bearer tokens, no server sessions)

### Step 4 — Failover & SLO
- Managed DB failover (RDS Multi-AZ / Cloud SQL HA) — minutes, automated
- App node: k8s self-healing (restarts) + rolling updates; true zero-downtime
  needs the single-writer job separated (step 3 constraint)
- Realistic SLO for this architecture: 99.5–99.9% with managed-DB HA;
  100% is not a honest promise for self-hosted monitoring tooling

## 4. What replication does NOT solve

- **Ransomware/accidental deletion** — hash-chained audit detects tampering
  but does not undo it; off-box backups are the answer
- **Secret sprawl** — replicated DB replicates redacted evidence + digests
  (the platform never stores raw secrets), which keeps the blast radius small
- **Geo-distribution** — monitoring is GitHub-API-bound; a second region
  adds latency, not coverage

## 5. Quick decision table

| Your situation | Do this |
|---|---|
| Single team, one office | Step 0: backups + docs/07 proxy. SQLite is fine |
| Growing security team | Step 1 (PostgreSQL) + hourly backups + ledger verify in CI |
| 24/7 SOC usage | Steps 1–3: managed PostgreSQL HA + k8s replicas + single-writer scan job |
| Compliance-audited env | All of the above + quarterly restore drills + evidence exports archived off-box |