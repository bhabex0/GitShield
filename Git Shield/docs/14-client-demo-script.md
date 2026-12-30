# 14 · Client demo script — showing the leak-discovery capability

> A walk-through for demonstrating GitShield's proactive leak detection to a
> prospective client (the BKD engagement). Everything below runs on REAL data
> against REAL public GitHub — nothing is simulated, and the demo says so out
> loud. Total time: ~15 minutes.

## The story in one line

*"You'll learn your data was exposed **before your users do** — we hunt public
GitHub for your authorized identifiers, prove matches with cryptographic
evidence, and alert you the moment something real appears."*

## Before the demo (operator prep, once)

1. Server running (watchdog keeps it up). Dashboard reachable.
2. A demo profile exists (`bkd-demo`) with real discoveries — or run the
   pilot runner fresh (step 2 below).
3. Have the pilot's generated report open (or generate it live).

## Step 1 — The problem (2 min, no product)

Say: *"When an employee or contractor pushes company data to a public repo —
or a config with credentials lands in the wrong repository — the exposure is
public within minutes. Most companies hear about it from a user, a researcher,
or an attacker. We flip that."*

## Step 2 — Provision a client watchlist (3 min, live)

Show the one-command pilot runner (or the API via curl/Postman):

```bash
python scripts/run_client_pilot.py \
    --api http://127.0.0.1:8080 --token <ADMIN_TOKEN> \
    --profile-key acme --client-name "Acme Corp" \
    --identifiers acme-watchlist.csv \
    --roster acme-users.csv \
    --audit-repos acme/internal-tool \
    --out acme-pilot-report.md
```

Say: *"The client gives us THEIR identifiers — their email domains, project
names, internal acronyms, and hashes of known-sensitive files — plus their
user roster. Everything comes from them; we never invent identities."*

Key point to make: **the client authorizes the watchlist.** That's the legal
and ethical backbone of the service.

## Step 3 — Discovery, live (5 min)

Show the run completing (real GitHub search calls — say so):

* **Emails → commits**: "one address, and we find every public commit made
  with it — that's `author-email:` commit search."
* **Keywords/acronyms → code**: "internal project names surface in public
  code, configs, and dumps."
* **File hashes → exact proof**: "for a known-sensitive file, we compare
  SHA-256 content hashes. An exact match means THIS file is public — that's
  the true-positive anchor, and it alerts automatically."
* **Direct-repo audit**: "or point us at repos you own; we hash-check every
  file against your sensitive-file list."

Honesty moments (say them — they build trust):
* *"Search results are candidates until triaged; exact hash matches are proof."*
* *"GitHub rate-limits search, so large watchlists run on a schedule — every
  6 hours by default — and we report the delta: what's NEW since last run."*
* *"Evidence is stored redacted and hashed. We never keep raw leaked content."*

## Step 4 — Triage + the alert that really sent (3 min)

Open the demo profile's discoveries. Show:
* a **confirmed** discovery and its alert in the delivery log — and the real
  email it sent (the operator's inbox has one from the go-live; that's the
  artifact).
* a **false_positive** (the fuzzy-handle example: GitHub's search returned a
  similar account; the system recorded exactly what it found and the analyst
  dismissed it).

Say: *"Confirmed findings alert through your existing channels — email,
Slack, Teams — with the roster-matched user when we can attribute it: 'whose
data leaked' is in the notification."*

## Step 5 — The report (2 min)

Hand over (or display) the generated markdown report: watchlist summary,
findings table (confidence-banded), audit results, alert log, and the
**Honest limitations** section. Say: *"This report is generated from the API's
real responses — the same numbers your team would see in the dashboard."*

## Scope boundary — say this proactively

*"We detect leaked COMPANY data. We don't build profiles of individuals — we
can't reliably resolve 'does this person have a GitHub account' from public
data, and we don't try. Attribution comes from what the leak itself exposes
(public commit metadata) plus the roster YOU provide."*

## What the client provides → what they get

| Client provides | Client gets |
|---|---|
| Authorized watchlist (emails, domains, usernames, keywords, acronyms, repo names, file paths, sensitive-file hashes) | Proactive detection of public exposure, before users report it |
| Roster of their users (optional) | Roster-matched attribution: whose data leaked |
| Repos they own (optional) | Direct SHA-256 audit of those repos |
| Alert channels (existing SMTP/Slack/Teams) | Instant alerts on confirmed + hash-verified findings |

## Demo artifacts checklist

- [ ] Live server up (`/api/health` 200)
- [ ] Demo profile with real discoveries (`/api/profiles/bkd-demo/discoveries`)
- [ ] One sent alert in the delivery log (`/api/profiles/bkd-demo/alerts`)
- [ ] A generated pilot report (`run_client_pilot.py --out ...`)
- [ ] This script + docs/13 open for the Q&A
