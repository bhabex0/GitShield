# GitHub Webhook Event → Log → Alert → Channel Mapping

| # | GitHub Event | Webhook `action` | Fields Extracted | Anomaly Rules Triggered | Severity | Notification Channels |
|---|--------------|------------------|------------------|-------------------------|----------|----------------------|
| 1 | `push` (normal) | `push` (forced=false) | actor.login, actor.id, actor.email, repo.full_name, ref, commit_sha, timestamp, ip_address | clone_rate (if clone endpoint hit) | LOW | Log only |
| 2 | `push` (force-push) | `push` (forced=true) | actor.login, actor.id, actor.email, repo.full_name, ref, commit_sha, timestamp, ip_address | force_push_protected, clone_rate | CRIT | Slack + Teams + Email + SMS |
| 3 | `fork` | `fork` | actor.login, actor.id, actor.email, repo.full_name, forkee.full_name, timestamp, ip_address | fork_then_mass_push, new_account | HIGH | Slack + Teams + Email |
| 4 | `pull_request` | `opened`, `closed`, `merged`, `reopened`, `synchronize` | actor.login, actor.id, actor.email, repo.full_name, ref, pr_number, timestamp, ip_address | new_account | LOW | Log only |
| 5 | `create` (branch) | `create` (ref_type=branch) | actor.login, actor.id, actor.email, repo.full_name, ref, ref_type, timestamp, ip_address | - | LOW | Log only |
| 6 | `create` (tag) | `create` (ref_type=tag) | actor.login, actor.id, actor.email, repo.full_name, ref, ref_type, timestamp, ip_address | tag_release | LOW | Log only |
| 7 | `delete` (branch) | `delete` (ref_type=branch) | actor.login, actor.id, actor.email, repo.full_name, ref, ref_type, timestamp, ip_address | delete_branch | MED | Slack |
| 8 | `delete` (tag) | `delete` (ref_type=tag) | actor.login, actor.id, actor.email, repo.full_name, ref, ref_type, timestamp, ip_address | tag_release | LOW | Log only |
| 9 | `release` | `published`, `created`, `edited`, `deleted`, `prereleased`, `released` | actor.login, actor.id, actor.email, repo.full_name, tag_name, timestamp, ip_address | tag_release | LOW | Log only |
| 10 | `member` | `added`, `removed`, `edited` | actor.login, actor.id, actor.email, repo.full_name, member.login, member.id, permission, timestamp, ip_address | member_added | MED | Slack |
| 11 | `public` | `public` | actor.login, actor.id, actor.email, repo.full_name, timestamp, ip_address | public_repo | CRIT | Slack + Teams + Email + SMS |
| 12 | `branch_protection_rule` | `created`, `edited`, `deleted` | actor.login, actor.id, actor.email, repo.full_name, rule_name, pattern, enforcement, timestamp, ip_address | branch_protection_bypass | CRIT | Slack + Teams + Email + SMS |
| 13 | `workflow_run` | `completed`, `requested`, `in_progress` | actor.login, actor.id, actor.email, repo.full_name, workflow.name, conclusion, timestamp, ip_address | secret_exposure (if secret scan runs) | HIGH | Slack + Teams + Email |
| 14 | `secret_scanning_alert` | `created`, `resolved`, `reopened` | actor.login, actor.id, actor.email, repo.full_name, secret_type, location, timestamp, ip_address | secret_exposure | HIGH | Slack + Teams + Email |
| 15 | `repository_vulnerability_alert` | `create`, `dismissed` | actor.login, actor.id, actor.email, repo.full_name, vulnerability, timestamp, ip_address | - | MED | Slack |

## Severity Routing Matrix

| Severity | Log | Slack | Teams | Email | SMS (Twilio) | Quiet Hours Respected |
|----------|-----|-------|-------|-------|--------------|----------------------|
| LOW | ✓ | - | - | - | - | Yes |
| MED | ✓ | ✓ | - | - | - | Yes |
| HIGH | ✓ | ✓ | ✓ | ✓ | - | Yes |
| CRIT | ✓ | ✓ | ✓ | ✓ | ✓ | No (always sent) |

## Quiet Hours Behavior

- Default: 00:00–07:00 UTC (configurable via `QUIET_START`/`QUIET_END`)
- During quiet hours: LOW/MED/HIGH alerts are **logged only**, no notifications sent
- CRIT alerts **always** send to all channels including SMS

## Allowlist Behavior

Accounts in `ALLOWLIST` (comma-separated GitHub logins or numeric IDs):
- Never trigger any anomaly rules
- Events still logged at LOW severity
- Useful for: CI bots (github-actions[bot], dependabot[bot], renovate[bot]), internal automation

## IP Enrichment

When `IPINFO_TOKEN` is configured:
- Public IPs enriched with: city, region, country, org (ISP), loc (lat/long), timezone
- Private IPs (10.x, 192.168.x, 172.16-31.x): marked as private, no external lookup
- Enrichment happens asynchronously, doesn't block webhook response

## Data NOT Collected

Per requirements, git-shield does **not** collect or attempt to collect:
- Browser/OS fingerprinting (User-Agent, canvas, audio, battery, etc.)
- Device characteristics (screen resolution, CPU cores, memory)
- Precise geolocation (GPS lat/long beyond IP-based approximation)
- ISP/ASN/organization beyond what IP enrichment provides
- Behavioral biometrics (mouse movements, keystroke dynamics)
- Any client-side JavaScript execution

All data comes exclusively from GitHub webhook payloads + IP enrichment.