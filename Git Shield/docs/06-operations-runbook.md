# 06 - Operations Runbook

## Daily Operations
- Verify scheduled scan completed.
- Review new high/critical findings.
- Confirm alert delivery to IRM channels.
- Check GitHub API rate limit/errors.
- Triage false positives and update allowlist/rules.

## Alert Triage
1. **Receive alert** - IRM gets finding ID, user, repo, file, rule, hash, evidence.
2. **Validate** - confirm file is public, evidence is real, not test/allowlisted.
3. **Classify** - secret, PII, company confidential, false positive.
4. **Contain** - contact repo owner/company user; remove file; rotate/revoke secrets; request GitHub takedown/cache purge if needed.
5. **Assess impact** - determine customer/company exposure; involve legal/privacy.
6. **Track** - update finding status: `open`, `triaged`, `contained`, `remediated`, `false_positive`, `accepted_risk`.
7. **Close** - record remediation evidence and post-incident notes.

## Finding Status Model
- `new` - detected, not reviewed.
- `triaged` - analyst reviewed.
- `notified` - IRM/user notified.
- `remediated` - confirmed removed/rotated.
- `false_positive` - suppressed with reason.
- `reopened` - reappeared in later scan.

## Audit Events
Log these events with timestamp, actor, scan/finding ID, old/new value:
- scan_started, scan_completed, scan_failed
- finding_created, finding_updated, finding_reopened
- alert_sent, alert_failed, alert_acknowledged
- analyst_status_change, rule_changed, allowlist_changed

## Metrics
- Scans completed/failed.
- Findings by severity/rule/category.
- Mean time to detect (MTTD).
- Mean time to remediate (MTTR).
- False-positive rate.
- Reopened findings.

## Security & Maintenance
- Rotate GitHub tokens and webhook secrets.
- Patch dependencies monthly.
- Review rules quarterly.
- Review monitored user inventory on onboarding/offboarding.
- Test backup/restore and audit log integrity.