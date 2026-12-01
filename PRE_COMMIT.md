# Pre-Commit Hook Integration

Secret scanning should block secrets **before they reach git history**. Once a secret
is committed, deleting the file does NOT remove it — git retains it in commit objects
forever. The only safe response is to rotate the credential.

## Recommended Setup (2026 best practice)

Use **two layers**:
1. **Local pre-commit** (fast, developer feedback): Gitleaks or Betterleaks
2. **CI/CD** (depth, verified findings): TruffleHog with credential verification

## Option 1: Gitleaks Pre-Commit Hook (Fast)

Install pre-commit framework:
```bash
pip install pre-commit
```

Create `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.30.1
    hooks:
      - id: gitleaks-detect
        args: ["--source", ".", "--no-banner"]
        stages: [commit]
```

Then install:
```bash
pre-commit install
```

## Option 2: TruffleHog CI/CD (Credential Verification)

Add `.github/workflows/secrets.yml`:
```yaml
name: Secret Scanning
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  trufflehog:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Required for history scanning
      - name: Run TruffleHog
        uses: trufflesecurity/trufflehog@main
        with:
          args: --results=verified --fail --only-verified .
```

## Option 3: GitShield Pre-Commit

You can also run the internal scanner as a pre-commit hook:

```yaml
repos:
  - repo: local
    hooks:
      - id: gitshield
        name: GitShield
        entry: python -m src.main --config src/config.example.yaml
        language: system
        stages: [commit]
        pass_filenames: false
```

**Note**: The internal scanner requires GitHub API access and configured users, so it's
better suited for CI/CD than local pre-commit.

## When a Secret is Found

1. **Do NOT just delete the file** — the secret remains in git history.
2. **Rotate the credential immediately** (AWS IAM, GitHub token, database password, etc.).
3. **Use `git filter-repo` or BFG Repo-Cleaner** to purge from history (requires force push).
4. **Create an IRM ticket** — the dashboard supports `PATCH /api/findings/{id}/status`.
5. **Check dark web** — use `--fetch-dark-web` to see if the credential appeared on threat intel feeds.

## Tools Compared (2026)

| Tool | Best For | Verification | License |
|------|----------|--------------|---------|
| Gitleaks | Fast pre-commit, CI/CD | No | MIT |
| TruffleHog | Live credential verification | Yes (800+ detectors) | AGPL-3.0 |
| Betterleaks | Gitleaks successor, CEL validation | Optional | MIT |
| Kingfisher | Validation + revocation | Yes | Apache-2.0 |
| GitHub Secret Scanning | Native GitHub push protection | Yes (partner patterns) | GitHub feature |

## References

- [TruffleHog](https://github.com/trufflesecurity/trufflehog)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Betterleaks](https://github.com/betterleaks/betterleaks)
- [Kingfisher](https://github.com/mongodb/kingfisher)
- [pre-commit](https://pre-commit.com/)