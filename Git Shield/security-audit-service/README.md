# Security Audit Service

A privacy-first security audit service for monitoring GitHub/GitLab repositories for security threats, compliance violations, and policy violations.

## Features

- **Real-time Webhook Processing**: Ingests GitHub and GitLab webhooks with HMAC-SHA256 signature verification
- **Threat Detection**: Detects high-volume downloads, repeated auth failures, unauthorized access, suspicious token usage, secret exposure, and more
- **Multi-channel Alerting**: Slack, Microsoft Teams, and Email with deduplication
- **Privacy-First Design**: IP hashing/truncation, data minimization, prohibited field enforcement, GDPR compliance
- **RBAC**: Role-based access control with sessions and permissions
- **Compliance Reporting**: Automated privacy compliance reports
- **Data Retention**: Configurable retention with automated cleanup
- **Encryption**: AES-256-GCM field-level encryption, TLS 1.3

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌──────────────────┐
│   GitHub/GitLab │────▶│  Webhook Handler │────▶│ Detection Engine │
│     Webhooks    │     │  (HMAC Verify)   │     │  (Threat Detect) │
└─────────────────┘     └──────────────────┘     └────────┬─────────┘
                                                          │
                       ┌──────────────────┐               │
                       │  Alert Manager   │◀──────────────┤
                       │ (Slack/Teams/Email)              │
                       └──────────────────┘               │
                                                          ▼
                                               ┌──────────────────┐
                                               │  Storage Layer   │
                                               │  (PostgreSQL)    │
                                               └──────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.11+
- PostgreSQL 14+
- Redis 7+
- Docker & Docker Compose (for containerized deployment)

### Development Setup

```bash
# Clone repository
git clone https://github.com/company/security-audit-service.git
cd security-audit-service

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Copy and configure
cp config/config.yaml.example config/config.yaml
# Edit config/config.yaml with your settings

# Run database migrations
alembic upgrade head

# Start development server
uvicorn security_audit.main:app --reload --host 0.0.0.0 --port 8080
```

### Docker Deployment

```bash
# Build image
docker build -t security-audit-service .

# Run with docker-compose
docker-compose up -d

# View logs
docker-compose logs -f security-audit
```

## Configuration

All configuration is managed through `config/config.yaml` and environment variables.

### Required Environment Variables

```bash
# GitHub
GITHUB_APP_ID=your-app-id
GITHUB_PRIVATE_KEY_PATH=/secrets/github-private-key
GITHUB_WEBHOOK_SECRET=your-webhook-secret

# GitLab
GITLAB_APP_ID=your-app-id
GITLAB_SECRET=your-secret
GITLAB_WEBHOOK_SECRET=your-webhook-secret

# Identity Provider
IDP_ISSUER=https://your-idp.com
IDP_CLIENT_ID=your-client-id
IDP_CLIENT_SECRET=your-secret
IDP_REDIRECT_URI=https://your-domain.com/callback

# Database
DB_HOST=postgres
DB_PORT=5432
DB_NAME=security_audit
DB_USER=security_audit
DB_PASSWORD=secure-password

# Encryption
FIELD_ENCRYPTION_MASTER_KEY=your-32-byte-base64-key
KMS_MASTER_KEY_ID=your-kms-key-id

# TLS
TLS_CERT_FILE=/secrets/tls.crt
TLS_KEY_FILE=/secrets/tls.key

# Alerting
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
TEAMS_WEBHOOK_URL=https://outlook.office.com/webhook/...
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=alerts@company.com
SMTP_PASSWORD=app-password

# Encryption Keys
FIELD_ENCRYPTION_MASTER_KEY=base64-encoded-32-byte-key
MASTER_ENCRYPTION_KEY=base64-encoded-32-byte-key
```

## API Endpoints

### Webhooks
- `POST /webhooks/github` - GitHub webhook endpoint
- `POST /webhooks/gitlab` - GitLab webhook endpoint

### Audit Events
- `GET /api/v1/audit/events` - List audit events with filters
- `GET /api/v1/audit/events/{event_id}` - Get single event

### Threats
- `GET /api/v1/threats` - List threat detections
- `POST /api/v1/threats/{threat_id}/acknowledge` - Acknowledge threat

### Alerts
- `GET /api/v1/alerts` - List alerts

### Repositories
- `GET /api/v1/repositories` - List repositories
- `POST /api/v1/repositories` - Add repository

### Users
- `GET /api/v1/users` - List users
- `POST /api/v1/users` - Create user

### Privacy
- `POST /api/v1/privacy/access` - Data subject access request
- `POST /api/v1/privacy/deletion` - Data subject deletion request
- `POST /api/v1/privacy/portability` - Data portability request
- `GET /api/v1/privacy/report` - Compliance report
- `GET /api/v1/privacy/notice` - Privacy notice

### Admin
- `POST /api/v1/admin/retention/cleanup` - Run retention cleanup
- `GET /api/v1/admin/health` - Detailed health check

## Webhook Setup

### GitHub
1. Go to Organization Settings → Webhooks
2. Add webhook: `https://your-domain.com/webhooks/github`
3. Content type: `application/json`
4. Secret: Your `GITHUB_WEBHOOK_SECRET`
5. Events: Select all security-relevant events

### GitLab
1. Go to Project/Group Settings → Webhooks
2. Add webhook: `https://your-domain.com/webhooks/gitlab`
3. Secret Token: Your `GITLAB_WEBHOOK_SECRET`
3. Events: Push, Tag push, Merge requests, Repository updates, Members, Pipelines, Deployments

## Threat Detection Rules

| Threat Type | Description | Severity | Default Enabled |
|-------------|-------------|----------|-----------------|
| `high_volume_download` | Large data downloads in short time | HIGH | ✅ |
| `repeated_auth_failure` | Repeated auth failures | HIGH | ✅ |
| `unauthorized_access` | Unauthorized access attempts | HIGH | ✅ |
| `suspicious_token_usage` | Unusual token patterns | MEDIUM | ✅ |
| `cross_repo_token_reuse` | Token used across many repos | HIGH | ✅ |
| `time_anomaly` | Activity at unusual hours | MEDIUM | ✅ |
| `secret_exposure` | Secrets in commits/files | CRITICAL | ✅ |
| `secret_scanning_alert` | GitHub secret scanning alert | CRITICAL | ✅ |
| `vulnerability` | Dependency vulnerabilities | HIGH | ❌ |
| `dependabot_alert` | Dependabot alerts | MEDIUM | ❌ |

## Alert Channels by Severity

| Severity | Slack | Teams | Email |
|----------|-------|-------|-------|
| CRITICAL | ✅ | ✅ | ✅ |
| HIGH | ✅ | ✅ | ✅ |
| MEDIUM | ✅ | ✅ | ❌ |
| LOW | ✅ | ❌ | ❌ |
| INFO | ✅ | ❌ | ❌ |

## Privacy Features

- **IP Address Handling**: Rotating salt hash (24h rotation) or truncation
- **Prohibited Fields**: 20+ fields explicitly blocked (device fingerprint, geolocation, etc.)
- **Data Minimization**: Only required fields collected
- **Field Encryption**: AES-256-GCM for sensitive fields
- **Data Subject Rights**: Access, deletion, portability, restriction, objection
- **Retention**: 30 days default, configurable up to 365 days
- **Auto-deletion**: Automated cleanup with verification

## Development

### Running Tests

```bash
# All tests
pytest

# With coverage
pytest --cov=src/security_audit --cov-report=html

# Specific test file
pytest src/security_audit/tests/test_models.py -v

# Integration tests
pytest src/security_audit/tests/test_integration.py -v
```

### Code Quality

```bash
# Format
black src/
isort src/

# Lint
ruff check src/

# Type check
mypy src/
```

## Deployment

### Kubernetes (Helm)

```bash
helm install security-audit ./helm/security-audit \
  --namespace security-audit \
  --create-namespace \
  --set github.webhookSecret=your-secret \
  --set gitlab.webhookSecret=your-secret \
  --set db.password=your-password
```

### Docker Compose (Production)

```bash
# Production with all services
docker-compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# Scale
docker-compose up -d --scale security-audit=3
```

## Monitoring

### Prometheus Metrics
- `security_audit_events_total` - Total events processed
- `security_audit_threats_detected_total` - Threats detected
- `security_audit_active_alerts` - Active alerts
- `security_audit_events_per_minute` - Event rate
- `security_audit_threats_by_severity` - Threats by severity
- `security_audit_avg_detection_latency_seconds` - Detection latency

### Grafana Dashboards
Import `monitoring/grafana/dashboards/security-audit-overview.json`

### Alertmanager
Alerts configured in `monitoring/alertmanager.yml`

## Security Considerations

- All webhook signatures verified with HMAC-SHA256
- Timestamp validation prevents replay attacks
- Rate limiting per IP and endpoint
- Field-level encryption for sensitive data
- TLS 1.3 minimum for all connections
- No device fingerprinting, geolocation, or tracking
- IP addresses hashed with rotating salts
- Field-level encryption for sensitive metadata

## Compliance

- **GDPR**: Data subject rights, minimization, retention, DPIA ready
- **SOC 2**: Audit logging, access controls, encryption
- **HIPAA**: Compatible with PHI protection requirements
- **PCI DSS**: Compatible with cardholder data protection

## License

MIT License - See LICENSE file for details.

## Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

## Support

- Documentation: https://docs.company.com/security-audit
- Issues: https://github.com/company/security-audit-service/issues
- Security: security@company.com