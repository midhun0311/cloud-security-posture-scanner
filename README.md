# Cloud Security Posture Management (CSPM) Scanner for AWS

A Python-based security scanner that audits AWS accounts for common misconfigurations, maps findings to **CIS AWS Foundations Benchmark** controls, calculates risk scores, and presents results via a **FastAPI backend** and **interactive HTML dashboard**.

**Runs fully offline** using [moto](https://github.com/getmoto/moto) for simulated AWS — no real AWS account or costs required.

---

## Features

- **15 Security Rules** across S3, IAM, EC2, VPC, and CloudTrail
- **CIS AWS Foundations Benchmark v1.5.0** mapping for every rule
- **Risk Scoring** with severity weights, exposure multipliers, and resource sensitivity
- **Multiple Output Formats**: CLI table, JSON, CSV, HTML report
- **FastAPI REST API** with filtering, pagination, and report export
- **Single-Page Dashboard** with Chart.js visualizations
- **Moto Simulation** for zero-cost testing and demos
- **CI/CD Ready** with GitHub Actions (ruff, mypy, bandit, pip-audit, gitleaks, pytest)

---

## Architecture

```mermaid
flowchart TB
    subgraph CLI["CLI Interface"]
        A[cspm scan] --> B[Scanner Runner]
        C[cspm demo] --> D[Simulation Seeder]
        E[cspm serve] --> F[FastAPI Server]
    end

    subgraph Core["Core Engine"]
        B --> G[Rule Registry]
        G --> H[S3 Rules]
        G --> I[IAM Rules]
        G --> J[EC2/VPC Rules]
        G --> K[CloudTrail Rules]
        H & I & J & K --> L[Finding Models]
        L --> M[Risk Scorer]
        M --> N[Scan Result]
    end

    subgraph Web["Web Interface"]
        F --> O[/scan POST]
        F --> P[/findings GET]
        F --> Q[/score GET]
        F --> R[/report GET]
        F --> S[Dashboard HTML]
        S --> T[Chart.js Charts]
    end

    subgraph Data["Data Layer"]
        D -.->|moto| U[(Simulated AWS)]
        B -.->|boto3| U
        B -.->|boto3| V[(Real AWS --live)]
    end

    subgraph Config["Configuration"]
        W[mappings.yaml] --> G
        X[ScoringConfig] --> M
    end

    style Core fill:#e8f5e9,stroke:#2e7d32
    style Web fill:#e3f2fd,stroke:#1565c0
    style CLI fill:#fff3e0,stroke:#ef6c00
    style Data fill:#fce4ec,stroke:#c2185b
    style Config fill:#f3e5f5,stroke:#7b1fa2
```

---

## Quick Start (Windows PowerShell)

### Prerequisites

- Python 3.11+
- Git

### Installation

```powershell
# Clone the repository
git clone https://github.com/midhun0311/cloud-security-posture-scanner.git
cd cloud-security-posture-scanner

# Install dependencies
.\tasks.ps1 install
```

### Run Demo (Simulated - No AWS Account Needed)

```powershell
# Full demo: seeds test data + runs scan
.\tasks.ps1 demo

# Or directly:
python -m cspm demo
```

**Expected Output:**
```
═══════════════════════════════════════════════════════════
Seeded Resources
═══════════════════════════════════════════════════════════
┌─────────┬───────────┬──────────────────────────────────┬────────────────────────┐
│ Service │ Type      │ Name/ID                          │ Issue                  │
├─────────┼───────────┼──────────────────────────────────┼────────────────────────┤
│ s3      │ Insecure  │ cspm-insecure-public-acl         │ public_acl             │
│ s3      │ Insecure  │ cspm-insecure-public-policy      │ public_policy          │
│ s3      │ Insecure  │ cspm-insecure-no-block-public    │ no_block_public_access │
│ ...     │ ...       │ ...                              │ ...                    │
│ iam     │ Insecure  │ CSPMInsecureWildcardAction       │ wildcard_action        │
│ ec2     │ Insecure  │ cspm-insecure-ssh-open           │ ssh_open               │
│ ...     │ ...       │ ...                              │ ...                    │
└─────────┴───────────┴──────────────────────────────────┴────────────────────────┘

Scan Summary
──────────────────────────────────────────
Total Findings          23
Regions Scanned         1
Services Scanned        4
Scan Duration           0.45s

Findings by Severity
┌──────────────┬───────┐
│ Severity     │ Count │
├──────────────┼───────┤
│ CRITICAL     │ 3     │
│ HIGH         │ 8     │
│ MEDIUM       │ 7     │
│ LOW          │ 5     │
└──────────────┴───────┘

Risk Scores
┌──────────────────────┬─────────┐
│ Metric               │ Value   │
├──────────────────────┼─────────┤
│ Total Risk Score     │ 312.50  │
│ Posture Score        │ 68.8/100│
└──────────────────────┴─────────┘
```

### Start Web Dashboard

```powershell
# Start API server with dashboard
.\tasks.ps1 serve

# Or directly:
python -m cspm serve --reload
```

Open http://localhost:8000 in your browser.

### Run Security Scan

```powershell
# Simulated scan (default)
python -m cspm scan --env simulated --format table

# Export to JSON
python -m cspm scan --env simulated --format json --output report.json

# Export to HTML report
python -m cspm scan --env simulated --format html --output report.html
```

---

## Rule Reference

| Rule ID | Title | Service | CIS Control | Severity | Why It Matters |
|---------|-------|---------|-------------|----------|----------------|
| S3_001 | S3 Bucket Public Access via ACL | S3 | 2.1.1 | HIGH | Public ACLs expose data to anyone on the internet |
| S3_002 | S3 Bucket Public Access via Bucket Policy | S3 | 2.1.1 | HIGH | Overly permissive bucket policies allow unauthorized access |
| S3_003 | S3 Block Public Access Disabled | S3 | 2.1.5 | HIGH | Without Block Public Access, buckets can accidentally become public |
| S3_004 | S3 Default Encryption Disabled | S3 | 2.2.1 | MEDIUM | Unencrypted data at risk if bucket is compromised |
| S3_005 | S3 Versioning Disabled | S3 | 2.3.1 | LOW | No protection against accidental deletion or overwrites |
| S3_006 | S3 Access Logging Disabled | S3 | 2.4.1 | LOW | No audit trail for bucket access |
| IAM_001 | IAM Policy with Wildcard Action | IAM | 1.16 | CRITICAL | `Action: "*"` grants unlimited permissions |
| IAM_002 | IAM Policy with Wildcard Resource | IAM | 1.16 | CRITICAL | `Resource: "*"` applies to all resources |
| IAM_003 | IAM User Without MFA | IAM | 1.2 | HIGH | Compromised credentials = full account access |
| IAM_004 | Root Account Without MFA | IAM | 1.5 | CRITICAL | Root account has unlimited permissions |
| IAM_005 | Root Account with Active Access Keys | IAM | 1.6 | CRITICAL | Root keys should never exist; use IAM users instead |
| IAM_006 | IAM Access Key Older Than 90 Days | IAM | 1.4 | MEDIUM | Stale keys increase credential theft risk |
| IAM_007 | IAM Unused Credentials | IAM | 1.12 | MEDIUM | Unused credentials are attack vectors |
| IAM_008 | Weak IAM Password Policy | IAM | 1.8-1.11 | MEDIUM | Weak passwords enable brute-force attacks |
| EC2_001 | Security Group Open to 0.0.0.0/0 on Port 22 | EC2 | 5.2 | HIGH | SSH exposed to entire internet |
| EC2_002 | Security Group Open to 0.0.0.0/0 on Port 3389 | EC2 | 5.3 | HIGH | RDP exposed to entire internet |
| EC2_003 | Default Security Group Allows Traffic | EC2 | 5.4 | MEDIUM | Default SGs should deny all traffic |
| EC2_004 | Unencrypted EBS Volume | EC2 | 3.1,3.2 | MEDIUM | Unencrypted volumes leak data if snapshots shared |
| VPC_001 | VPC Flow Logs Disabled | VPC | 3.7 | MEDIUM | No network traffic visibility for forensics |
| LOG_001 | CloudTrail Not Enabled | CloudTrail | 3.1 | HIGH | No API activity logging = no audit trail |
| LOG_002 | CloudTrail Not Multi-Region | CloudTrail | 3.2 | HIGH | Single-region trails miss global service events |
| LOG_003 | CloudTrail Log Validation Disabled | CloudTrail | 3.3 | HIGH | Cannot detect log tampering |

> **Note**: CIS control IDs verified against [CIS AWS Foundations Benchmark v1.5.0](https://www.cisecurity.org/benchmark/amazon_web_services). Rules marked with `*` indicate the control is partially covered.

---

## Scoring Model

### Formula

```
Risk Score = Σ (Severity Weight × Exposure Multiplier × Sensitivity Modifier)

Posture Score = max(0, 100 - (Total Risk Score / Max Possible Risk × 100))
```

### Severity Weights

| Severity | Weight |
|----------|--------|
| CRITICAL | 10.0 |
| HIGH | 7.0 |
| MEDIUM | 4.0 |
| LOW | 1.0 |
| INFORMATIONAL | 0.5 |

### Exposure Multiplier

| Exposure | Multiplier |
|----------|------------|
| Internet-facing / Public | 2.0 |
| Internal / Private | 1.0 |

**Detection Heuristics:**
- S3: Public ACL, public policy, `Principal: "*"`
- EC2: Security group rules with `0.0.0.0/0`
- IAM: Wildcard policies (usable from anywhere)
- CloudTrail: Global service

### Resource Sensitivity Modifier

| Environment | Modifier |
|-------------|----------|
| Production / Standard | 1.5 |
| Non-prod / Development / Test | 1.0 |

**Detection:** Checks resource tags (`Environment`), then resource name patterns (`prod`, `dev`, `test`).

### Example Calculation

```
Finding: Public S3 bucket (HIGH) in production
= 7.0 (HIGH) × 2.0 (internet-facing) × 1.5 (production)
= 21.0 risk points

Finding: Internal unencrypted EBS (MEDIUM) in development
= 4.0 (MEDIUM) × 1.0 (internal) × 1.0 (development)
= 4.0 risk points
```

---

## Live Mode (Real AWS)

> ⚠️ **Warning**: Scanning a real AWS account requires read-only credentials and may incur API costs.

### Minimal Read-Only IAM Policy

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CSPMReadOnly",
            "Effect": "Allow",
            "Action": [
                "s3:ListAllMyBuckets",
                "s3:GetBucketAcl",
                "s3:GetBucketPolicy",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketEncryption",
                "s3:GetBucketVersioning",
                "s3:GetBucketLogging",
                "iam:ListUsers",
                "iam:ListPolicies",
                "iam:GetPolicy",
                "iam:GetPolicyVersion",
                "iam:ListUserPolicies",
                "iam:GetUserPolicy",
                "iam:GetLoginProfile",
                "iam:ListMFADevices",
                "iam:ListAccessKeys",
                "iam:GetAccountSummary",
                "iam:GetAccountPasswordPolicy",
                "iam:GenerateCredentialReport",
                "iam:GetCredentialReport",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeVolumes",
                "ec2:DescribeVpcs",
                "ec2:DescribeFlowLogs",
                "ec2:DescribeAvailabilityZones",
                "cloudtrail:DescribeTrails",
                "cloudtrail:GetTrailStatus"
            ],
            "Resource": "*"
        }
    ]
}
```

### Run Live Scan

```powershell
# Set credentials (use environment variables or AWS profile)
$env:AWS_ACCESS_KEY_ID = "AKIA..."
$env:AWS_SECRET_ACCESS_KEY = "..."

# Run with explicit --live flag
python -m cspm scan --live --env live --regions us-east-1,us-west-2 --format json --output live-report.json
```

---

## CLI Reference

```
cspm scan --env simulated --regions us-east-1 --format table --output report.json
cspm demo [--endpoint http://localhost:4566] [--seed-only]
cspm serve [--host 0.0.0.0] [--port 8000] [--reload]
cspm report <input.json> --format html --output report.html
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--env` | Environment: `simulated`, `localstack`, `live` | `simulated` |
| `--regions` | Comma-separated AWS regions | `us-east-1` |
| `--services` | Comma-separated services (s3,iam,ec2,vpc,cloudtrail) | all |
| `--format` | Output: `table`, `json`, `csv`, `html` | `table` |
| `--output` | Output file path | stdout |
| `--profile` | AWS profile name | default |
| `--endpoint` | Custom endpoint (LocalStack/moto) | none |
| `--live` | Scan real AWS (requires explicit flag) | false |
| `--severity` | Minimum severity (LOW, MEDIUM, HIGH, CRITICAL) | LOW |

---

## API Reference

### POST `/scan`
Start a new scan.

**Request:**
```json
{
  "regions": ["us-east-1"],
  "services": ["s3", "iam"],
  "severity_threshold": "LOW",
  "endpoint_url": "http://localhost:4566",
  "live": false
}
```

**Response:**
```json
{
  "scan_id": "20240115-143022-123456",
  "summary": {"total": 15, "by_severity": {...}},
  "scores": {"posture_score": 72.5, "total_risk_score": 275.0, ...},
  "findings_count": 15
}
```

### GET `/findings?scan_id=...&service=s3&severity=HIGH`
Retrieve findings with filters and pagination.

### GET `/score?scan_id=...`
Get risk scores and posture breakdown.

### GET `/report?scan_id=...&format=json|csv|html`
Export full report.

### GET `/rules`
List all rules with metadata.

### POST `/seed`
Seed simulated environment.

---

## Development

### Run Tests

```powershell
.\tasks.ps1 test
# or
pytest tests -v --cov=cspm
```

### Lint & Format

```powershell
.\tasks.ps1 lint
.\tasks.ps1 format
```

### Type Check

```powershell
.\tasks.ps1 typecheck
```

### Security Audit

```powershell
.\tasks.ps1 security
```

### Full CI Locally

```powershell
.\tasks.ps1 ci
```

---

## Docker

### Build

```powershell
.\tasks.ps1 docker-build
# or
docker build -t cspm:latest .
```

### Run

```powershell
.\tasks.ps1 docker-run
# or
docker run --rm -p 8000:8000 cspm:latest serve --host 0.0.0.0 --port 8000
```

### Scan with Docker

```powershell
docker run --rm cspm:latest scan --env simulated --format json
```

---

## Project Structure

```
cloud-security-posture-scanner/
├── .github/workflows/ci.yml      # GitHub Actions CI
├── .env.example                   # Environment template
├── .gitignore
├── Dockerfile                     # Multi-stage Docker build
├── pyproject.toml                 # Project config (ruff, mypy, pytest, etc.)
├── tasks.ps1                      # PowerShell task runner
├── README.md
├── cspm/
│   ├── __init__.py
│   ├── cli.py                     # Typer CLI
│   ├── config.py
│   ├── engine/
│   │   ├── models.py              # Finding, ScanResult
│   │   └── runner.py              # ScannerRunner
│   ├── rules/
│   │   ├── mappings.yaml          # CIS control mappings
│   │   ├── registry.py            # Rule registry
│   │   ├── s3.py                  # 6 S3 rules
│   │   ├── iam.py                 # 8 IAM rules
│   │   ├── ec2_vpc.py             # 5 EC2/VPC rules
│   │   └── logging.py             # 3 CloudTrail rules
│   ├── scoring/
│   │   └── calculator.py          # RiskScorer
│   ├── simulation/
│   │   └── seeder.py              # Moto seeder
│   ├── web/
│   │   ├── app.py                 # FastAPI app
│   │   └── static/index.html      # Dashboard
│   └── reports/
│       └── exporter.py            # JSON/CSV/HTML export
└── tests/
    ├── test_engine.py
    ├── test_rules.py
    ├── test_scoring.py
    └── test_api.py
```

---

## Limitations

1. **Moto Coverage**: Not all AWS APIs are fully implemented in moto. Some rules (e.g., root MFA, credential report) may not trigger in simulation.
2. **Credential Report**: Requires IAM permissions that may not be available in all environments.
3. **Cross-Account**: Scanner operates on the credentials provided; cross-account roles not yet supported.
4. **Real-Time**: This is a point-in-time scanner, not a continuous monitoring solution.
5. **Regional Services**: Some services (IAM, CloudTrail) are global; scanning multiple regions may duplicate findings.

---

## Future Work

- [ ] Add Config rules (encrypted volumes, restricted SSH, etc.)
- [ ] Support AWS Organizations multi-account scanning
- [ ] Implement remediation playbooks (SSM Automation documents)
- [ ] Add compliance framework mappings (NIST, PCI-DSS, SOC2)
- [ ] Build Terraform provider for infrastructure-as-code scanning
- [ ] Add historical trending and drift detection
- [ ] Implement custom rule DSL for user-defined checks

---

## What I Learned (TODO: Fill In)

> This section is for the student to document their learnings.

- [ ] **Architecture Decisions**: Why did I choose this structure?
- [ ] **Moto Limitations**: What AWS APIs doesn't moto support well?
- [ ] **Scoring Challenges**: How did I tune the weights?
- [ ] **Testing Strategy**: What was hard about testing with moto?
- [ ] **CI/CD Pipeline**: What failed in GitHub Actions initially?
- [ ] **Dashboard Design**: How did I choose the visualizations?

---

## License

MIT License - see [LICENSE](LICENSE) for details.

---

## Acknowledgments

- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services)
- [moto](https://github.com/getmoto/moto) for AWS mocking
- [FastAPI](https://fastapi.tiangolo.com/) for the web framework
- [Rich](https://github.com/Textualize/rich) for beautiful CLI output
- [Chart.js](https://www.chartjs.org/) for dashboard charts