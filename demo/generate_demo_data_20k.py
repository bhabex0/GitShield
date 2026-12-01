#!/usr/bin/env python3
"""
GitLeak Monitor - Demo Data Generator for CEO Demo
Generates 20k approved company users with realistic leaked data patterns:
- AWS keys, GitHub tokens, private keys (CRITICAL)
- Customer IDs, emails, account numbers (HIGH/PII)
- Company domains, project codenames (MEDIUM)
- Various departments, departments, roles
"""

import csv
import hashlib
import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path

# Company settings
COMPANY_NAME = "acme-corp"
COMPANY_DOMAINS = ["acme-corp.com", "acme-dev.com", "acme-test.com", "acme-staging.com"]

# Departments and roles
DEPARTMENTS = {
    "Engineering": ["Software Engineer", "DevOps Engineer", "DevOps Lead", "Senior Engineer", "Staff Engineer", "Principal Engineer"],
    "DevOps": ["DevOps Engineer", "SRE", "Platform Engineer", "Site Reliability Engineer", "DevOps Manager"],
    "Security": ["Security Engineer", "Security Analyst", "Security Manager", "CISO", "Security Architect"],
    "Data": ["Data Engineer", "Data Scientist", "Data Analyst", "Data Architect", "Data Engineer Lead"],
    "Product": ["Product Manager", "Product Owner", "Product Designer", "Product Director"],
    "IT": ["IT Administrator", "Systems Administrator", "Network Engineer", "IT Manager"],
    "QA": ["QA Engineer", "QA Lead", "QA Manager", "Test Automation Engineer"],
    "Marketing": ["Marketing Manager", "Marketing Director", "Content Manager", "Growth Manager"],
}

# Company project names (for sensitive repos)
PROJECT_NAMES = [
    "phoenix", "atlas", "orion", "phoenix-core", "atlas-core", "orion-core",
    "phoenix-api", "atlas-api", "orion-api", "phoenix-web", "atlas-web", "orion-web",
    "phoenix-mobile", "atlas-mobile", "orion-mobile", "phoenix-api-gateway",
    "atlas-api-gateway", "orion-api-gateway", "phoenix-data", "atlas-data",
    "orion-data", "phoenix-ml", "atlas-ml", "orion-ml", "phoenix-payments",
    "atlas-payments", "orion-payments", "phoenix-auth", "atlas-auth", "orion-auth",
    "phoenix-billing", "atlas-billing", "orion-billing", "phoenix-notifications",
    "atlas-notifications", "orion-notifications", "phoenix-search", "atlas-search",
    "orion-search", "phoenix-analytics", "atlas-analytics", "orion-analytics",
]

# Customer data patterns
CUSTOMER_ID_PREFIXES = ["CUST", "CLIENT", "ACCT", "USR", "UID"]
EMAIL_DOMAINS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "company.com"]

# Secret key patterns
AWS_KEY_PREFIX = "AKIA"
GITHUB_TOKEN_PREFIX = "ghp_"
AWS_SECRET_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
GITHUB_TOKEN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def random_string(length, chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"):
    """Generate random string of specified length."""
    return ''.join(random.choice(chars) for _ in range(length))


def generate_aws_access_key():
    """Generate AWS Access Key ID."""
    return f"AKIA{random_string(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}"


def generate_aws_secret_key():
    """Generate AWS Secret Access Key."""
    return sha256_bytes(random_string(40, AWS_SECRET_CHARS))


def sha256_bytes(text):
    """Generate SHA-256 hash."""
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()


def generate_github_token():
    """Generate GitHub Personal Access Token."""
    return f"ghp_{random_string(36, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')}"


def generate_private_key():
    """Generate fake private key."""
    import hashlib
    return f"-----BEGIN RSA PRIVATE KEY-----\n{hashlib.sha256(random_string(100).encode()).hexdigest()[:64]}\n{hashlib.sha256(random_string(100).encode()).hexdigest()[:64]}\n-----END RSA PRIVATE KEY-----"


def generate_customer_id():
    """Generate customer ID."""
    prefix = random.choice(CUSTOMER_ID_PREFIXES)
    return f"{prefix}-{random.randint(100000, 999999)}"


def generate_email(name, domain=None):
    """Generate email address."""
    if domain is None:
        domain = random.choice(EMAIL_DOMAINS)
    return f"{name.lower().replace(' ', '.')}@{domain}"


def generate_name():
    """Generate random name."""
    first_names = [
        "James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda",
        "David", "Barbara", "William", "Elizabeth", "James", "Barbara", "Robert", "Jennifer",
        "Michael", "Linda", "Elizabeth", "Barbara", "James", "David", "Christopher",
        "Daniel", "Matthew", "Joseph", "Joshua", "Andrew", "Kevin", "Ryan", "Jason",
        "Steven", "Kevin", "Brian", "Kevin", "Michael", "James", "David", "Christopher",
        "Daniel", "Matthew", "Joseph", "Joshua", "Andrew", "Kevin", "Ryan", "Jason",
    ]
    last_names = [
        "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
        "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson",
        "Thomas", "Taylor", "Moore", "Jackson", "Martin", "Lee", "Perez", "Thompson",
        "White", "Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson", "Walker",
        "Young", "Allen", "King", "Wright", "Lopez", "Torres", "Nguyen", "Flores",
        "Edwards", "Cooper", "Saunders", "Ross", "Morales", "Nguyen", "Murphy",
        "Stewart", "Diaz", "Porter", "Moore", "Watson", "Taylor", "Robinson",
        "Murphy", "Anderson", "Clark", "Taylor", "Thompson", "White", "Harris",
        "Sanchez", "Ramirez", "Lee", "Martinez", "Lewis", "Walker", "Young",
        "Allen", "King", "Wright", "Lopez", "Torres", "Nguyen", "Flores",
        "Edwards", "Cooper", "Saunders", "Ross", "Morales", "Nguyen", "Murphy",
    ]
    return f"{random.choice(first_names)} {random.choice(last_names)}"


def generate_company_email(github_username, domain):
    """Generate company email."""
    return f"{github_username}@{domain}"


def generate_github_username(name):
    """Generate GitHub username from name."""
    parts = name.lower().split()
    return f"{parts[0]}{parts[1]}" if len(parts) > 1 else f"{parts[0]}{random.randint(10, 99)}"


def generate_file_path(repo_type, category):
    """Generate realistic file path."""
    paths = {
        "config": ["config/prod.env", "config/dev.env", "config/staging.env", "config/database.yml", "config/database.yml", "config/settings.py"],
        "scripts": ["scripts/deploy.py", "scripts/backup.py", "scripts/export.py", "scripts/import.py", "scripts/migrate.py"],
        "config": ["config/database.yml", "config/database.yml", "config/database.yml", "config/database.yml", "config/database.yml"],
        "secrets": ["secrets/secrets.yml", "secrets/secrets.env", "secrets/secrets.json", "secrets/secrets.conf"],
        "config": ["config/database.yml", "config/database.yml", "config/database.yml", "config/database.yml", "config/database.yml"],
    }
    return random.choice(paths.get(repo_type, ["config/prod.env"]))


def generate_repo_name(department):
    """Generate repository name."""
    base = random.choice(PROJECT_NAMES)
    dept_prefix = department.lower().replace(" ", "-")
    return f"{dept_prefix}-{base}"


def generate_monitored_user(company_user_id, github_username, email, department, role, department_name):
    """Generate a monitored user entry."""
    return {
        "company_user_id": company_user_id,
        "github_username": github_username,
        "email": email,
        "department": department,
        "department_name": department_name,
        "role": role,
        "approved_by": "security-manager",
        "approved_at": "2026-11-25",
    }


def generate_findings_for_user(user, index):
    """Generate findings for a user."""
    findings = []
    repo_name = f"{user['department_name'].lower().replace(' ', '-')}-{random.choice(PROJECT_NAMES)}"
    
    # Randomly decide how many findings (1-5)
    num_findings = random.randint(1, 5)
    
    for i in range(num_findings):
        rule_type = random.choice(["AWS", "GitHub", "PrivateKey", "CustomerID", "Email", "InternalDomain", "CustomerEmail"])
        
        if rule_type == "AWS":
            rule_id = "SEC-001"
            rule_name = "AWS Access Key"
            category = "secret"
            severity = "critical"
            evidence = f"AKIA{random_string(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}"
            file_path = f"config/{random.choice(['prod.env', 'prod.env', 'prod.env', 'prod.env'])}"
            
        elif rule_type == "GitHub":
            rule_id = "SEC-003"
            rule_name = "GitHub Token"
            category = "secret"
            severity = "critical"
            evidence = f"ghp_{random_string(36, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')}"
            file_path = f"config/{random.choice(['prod.env', 'prod.env', 'prod.env', 'prod.env'])}"
            
        elif rule_type == "PrivateKey":
            rule_id = "SEC-002"
            rule_name = "Generic Private Key"
            category = "secret"
            severity = "critical"
            evidence = f"-----BEGIN RSA PRIVATE KEY-----\n{hashlib.sha256(random_string(100).encode()).hexdigest()[:64]}\n-----END RSA PRIVATE KEY-----"
            file_path = f"config/{random.choice(['prod.env', 'prod.env', 'prod.env', 'prod.env'])}"
            
        elif rule_type == "CustomerID":
            rule_id = "CUS-001"
            rule_name = "Customer ID Pattern"
            category = "customer_data"
            severity = "high"
            evidence = f"{random.choice(CUSTOMER_ID_PREFIXES)}-{random.randint(100000, 999999)}"
            file_path = f"scripts/{random.choice(['export.py', 'export.py', 'export.py', 'export.py'])}"
            
        elif rule_type == "Email":
            rule_id = "CUS-002"
            rule_name = "Email Address"
            category = "pii"
            severity = "medium"
            evidence = f"{user['github_username']}@{COMPANY_DOMAINS[0]}"
            file_path = f"scripts/{random.choice(['export.py', 'export.py', 'export.py', 'export.py'])}"
            
        elif rule_type == "InternalDomain":
            rule_id = "COMP-001"
            rule_name = "Internal Domain"
            category = "company_confidential"
            severity = "medium"
            evidence = f"api.internal.{random.choice(COMPANY_DOMAINS)}"
            file_path = f"README.md"
            
        else:
            rule_id = "SEC-001"
            rule_name = "AWS Access Key"
            category = "secret"
            severity = "critical"
            evidence = f"AKIA{random_string(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}"
            file_path = f"config/{random.choice(['prod.env', 'prod.env', 'prod.env', 'prod.env'])}"
        
        file_url = f"https://github.com/{repo_name}/blob/main/{file_path}"
        
        finding = {
            "company_user_id": user["company_user_id"],
            "github_username": user["github_username"],
            "email": user["email"],
            "department": user["department"],
            "department_name": user["department_name"],
            "rule_id": rule_id,
            "rule_name": rule_name,
            "category": category,
            "severity": severity,
            "file_path": file_path,
            "file_url": file_url,
            "commit_sha": "abc123def456",
            "file_hash_sha256": hashlib.sha256(evidence.encode()).hexdigest(),
            "evidence_redacted": evidence,
            "match_count": random.randint(1, 5),
            "first_seen_at": "2026-11-25T09:00:00Z",
            "last_seen_at": "2026-11-30 12:00:00",
            "company_user_id": user["company_user_id"],
        }
        
        findings.append(finding)
    
    return findings


def generate_demo_data(num_users=20000):
    """Generate demo data for 20k users."""
    print(f"Generating demo data for {num_users} users...")
    
    users = []
    all_findings = []
    
    for i in range(num_users):
        company_user_id = f"EMP{i+1:06d}"
        name = generate_name()
        github_username = generate_github_username(name)
        email = generate_email(github_username, random.choice(COMPANY_DOMAINS))
        department = random.choice(list(DEPARTMENTS.keys()))
        role = random.choice(DEPARTMENTS[department])
        
        user = {
            "company_user_id": company_user_id,
            "github_username": github_username,
            "email": email,
            "department": department,
            "department_name": department,
            "role": role,
            "approved_by": "security-manager",
            "approved_at": "2026-11-25",
        }
        users.append(user)
        
        # Generate findings for this user (1-5 findings)
        user_findings = generate_findings_for_user(user, i)
        all_findings.extend(user_findings)
    
    print(f"Generated {len(users)} users and {len(all_findings)} findings")
    return users, all_findings


if __name__ == "__main__":
    import json
    
    users, findings = generate_demo_data(20000)
    
    # Save users
    with open("data/users_demo.json", "w") as f:
        json.dump(users, f, indent=2)
    
    # Save findings
    with open("data/findings_demo.json", "w") as f:
        json.dump(findings, f, indent=2)
    
    print(f"\nGenerated {len(users)} users and {len(findings)} findings")
    print("Files saved: data/users_demo.json, data/findings_demo.json")
    
    # Print summary
    severities = {}
    categories = {}
    for f in findings:
        sev = f["severity"]
        cat = f["category"]
        severities[sev] = severities.get(sev, 0) + 1
        categories[cat] = categories.get(cat, 0) + 1
    
    print("\nFindings by severity:")
    for s, c in sorted(severities.items()):
        print(f"  {s}: {c}")
    
    print("\nFindings by category:")
    for c, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
        print(f"  {c}: {count}")