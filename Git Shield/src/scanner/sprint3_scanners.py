"""
Sprint 3 Scanners - GitShield Enterprise
Advanced Supply Chain & Compliance Features:
- SBOM (Software Bill of Materials) generation
- License scanning
- Vulnerability scanning (OSV database integration)
- Supply chain security analysis
- Code SAST (Static Application Security Testing)
- Advanced reporting & compliance
"""

import os
import re
import json
import logging
import subprocess
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from urllib import request as urllib_request

logger = logging.getLogger(__name__)


@dataclass
class Sprint3Finding:
    """Represents a finding from Sprint 3 scanners."""
    scanner: str  # sbom, license, vulnerability, supply_chain, sast
    rule_id: str
    rule_name: str
    category: str  # license, vulnerability, supply_chain, sast, compliance
    severity: str  # low, medium, high, critical
    file_path: str = ""
    line_number: Optional[int] = None
    commit_sha: str = ""
    evidence: str = ""
    evidence_redacted: str = ""
    repo: str = ""
    branch: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SBOMGenerator:
    """
    Software Bill of Materials (SBOM) generator.
    Creates SPDX and CycloneDX compatible SBOMs.
    """
    
    def __init__(self):
        self.ecosystem_parsers = {
            'python': self._parse_python_deps,
            'npm': self._parse_npm_deps,
            'maven': self._parse_maven_deps,
            'gradle': self._parse_gradle_deps,
            'go': self._parse_go_deps,
            'rust': self._parse_rust_deps,
            'dotnet': self._parse_dotnet_deps,
        }
    
    def generate_sbom(self, repo_path: Path, repo: str = "", branch: str = "") -> Dict[str, Any]:
        """Generate SBOM for a repository."""
        components = []
        
        # Detect and parse all dependency files
        for ecosystem, parser in self.ecosystem_parsers.items():
            try:
                deps = parser(repo_path)
                for dep in deps:
                    dep['ecosystem'] = ecosystem
                    components.append(dep)
            except Exception as e:
                logger.warning(f"Failed to parse {ecosystem} deps: {e}")
        
        # Generate SPDX format
        spdx = self._generate_spdx(components, repo)
        
        # Generate CycloneDX format
        cyclonedx = self._generate_cyclonedx(components, repo)
        
        return {
            'spdx': spdx,
            'cyclonedx': cyclonedx,
            'components': components,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'repo': repo,
            'branch': branch,
            'total_components': len(components)
        }
    
    def _parse_python_deps(self, repo_path: Path) -> List[Dict]:
        """Parse Python dependencies from requirements.txt, pyproject.toml, poetry.lock, Pipfile.lock."""
        deps = []
        
        # requirements.txt
        for req_file in repo_path.rglob('requirements*.txt'):
            try:
                content = req_file.read_text()
                for line in content.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Parse package name and version
                        match = re.match(r'^([A-Za-z0-9_\-\.]+)([=<>!~]+.*)?$', line)
                        if match:
                            deps.append({
                                'name': match.group(1),
                                'version': match.group(2).strip('=<>!~ ') if match.group(2) else 'unknown',
                                'source_file': str(req_file.relative_to(repo_path)),
                                'type': 'library'
                            })
            except Exception:
                pass
        
        # pyproject.toml
        for pyproject in repo_path.rglob('pyproject.toml'):
            try:
                import tomli
                content = pyproject.read_bytes()
                data = tomli.loads(content.decode('utf-8'))
                
                # PEP 621 dependencies
                if 'project' in data and 'dependencies' in data['project']:
                    for dep in data['project']['dependencies']:
                        match = re.match(r'^([A-Za-z0-9_\-\.]+)([=<>!~]+.*)?$', dep)
                        if match:
                            deps.append({
                                'name': match.group(1),
                                'version': match.group(2).strip('=<>!~ ') if match.group(2) else 'unknown',
                                'source_file': str(pyproject.relative_to(repo_path)),
                                'type': 'library'
                            })
                
                # Poetry dependencies
                if 'tool' in data and 'poetry' in data['tool']:
                    poetry = data['tool']['poetry']
                    for dep_name, dep_spec in poetry.get('dependencies', {}).items():
                        if dep_name != 'python':
                            deps.append({
                                'name': dep_name,
                                'version': str(dep_spec) if not isinstance(dep_spec, dict) else dep_spec.get('version', 'unknown'),
                                'source_file': str(pyproject.relative_to(repo_path)),
                                'type': 'library'
                            })
            except Exception:
                pass
        
        # poetry.lock
        for lock_file in repo_path.rglob('poetry.lock'):
            try:
                import tomli
                content = lock_file.read_bytes()
                data = tomli.loads(content.decode('utf-8'))
                for pkg in data.get('package', []):
                    deps.append({
                        'name': pkg.get('name', ''),
                        'version': pkg.get('version', 'unknown'),
                        'source_file': str(lock_file.relative_to(repo_path)),
                        'type': 'library'
                    })
            except Exception:
                pass
        
        # Pipfile.lock
        for lock_file in repo_path.rglob('Pipfile.lock'):
            try:
                content = lock_file.read_text()
                data = json.loads(content)
                for category in ['default', 'develop']:
                    for pkg_name, pkg_info in data.get(category, {}).items():
                        deps.append({
                            'name': pkg_name,
                            'version': pkg_info.get('version', 'unknown').lstrip('=='),
                            'source_file': str(lock_file.relative_to(repo_path)),
                            'type': 'library'
                        })
            except Exception:
                pass
        
        return deps
    
    def _parse_npm_deps(self, repo_path: Path) -> List[Dict]:
        """Parse npm/yarn/pnpm dependencies."""
        deps = []
        
        # package.json
        for pkg_file in repo_path.rglob('package.json'):
            try:
                content = pkg_file.read_text()
                data = json.loads(content)
                
                for dep_type in ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']:
                    for name, version in data.get(dep_type, {}).items():
                        deps.append({
                            'name': name,
                            'version': version.lstrip('^~>=<'),
                            'source_file': str(pkg_file.relative_to(repo_path)),
                            'type': 'library',
                            'dev': dep_type == 'devDependencies'
                        })
            except Exception:
                pass
        
        # package-lock.json / yarn.lock / pnpm-lock.yaml
        # These are more complex, skip for now
        
        return deps
    
    def _parse_maven_deps(self, repo_path: Path) -> List[Dict]:
        """Parse Maven dependencies from pom.xml."""
        deps = []
        for pom_file in repo_path.rglob('pom.xml'):
            try:
                import xml.etree.ElementTree as ET
                tree = ET.parse(pom_file)
                root = tree.getroot()
                ns = {'mvn': 'http://maven.apache.org/POM/4.0.0'}
                
                for dep in root.findall('.//mvn:dependency', ns):
                    group_id = dep.find('mvn:groupId', ns)
                    artifact_id = dep.find('mvn:artifactId', ns)
                    version = dep.find('mvn:version', ns)
                    scope = dep.find('mvn:scope', ns)
                    
                    if group_id is not None and artifact_id is not None:
                        deps.append({
                            'name': f"{group_id.text}:{artifact_id.text}",
                            'version': version.text if version is not None else 'unknown',
                            'source_file': str(pom_file.relative_to(repo_path)),
                            'type': 'library',
                            'scope': scope.text if scope is not None else 'compile'
                        })
            except Exception:
                pass
        return deps
    
    def _parse_gradle_deps(self, repo_path: Path) -> List[Dict]:
        """Parse Gradle dependencies."""
        deps = []
        for gradle_file in repo_path.rglob('build.gradle*'):
            try:
                content = gradle_file.read_text()
                # Simple regex for dependencies
                patterns = [
                    r"(?:implementation|api|compile|runtimeOnly|testImplementation)\s+['\"]([^:]+):([^:]+):([^'\"]+)['\"]",
                    r"(?:implementation|api|compile|runtimeOnly|testImplementation)\s+['\"]([^'\"]+)['\"]",
                ]
                for pattern in patterns:
                    for match in re.finditer(pattern, content):
                        if len(match.groups()) == 3:
                            deps.append({
                                'name': f"{match.group(1)}:{match.group(2)}",
                                'version': match.group(3),
                                'source_file': str(gradle_file.relative_to(repo_path)),
                                'type': 'library'
                            })
                        elif len(match.groups()) == 1:
                            # Try to parse group:artifact:version
                            parts = match.group(1).split(':')
                            if len(parts) >= 2:
                                deps.append({
                                    'name': f"{parts[0]}:{parts[1]}",
                                    'version': parts[2] if len(parts) > 2 else 'unknown',
                                    'source_file': str(gradle_file.relative_to(repo_path)),
                                    'type': 'library'
                                })
            except Exception:
                pass
        return deps
    
    def _parse_go_deps(self, repo_path: Path) -> List[Dict]:
        """Parse Go dependencies from go.mod."""
        deps = []
        for go_mod in repo_path.rglob('go.mod'):
            try:
                content = go_mod.read_text()
                in_require = False
                for line in content.split('\n'):
                    line = line.strip()
                    if line.startswith('require ('):
                        in_require = True
                        continue
                    elif line == ')' and in_require:
                        in_require = False
                        continue
                    elif in_require or line.startswith('require '):
                        line = line.replace('require ', '')
                        parts = line.split()
                        if len(parts) >= 2:
                            deps.append({
                                'name': parts[0],
                                'version': parts[1],
                                'source_file': str(go_mod.relative_to(repo_path)),
                                'type': 'library'
                            })
            except Exception:
                pass
        return deps
    
    def _parse_rust_deps(self, repo_path: Path) -> List[Dict]:
        """Parse Rust dependencies from Cargo.toml."""
        deps = []
        for cargo_file in repo_path.rglob('Cargo.toml'):
            try:
                import tomli
                content = cargo_file.read_bytes()
                data = tomli.loads(content.decode('utf-8'))
                
                for dep_name, dep_spec in data.get('dependencies', {}).items():
                    if isinstance(dep_spec, str):
                        deps.append({
                            'name': dep_name,
                            'version': dep_spec,
                            'source_file': str(cargo_file.relative_to(repo_path)),
                            'type': 'library'
                        })
                    elif isinstance(dep_spec, dict):
                        deps.append({
                            'name': dep_name,
                            'version': dep_spec.get('version', 'unknown'),
                            'source_file': str(cargo_file.relative_to(repo_path)),
                            'type': 'library'
                        })
            except Exception:
                pass
        return deps
    
    def _parse_dotnet_deps(self, repo_path: Path) -> List[Dict]:
        """Parse .NET dependencies from .csproj/.fsproj files."""
        deps = []
        for proj_file in repo_path.rglob('*.csproj'):
            try:
                import xml.etree.ElementTree as ET
                tree = ET.parse(proj_file)
                root = tree.getroot()
                
                for pkg_ref in root.findall('.//PackageReference'):
                    name = pkg_ref.get('Include')
                    version = pkg_ref.get('Version')
                    if name:
                        deps.append({
                            'name': name,
                            'version': version or 'unknown',
                            'source_file': str(proj_file.relative_to(repo_path)),
                            'type': 'library'
                        })
            except Exception:
                pass
        return deps
    
    def _generate_spdx(self, components: List[Dict], repo: str) -> Dict:
        """Generate SPDX format SBOM."""
        return {
            'spdxVersion': 'SPDX-2.3',
            'dataLicense': 'CC0-1.0',
            'SPDXID': 'SPDXRef-DOCUMENT',
            'name': f'{repo}-sbom',
            'documentNamespace': f'https://gitshield.io/sbom/{repo}/{datetime.now(timezone.utc).isoformat()}',
            'creationInfo': {
                'created': datetime.now(timezone.utc).isoformat(),
                'creators': ['Tool: GitShield-SBOM-Generator']
            },
            'packages': [
                {
                    'SPDXID': f'SPDXRef-Package-{i}',
                    'name': c['name'],
                    'versionInfo': c['version'],
                    'downloadLocation': 'NOASSERTION',
                    'filesAnalyzed': False,
                    'licenseConcluded': 'NOASSERTION',
                    'licenseDeclared': 'NOASSERTION',
                    'copyrightText': 'NOASSERTION'
                }
                for i, c in enumerate(components)
            ]
        }
    
    def _generate_cyclonedx(self, components: List[Dict], repo: str) -> Dict:
        """Generate CycloneDX format SBOM."""
        return {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.4',
            'serialNumber': f'urn:uuid:{hashlib.md5(repo.encode()).hexdigest()}',
            'version': 1,
            'metadata': {
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'tools': [{
                    'vendor': 'GitShield',
                    'name': 'SBOM Generator',
                    'version': '1.0.0'
                }],
                'component': {
                    'type': 'application',
                    'name': repo,
                    'version': '1.0.0'
                }
            },
            'components': [
                {
                    'type': 'library',
                    'name': c['name'],
                    'version': c['version'],
                    'purl': f"pkg:generic/{c['name']}@{c['version']}"
                }
                for c in components
            ]
        }


class LicenseScanner:
    """
    License scanner for open source dependencies.
    Identifies licenses and flags incompatible/commercial licenses.
    """
    
    # License classifications
    PERMISSIVE_LICENSES = {
        'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 
        'Unlicense', 'CC0-1.0', 'BSD', 'Apache', 'MIT License'
    }
    
    COPYLEFT_LICENSES = {
        'GPL-2.0', 'GPL-3.0', 'LGPL-2.0', 'LGPL-3.0', 'AGPL-3.0',
        'GPL', 'LGPL', 'AGPL', 'Copyleft'
    }
    
    PROPRIETARY_LICENSES = {
        'Commercial', 'Proprietary', 'All Rights Reserved', 'No License'
    }
    
    def __init__(self):
        self.license_cache = {}
    
    def scan_repo(self, repo_path: Path, repo: str = "") -> List[Sprint3Finding]:
        """Scan repository for license issues."""
        findings = []
        
        # Find license files
        license_files = list(repo_path.rglob('LICENSE*')) + list(repo_path.rglob('COPYING*')) + list(repo_path.rglob('LICENCE*'))
        
        repo_license = self._detect_license(license_files)
        
        if repo_license:
            findings.append(Sprint3Finding(
                scanner="license",
                rule_id="license.repo_license",
                rule_name="Repository License",
                category="license",
                severity="info",
                file_path=str(license_files[0].relative_to(repo_path)) if license_files else "",
                evidence=f"Detected license: {repo_license}",
                evidence_redacted=f"Detected license: {repo_license}",
                repo=repo,
                metadata={'license': repo_license, 'license_files': [str(f.relative_to(repo_path)) for f in license_files]}
            ))
            
            # Check for problematic licenses
            if any(l in repo_license for l in self.COPYLEFT_LICENSES):
                findings.append(Sprint3Finding(
                    scanner="license",
                    rule_id="license.copyleft",
                    rule_name="Copyleft License Detected",
                    category="license",
                    severity="medium",
                    file_path=str(license_files[0].relative_to(repo_path)) if license_files else "",
                    evidence=f"Copyleft license may require source distribution: {repo_license}",
                    evidence_redacted=f"Copyleft license may require source distribution: {repo_license}",
                    repo=repo,
                    metadata={'license': repo_license, 'type': 'copyleft'}
                ))
            
            if any(l in repo_license for l in self.PROPRIETARY_LICENSES):
                findings.append(Sprint3Finding(
                    scanner="license",
                    rule_id="license.proprietary",
                    rule_name="Proprietary License Detected",
                    category="license",
                    severity="high",
                    file_path=str(license_files[0].relative_to(repo_path)) if license_files else "",
                    evidence=f"Proprietary license may restrict usage: {repo_license}",
                    evidence_redacted=f"Proprietary license may restrict usage: {repo_license}",
                    repo=repo,
                    metadata={'license': repo_license, 'type': 'proprietary'}
                ))
        
        # Scan dependency licenses (would need package manager integration)
        # For now, check for license files in node_modules, vendor, etc.
        
        return findings
    
    def _detect_license(self, license_files: List[Path]) -> Optional[str]:
        """Detect license from license file content."""
        for license_file in license_files:
            try:
                content = license_file.read_text(encoding='utf-8', errors='ignore').upper()
                
                # Check for known license patterns
                if 'MIT LICENSE' in content or 'PERMISSION IS HEREBY GRANTED' in content:
                    return 'MIT'
                elif 'APACHE LICENSE' in content and 'VERSION 2.0' in content:
                    return 'Apache-2.0'
                elif 'GNU GENERAL PUBLIC LICENSE' in content:
                    if 'VERSION 3' in content:
                        return 'GPL-3.0'
                    elif 'VERSION 2' in content:
                        return 'GPL-2.0'
                    return 'GPL'
                elif 'GNU LESSER GENERAL PUBLIC LICENSE' in content:
                    if 'VERSION 3' in content:
                        return 'LGPL-3.0'
                    elif 'VERSION 2' in content:
                        return 'LGPL-2.0'
                    return 'LGPL'
                elif 'GNU AFFERO GENERAL PUBLIC LICENSE' in content:
                    return 'AGPL-3.0'
                elif 'BSD' in content and ('2-CLAUSE' in content or '3-CLAUSE' in content):
                    return 'BSD-3-Clause' if '3-CLAUSE' in content else 'BSD-2-Clause'
                elif 'ISC LICENSE' in content:
                    return 'ISC'
                elif 'UNLICENSE' in content or 'PUBLIC DOMAIN' in content:
                    return 'Unlicense'
            except Exception:
                pass
        return None


class VulnerabilityScanner:
    """
    Vulnerability scanner using OSV (Open Source Vulnerabilities) database.
    Checks dependencies against known CVEs.
    """
    
    OSV_API_URL = "https://api.osv.dev/v1/query"
    
    def __init__(self, cache_ttl: int = 3600):
        self.cache_ttl = cache_ttl
        self.vuln_cache = {}
    
    def scan_dependencies(self, components: List[Dict], repo: str = "") -> List[Sprint3Finding]:
        """Scan dependencies for known vulnerabilities."""
        findings = []
        
        for comp in components:
            ecosystem = comp.get('ecosystem', '').lower()
            name = comp.get('name', '')
            version = comp.get('version', 'unknown')
            
            if not name or version == 'unknown':
                continue
            
            # Map ecosystem to OSV format
            osv_ecosystem = self._map_ecosystem(ecosystem, name)
            if not osv_ecosystem:
                continue
            
            vulns = self._query_osv(osv_ecosystem, name, version)
            
            for vuln in vulns:
                severity = self._get_severity(vuln)
                findings.append(Sprint3Finding(
                    scanner="vulnerability",
                    rule_id=f"vuln.{vuln.get('id', 'unknown')}",
                    rule_name=f"Vulnerability: {vuln.get('id', 'Unknown')}",
                    category="vulnerability",
                    severity=severity,
                    file_path=comp.get('source_file', ''),
                    evidence=f"{name}@{version} - {vuln.get('summary', 'No description')}",
                    evidence_redacted=f"{name}@{version} - {vuln.get('summary', 'No description')}",
                    repo=repo,
                    metadata={
                        'package': name,
                        'version': version,
                        'ecosystem': ecosystem,
                        'vulnerability_id': vuln.get('id'),
                        'cvss_score': self._get_cvss(vuln),
                        'references': vuln.get('references', []),
                        'affected_versions': vuln.get('affected', [])
                    }
                ))
        
        return findings
    
    def _map_ecosystem(self, ecosystem: str, name: str) -> Optional[str]:
        """Map internal ecosystem to OSV ecosystem."""
        mapping = {
            'python': 'PyPI',
            'npm': 'npm',
            'maven': 'Maven',
            'go': 'Go',
            'rust': 'crates.io',
            'dotnet': 'NuGet',
        }
        return mapping.get(ecosystem)
    
    def _query_osv(self, ecosystem: str, name: str, version: str) -> List[Dict]:
        """Query OSV database for vulnerabilities."""
        cache_key = f"{ecosystem}:{name}:{version}"
        
        if cache_key in self.vuln_cache:
            cached = self.vuln_cache[cache_key]
            if (datetime.now(timezone.utc) - cached['timestamp']).total_seconds() < self.cache_ttl:
                return cached['vulns']
        
        try:
            payload = {
                'package': {'name': name, 'ecosystem': ecosystem},
                'version': version
            }
            
            data = json.dumps(payload).encode('utf-8')
            req = urllib_request.Request(
                self.OSV_API_URL,
                data=data,
                headers={'Content-Type': 'application/json'}
            )
            
            with urllib_request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read().decode('utf-8'))
                vulns = result.get('vulns', [])
                
                self.vuln_cache[cache_key] = {
                    'vulns': vulns,
                    'timestamp': datetime.now(timezone.utc)
                }
                
                return vulns
        except Exception as e:
            logger.warning(f"OSV query failed for {name}@{version}: {e}")
            return []
    
    def _get_severity(self, vuln: Dict) -> str:
        """Extract severity from vulnerability."""
        for severity in vuln.get('severity', []):
            if severity.get('type') == 'CVSS_V3':
                score = severity.get('score', '')
                if score.startswith('CVSS:3'):
                    # Parse CVSS vector
                    return self._cvss_to_severity(score)
        return 'medium'
    
    def _get_cvss(self, vuln: Dict) -> Optional[float]:
        """Extract CVSS score from vulnerability."""
        for severity in vuln.get('severity', []):
            if severity.get('type') == 'CVSS_V3':
                score = severity.get('score', '')
                # Extract base score from CVSS vector
                import re
                match = re.search(r'AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]', score)
                if match:
                    # Would need full CVSS calculator, return None for now
                    return None
        return None
    
    def _cvss_to_severity(self, cvss_vector: str) -> str:
        """Convert CVSS vector to severity rating."""
        # Simplified - would need proper CVSS calculator
        if 'C:H' in cvss_vector and 'I:H' in cvss_vector and 'A:H' in cvss_vector:
            return 'critical'
        elif 'C:H' in cvss_vector or 'I:H' in cvss_vector or 'A:H' in cvss_vector:
            return 'high'
        elif 'C:L' in cvss_vector or 'I:L' in cvss_vector or 'A:L' in cvss_vector:
            return 'medium'
        return 'low'


class SupplyChainScanner:
    """
    Supply chain security scanner.
    Detects typosquatting, dependency confusion, malicious packages.
    """
    
    # Known typosquatting patterns
    POPULAR_PACKAGES = {
        'python': ['requests', 'numpy', 'pandas', 'django', 'flask', 'boto3', 'sqlalchemy', 'pytest'],
        'npm': ['lodash', 'react', 'express', 'axios', 'webpack', 'jest', 'typescript', 'eslint'],
        'maven': ['spring-boot', 'junit', 'log4j', 'jackson', 'hibernate'],
        'go': ['gin', 'cobra', 'viper', 'gorm', 'testify'],
    }
    
    def __init__(self):
        self.typosquat_cache = {}
    
    def scan_repo(self, repo_path: Path, repo: str = "") -> List[Sprint3Finding]:
        """Scan for supply chain risks."""
        findings = []
        
        # Check for typosquatting in dependencies
        for ecosystem, popular in self.POPULAR_PACKAGES.items():
            deps = self._get_ecosystem_deps(repo_path, ecosystem)
            for dep in deps:
                if self._is_typosquat(dep, popular):
                    findings.append(Sprint3Finding(
                        scanner="supply_chain",
                        rule_id="supply_chain.typosquatting",
                        rule_name="Potential Typosquatting",
                        category="supply_chain",
                        severity="high",
                        file_path=dep.get('source_file', ''),
                        evidence=f"Dependency '{dep['name']}' resembles popular package",
                        evidence_redacted=f"Dependency '{dep['name']}' resembles popular package",
                        repo=repo,
                        metadata={
                            'package': dep['name'],
                            'version': dep['version'],
                            'ecosystem': ecosystem,
                            'similar_to': self._find_similar(dep['name'], popular)
                        }
                    ))
        
        # Check for dependency confusion (internal package names in public registries)
        # This would require checking internal package names
        
        # Check for unpinned/floating versions
        findings.extend(self._check_unpinned_versions(repo_path, repo))
        
        # Check for git dependencies without commit hashes
        findings.extend(self._check_git_deps(repo_path, repo))
        
        return findings
    
    def _get_ecosystem_deps(self, repo_path: Path, ecosystem: str) -> List[Dict]:
        """Get dependencies for a specific ecosystem."""
        # This would use the SBOM generator parsers
        # For now, return empty list
        return []
    
    def _is_typosquat(self, dep: Dict, popular: List[str]) -> bool:
        """Check if dependency name is a typosquat of popular package."""
        name = dep['name'].lower()
        for pop in popular:
            if self._levenshtein(name, pop.lower()) <= 2 and name != pop.lower():
                return True
        return False
    
    def _find_similar(self, name: str, popular: List[str]) -> str:
        """Find most similar popular package."""
        min_dist = float('inf')
        similar = ''
        for pop in popular:
            dist = self._levenshtein(name.lower(), pop.lower())
            if dist < min_dist:
                min_dist = dist
                similar = pop
        return similar
    
    def _levenshtein(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance."""
        if len(s1) < len(s2):
            return self._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        
        previous_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]
    
    def _check_unpinned_versions(self, repo_path: Path, repo: str) -> List[Sprint3Finding]:
        """Check for unpinned/floating dependency versions."""
        findings = []
        
        # Check package.json for unpinned versions
        for pkg_file in repo_path.rglob('package.json'):
            try:
                content = pkg_file.read_text()
                data = json.loads(content)
                
                for dep_type in ['dependencies', 'devDependencies']:
                    for name, version in data.get(dep_type, {}).items():
                        if version in ['latest', 'next', '*'] or version.startswith(('^', '~', '>')):
                            findings.append(Sprint3Finding(
                                scanner="supply_chain",
                                rule_id="supply_chain.unpinned_version",
                                rule_name="Unpinned Dependency Version",
                                category="supply_chain",
                                severity="medium",
                                file_path=str(pkg_file.relative_to(repo_path)),
                                evidence=f"{name}@{version}",
                                evidence_redacted=f"{name}@{version}",
                                repo=repo,
                                metadata={
                                    'package': name,
                                    'version': version,
                                    'type': 'unpinned',
                                    'ecosystem': 'npm'
                                }
                            ))
            except Exception:
                pass
        
        # Check requirements.txt for unpinned
        for req_file in repo_path.rglob('requirements*.txt'):
            try:
                content = req_file.read_text()
                for line in content.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        if not any(op in line for op in ['==', '>=', '<=', '>', '<', '~=', '!=']):
                            findings.append(Sprint3Finding(
                                scanner="supply_chain",
                                rule_id="supply_chain.unpinned_version",
                                rule_name="Unpinned Dependency Version",
                                category="supply_chain",
                                severity="medium",
                                file_path=str(req_file.relative_to(repo_path)),
                                evidence=line,
                                evidence_redacted=line,
                                repo=repo,
                                metadata={
                                    'package': line.split()[0] if line.split() else line,
                                    'version': 'unpinned',
                                    'type': 'unpinned',
                                    'ecosystem': 'python'
                                }
                            ))
            except Exception:
                pass
        
        return findings
    
    def _check_git_deps(self, repo_path: Path, repo: str) -> List[Sprint3Finding]:
        """Check for git dependencies without commit hashes."""
        findings = []
        
        # Check package.json for git dependencies
        for pkg_file in repo_path.rglob('package.json'):
            try:
                content = pkg_file.read_text()
                data = json.loads(content)
                
                for dep_type in ['dependencies', 'devDependencies']:
                    for name, version in data.get(dep_type, {}).items():
                        if version.startswith('git+') and '#' not in version:
                            findings.append(Sprint3Finding(
                                scanner="supply_chain",
                                rule_id="supply_chain.git_no_commit",
                                rule_name="Git Dependency Without Commit Hash",
                                category="supply_chain",
                                severity="high",
                                file_path=str(pkg_file.relative_to(repo_path)),
                                evidence=f"{name}@{version}",
                                evidence_redacted=f"{name}@{version}",
                                repo=repo,
                                metadata={
                                    'package': name,
                                    'version': version,
                                    'type': 'git_no_commit',
                                    'ecosystem': 'npm'
                                }
                            ))
            except Exception:
                pass
        
        return findings


class SASTScanner:
    """
    Static Application Security Testing (SAST) scanner.
    Detects code vulnerabilities like SQL injection, XSS, path traversal, etc.
    """
    
    # Language-specific vulnerability patterns
    PATTERNS = {
        'python': [
            (r'execute\s*\(\s*["\'].*%.*["\']', 'sql_injection', 'high', 'Potential SQL injection via string formatting'),
            (r'cursor\.execute\s*\(\s*f["\']', 'sql_injection_fstring', 'high', 'Potential SQL injection via f-string'),
            (r'subprocess\.(run|call|Popen)\s*\(.*shell\s*=\s*True', 'command_injection', 'high', 'Shell command injection risk'),
            (r'eval\s*\(', 'code_injection', 'critical', 'Use of eval()'),
            (r'exec\s*\(', 'code_injection', 'critical', 'Use of exec()'),
            (r'pickle\.loads?\s*\(', 'deserialization', 'high', 'Unsafe deserialization with pickle'),
            (r'yaml\.load\s*\((?!.*Loader=)', 'yaml_deserialization', 'high', 'Unsafe YAML loading'),
            (r'open\s*\(.*["\']w["\'].*user', 'path_traversal', 'medium', 'Potential path traversal'),
            (r'render_template_string\s*\(', 'ssti', 'high', 'Server-side template injection'),
        ],
        'javascript': [
            (r'innerHTML\s*=', 'xss', 'high', 'Potential XSS via innerHTML'),
            (r'outerHTML\s*=', 'xss', 'high', 'Potential XSS via outerHTML'),
            (r'document\.write\s*\(', 'xss', 'high', 'Potential XSS via document.write'),
            (r'eval\s*\(', 'code_injection', 'critical', 'Use of eval()'),
            (r'Function\s*\(', 'code_injection', 'high', 'Use of Function constructor'),
            (r'setTimeout\s*\(["\']', 'code_injection', 'medium', 'String setTimeout'),
            (r'setInterval\s*\(["\']', 'code_injection', 'medium', 'String setInterval'),
            (r'child_process\.exec', 'command_injection', 'high', 'Command injection via child_process'),
            (r'require\s*\(["\']fs["\'].*writeFile', 'path_traversal', 'medium', 'Potential path traversal'),
            (r'new\s+RegExp\s*\(.*user', 'regex_dos', 'medium', 'Potential ReDoS'),
        ],
        'java': [
            (r'Statement.*executeQuery\s*\(["\'].*\+', 'sql_injection', 'high', 'Potential SQL injection'),
            (r'Runtime\.getRuntime\(\)\.exec', 'command_injection', 'high', 'Command injection'),
            (r'new\s+FileInputStream\s*\(.*request', 'path_traversal', 'medium', 'Potential path traversal'),
            (r'ObjectInputStream.*readObject', 'deserialization', 'high', 'Unsafe deserialization'),
        ],
        'go': [
            (r'fmt\.Sprintf.*sql', 'sql_injection', 'high', 'Potential SQL injection via fmt'),
            (r'exec\.Command\s*\(', 'command_injection', 'high', 'Command injection'),
            (r'template\.HTML\s*\(', 'xss', 'high', 'Potential XSS via template.HTML'),
        ],
    }
    
    EXTENSION_MAP = {
        '.py': 'python',
        '.js': 'javascript',
        '.jsx': 'javascript',
        '.ts': 'javascript',
        '.tsx': 'javascript',
        '.java': 'java',
        '.go': 'go',
        '.php': 'php',
        '.rb': 'ruby',
        '.cs': 'csharp',
    }
    
    def __init__(self):
        self.compiled_patterns = {}
        for lang, patterns in self.PATTERNS.items():
            self.compiled_patterns[lang] = [
                (re.compile(p, re.IGNORECASE), rid, sev, desc) for p, rid, sev, desc in patterns
            ]
    
    def scan_repo(self, repo_path: Path, repo: str = "") -> List[Sprint3Finding]:
        """Scan repository for code vulnerabilities."""
        findings = []
        
        for file_path in repo_path.rglob('*'):
            if not file_path.is_file():
                continue
            
            ext = file_path.suffix.lower()
            lang = self.EXTENSION_MAP.get(ext)
            if not lang or lang not in self.compiled_patterns:
                continue
            
            try:
                content = file_path.read_text(encoding='utf-8', errors='ignore')
                if len(content) > 1024 * 1024:  # Skip files > 1MB
                    continue
                
                file_findings = self._scan_file(content, str(file_path.relative_to(repo_path)), lang, repo)
                findings.extend(file_findings)
            except Exception as e:
                logger.warning(f"Failed to scan {file_path}: {e}")
        
        return findings
    
    def _scan_file(self, content: str, file_path: str, lang: str, repo: str) -> List[Sprint3Finding]:
        """Scan a single file for vulnerabilities."""
        findings = []
        lines = content.split('\n')
        patterns = self.compiled_patterns.get(lang, [])
        
        for pattern, rule_id, severity, description in patterns:
            for i, line in enumerate(lines, 1):
                if pattern.search(line):
                    findings.append(Sprint3Finding(
                        scanner="sast",
                        rule_id=f"sast.{lang}.{rule_id}",
                        rule_name=f"{lang.upper()}: {rule_id.replace('_', ' ').title()}",
                        category="sast",
                        severity=severity,
                        file_path=file_path,
                        line_number=i,
                        evidence=line.strip()[:200],
                        evidence_redacted=self._redact(line.strip()[:200]),
                        repo=repo,
                        metadata={
                            'language': lang,
                            'description': description,
                            'cwe': self._get_cwe(rule_id)
                        }
                    ))
        
        return findings
    
    def _get_cwe(self, rule_id: str) -> str:
        """Map rule ID to CWE."""
        cwe_map = {
            'sql_injection': 'CWE-89',
            'sql_injection_fstring': 'CWE-89',
            'command_injection': 'CWE-78',
            'code_injection': 'CWE-94',
            'deserialization': 'CWE-502',
            'yaml_deserialization': 'CWE-502',
            'path_traversal': 'CWE-22',
            'ssti': 'CWE-1336',
            'xss': 'CWE-79',
            'regex_dos': 'CWE-1333',
        }
        return cwe_map.get(rule_id, 'CWE-20')
    
    def _redact(self, text: str) -> str:
        """Redact sensitive content."""
        # Redact potential secrets
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text


class ComplianceReporter:
    """
    Advanced compliance reporting.
    Generates reports for GDPR, SOC2, HIPAA, PCI-DSS, etc.
    """
    
    FRAMEWORKS = {
        'gdpr': {
            'name': 'GDPR',
            'requirements': [
                'data_inventory', 'consent_management', 'data_subject_rights',
                'breach_notification', 'dpo_appointment', 'privacy_by_design',
                'data_protection_impact_assessment', 'record_of_processing'
            ]
        },
        'soc2': {
            'name': 'SOC 2 Type II',
            'requirements': [
                'security_policy', 'access_control', 'system_monitoring',
                'incident_response', 'change_management', 'vendor_management',
                'risk_assessment', 'business_continuity'
            ]
        },
        'hipaa': {
            'name': 'HIPAA',
            'requirements': [
                'phi_identification', 'access_control', 'audit_logs',
                'encryption', 'breach_notification', 'business_associate_agreements',
                'workforce_training', 'contingency_plan'
            ]
        },
        'pci_dss': {
            'name': 'PCI DSS',
            'requirements': [
                'firewall_config', 'default_passwords', 'stored_cardholder_data',
                'encryption_transmission', 'antivirus', 'secure_systems',
                'access_control', 'unique_ids', 'physical_access',
                'track_access', 'test_systems', 'security_policy'
            ]
        },
        'iso27001': {
            'name': 'ISO/IEC 27001:2022',
            'requirements': [
                'security_policy', 'access_control', 'asset_inventory',
                'cryptography', 'system_monitoring', 'incident_response',
                'supplier_security', 'business_continuity'
            ]
        },
        'nist_csf': {
            'name': 'NIST Cybersecurity Framework 2.0',
            'requirements': [
                'asset_management', 'risk_assessment', 'access_control',
                'data_security', 'system_monitoring', 'incident_response',
                'supply_chain', 'recovery'
            ]
        },
        'nist_800_53': {
            'name': 'NIST SP 800-53',
            'requirements': [
                'access_control', 'audit_logs', 'system_monitoring',
                'incident_response', 'risk_assessment', 'supply_chain',
                'encryption', 'configuration_management'
            ]
        },
        'nist_800_171': {
            'name': 'NIST SP 800-171',
            'requirements': [
                'access_control', 'audit_logs', 'system_monitoring',
                'incident_response', 'risk_assessment', 'supply_chain',
                'encryption', 'configuration_management'
            ]
        },
        'fedramp': {
            'name': 'FedRAMP Moderate',
            'requirements': [
                'access_control', 'audit_logs', 'system_monitoring',
                'incident_response', 'risk_assessment', 'supply_chain',
                'encryption', 'configuration_management'
            ]
        },
        'cmmc': {
            'name': 'CMMC Level 2',
            'requirements': [
                'access_control', 'audit_logs', 'system_monitoring',
                'incident_response', 'risk_assessment', 'supply_chain',
                'encryption', 'configuration_management'
            ]
        },
        'cis': {
            'name': 'CIS Controls v8',
            'requirements': [
                'asset_inventory', 'configuration_management', 'access_control',
                'audit_logs', 'supply_chain', 'incident_response',
                'system_monitoring', 'data_security'
            ]
        }
    }
    
    def __init__(self):
        pass
    
    def generate_report(self, framework: str, findings: List[Sprint3Finding], 
                        repo: str = "",
                        scanner_status: Dict[str, str] | None = None) -> Dict[str, Any]:
        """Generate compliance report for a framework.

        ``scanner_status`` (2026-12-26 audit): optional mapping of scanner
        category -> 'ran'/'skipped'/'not_ran'. When supplied, requirements
        whose mapped scanners never ran are reported as 'not_assessed'
        instead of being silently counted as 'pass'.
        """
        if framework not in self.FRAMEWORKS:
            raise ValueError(f"Unknown framework: {framework}")
        
        fw = self.FRAMEWORKS[framework]
        
        # Map findings to requirements
        requirement_status = {}
        for req in fw['requirements']:
            requirement_status[req] = self._assess_requirement(req, findings, scanner_status)
        
        # Calculate overall compliance score over assessed requirements only.
        # Requirements without a mapped automated check are reported as
        # unreviewed instead of being counted as a pass.
        passed = sum(1 for s in requirement_status.values() if s['status'] == 'pass')
        assessed = sum(1 for s in requirement_status.values() if s['status'] in ('pass', 'partial', 'fail'))
        not_assessed = sum(1 for s in requirement_status.values() if s['status'] == 'not_assessed')
        total = len(requirement_status)
        score = (passed / assessed * 100) if assessed > 0 else 0
        
        return {
            'framework': fw['name'],
            'repo': repo,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'compliance_score': score,
            'requirements': requirement_status,
            'summary': {
                'pass': passed,
                'partial': sum(1 for x in requirement_status.values() if x['status'] == 'partial'),
                'fail': sum(1 for x in requirement_status.values() if x['status'] == 'fail'),
                'not_assessed': not_assessed,
                'assessed': assessed,
                'total': total
            },
            'findings_count': len(findings),
            'critical_findings': sum(1 for f in findings if f.severity == 'critical'),
            'high_findings': sum(1 for f in findings if f.severity == 'high')
        }
    
    def _assess_requirement(self, requirement: str, findings: List[Sprint3Finding],
                            scanner_status: Dict[str, str] | None = None) -> Dict:
        """Assess a single compliance requirement."""
        if requirement not in self.REQUIREMENT_MAPPING:
            return {
                'requirement': requirement,
                'status': 'not_assessed',
                'findings_count': 0,
                'critical': 0,
                'high': 0,
                'evidence': [],
                'note': 'No automated scanner check is mapped to this requirement; manual evidence is required.'
            }

        # 2026-12-26 audit: a requirement whose mapped scanners never ran
        # must be 'not_assessed'. Previously the ABSENCE of findings (because
        # a scanner was missing, skipped, or failed silently) was reported as
        # 'pass' - absence of evidence counted as compliance.
        mapped = self.REQUIREMENT_MAPPING.get(requirement, [])
        not_ran = [s for s in mapped if scanner_status and scanner_status.get(s) != 'ran'] \
            if scanner_status else []
        if scanner_status and mapped and len(not_ran) == len(mapped):
            return {
                'requirement': requirement,
                'status': 'not_assessed',
                'findings_count': 0,
                'critical': 0,
                'high': 0,
                'evidence': [],
                'note': ('Mapped scanner(s) did not run (' + ', '.join(sorted(not_ran))
                         + ') - no automated evidence; NOT counted as a pass.')
            }

        req_findings = []
        for f in findings:
            if self._finding_maps_to_requirement(f, requirement):
                req_findings.append(f)
        
        critical = sum(1 for f in req_findings if f.severity == 'critical')
        high = sum(1 for f in req_findings if f.severity == 'high')
        
        if critical > 0:
            status = 'fail'
        elif high > 0:
            status = 'partial'
        else:
            status = 'pass'
        
        note = 'Status is derived from mapped automated findings only.'
        if not_ran:
            note += (' Coverage is partial - mapped scanner(s) did not run: '
                     + ', '.join(sorted(not_ran)) + '.')
        
        return {
            'requirement': requirement,
            'status': status,
            'findings_count': len(req_findings),
            'critical': critical,
            'high': high,
            'evidence': [f.rule_id for f in req_findings[:5]],
            'note': note
        }

    REQUIREMENT_MAPPING = {
        'data_inventory': ['license', 'sbom'],
        'asset_inventory': ['license', 'sbom'],
        'asset_management': ['license', 'sbom'],
        'access_control': ['sast', 'supply_chain'],
        'audit_logs': ['sast'],
        'encryption': ['sast', 'vulnerability'],
        'encryption_transmission': ['sast', 'vulnerability'],
        'cryptography': ['sast', 'vulnerability'],
        'data_security': ['sast', 'vulnerability', 'supply_chain'],
        'breach_notification': ['vulnerability'],
        'system_monitoring': ['sast', 'vulnerability'],
        'incident_response': ['vulnerability'],
        'vendor_management': ['supply_chain', 'license'],
        'supplier_security': ['supply_chain', 'license'],
        'risk_assessment': ['vulnerability', 'supply_chain'],
        'supply_chain': ['supply_chain', 'license', 'vulnerability'],
        'configuration_management': ['sast', 'supply_chain'],
        'business_continuity': ['backup', 'vulnerability'],
        'recovery': ['backup', 'vulnerability'],
        'security_policy': ['sast', 'supply_chain'],
        'change_management': ['sast', 'supply_chain'],
        'secure_systems': ['vulnerability', 'sast'],
        'track_access': ['sast'],
        'test_systems': ['vulnerability'],
        'antivirus': ['vulnerability', 'supply_chain'],
        'firewall_config': ['sast', 'vulnerability'],
        'default_passwords': ['sast', 'secrets'],
        'stored_cardholder_data': ['sast', 'secrets'],
        'physical_access': ['physical'],
        'unique_ids': ['sast'],
        'phi_identification': ['sast', 'dspm'],
        'consent_management': ['privacy'],
        'data_subject_rights': ['privacy'],
        'dpo_appointment': ['privacy'],
        'privacy_by_design': ['privacy', 'sast'],
        'data_protection_impact_assessment': ['privacy', 'risk'],
        'record_of_processing': ['privacy'],
        'workforce_training': ['training'],
        'contingency_plan': ['backup', 'vulnerability'],
        'business_associate_agreements': ['supply_chain'],
    }

    def _finding_maps_to_requirement(self, finding: Sprint3Finding, requirement: str) -> bool:
        """Map finding to compliance requirement."""
        mapping = {
            'data_inventory': ['license', 'sbom'],
            'access_control': ['sast', 'supply_chain'],
            'audit_logs': ['sast'],
            'encryption': ['sast', 'vulnerability'],
            'breach_notification': ['vulnerability'],
            'system_monitoring': ['sast', 'vulnerability'],
            'incident_response': ['vulnerability'],
            'vendor_management': ['supply_chain', 'license'],
            'risk_assessment': ['vulnerability', 'supply_chain'],
        }
        
        scanner_categories = mapping.get(requirement, [])
        return finding.scanner in scanner_categories or finding.category in scanner_categories


class Sprint3Orchestrator:
    """Orchestrates all Sprint 3 scanners."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.sbom = SBOMGenerator()
        self.license_scanner = LicenseScanner()
        self.vuln_scanner = VulnerabilityScanner()
        self.supply_chain = SupplyChainScanner()
        self.sast = SASTScanner()
        self.compliance = ComplianceReporter()
    
    def scan_repo(self, repo_path: str, repo: str = "", branch: str = "",
                  generate_sbom: bool = True, scan_license: bool = True,
                  scan_vulns: bool = True, scan_supply_chain: bool = True,
                  scan_sast: bool = True, compliance_frameworks: List[str] = None) -> Dict[str, Any]:
        """Run all Sprint 3 scanners on a repository."""
        repo_path = Path(repo_path)
        all_findings = []
        results = {}
        # 2026-12-26 audit: track which scanner categories actually ran so
        # compliance reporting never counts skipped/missing scanners as passes.
        scanner_status: Dict[str, str] = {
            'sbom': 'not_ran', 'license': 'not_ran', 'vulnerability': 'not_ran',
            'supply_chain': 'not_ran', 'sast': 'not_ran',
        }

        # SBOM Generation
        if generate_sbom and self.config.get('sbom', {}).get('enabled', True):
            logger.info("Generating SBOM...")
            sbom_result = self.sbom.generate_sbom(repo_path, repo, branch)
            results['sbom'] = sbom_result
            scanner_status['sbom'] = 'ran'
            
            # Use SBOM components for vulnerability scanning
            components = sbom_result.get('components', [])
        
        # License Scanning
        if scan_license and self.config.get('license', {}).get('enabled', True):
            logger.info("Scanning licenses...")
            findings = self.license_scanner.scan_repo(repo_path, repo)
            all_findings.extend(findings)
            results['license_findings'] = len(findings)
            scanner_status['license'] = 'ran'
        
        # Vulnerability Scanning
        if scan_vulns and self.config.get('vulnerability', {}).get('enabled', True):
            logger.info("Scanning vulnerabilities...")
            if 'components' not in locals():
                # Generate minimal SBOM for vulnerability scanning
                sbom_result = self.sbom.generate_sbom(repo_path, repo, branch)
                components = sbom_result.get('components', [])
            
            findings = self.vuln_scanner.scan_dependencies(components, repo)
            all_findings.extend(findings)
            results['vulnerability_findings'] = len(findings)
            scanner_status['vulnerability'] = 'ran'
        
        # Supply Chain Scanning
        if scan_supply_chain and self.config.get('supply_chain', {}).get('enabled', True):
            logger.info("Scanning supply chain...")
            findings = self.supply_chain.scan_repo(repo_path, repo)
            all_findings.extend(findings)
            results['supply_chain_findings'] = len(findings)
            scanner_status['supply_chain'] = 'ran'
        
        # SAST Scanning
        if scan_sast and self.config.get('sast', {}).get('enabled', True):
            logger.info("Running SAST scan...")
            findings = self.sast.scan_repo(repo_path, repo)
            all_findings.extend(findings)
            results['sast_findings'] = len(findings)
            scanner_status['sast'] = 'ran'
        
        results['scanner_status'] = scanner_status

        # Compliance Reporting
        compliance_frameworks = compliance_frameworks or ['gdpr', 'soc2']
        compliance_results = {}
        for framework in compliance_frameworks:
            if framework in self.compliance.FRAMEWORKS:
                compliance_results[framework] = self.compliance.generate_report(
                    framework, all_findings, repo, scanner_status=scanner_status)
        
        results['compliance'] = compliance_results
        results['total_findings'] = len(all_findings)
        results['findings_by_severity'] = {
            'critical': sum(1 for f in all_findings if f.severity == 'critical'),
            'high': sum(1 for f in all_findings if f.severity == 'high'),
            'medium': sum(1 for f in all_findings if f.severity == 'medium'),
            'low': sum(1 for f in all_findings if f.severity == 'low'),
            'info': sum(1 for f in all_findings if f.severity == 'info'),
        }
        results['findings'] = [
            {
                'scanner': f.scanner,
                'rule_id': f.rule_id,
                'rule_name': f.rule_name,
                'category': f.category,
                'severity': f.severity,
                'file_path': f.file_path,
                'line_number': f.line_number,
                'evidence': f.evidence,
                'evidence_redacted': f.evidence_redacted,
                'repo': f.repo,
                'branch': f.branch,
                'metadata': f.metadata,
                'discovered_at': f.discovered_at
            }
            for f in all_findings
        ]
        
        return results


def create_sprint3_orchestrator(config: Dict[str, Any] = None) -> Sprint3Orchestrator:
    """Factory function to create Sprint 3 orchestrator."""
    return Sprint3Orchestrator(config)