"""
Supply Chain Security - SLSA, Provenance, VEX, Signed SBOMs, Dependency Confusion
"""

import os
import json
import logging
import hashlib
import subprocess
import base64
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from enum import Enum
import re

logger = logging.getLogger(__name__)


class SLSALevel(Enum):
    LEVEL_0 = 0
    LEVEL_1 = 1
    LEVEL_2 = 2
    LEVEL_3 = 3
    LEVEL_4 = 4


class ProvenanceType(Enum):
    SLSA = "slsa"
    INTEGRITY = "integrity"
    REPRODUCIBLE = "reproducible"
    TRANSPARENT = "transparent"


class AttestationType(Enum):
    BUILD = "build"
    DEPLOY = "deploy"
    TEST = "test"
    SCAN = "scan"
    SIGN = "sign"
    SBOM = "sbom"
    VEX = "vex"


@dataclass
class SLSAProvenance:
    build_type: str
    builder_id: str
    build_config: Dict[str, Any]
    metadata: Dict[str, Any]
    materials: List[Dict[str, Any]]
    slsa_level: SLSALevel
    signature: str = ""
    public_key: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class VEXStatement:
    vex_id: str
    product_id: str
    vulnerability_id: str
    status: str  # affected, not_affected, fixed, under_investigation
    justification: str
    impact_statement: str = ""
    remediation: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    author: str = ""
    signature: str = ""


@dataclass
class SignedSBOM:
    sbom_id: str
    format: str  # spdx, cyclonedx
    content: Dict[str, Any]
    signature: str
    public_key: str
    algorithm: str = "ECDSA-P256"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    slsa_level: SLSALevel = SLSALevel.LEVEL_0


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str  # pypi, npm, maven, go, crates, nuget
    purl: str = ""  # Package URL
    licenses: List[str] = field(default_factory=list)
    vulnerabilities: List[str] = field(default_factory=list)
    is_direct: bool = True
    is_dev: bool = False
    provenance: Optional[SLSAProvenance] = None
    vex_statements: List[VEXStatement] = field(default_factory=list)
    signed_sbom: Optional[SignedSBOM] = None
    reproducible: bool = False
    last_updated: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class SupplyChainFinding:
    finding_id: str
    type: str  # typosquatting, confusion, unpinned, vulnerable, malicious, provenance_missing
    severity: str
    dependency: Dependency
    description: str
    evidence: str
    recommendation: str
    slsa_gap: Optional[str] = None
    vex_available: bool = False
    sbom_available: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


class SLSAVerifier:
    """Verify SLSA provenance and build integrity."""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.required_level = self.config.get('required_level', SLSALevel.LEVEL_2)
        self.trusted_builders = set(self.config.get('trusted_builders', []))
        self.trusted_keys = set(self.config.get('trusted_keys', []))
    
    def verify_provenance(self, provenance: SLSAProvenance) -> Dict[str, Any]:
        """Verify SLSA provenance."""
        results = {
            'valid': True,
            'level': provenance.slsa_level,
            'checks': {},
            'issues': []
        }
        
        # Check SLSA level meets minimum
        if provenance.slsa_level.value < self.required_level.value:
            results['valid'] = False
            results['issues'].append(
                f"SLSA level {provenance.slsa_level.value} below required {self.required_level.value}"
            )
        
        # Check builder is trusted
        if provenance.builder_id not in self.trusted_builders:
            results['checks']['builder_trusted'] = False
            results['issues'].append(f"Builder {provenance.builder_id} not in trusted list")
        else:
            results['checks']['builder_trusted'] = True
        
        # Verify signature
        if provenance.signature and provenance.public_key:
            results['checks']['signature_valid'] = self._verify_signature(
                provenance, provenance.signature, provenance.public_key
            )
            if not results['checks']['signature_valid']:
                results['valid'] = False
                results['issues'].append(
                    "Provenance signature could not be verified (invalid signature, "
                    "or the 'cryptography' verification library is unavailable)")
        else:
            results['checks']['signature_valid'] = False
            results['issues'].append("Missing signature or public key")
        
        # Check build config integrity
        if provenance.build_config:
            results['checks']['config_present'] = True
        else:
            results['checks']['config_present'] = False
            results['issues'].append("Missing build configuration")
        
        # Check materials have digests
        for material in provenance.materials:
            if 'digest' not in material:
                results['valid'] = False
                results['issues'].append(f"Material {material.get('uri', 'unknown')} missing digest")
        
        return results
    
    def _verify_signature(self, provenance: SLSAProvenance, signature: str, public_key: str) -> bool:
        """Verify the provenance signature over its canonical payload.

        Review item H32: the old check hashed ``provenance.__dict__``
        INCLUDING the signature field itself, so ``signature == expected``
        could never hold - verification was mathematically impossible in
        both directions (a fabricated signature passed nothing, a real one
        failed everything). The signed payload now excludes the signature
        field, and real cryptographic verification runs when the
        ``cryptography`` package is available. Without the library this
        returns False (unverifiable) and the caller says so honestly
        instead of faking a result.
        """
        try:
            import base64
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
        except ImportError:
            return False  # honest: verification library unavailable

        try:
            payload = {k: v for k, v in provenance.__dict__.items() if k != "signature"}
            canonical = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), default=str
            ).encode("utf-8")
            sig_bytes = base64.b64decode(signature)
            pem = public_key.encode("utf-8") if isinstance(public_key, str) else public_key
            key = serialization.load_pem_public_key(pem)
            if isinstance(key, ed25519.Ed25519PublicKey):
                key.verify(sig_bytes, canonical)
                return True
            if isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sig_bytes, canonical, ec.ECDSA(hashes.SHA256()))
                return True
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(sig_bytes, canonical, padding.PKCS1v15(), hashes.SHA256())
                return True
            return False
        except Exception:
            return False
    
    def generate_provenance(self, build_info: Dict) -> SLSAProvenance:
        """Generate SLSA provenance for a build."""
        materials = []
        for mat in build_info.get('materials', []):
            materials.append({
                'uri': mat.get('uri', ''),
                'digest': {
                    'sha256': mat.get('sha256', ''),
                    'sha512': mat.get('sha512', '')
                }
            })
        
        return SLSAProvenance(
            build_type=build_info.get('build_type', 'unknown'),
            builder_id=build_info.get('builder_id', ''),
            build_config=build_info.get('config', {}),
            metadata={
                'invocation_id': build_info.get('invocation_id', ''),
                'started_on': build_info.get('started_on', ''),
                'finished_on': build_info.get('finished_on', ''),
                'completeness': build_info.get('completeness', {})
            },
            materials=materials,
            slsa_level=build_info.get('slsa_level', SLSALevel.LEVEL_2)
        )


class VEXManager:
    """Manage VEX (Vulnerability Exploitability eXchange) statements."""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.statements: Dict[str, VEXStatement] = {}
    
    def create_statement(self, product_id: str, vulnerability_id: str,
                         status: str, justification: str,
                         impact: str = "", remediation: str = "",
                         author: str = "") -> VEXStatement:
        """Create a VEX statement."""
        vex_id = f"vex-{hashlib.md5(f'{product_id}:{vulnerability_id}:{status}'.encode()).hexdigest()[:12]}"
        
        statement = VEXStatement(
            vex_id=vex_id,
            product_id=product_id,
            vulnerability_id=vulnerability_id,
            status=status,  # affected, not_affected, fixed, under_investigation
            justification=justification,
            impact_statement=impact,
            remediation=remediation,
            author=author
        )
        
        self.statements[vex_id] = statement
        return statement
    
    def get_statement(self, product_id: str, vulnerability_id: str) -> Optional[VEXStatement]:
        """Get VEX statement for product/vulnerability."""
        for stmt in self.statements.values():
            if stmt.product_id == product_id and stmt.vulnerability_id == vulnerability_id:
                return stmt
        return None
    
    def get_all_for_product(self, product_id: str) -> List[VEXStatement]:
        return [s for s in self.statements.values() if s.product_id == product_id]
    
    def export_openvex(self) -> Dict:
        """Export as OpenVEX format."""
        return {
            "@context": "https://openvex.dev/ns/v1.0.0",
            "id": "vex-gitshield",
            "author": "GitShield",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "statements": [
                {
                    "vulnerability": s.vulnerability_id,
                    "products": [s.product_id],
                    "status": s.status,
                    "justification": s.justification,
                    "impact_statement": s.impact_statement,
                    "remediation": s.remediation,
                    "timestamp": s.timestamp,
                    "id": s.vex_id
                }
                for s in self.statements.values()
            ]
        }
    
    def import_openvex(self, data: Dict) -> int:
        """Import from OpenVEX format."""
        count = 0
        for stmt_data in data.get('statements', []):
            for product in stmt_data.get('products', []):
                self.create_statement(
                    product_id=product,
                    vulnerability_id=stmt_data['vulnerability'],
                    status=stmt_data['status'],
                    justification=stmt_data.get('justification', ''),
                    impact=stmt_data.get('impact_statement', ''),
                    remediation=stmt_data.get('remediation', ''),
                    author=stmt_data.get('author', '')
                )
                count += 1
        return count


class SBOMSigner:
    """Sign and verify SBOMs with Cosign."""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.cosign_path = self.config.get('cosign_path', 'cosign')
        self.key_ref = self.config.get('key_ref', '')  # kms://... or file://...
        self.password = self.config.get('password', '')
        self.fulcio_url = self.config.get('fulcio_url', 'https://fulcio.sigstore.dev')
        self.rekor_url = self.config.get('rekor_url', 'https://rekor.sigstore.dev')
    
    def sign_sbom(self, sbom: Dict, output_path: str = None) -> SignedSBOM:
        """Sign an SBOM with Cosign."""
        sbom_id = f"sbom-{hashlib.md5(json.dumps(sbom, sort_keys=True).encode()).hexdigest()[:12]}"
        
        # Write SBOM to temp file
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(sbom, f)
            sbom_file = f.name
        
        try:
            # Sign with Cosign
            cmd = [self.cosign_path, 'sign-blob', '--yes']
            if self.key_ref:
                cmd.extend(['--key', self.key_ref])
            # H31: the key password was passed as `--password <secret>` argv -
            # leaked in process listings, and cosign sign-blob has no
            # --password flag at all (the call both leaked AND failed).
            # Cosign reads COSIGN_PASSWORD from the environment.
            run_env = None
            if self.password:
                run_env = {**os.environ, 'COSIGN_PASSWORD': self.password}
            cmd.append(sbom_file)
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60,
                                    env=run_env)
            
            if result.returncode != 0:
                raise Exception(f"Cosign sign failed: {result.stderr}")
            
            signature = result.stdout.strip()
            
            signed_sbom = SignedSBOM(
                sbom_id=sbom_id,
                format='spdx' if 'spdxVersion' in sbom else 'cyclonedx',
                content=sbom,
                signature=signature,
                public_key='',  # Would extract from Cosign
                algorithm='ECDSA-P256',
                slsa_level=SLSALevel.LEVEL_2
            )
            
            return signed_sbom
            
        finally:
            os.unlink(sbom_file)
    
    def verify_sbom(self, sbom: Dict, signature: str) -> Dict[str, Any]:
        """Verify SBOM signature."""
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(sbom, f)
            sbom_file = f.name
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.sig', delete=False) as f:
            f.write(signature)
            sig_file = f.name
        
        try:
            cmd = [self.cosign_path, 'verify-blob']
            if self.key_ref:
                cmd.extend(['--key', self.key_ref])
            cmd.extend(['--signature', sig_file, sbom_file])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            return {
                'valid': result.returncode == 0,
                'output': result.stdout,
                'error': result.stderr if result.returncode != 0 else None
            }
        finally:
            os.unlink(sbom_file)
            os.unlink(sig_file)


class DependencyConfusionDetector:
    """Detect dependency confusion and typosquatting attacks."""
    
    # Popular packages often targeted
    HIGH_VALUE_TARGETS = {
        'pypi': ['requests', 'numpy', 'pandas', 'django', 'flask', 'boto3', 'sqlalchemy', 'pytest'],
        'npm': ['lodash', 'react', 'express', 'axios', 'webpack', 'jest', 'typescript', 'eslint'],
        'maven': ['spring-boot', 'junit', 'log4j', 'jackson', 'hibernate'],
        'go': ['gin', 'cobra', 'viper', 'gorm', 'testify'],
        'crates': ['serde', 'tokio', 'reqwest', 'clap', 'anyhow'],
        'nuget': ['newtonsoft.json', 'entityframework', 'aspnetcore', 'xunit']
    }
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.internal_packages = set(self.config.get('internal_packages', []))
        self.internal_registries = set(self.config.get('internal_registries', []))
    
    def check_dependency(self, dep: Dependency) -> List[SupplyChainFinding]:
        """Check a dependency for supply chain risks."""
        findings = []
        
        # Check for typosquatting
        if self._is_typosquat(dep.name, dep.ecosystem):
            findings.append(SupplyChainFinding(
                finding_id=f"sc_typosquat_{dep.ecosystem}_{dep.name}",
                type='typosquatting',
                severity='high',
                dependency=dep,
                description=f"Package '{dep.name}' resembles popular package",
                evidence=f"Similar to: {self._find_similar(dep.name, dep.ecosystem)}",
                recommendation="Verify package name and source, use internal registry"
            ))
        
        # Check for dependency confusion (internal package on public registry)
        if dep.name in self.internal_packages:
            if dep.ecosystem not in self.internal_registries:
                findings.append(SupplyChainFinding(
                    finding_id=f"sc_confusion_{dep.ecosystem}_{dep.name}",
                    type='dependency_confusion',
                    severity='critical',
                    dependency=dep,
                    description=f"Internal package '{dep.name}' found on public registry",
                    evidence=f"Package {dep.name}@{dep.version} from {dep.ecosystem}",
                    recommendation="Use internal registry, scope packages, or namespace packages"
                ))
        
        # Check for unpinned versions
        if self._is_unpinned(dep.version):
            findings.append(SupplyChainFinding(
                finding_id=f"sc_unpinned_{dep.ecosystem}_{dep.name}",
                type='unpinned_version',
                severity='medium',
                dependency=dep,
                description=f"Unpinned version '{dep.version}' for {dep.name}",
                evidence=f"Version specifier: {dep.version}",
                recommendation="Pin to exact version or use lockfiles"
            ))
        
        # Check for missing provenance
        if not dep.provenance:
            findings.append(SupplyChainFinding(
                finding_id=f"sc_no_provenance_{dep.ecosystem}_{dep.name}",
                type='provenance_missing',
                severity='medium',
                dependency=dep,
                description=f"Missing SLSA provenance for {dep.name}",
                evidence="No build provenance available",
                recommendation="Require SLSA provenance from package publishers"
            ))
        
        # Check for missing VEX
        if dep.vulnerabilities and not dep.vex_statements:
            findings.append(SupplyChainFinding(
                finding_id=f"sc_no_vex_{dep.ecosystem}_{dep.name}",
                type='vex_missing',
                severity='medium',
                dependency=dep,
                description=f"Vulnerable dependency without VEX statement",
                evidence=f"Vulnerabilities: {', '.join(dep.vulnerabilities)}",
                recommendation="Request VEX statements from maintainers or generate internally"
            ))
        
        # Check for missing signed SBOM
        if not dep.signed_sbom:
            findings.append(SupplyChainFinding(
                finding_id=f"sc_no_signed_sbom_{dep.ecosystem}_{dep.name}",
                type='signed_sbom_missing',
                severity='medium',
                dependency=dep,
                description=f"Missing signed SBOM for {dep.name}",
                evidence="No signed SBOM available",
                recommendation="Request signed SBOM from package maintainers"
            ))
        
        # Check reproducibility
        if not dep.reproducible:
            findings.append(SupplyChainFinding(
                finding_id=f"sc_not_reproducible_{dep.ecosystem}_{dep.name}",
                type='not_reproducible',
                severity='low',
                dependency=dep,
                description=f"Build not verified as reproducible",
                evidence="No reproducible build attestation",
                recommendation="Request reproducible builds from maintainers"
            ))
        
        return findings
    
    def _is_typosquat(self, name: str, ecosystem: str) -> bool:
        """Check if package name is a typosquat."""
        targets = self.HIGH_VALUE_TARGETS.get(ecosystem, [])
        for target in targets:
            if self._levenshtein(name.lower(), target.lower()) <= 2 and name.lower() != target.lower():
                return True
        return False
    
    def _find_similar(self, name: str, ecosystem: str) -> str:
        targets = self.HIGH_VALUE_TARGETS.get(ecosystem, [])
        min_dist = float('inf')
        similar = ''
        for target in targets:
            dist = self._levenshtein(name.lower(), target.lower())
            if dist < min_dist:
                min_dist = dist
                similar = target
        return similar
    
    def _is_unpinned(self, version: str) -> bool:
        """Check if version is unpinned."""
        unpinned_patterns = ['latest', 'next', '*', '^', '~', '>', '<', '||', 'x', 'X']
        version = version.strip()
        if version in unpinned_patterns:
            return True
        if any(version.startswith(p) for p in ['^', '~', '>', '<', '>=', '<=']):
            return True
        return False
    
    def _levenshtein(self, s1: str, s2: str) -> int:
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


class SupplyChainScanner:
    """Complete supply chain security scanner."""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.slsa = SLSAVerifier(config.get('slsa', {}))
        self.vex = VEXManager(config.get('vex', {}))
        self.signer = SBOMSigner(config.get('signer', {}))
        self.confusion = DependencyConfusionDetector(config.get('confusion', {}))
        
        self.dependencies: Dict[str, Dependency] = {}
        self.findings: List[SupplyChainFinding] = []
    
    def add_dependency(self, dep: Dependency):
        """Add dependency to scanner."""
        key = f"{dep.ecosystem}:{dep.name}@{dep.version}"
        self.dependencies[key] = dep
    
    def scan_dependencies(self, dependencies: List[Dependency]) -> List[SupplyChainFinding]:
        """Scan all dependencies for supply chain risks."""
        all_findings = []
        
        for dep in dependencies:
            self.add_dependency(dep)
            findings = self.confusion.check_dependency(dep)
            all_findings.extend(findings)
        
        self.findings = all_findings
        return all_findings
    
    def verify_provenance(self, provenance: SLSAProvenance) -> Dict:
        return self.slsa.verify_provenance(provenance)
    
    def create_vex_statement(self, product_id: str, vulnerability_id: str,
                            status: str, justification: str,
                            impact: str = "", remediation: str = "",
                            author: str = "") -> VEXStatement:
        return self.vex.create_statement(product_id, vulnerability_id, status, justification, 
                                       "", author)
    
    def sign_sbom(self, sbom: Dict) -> SignedSBOM:
        return self.signer.sign_sbom(sbom)
    
    def verify_sbom(self, sbom: Dict, signature: str) -> Dict:
        return self.signer.verify_sbom(sbom, signature)
    
    def generate_provenance(self, build_info: Dict) -> SLSAProvenance:
        return self.slsa.generate_provenance(build_info)
    
    def get_findings(self, severity: str = None, type: str = None) -> List[SupplyChainFinding]:
        findings = self.findings
        if severity:
            findings = [f for f in findings if f.severity == severity]
        if type:
            findings = [f for f in findings if f.type == type]
        return findings
    
    def generate_report(self) -> Dict:
        """Generate supply chain security report."""
        return {
            'summary': {
                'total_dependencies': len(self.dependencies),
                'total_findings': len(self.findings),
                'critical': len([f for f in self.findings if f.severity == 'critical']),
                'high': len([f for f in self.findings if f.severity == 'high']),
                'medium': len([f for f in self.findings if f.severity == 'medium']),
                'low': len([f for f in self.findings if f.severity == 'low'])
            },
            'by_type': {
                t: len([f for f in self.findings if f.type == t])
                for t in set(f.type for f in self.findings)
            },
            'findings': [
                {
                    'finding_id': f.finding_id,
                    'type': f.type,
                    'severity': f.severity,
                    'dependency': f'{f.dependency.ecosystem}:{f.dependency.name}@{f.dependency.version}',
                    'description': f.description,
                    'recommendation': f.recommendation
                }
                for f in self.findings
            ]
        }


def create_supply_chain_scanner(config: Dict = None) -> SupplyChainScanner:
    return SupplyChainScanner(config or {})