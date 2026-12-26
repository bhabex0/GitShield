"""
Policy Engine - OPA/Rego Integration with Natural Language Policy Authoring
"""

import os
import json
import logging
import subprocess
import threading
import time
import re
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from enum import Enum

logger = logging.getLogger(__name__)

_SAFE_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _safe_rule_id(name: Any) -> str:
    """Validate a rule_id before it is used as a filename component.

    rule_id arrives from JSON bodies on the irm_api / enterprise_ext policy
    endpoints and was interpolated into ``policies_path / f"{rule_id}.rego"``
    unsanitized - a traversal id like ``../../evil`` wrote or deleted
    arbitrary files (review item C10).
    """
    value = str(name or "")
    if not _SAFE_RULE_ID_RE.match(value):
        raise ValueError(f"unsafe rule_id: {name!r}")
    return value


def _default_data_root() -> Path:
    root = os.getenv("GITSHIELD_DATA_DIR")
    if root:
        return Path(root)
    return Path(__file__).resolve().parent.parent.parent / "data"


class PolicyDecision(Enum):
    ALLOW = "allow"
    DENY = "deny"
    WARN = "warn"
    REVIEW = "review"


class PolicyScope(Enum):
    GLOBAL = "global"
    TENANT = "tenant"
    PROJECT = "project"
    RESOURCE = "resource"


@dataclass
class PolicyRule:
    rule_id: str
    name: str
    description: str
    scope: PolicyScope
    scope_id: str = ""
    decision: PolicyDecision = PolicyDecision.ALLOW
    severity: str = "medium"
    rego: str = ""
    natural_language: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    enabled: bool = True
    version: int = 1


@dataclass
class PolicyEvaluationResult:
    rule_id: str
    rule_name: str
    decision: PolicyDecision
    severity: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    evaluated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class NaturalLanguagePolicy:
    text: str
    intent: str  # allow, deny, require, restrict, monitor
    entities: List[Dict[str, Any]] = field(default_factory=list)
    conditions: List[str] = field(default_factory=list)
    confidence: float = 0.0


class OPAClient:
    """OPA (Open Policy Agent) client for policy evaluation."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.server_url = self.config.get('server_url', 'http://localhost:8181')
        root = _default_data_root()
        self.policies_path = Path(self.config.get('policies_path', str(root / 'policies')))
        self.data_path = Path(self.config.get('data_path', str(root / 'policy_data')))
        self.bundle_path = Path(self.config.get('bundle_path', str(root / 'policy_bundles')))
        self.use_server = self.config.get('use_server', False)
        self.opa_path = self.config.get('opa_path', 'opa')
        self._server_process = None
        self._cli_available = False
        
        self.policies_path.mkdir(parents=True, exist_ok=True)
        self.data_path.mkdir(parents=True, exist_ok=True)
        self.bundle_path.mkdir(parents=True, exist_ok=True)
        
        self._check_opa()
    
    def _check_opa(self):
        """Check if OPA CLI is available."""
        try:
            result = subprocess.run([self.opa_path, 'version'], 
                                  capture_output=True, timeout=5)
            self._cli_available = result.returncode == 0
            if self._cli_available:
                logger.info(f"OPA CLI available: {result.stdout.decode().strip()}")
        except Exception:
            logger.warning("OPA CLI not available, using evaluation API only")
    
    def start_server(self) -> bool:
        """Start OPA server."""
        if self._server_process:
            return True
        
        try:
            self._server_process = subprocess.Popen([
                self.opa_path, 'run',
                '--server',
                '--addr', '0.0.0.0:8181',
                '--log-level', 'info',
                str(self.policies_path)
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            # Wait for server to start
            time.sleep(2)
            
            # Test connection
            import requests
            response = requests.get(f'{self.server_url}/health', timeout=5)
            self.use_server = response.status_code == 200
            
            if self.use_server:
                logger.info("OPA server started successfully")
            else:
                logger.warning("OPA server started but health check failed")
            
            return self.use_server
        except Exception as e:
            logger.error(f"Failed to start OPA server: {e}")
            return False
    
    def stop_server(self):
        """Stop OPA server."""
        if self._server_process:
            self._server_process.terminate()
            self._server_process = None
            self.use_server = False
    
    def evaluate(self, policy_path: str, input_data: Dict[str, Any], 
                 entrypoint: str = "data.authz.allow") -> PolicyEvaluationResult:
        """Evaluate policy against input data."""
        if self.use_server:
            return self._evaluate_server(policy_path, input_data, entrypoint)
        else:
            return self._evaluate_cli(policy_path, input_data, entrypoint)
    
    def _evaluate_server(self, policy_path: str, input_data: Dict, entrypoint: str) -> PolicyEvaluationResult:
        """Evaluate using OPA REST API."""
        import requests
        try:
            response = requests.post(
                f'{self.server_url}/v1/data/{entrypoint.replace("data.", "")}',
                json={'input': input_data},
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                decision = result.get('result', False)
                
                return PolicyEvaluationResult(
                    rule_id=policy_path,
                    rule_name=policy_path,
                    decision=PolicyDecision.ALLOW if decision else PolicyDecision.DENY,
                    severity='medium',
                    message='Allowed' if decision else 'Denied',
                    details={'result': result}
                )
            else:
                return PolicyEvaluationResult(
                    rule_id=policy_path,
                    rule_name=policy_path,
                    decision=PolicyDecision.DENY,
                    severity='high',
                    message=f'OPA server error: {response.status_code}',
                    details={'error': response.text}
                )
        except Exception as e:
            return PolicyEvaluationResult(
                rule_id=policy_path,
                rule_name=policy_path,
                decision=PolicyDecision.DENY,
                severity='high',
                message=f'OPA evaluation failed: {e}',
                details={'error': str(e)}
            )
    
    def _evaluate_cli(self, policy_path: str, input_data: Dict, entrypoint: str) -> PolicyEvaluationResult:
        """Evaluate using OPA CLI."""
        try:
            # Write input to temp file
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
                json.dump(input_data, f)
                input_file = f.name
            
            cmd = [
                self.opa_path, 'eval',
                '--input', input_file,
                '--data', str(self.policies_path),
                entrypoint,
                '--format', 'json'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            # Cleanup
            os.unlink(input_file)
            
            if result.returncode == 0 and result.stdout.strip():
                eval_result = json.loads(result.stdout)
                decision = eval_result.get('result', [{}])[0].get('expressions', [{}])[0].get('value', False)
                
                return PolicyEvaluationResult(
                    rule_id=policy_path,
                    rule_name=policy_path,
                    decision=PolicyDecision.ALLOW if decision else PolicyDecision.DENY,
                    severity='medium',
                    message='Allowed' if decision else 'Denied',
                    details={'result': eval_result}
                )
            else:
                return PolicyEvaluationResult(
                    rule_id=policy_path,
                    rule_name=policy_path,
                    decision=PolicyDecision.DENY,
                    severity='high',
                    message=f'OPA CLI error: {result.stderr}',
                    details={'error': result.stderr}
                )
        except Exception as e:
            return PolicyEvaluationResult(
                rule_id=policy_path,
                rule_name=policy_path,
                decision=PolicyDecision.DENY,
                severity='high',
                message=f'OPA CLI evaluation failed: {e}',
                details={'error': str(e)}
            )
    
    def test_policy(self, policy_name: str, test_cases: List[Dict]) -> Dict:
        """Run OPA policy tests."""
        try:
            # Write test file (rule_id validated for path safety - C10)
            test_file = self.policies_path / f"{_safe_rule_id(policy_name)}_test.rego"
            test_content = f"package test\n\n"
            for i, tc in enumerate(test_cases):
                test_content += f"test_{i} = {json.dumps(tc)}\n"
            test_file.write_text(test_content)
            
            # Run tests
            cmd = [self.opa_path, 'test', str(self.policies_path), '-v']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            return {
                'passed': result.returncode == 0,
                'output': result.stdout,
                'errors': result.stderr
            }
        except Exception as e:
            return {'passed': False, 'error': str(e)}
    
    def build_bundle(self, output_path: str = None) -> bool:
        """Build OPA bundle."""
        try:
            output = output_path or str(self.bundle_path / 'bundle.tar.gz')
            cmd = [self.opa_path, 'build', '-b', output, str(self.policies_path)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.returncode == 0
        except Exception as e:
            logger.error(f"Bundle build failed: {e}")
            return False


class NaturalLanguageParser:
    """Parse natural language into policy intents."""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.intent_patterns = self._load_intent_patterns()
        self.entity_patterns = self._load_entity_patterns()
    
    def _load_intent_patterns(self) -> Dict[str, List[str]]:
        """Load intent recognition patterns."""
        return {
            'allow': [
                r'allow\s+(\w+)',
                r'permit\s+(\w+)',
                r'enable\s+(\w+)',
                r'(\w+)\s+should\s+be\s+allowed',
                r'(\w+)\s+can\s+',
                r'grant\s+(\w+)',
            ],
            'deny': [
                r'deny\s+(\w+)',
                r'block\s+(\w+)',
                r'prevent\s+(\w+)',
                r'prohibit\s+(\w+)',
                r'(\w+)\s+should\s+not\s+be\s+allowed',
                r'(\w+)\s+cannot\s+',
                r'restrict\s+(\w+)',
            ],
            'require': [
                r'require\s+(\w+)',
                r'must\s+(\w+)',
                r'should\s+(\w+)',
                r'mandate\s+(\w+)',
                r'enforce\s+(\w+)',
            ],
            'restrict': [
                r'limit\s+(\w+)',
                r'restrict\s+(\w+)',
                r'constrain\s+(\w+)',
                r'only\s+allow\s+(\w+)',
            ],
            'monitor': [
                r'monitor\s+(\w+)',
                r'audit\s+(\w+)',
                r'track\s+(\w+)',
                r'log\s+(\w+)',
                r'alert\s+on\s+(\w+)',
            ],
        }
    
    def _load_entity_patterns(self) -> Dict[str, List[str]]:
        """Load entity extraction patterns."""
        return {
            'user': [
                r'user\s+(\w+)',
                r'(\w+)\s+user',
                r'account\s+(\w+)',
            ],
            'role': [
                r'role\s+(\w+)',
                r'(\w+)\s+role',
                r'group\s+(\w+)',
            ],
            'resource': [
                r'resource\s+(\w+)',
                r'file\s+(\w+)',
                r'database\s+(\w+)',
                r'bucket\s+(\w+)',
                r'secret\s+(\w+)',
                r'api\s+(\w+)',
            ],
            'action': [
                r'(read|write|delete|create|update|execute|admin|access)',
            ],
            'condition': [
                r'if\s+(.+?)(?:\s+then|\s*$)',
                r'when\s+(.+?)(?:\s+then|\s*$)',
                r'unless\s+(.+?)(?:\s+then|\s*$)',
            ],
            'time': [
                r'during\s+(\w+)',
                r'between\s+(\w+)\s+and\s+(\w+)',
                r'after\s+(\w+)',
                r'before\s+(\w+)',
            ],
            'location': [
                r'from\s+(\w+)',
                r'to\s+(\w+)',
                r'in\s+(\w+)',
                r'within\s+(\w+)',
            ],
        }
    
    def parse(self, text: str) -> NaturalLanguagePolicy:
        """Parse natural language into policy structure."""
        text_lower = text.lower()
        
        # Detect intent
        intent = 'allow'
        max_confidence = 0
        for intent_type, patterns in self.intent_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, text_lower, re.IGNORECASE)
                if matches:
                    confidence = len(matches) / len(patterns)
                    if confidence > max_confidence:
                        max_confidence = confidence
                        intent = intent_type
        
        # Extract entities
        entities = []
        for entity_type, patterns in self.entity_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, text_lower, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        entities.append({
                            'type': entity_type,
                            'value': ' '.join(match),
                            'original': match
                        })
                    else:
                        entities.append({
                            'type': entity_type,
                            'value': match,
                            'original': match
                        })
        
        # Extract conditions
        conditions = []
        for entity_type, patterns in self.entity_patterns.items():
            if entity_type == 'condition':
                for pattern in patterns:
                    matches = re.findall(pattern, text_lower, re.IGNORECASE)
                    if not matches:
                        continue
                    conditions.extend(
                        matches if isinstance(matches[0], str)
                        else [' '.join(m) if isinstance(m, tuple) else str(m) for m in matches]
                    )
        
        return NaturalLanguagePolicy(
            text=text,
            intent=intent,
            entities=entities,
            conditions=conditions,
            confidence=max_confidence
        )
    
    def generate_rego(self, policy: NaturalLanguagePolicy, 
                      context: Dict = None) -> str:
        """Generate Rego policy from natural language."""
        context = context or {}
        
        # Build rule based on intent
        rule_name = context.get('rule_name', 'generated_rule')
        package = context.get('package', 'authz')
        
        rego = f"package {package}\n\n"
        
        # Default deny
        rego += f"default allow = false\n\n"
        
        # Extract key entities
        users = [e['value'] for e in policy.entities if e['type'] == 'user']
        roles = [e['value'] for e in policy.entities if e['type'] == 'role']
        resources = [e['value'] for e in policy.entities if e['type'] == 'resource']
        actions = [e['value'] for e in policy.entities if e['type'] == 'action']
        
        if policy.intent == 'allow':
            # Allow rule
            conditions = []
            if users:
                conditions.append(f"input.user in {json.dumps(users)}")
            if roles:
                conditions.append(f"input.role in {json.dumps(roles)}")
            if resources:
                conditions.append(f"input.resource in {json.dumps(resources)}")
            if actions:
                conditions.append(f"input.action in {json.dumps(actions)}")
            
            if not conditions:
                rego += (
                    "warn[msg] {\n"
                    "    true\n"
                    f"    msg := {json.dumps('Policy text did not name a concrete user, role, resource or action; refine it before enforcement')}\n"
                    "}\n"
                )
            else:
                condition_str = "\n    ".join(conditions)
                rego += f"allow {{\n    {condition_str}\n}}\n"
            
        elif policy.intent == 'deny':
            # Deny rule (explicit deny)
            conditions = []
            if users:
                conditions.append(f"input.user in {json.dumps(users)}")
            if roles:
                conditions.append(f"input.role in {json.dumps(roles)}")
            if resources:
                conditions.append(f"input.resource in {json.dumps(resources)}")
            if actions:
                conditions.append(f"input.action in {json.dumps(actions)}")
            
            if not conditions:
                rego += (
                    "warn[msg] {\n"
                    "    true\n"
                    f"    msg := {json.dumps('Policy text did not name a concrete user, role, resource or action; refine it before enforcement')}\n"
                    "}\n"
                )
            else:
                condition_str = "\n    ".join(conditions)
                rego += f"deny {{\n    {condition_str}\n}}\n\n"
                rego += "allow = not deny\n"
            
        elif policy.intent == 'require':
            # Fail CLOSED (review item C9): a "require X" policy whose condition
            # cannot be compiled to concrete Rego used to compile to
            # `allow { true }` - "Require MFA" became permissive. Until a human
            # writes the real enforcement Rego, deny with an actionable message.
            for condition in policy.conditions:
                rego += f"# Require: {condition}\n"
            rego += "deny {\n"
            rego += "    true\n"
            rego += (
                "    msg := "
                + json.dumps(
                    'Require policy is not yet enforceable - unimplemented condition(s): '
                    + str(policy.conditions)
                    + '. Write the enforcement Rego; denying by default (fail-closed).'
                )
                + "\n"
            )
            rego += "}\n"
            rego += "allow = not deny\n"
            
        elif policy.intent == 'monitor':
            rego += f"# Monitor rule: {policy.text}\n"
            rego += f"monitor {{\n    true\n}}\n\n"
            rego += f"allow = true\n"
        
        return rego


class PolicyEngine:
    """
    Complete policy engine with OPA integration, natural language parsing,
    version control, and multi-tenant support.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.opa = OPAClient(self.config.get('opa', {}))
        self.nlp = NaturalLanguageParser(self.config.get('nlp', {}))
        self.policies: Dict[str, PolicyRule] = {}
        self.policy_versions: Dict[str, List[PolicyRule]] = defaultdict(list)
        self.evaluation_cache: Dict[str, PolicyEvaluationResult] = {}
        self.cache_ttl = self.config.get('cache_ttl', 300)  # 5 minutes
        self._cache_timestamps: Dict[str, datetime] = {}
        
        # Multi-tenant policy isolation
        self.tenant_policies: Dict[str, Set[str]] = defaultdict(set)
        
        # Load built-in policies then persisted user policies
        self._load_builtin_policies()
        self._load_saved_policies()

    def _load_saved_policies(self):
        """Load policies persisted by previous add_policy calls."""
        try:
            for meta_file in sorted(self.opa.policies_path.glob('*.meta.json')):
                try:
                    meta = json.loads(meta_file.read_text(encoding='utf-8'))
                    try:
                        rule_id = _safe_rule_id(meta.get('rule_id'))
                    except ValueError:
                        continue  # unsafe/persisted id - skip, never trust it as a path
                    if rule_id in self.policies:
                        continue
                    rego_file = self.opa.policies_path / f"{rule_id}.rego"
                    rego = rego_file.read_text(encoding='utf-8') if rego_file.exists() else ''
                    rule = PolicyRule(
                        rule_id=rule_id,
                        name=meta.get('name', rule_id),
                        description=meta.get('description', ''),
                        scope=PolicyScope(meta.get('scope', 'global')),
                        scope_id=meta.get('scope_id', ''),
                        decision=PolicyDecision(meta.get('decision', 'allow')),
                        severity=meta.get('severity', 'medium'),
                        rego=rego,
                        natural_language=meta.get('natural_language', ''),
                        metadata=meta.get('metadata', {}) or {},
                        created_at=meta.get('created_at', datetime.now(timezone.utc).isoformat()),
                        updated_at=meta.get('updated_at', datetime.now(timezone.utc).isoformat()),
                        enabled=meta.get('enabled', True),
                        version=meta.get('version', 1),
                    )
                    self.policies[rule.rule_id] = rule
                    self.policy_versions[rule.rule_id].append(rule)
                except Exception as exc:
                    logger.warning(f"Failed to load saved policy {meta_file.name}: {exc}")
        except Exception as exc:
            logger.warning(f"Failed to load saved policies: {exc}")
    
    def _load_builtin_policies(self):
        """Load built-in security policies."""
        builtin = {
            'block_critical_vulns': PolicyRule(
                rule_id='builtin_block_critical_vulns',
                name='Block Critical Vulnerabilities',
                description='Deny deployments with critical vulnerabilities',
                scope=PolicyScope.GLOBAL,
                decision=PolicyDecision.DENY,
                severity='critical',
                rego='''
package deployment.authz

default allow = false

deny {
    input.vulnerability.severity == "critical"
    input.vulnerability.fixed_version != ""
}

allow = not deny
''',
                natural_language="Block deployments with critical vulnerabilities that have fixes available"
            ),
            'require_sbom_signature': PolicyRule(
                rule_id='builtin_require_sbom_signature',
                name='Require SBOM Signature',
                description='All container images and SBOMs must be signed',
                scope=PolicyScope.GLOBAL,
                decision=PolicyDecision.DENY,
                severity='high',
                rego='''
package artifact.authz

default allow = false

deny {
    input.artifact.type == "container_image"
    not input.artifact.signed
}

deny {
    input.artifact.type == "sbom"
    not input.artifact.signed
}

allow = not deny
''',
                natural_language="Require Cosign signatures for all container images and SBOMs"
            ),
            'secrets_policy': PolicyRule(
                rule_id='builtin_secrets_policy',
                name='Secrets Detection Policy',
                description='Block commits containing high-severity secrets',
                scope=PolicyScope.GLOBAL,
                decision=PolicyDecision.DENY,
                severity='critical',
                rego='''
package git.authz

default allow = false

deny {
    input.finding.category == "secret"
    input.finding.severity in ["critical", "high"]
}

allow = not deny
''',
                natural_language="Deny commits containing critical or high severity secrets"
            ),
            'license_compliance': PolicyRule(
                rule_id='builtin_license_compliance',
                name='License Compliance',
                description='Warn on copyleft licenses in production',
                scope=PolicyScope.GLOBAL,
                decision=PolicyDecision.WARN,
                severity='medium',
                rego='''
package license.authz

default allow = true

warn {
    input.license.type == "copyleft"
    input.context.environment == "production"
}

warn {
    input.license.type == "proprietary"
}
''',
                natural_language="Warn when copyleft licenses are used in production or proprietary licenses detected"
            ),
            'supply_chain_policy': PolicyRule(
                rule_id='builtin_supply_chain_policy',
                name='Supply Chain Security',
                description='Detect typosquatting, unpinned deps, git deps without commits',
                scope=PolicyScope.GLOBAL,
                decision=PolicyDecision.DENY,
                severity='high',
                rego='''
package supplychain.authz

default allow = false

deny {
    input.dependency.typosquat == true
}

deny {
    input.dependency.unpinned == true
    input.context.environment == "production"
}

deny {
    input.dependency.git_no_commit == true
}

allow = not deny
''',
                natural_language="Block typosquatting packages, unpinned dependencies in production, and git dependencies without commit hashes"
            ),
        }
        
        for rule in builtin.values():
            self.policies[rule.rule_id] = rule
            self.policy_versions[rule.rule_id].append(rule)
    
    def create_policy_from_text(self, text: str, context: Dict = None) -> PolicyRule:
        """Create policy from natural language."""
        context = context or {}
        nl_policy = self.nlp.parse(text)
        rego = self.nlp.generate_rego(nl_policy, context)
        
        rule_id = context.get('rule_id', f"nl_{hashlib.md5(text.encode()).hexdigest()[:8]}")
        
        rule = PolicyRule(
            rule_id=rule_id,
            name=context.get('name', 'Natural Language Policy'),
            description=text,
            scope=PolicyScope(context.get('scope', 'global')),
            scope_id=context.get('scope_id', ''),
            # Unrecognized intents fail CLOSED (review item C9): the old
            # fallback to ALLOW made unparseable enforcement policies permissive.
            decision=PolicyDecision(nl_policy.intent) if nl_policy.intent in [d.value for d in PolicyDecision] else PolicyDecision.DENY,
            severity=context.get('severity', 'medium'),
            rego=rego,
            natural_language=text,
            metadata={
                'entities': nl_policy.entities,
                'conditions': nl_policy.conditions,
                'confidence': nl_policy.confidence
            }
        )
        
        return rule
    
    def add_policy(self, rule: PolicyRule, tenant_id: str = None) -> bool:
        """Add or update policy."""
        try:
            # Validate rule_id before anything else touches it as a name/path (C10)
            rule.rule_id = _safe_rule_id(rule.rule_id)
            # Only invoke OPA CLI validation when the binary is actually present.
            if rule.rego and getattr(self.opa, '_cli_available', False):
                self.opa.test_policy(rule.rule_id, [{'input': {}}])
            self.policies[rule.rule_id] = rule
            if rule not in self.policy_versions[rule.rule_id]:
                self.policy_versions[rule.rule_id].append(rule)
            rule.version = len(self.policy_versions[rule.rule_id])
            rule.updated_at = datetime.now(timezone.utc).isoformat()
            
            # Save to disk
            self._save_policy(rule)
            
            # Index for tenant
            if tenant_id:
                self.tenant_policies[tenant_id].add(rule.rule_id)
            
            # Invalidate cache
            self.evaluation_cache.pop(rule.rule_id, None)
            self._cache_timestamps.pop(rule.rule_id, None)
            
            return True
        except Exception as e:
            logger.error(f"Failed to add policy: {e}")
            return False
    
    def _save_policy(self, rule: PolicyRule):
        """Save policy to disk."""
        # Defensive re-validation at the sink (add_policy validates too) - C10
        safe_id = _safe_rule_id(rule.rule_id)
        policy_file = self.opa.policies_path / f"{safe_id}.rego"
        policy_file.write_text(rule.rego)
        
        # Save metadata
        meta_file = self.opa.policies_path / f"{safe_id}.meta.json"
        meta_file.write_text(json.dumps({
            'rule_id': rule.rule_id,
            'name': rule.name,
            'description': rule.description,
            'scope': rule.scope.value,
            'scope_id': rule.scope_id,
            'decision': rule.decision.value,
            'severity': rule.severity,
            'natural_language': rule.natural_language,
            'metadata': rule.metadata,
            'created_at': rule.created_at,
            'updated_at': rule.updated_at,
            'enabled': rule.enabled,
            'version': rule.version
        }, indent=2))
    
    def get_policy(self, rule_id: str) -> Optional[PolicyRule]:
        """Get policy by ID."""
        return self.policies.get(rule_id)
    
    def list_policies(self, tenant_id: str = None, scope: PolicyScope = None) -> List[PolicyRule]:
        """List policies with filters."""
        policies = list(self.policies.values())
        
        if tenant_id:
            policy_ids = self.tenant_policies.get(tenant_id, set())
            policies = [p for p in policies if p.rule_id in policy_ids]
        
        if scope:
            policies = [p for p in policies if p.scope == scope]
        
        return policies
    
    def evaluate(self, rule_id: str, input_data: Dict[str, Any], 
                 use_cache: bool = True) -> PolicyEvaluationResult:
        """Evaluate single policy."""
        # Check cache
        cache_key = f"{rule_id}:{hashlib.md5(json.dumps(input_data, sort_keys=True).encode()).hexdigest()}"
        
        if use_cache and cache_key in self.evaluation_cache:
            cached = self.evaluation_cache[cache_key]
            timestamp = self._cache_timestamps.get(cache_key)
            if timestamp and (datetime.now(timezone.utc) - timestamp).total_seconds() < self.cache_ttl:
                return cached
        
        rule = self.policies.get(rule_id)
        if not rule or not rule.enabled:
            # Fail CLOSED (review item C9): an unknown or disabled rule_id must
            # never silently permit - a typo'd reference used to ALLOW, so a
            # broken policy silently stopped enforcing anything.
            return PolicyEvaluationResult(
                rule_id=rule_id,
                rule_name='unknown',
                decision=PolicyDecision.DENY,
                severity='high',
                message='Policy not found or disabled - denying by default (fail-closed)'
            )
        
        # Evaluate using OPA when available; otherwise evaluate the Rego
        # subset locally and report the engine used.
        opa_ready = bool(self.opa.use_server or getattr(self.opa, "_cli_available", False))
        result = None
        if opa_ready:
            result = self.opa.evaluate(rule.rule_id, input_data)
            if "OPA evaluation failed" in (result.message or "") or "OPA server error" in (result.message or ""):
                result = None
        if result is None:
            from .rego_local import evaluate_rego, summarize_decision
            evaluation = evaluate_rego(rule.rego, input_data)
            decision, messages, details = summarize_decision(evaluation)
            details = dict(details or {})
            details["engine"] = "local-rego-subset"
            details["opa_available"] = opa_ready
            result = PolicyEvaluationResult(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                decision=PolicyDecision(decision),
                severity=rule.severity,
                message="; ".join(messages) if messages else f"Policy {decision}",
                details=details,
            )
        else:
            result.details = dict(result.details or {})
            result.details.setdefault("engine", "opa")
            result.details.setdefault("opa_available", True)
        result.rule_name = rule.name
        result.severity = rule.severity
        
        # Cache result
        self.evaluation_cache[cache_key] = result
        self._cache_timestamps[cache_key] = datetime.now(timezone.utc)
        
        return result
    
    def evaluate_all(self, input_data: Dict[str, Any], 
                     tenant_id: str = None,
                     scope: PolicyScope = None) -> List[PolicyEvaluationResult]:
        """Evaluate all applicable policies."""
        results = []
        
        policies = self.list_policies(tenant_id, scope)
        for rule in policies:
            if rule.enabled:
                result = self.evaluate(rule.rule_id, input_data)
                results.append(result)
        
        return results
    
    def get_decision(self, input_data: Dict[str, Any],
                     tenant_id: str = None) -> PolicyDecision:
        """Get final decision (deny overrides warn overrides allow)."""
        results = self.evaluate_all(input_data, tenant_id)
        
        decisions = [r.decision for r in results]
        
        if PolicyDecision.DENY in decisions:
            return PolicyDecision.DENY
        elif PolicyDecision.REVIEW in decisions:
            return PolicyDecision.REVIEW
        elif PolicyDecision.WARN in decisions:
            return PolicyDecision.WARN
        else:
            return PolicyDecision.ALLOW
    
    def explain_decision(self, input_data: Dict[str, Any],
                         tenant_id: str = None) -> Dict[str, Any]:
        """Explain policy decision with details."""
        results = self.evaluate_all(input_data, tenant_id)
        
        deny_rules = [r for r in results if r.decision == PolicyDecision.DENY]
        warn_rules = [r for r in results if r.decision == PolicyDecision.WARN]
        review_rules = [r for r in results if r.decision == PolicyDecision.REVIEW]
        allow_rules = [r for r in results if r.decision == PolicyDecision.ALLOW]
        
        return {
            'final_decision': self.get_decision(input_data, tenant_id).value,
            'deny_count': len(deny_rules),
            'warn_count': len(warn_rules),
            'review_count': len(review_rules),
            'allow_count': len(allow_rules),
            'deny_reasons': [
                {'rule': r.rule_name, 'message': r.message, 'severity': r.severity}
                for r in deny_rules
            ],
            'warnings': [
                {'rule': r.rule_name, 'message': r.message, 'severity': r.severity}
                for r in warn_rules
            ],
            'review_items': [
                {'rule': r.rule_name, 'message': r.message}
                for r in review_rules
            ],
            'evaluated_at': datetime.now(timezone.utc).isoformat()
        }
    
    def test_policy(self, rule_id: str, test_cases: List[Dict]) -> Dict:
        """Test policy with test cases."""
        rule = self.policies.get(rule_id)
        if not rule:
            return {'passed': False, 'error': 'Policy not found'}
        
        return self.opa.test_policy(rule_id, test_cases)
    
    def export_policy(self, rule_id: str) -> str:
        """Export policy as JSON."""
        rule = self.policies.get(rule_id)
        if not rule:
            return ""
        
        return json.dumps({
            'rule_id': rule.rule_id,
            'name': rule.name,
            'description': rule.description,
            'scope': rule.scope.value,
            'scope_id': rule.scope_id,
            'decision': rule.decision.value,
            'severity': rule.severity,
            'rego': rule.rego,
            'natural_language': rule.natural_language,
            'metadata': rule.metadata,
            'created_at': rule.created_at,
            'updated_at': rule.updated_at,
            'enabled': rule.enabled,
            'version': rule.version
        }, indent=2)
    
    def import_policy(self, json_str: str) -> bool:
        """Import policy from JSON."""
        try:
            data = json.loads(json_str)
            rule = PolicyRule(
                rule_id=data['rule_id'],
                name=data['name'],
                description=data['description'],
                scope=PolicyScope(data['scope']),
                scope_id=data.get('scope_id', ''),
                decision=PolicyDecision(data['decision']),
                severity=data['severity'],
                rego=data['rego'],
                natural_language=data.get('natural_language', ''),
                metadata=data.get('metadata', {}),
                created_at=data['created_at'],
                updated_at=data['updated_at'],
                enabled=data.get('enabled', True),
                version=data.get('version', 1)
            )
            return self.add_policy(rule)
        except Exception as e:
            logger.error(f"Policy import failed: {e}")
            return False


def create_policy_engine(config: Dict = None) -> PolicyEngine:
    return PolicyEngine(config)