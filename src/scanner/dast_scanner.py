"""
DAST (Dynamic Application Security Testing) Scanner Integration
Integrates with OWASP ZAP and other DAST tools for runtime security testing.
"""

import os
import json
import logging
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


@dataclass
class DASTFinding:
    """Finding from DAST scan."""
    scanner: str  # zap, custom
    rule_id: str
    rule_name: str
    category: str  # xss, sqli, csrf, ssrf, etc.
    severity: str  # critical, high, medium, low, info
    url: str = ""
    method: str = ""
    parameter: str = ""
    evidence: str = ""
    evidence_redacted: str = ""
    repo: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ZAPScanner:
    """OWASP ZAP DAST scanner integration."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.zap_path = self.config.get('zap_path', 'zap.sh')
        self.api_key = self.config.get('api_key', '')
        self.host = self.config.get('host', 'localhost')
        self.port = self.config.get('port', 8080)
        self.proxy_port = self.config.get('proxy_port', 8081)
        self.scan_policy = self.config.get('scan_policy', 'Default Policy')
        self.max_duration = self.config.get('max_duration', 3600)  # seconds
        
        self.base_url = f"http://{self.host}:{self.port}"
        self.api_url = f"{self.base_url}/JSON"
    
    def is_available(self) -> bool:
        """Check if ZAP is available."""
        try:
            import requests
            response = requests.get(f"{self.base_url}/JSON/core/view/version/", timeout=5)
            return response.status_code == 200
        except Exception:
            return False
    
    def start_zap(self, headless: bool = True) -> bool:
        """Start ZAP daemon."""
        try:
            cmd = [self.zap_path]
            if headless:
                cmd.extend(['-daemon', '-host', self.host, '-port', str(self.port)])
            if self.api_key:
                cmd.extend(['-config', f'api.key={self.api_key}'])
            
            self.process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            # Wait for ZAP to start
            for _ in range(30):
                if self.is_available():
                    return True
                time.sleep(1)
            
            return False
        except Exception as e:
            logger.error(f"Failed to start ZAP: {e}")
            return False
    
    def stop_zap(self):
        """Stop ZAP daemon."""
        if hasattr(self, 'process') and self.process:
            self.process.terminate()
    
    def _api_call(self, endpoint: str, params: Dict = None) -> Dict:
        """Make API call to ZAP."""
        import requests
        url = f"{self.api_url}/{endpoint}/"
        if params is None:
            params = {}
        if self.api_key:
            params['apikey'] = self.api_key
        
        try:
            response = requests.get(url, params=params, timeout=30)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"ZAP API call failed: {e}")
            return {}
    
    def spider_scan(self, target_url: str, max_children: int = 10, recurse: bool = True) -> str:
        """Start spider scan and return scan ID."""
        params = {
            'url': target_url,
            'maxChildren': max_children,
            'recurse': str(recurse).lower()
        }
        result = self._api_call('spider/action/scan', params)
        return result.get('scan', '')
    
    def spider_status(self, scan_id: str) -> int:
        """Get spider scan progress (0-100)."""
        result = self._api_call('spider/view/status', {'scanId': scan_id})
        return int(result.get('status', 0))
    
    def active_scan(self, target_url: str, scan_policy: str = None) -> str:
        """Start active scan and return scan ID."""
        params = {'url': target_url}
        if scan_policy:
            params['scanPolicyName'] = scan_policy
        elif self.scan_policy:
            params['scanPolicyName'] = self.scan_policy
        
        result = self._api_call('ascan/action/scan', params)
        return result.get('scan', '')
    
    def active_scan_status(self, scan_id: str) -> int:
        """Get active scan progress (0-100)."""
        result = self._api_call('ascan/view/status', {'scanId': scan_id})
        return int(result.get('status', 0))
    
    def get_alerts(self, target_url: str = None) -> List[Dict]:
        """Get scan alerts."""
        params = {}
        if target_url:
            params['baseurl'] = target_url
        result = self._api_call('core/view/alerts', params)
        return result.get('alerts', [])
    
    def run_full_scan(self, target_url: str, repo: str = "") -> List[DASTFinding]:
        """Run complete DAST scan (spider + active)."""
        findings = []
        
        if not self.is_available():
            logger.warning("ZAP not available, attempting to start...")
            if not self.start_zap():
                logger.error("Failed to start ZAP")
                return findings
        
        try:
            # Spider scan
            logger.info(f"Starting spider scan for {target_url}")
            spider_id = self.spider_scan(target_url)
            
            start_time = time.time()
            while time.time() - start_time < self.max_duration:
                status = self.spider_status(spider_id)
                if status >= 100:
                    break
                time.sleep(5)
            
            # Active scan
            logger.info(f"Starting active scan for {target_url}")
            scan_id = self.active_scan(target_url)
            
            start_time = time.time()
            while time.time() - start_time < self.max_duration:
                status = self.active_scan_status(scan_id)
                if status >= 100:
                    break
                time.sleep(10)
            
            # Get alerts
            alerts = self.get_alerts(target_url)
            findings = self._parse_alerts(alerts, repo)
            
        except Exception as e:
            logger.error(f"ZAP scan error: {e}")
        finally:
            self.stop_zap()
        
        return findings
    
    def _parse_alerts(self, alerts: List[Dict], repo: str) -> List[DASTFinding]:
        """Parse ZAP alerts into findings."""
        findings = []
        
        # Risk mapping: 3=High, 2=Medium, 1=Low, 0=Informational
        risk_map = {3: 'high', 2: 'medium', 1: 'low', 0: 'info'}
        
        for alert in alerts:
            risk = int(alert.get('risk', 0))
            severity = risk_map.get(risk, 'info')
            
            finding = DASTFinding(
                scanner="zap",
                rule_id=f"zap.{alert.get('pluginId', 'unknown')}",
                rule_name=alert.get('name', 'ZAP Finding'),
                category=self._map_category(alert.get('name', '')),
                severity=severity,
                url=alert.get('url', ''),
                method=alert.get('method', ''),
                parameter=alert.get('param', ''),
                evidence=alert.get('evidence', '')[:500],
                evidence_redacted=self._redact(alert.get('evidence', '')[:500]),
                repo=repo,
                metadata={
                    'plugin_id': alert.get('pluginId'),
                    'cwe': alert.get('cweid'),
                    'wasc': alert.get('wascid'),
                    'confidence': alert.get('confidence'),
                    'description': alert.get('description', ''),
                    'solution': alert.get('solution', ''),
                    'reference': alert.get('reference', ''),
                    'other_info': alert.get('otherInfo', '')
                }
            )
            findings.append(finding)
        
        return findings
    
    def _map_category(self, alert_name: str) -> str:
        """Map alert name to category."""
        name = alert_name.lower()
        if 'xss' in name or 'cross site scripting' in name:
            return 'xss'
        elif 'sql injection' in name or 'sqli' in name:
            return 'sqli'
        elif 'csrf' in name or 'cross-site request forgery' in name:
            return 'csrf'
        elif 'ssrf' in name or 'server-side request forgery' in name:
            return 'ssrf'
        elif 'path traversal' in name or 'directory traversal' in name:
            return 'path_traversal'
        elif 'command injection' in name:
            return 'command_injection'
        elif 'xxe' in name or 'xml external entity' in name:
            return 'xxe'
        elif 'open redirect' in name:
            return 'open_redirect'
        elif 'cors' in name:
            return 'cors'
        elif 'clickjacking' in name:
            return 'clickjacking'
        else:
            return 'other'
    
    def _redact(self, text: str) -> str:
        """Redact sensitive content."""
        import re
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text


class CustomDASTScanner:
    """Custom DAST checks for common vulnerabilities without ZAP."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.timeout = self.config.get('timeout', 10)
    
    def scan_target(self, target_url: str, repo: str = "") -> List[DASTFinding]:
        """Run custom DAST checks."""
        findings = []
        
        import requests
        
        # Check for security headers
        findings.extend(self._check_security_headers(target_url, repo))
        
        # Check for common vulnerabilities
        findings.extend(self._check_common_vulns(target_url, repo))
        
        # Check SSL/TLS
        findings.extend(self._check_ssl(target_url, repo))
        
        return findings
    
    def _check_security_headers(self, target_url: str, repo: str) -> List[DASTFinding]:
        """Check for missing security headers."""
        findings = []
        
        try:
            import requests
            response = requests.get(target_url, timeout=self.timeout, allow_redirects=True)
            headers = response.headers
            
            security_headers = {
                'Strict-Transport-Security': ('missing_hsts', 'Missing HSTS Header', 'medium'),
                'Content-Security-Policy': ('missing_csp', 'Missing CSP Header', 'high'),
                'X-Frame-Options': ('missing_xfo', 'Missing X-Frame-Options', 'medium'),
                'X-Content-Type-Options': ('missing_xcto', 'Missing X-Content-Type-Options', 'low'),
                'Referrer-Policy': ('missing_referrer_policy', 'Missing Referrer-Policy', 'low'),
                'Permissions-Policy': ('missing_permissions_policy', 'Missing Permissions-Policy', 'low'),
            }
            
            for header, (rule_id, name, severity) in security_headers.items():
                if header not in headers:
                    findings.append(DASTFinding(
                        scanner="custom_dast",
                        rule_id=f"custom_dast.{rule_id}",
                        rule_name=name,
                        category='misconfiguration',
                        severity=severity,
                        url=target_url,
                        evidence=f"Missing security header: {header}",
                        evidence_redacted=f"Missing security header: {header}",
                        repo=repo,
                        metadata={'header': header, 'check': 'security_headers'}
                    ))
                    
        except Exception as e:
            logger.warning(f"Security headers check failed: {e}")
        
        return findings
    
    def _check_common_vulns(self, target_url: str, repo: str) -> List[DASTFinding]:
        """Check for common web vulnerabilities."""
        findings = []
        
        # Check for open redirects
        findings.extend(self._check_open_redirect(target_url, repo))
        
        # Check for information disclosure
        findings.extend(self._check_info_disclosure(target_url, repo))
        
        return findings
    
    def _check_open_redirect(self, target_url: str, repo: str) -> List[DASTFinding]:
        """Test for open redirect vulnerabilities."""
        findings = []
        import requests
        
        test_payloads = [
            'https://evil.com',
            '//evil.com',
            '/\\evil.com',
            'javascript:alert(1)',
        ]
        
        try:
            # Find redirect parameters
            redirect_params = ['redirect', 'url', 'next', 'return', 'goto', 'target']
            
            for param in redirect_params:
                for payload in test_payloads:
                    test_url = f"{target_url}?{param}={payload}"
                    try:
                        response = requests.get(test_url, timeout=self.timeout, allow_redirects=False)
                        if response.status_code in [301, 302, 303, 307, 308]:
                            location = response.headers.get('Location', '')
                            if payload in location or 'evil.com' in location:
                                findings.append(DASTFinding(
                                    scanner="custom_dast",
                                    rule_id="custom_dast.open_redirect",
                                    rule_name="Open Redirect",
                                    category="open_redirect",
                                    severity="medium",
                                    url=test_url,
                                    method="GET",
                                    parameter=param,
                                    evidence=f"Redirects to: {location}",
                                    evidence_redacted=f"Redirects to external domain",
                                    repo=repo,
                                    metadata={'payload': payload, 'location': location}
                                ))
                                break
                    except Exception:
                        pass
                        
        except Exception as e:
            logger.warning(f"Open redirect check failed: {e}")
        
        return findings
    
    def _check_info_disclosure(self, target_url: str, repo: str) -> List[DASTFinding]:
        """Check for information disclosure."""
        findings = []
        
        import requests
        
        sensitive_paths = [
            '/.git/config',
            '/.env',
            '/config.json',
            '/package.json',
            '/composer.json',
            '/pom.xml',
            '/build.gradle',
            '/Dockerfile',
            '/docker-compose.yml',
            '/.aws/credentials',
            '/.ssh/id_rsa',
            '/server-status',
            '/actuator/env',
            '/actuator/health',
            '/metrics',
            '/health',
            '/debug',
            '/phpinfo.php',
            '/info.php',
        ]
        
        try:
            for path in sensitive_paths:
                test_url = f"{target_url.rstrip('/')}{path}"
                try:
                    response = requests.get(test_url, timeout=self.timeout)
                    if response.status_code == 200 and len(response.text) > 100:
                        findings.append(DASTFinding(
                            scanner="custom_dast",
                            rule_id="custom_dast.info_disclosure",
                            rule_name="Information Disclosure",
                            category="info_disclosure",
                            severity="low",
                            url=test_url,
                            method="GET",
                            evidence=f"Exposed file: {path}",
                            evidence_redacted=f"Exposed sensitive file: {path}",
                            repo=repo,
                            metadata={'path': path, 'status': response.status_code}
                        ))
                except Exception:
                    pass
                    
        except Exception as e:
            logger.warning(f"Info disclosure check failed: {e}")
        
        return findings
    
    def _check_ssl(self, target_url: str, repo: str) -> List[DASTFinding]:
        """Check SSL/TLS configuration."""
        findings = []
        
        if not target_url.startswith('https://'):
            findings.append(DASTFinding(
                scanner="custom_dast",
                rule_id="custom_dast.no_https",
                rule_name="No HTTPS",
                category="ssl_tls",
                severity="high",
                url=target_url,
                evidence="Site not using HTTPS",
                evidence_redacted="Site not using HTTPS",
                repo=repo,
                metadata={'protocol': 'http'}
            ))
        
        return findings


class DASTOrchestrator:
    """Orchestrates DAST scanners."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.zap = ZAPScanner(self.config.get('zap', {}))
        self.custom = CustomDASTScanner(self.config.get('custom', {}))
    
    def scan_target(self, target_url: str, repo: str = "",
                    use_zap: bool = True, use_custom: bool = True) -> List[DASTFinding]:
        """Run DAST scans against target."""
        all_findings = []
        
        if use_custom and self.config.get('custom', {}).get('enabled', True):
            logger.info(f"Running custom DAST checks for {target_url}")
            findings = self.custom.scan_target(target_url, repo)
            all_findings.extend(findings)
        
        if use_zap and self.config.get('zap', {}).get('enabled', False):
            logger.info(f"Running ZAP DAST scan for {target_url}")
            findings = self.zap.run_full_scan(target_url, repo)
            all_findings.extend(findings)
        
        logger.info(f"DAST scan complete: {len(all_findings)} findings")
        return all_findings


def create_dast_orchestrator(config: Dict[str, Any] = None) -> DASTOrchestrator:
    return DASTOrchestrator(config)