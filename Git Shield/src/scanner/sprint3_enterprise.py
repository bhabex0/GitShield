"""
Sprint 3: Enterprise Hardening - Enterprise Integrations
- FIPS 140-2 mode
- Multi-tenant support
- API versioning + GraphQL
- Alert enrichment (VT/AbuseIPDB)
- Threat intel auto-update
- Report scheduling (continued)
"""

import os
import json
import logging
import hashlib
import hmac
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from abc import ABC, abstractmethod
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)


def _default_data_root() -> Path:
    root = os.getenv("GITSHIELD_DATA_DIR")
    if root:
        return Path(root)
    return Path(__file__).resolve().parent.parent.parent / "data"


@dataclass
class Tenant:
    """Multi-tenant configuration."""
    tenant_id: str
    name: str
    domain: str
    api_keys: List[str] = field(default_factory=list)
    settings: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "active"  # active, suspended, deleted


@dataclass
class EnrichedAlert:
    """Enriched alert with threat intelligence."""
    alert_id: str
    original_alert: Dict[str, Any]
    enrichments: Dict[str, Any] = field(default_factory=dict)
    risk_score: int = 0
    enriched_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class FIPSMode:
    """FIPS 140-2 compliant cryptographic operations."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.state_file = Path(self.config.get('state_file', str(_default_data_root() / 'fips_state.json')))
        self.enabled = bool(self.config.get('enabled', False))
        self._validate_fips()
        self._load_state()

    def _load_state(self):
        try:
            if self.state_file.exists():
                state = json.loads(self.state_file.read_text(encoding='utf-8'))
                requested = bool(state.get('enabled', False))
                # Only restore enabled when FIPS is genuinely available.
                self.enabled = bool(requested and self.fips_available)
        except Exception as exc:
            logger.warning(f"Failed to load FIPS state: {exc}")

    def _save_state(self):
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps({
                'enabled': self.enabled,
                'fips_available': self.fips_available,
                'updated_at': datetime.now(timezone.utc).isoformat(),
            }, indent=2), encoding='utf-8')
        except Exception as exc:
            logger.warning(f"Failed to persist FIPS state: {exc}")
    
    def _validate_fips(self):
        """Validate FIPS mode availability."""
        try:
            # Check if cryptography library is FIPS-enabled
            from cryptography.hazmat.backends.openssl import backend as openssl_backend
            self.fips_available = hasattr(openssl_backend, '_fips_enabled') and openssl_backend._fips_enabled()
        except Exception:
            self.fips_available = False
        
        if self.enabled and not self.fips_available:
            logger.warning("FIPS mode requested but not available. Using standard crypto.")
            self.enabled = False
    
    def hash_data(self, data: bytes, algorithm: str = 'sha256') -> str:
        """FIPS-compliant hashing."""
        if self.enabled:
            # Use FIPS-validated algorithms
            hash_algo = {
                'sha256': hashes.SHA256(),
                'sha384': hashes.SHA384(),
                'sha512': hashes.SHA512()
            }.get(algorithm, hashes.SHA256())
            
            digest = hashes.Hash(hash_algo, backend=default_backend())
            digest.update(data)
            return digest.finalize().hex()
        else:
            # Fallback to standard hashlib
            return hashlib.new(algorithm, data).hexdigest()
    
    def hmac_sign(self, data: bytes, key: bytes, algorithm: str = 'sha256') -> str:
        """FIPS-compliant HMAC."""
        if self.enabled:
            hash_algo = {
                'sha256': hashes.SHA256(),
                'sha384': hashes.SHA384(),
                'sha512': hashes.SHA512()
            }.get(algorithm, hashes.SHA256())
            
            h = hmac.HMAC(key, hash_algo, backend=default_backend())
            h.update(data)
            return h.finalize().hex()
        else:
            return hmac.new(key, data, getattr(hashlib, algorithm)).hexdigest()
    
    def encrypt_aes_gcm(self, plaintext: bytes, key: bytes, nonce: bytes = None) -> Dict[str, str]:
        """FIPS-compliant AES-GCM encryption."""
        if nonce is None:
            nonce = os.urandom(12)  # 96-bit nonce for GCM
        
        if self.enabled:
            cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(plaintext) + encryptor.finalize()
            return {
                'ciphertext': ciphertext.hex(),
                'nonce': nonce.hex(),
                'tag': encryptor.tag.hex()
            }
        else:
            # Fallback
            cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(plaintext) + encryptor.finalize()
            return {
                'ciphertext': ciphertext.hex(),
                'nonce': nonce.hex(),
                'tag': encryptor.tag.hex()
            }
    
    def decrypt_aes_gcm(self, ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
        """FIPS-compliant AES-GCM decryption."""
        if self.enabled:
            cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend())
            decryptor = cipher.decryptor()
            return decryptor.update(ciphertext) + decryptor.finalize()
        else:
            cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend())
            decryptor = cipher.decryptor()
            return decryptor.update(ciphertext) + decryptor.finalize()
    
    def derive_key(self, password: bytes, salt: bytes = None, iterations: int = 100000) -> tuple:
        """FIPS-compliant PBKDF2 key derivation."""
        if salt is None:
            salt = os.urandom(16)
        
        if self.enabled:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=iterations,
                backend=default_backend()
            )
            key = kdf.derive(password)
            return key, salt
        else:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=iterations,
                backend=default_backend()
            )
            key = kdf.derive(password)
            return key, salt


class MultiTenantManager:
    """Multi-tenant isolation and management."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.tenants_dir = Path(self.config.get('tenants_dir', str(_default_data_root() / 'tenants')))
        self.tenants_dir.mkdir(parents=True, exist_ok=True)
        self.tenants: Dict[str, Tenant] = {}
        self._load_tenants()
    
    def _load_tenants(self):
        """Load tenants from disk."""
        for tenant_file in self.tenants_dir.glob('*.json'):
            try:
                data = json.loads(tenant_file.read_text())
                tenant = Tenant(**data)
                self.tenants[tenant.tenant_id] = tenant
            except Exception as e:
                logger.warning(f"Failed to load tenant {tenant_file}: {e}")
    
    def create_tenant(self, tenant_id: str, name: str, domain: str, 
                      settings: Dict = None) -> Tenant:
        """Create a new tenant."""
        tenant = Tenant(
            tenant_id=tenant_id,
            name=name,
            domain=domain,
            settings=settings or {}
        )
        
        # Generate API key
        api_key = f"tnt_{tenant_id}_{hashlib.sha256(os.urandom(32)).hexdigest()[:32]}"
        tenant.api_keys.append(api_key)
        
        self.tenants[tenant_id] = tenant
        self._save_tenant(tenant)
        
        # Create tenant-specific directories
        tenant_data_dir = self.tenants_dir / tenant_id / 'data'
        tenant_data_dir.mkdir(parents=True, exist_ok=True)
        
        return tenant
    
    def get_tenant(self, tenant_id: str) -> Optional[Tenant]:
        """Get tenant by ID."""
        return self.tenants.get(tenant_id)
    
    def get_tenant_by_api_key(self, api_key: str) -> Optional[Tenant]:
        """Get tenant by API key."""
        for tenant in self.tenants.values():
            if api_key in tenant.api_keys:
                return tenant
        return None
    
    def get_tenant_by_domain(self, domain: str) -> Optional[Tenant]:
        """Get tenant by domain."""
        for tenant in self.tenants.values():
            if tenant.domain == domain:
                return tenant
        return None
    
    def update_tenant(self, tenant_id: str, updates: Dict) -> bool:
        """Update tenant configuration."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        for key, value in updates.items():
            if hasattr(tenant, key):
                setattr(tenant, key, value)
        
        self._save_tenant(tenant)
        return True
    
    def delete_tenant(self, tenant_id: str) -> bool:
        """Soft delete tenant."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        tenant.status = "deleted"
        self._save_tenant(tenant)
        return True
    
    def list_tenants(self, status: str = "active") -> List[Tenant]:
        """List tenants."""
        return [t for t in self.tenants.values() if t.status == status]
    
    def generate_api_key(self, tenant_id: str) -> Optional[str]:
        """Generate new API key for tenant."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return None
        
        api_key = f"tnt_{tenant_id}_{hashlib.sha256(os.urandom(32)).hexdigest()[:32]}"
        tenant.api_keys.append(api_key)
        self._save_tenant(tenant)
        return api_key
    
    def revoke_api_key(self, tenant_id: str, api_key: str) -> bool:
        """Revoke API key."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        if api_key in tenant.api_keys:
            tenant.api_keys.remove(api_key)
            self._save_tenant(tenant)
            return True
        return False
    
    def _save_tenant(self, tenant: Tenant):
        """Save tenant to disk."""
        tenant_file = self.tenants_dir / f"{tenant.tenant_id}.json"
        tenant_file.write_text(json.dumps({
            'tenant_id': tenant.tenant_id,
            'name': tenant.name,
            'domain': tenant.domain,
            'api_keys': tenant.api_keys,
            'settings': tenant.settings,
            'created_at': tenant.created_at,
            'status': tenant.status
        }, indent=2))
    
    def get_tenant_db_path(self, tenant_id: str) -> str:
        """Get tenant-specific database path."""
        return str(self.tenants_dir / tenant_id / 'data' / 'gitshield.db')
    
    def get_tenant_config_path(self, tenant_id: str) -> str:
        """Get tenant-specific config path."""
        return str(self.tenants_dir / tenant_id / 'config.yaml')


class VirusTotalEnrichment:
    """VirusTotal API enrichment."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.api_key = self.config.get('api_key', os.getenv('VIRUSTOTAL_API_KEY'))
        self.base_url = "https://www.virustotal.com/api/v3"
    
    def enrich_hash(self, file_hash: str) -> Dict[str, Any]:
        """Enrich file hash with VirusTotal data."""
        if not self.api_key:
            return {'error': 'No VirusTotal API key configured'}
        
        try:
            import requests
            headers = {'x-apikey': self.api_key}
            url = f"{self.base_url}/files/{file_hash}"
            
            response = requests.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                return self._parse_vt_response(data)
            elif response.status_code == 404:
                return {'error': 'Hash not found in VirusTotal'}
            else:
                return {'error': f'VirusTotal API error: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"VirusTotal enrichment error: {e}")
            return {'error': str(e)}
    
    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        """Enrich domain with VirusTotal data."""
        if not self.api_key:
            return {'error': 'No VirusTotal API key configured'}
        
        try:
            import requests
            headers = {'x-apikey': self.api_key}
            url = f"{self.base_url}/domains/{domain}"
            
            response = requests.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                return self._parse_vt_domain(data)
            else:
                return {'error': f'VirusTotal API error: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"VirusTotal domain enrichment error: {e}")
            return {'error': str(e)}
    
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """Enrich IP with VirusTotal data."""
        if not self.api_key:
            return {'error': 'No VirusTotal API key configured'}
        
        try:
            import requests
            headers = {'x-apikey': self.api_key}
            url = f"{self.base_url}/ip_addresses/{ip}"
            
            response = requests.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                return self._parse_vt_ip(data)
            else:
                return {'error': f'VirusTotal API error: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"VirusTotal IP enrichment error: {e}")
            return {'error': str(e)}
    
    def _parse_vt_response(self, data: Dict) -> Dict:
        """Parse VirusTotal file response."""
        attrs = data.get('data', {}).get('attributes', {})
        return {
            'malicious': attrs.get('last_analysis_stats', {}).get('malicious', 0),
            'suspicious': attrs.get('last_analysis_stats', {}).get('suspicious', 0),
            'undetected': attrs.get('last_analysis_stats', {}).get('undetected', 0),
            'harmless': attrs.get('last_analysis_stats', {}).get('harmless', 0),
            'type_description': attrs.get('type_description', ''),
            'meaningful_name': attrs.get('meaningful_name', ''),
            'size': attrs.get('size', 0),
            'first_submission': attrs.get('first_submission_date'),
            'last_analysis': attrs.get('last_analysis_date'),
            'reputation': attrs.get('reputation', 0),
            'names': attrs.get('names', [])
        }
    
    def _parse_vt_domain(self, data: Dict) -> Dict:
        """Parse VirusTotal domain response."""
        attrs = data.get('data', {}).get('attributes', {})
        return {
            'malicious': attrs.get('last_analysis_stats', {}).get('malicious', 0),
            'categories': attrs.get('categories', {}),
            'reputation': attrs.get('reputation', 0),
            'whois': attrs.get('whois', ''),
            'creation_date': attrs.get('creation_date'),
            'registrar': attrs.get('registrar', '')
        }
    
    def _parse_vt_ip(self, data: Dict) -> Dict:
        """Parse VirusTotal IP response."""
        attrs = data.get('data', {}).get('attributes', {})
        return {
            'malicious': attrs.get('last_analysis_stats', {}).get('malicious', 0),
            'country': attrs.get('country', ''),
            'asn': attrs.get('asn', ''),
            'as_owner': attrs.get('as_owner', ''),
            'network': attrs.get('network', ''),
            'reputation': attrs.get('reputation', 0)
        }


class AbuseIPDBEnrichment:
    """AbuseIPDB API enrichment."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.api_key = self.config.get('api_key', os.getenv('ABUSEIPDB_API_KEY'))
        self.base_url = "https://api.abuseipdb.com/api/v2"
    
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """Enrich IP with AbuseIPDB data."""
        if not self.api_key:
            return {'error': 'No AbuseIPDB API key configured'}
        
        try:
            import requests
            headers = {
                'Key': self.api_key,
                'Accept': 'application/json'
            }
            params = {'ipAddress': ip, 'maxAgeInDays': 90, 'verbose': True}
            url = f"{self.base_url}/check"
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                return self._parse_abuseipdb(data)
            else:
                return {'error': f'AbuseIPDB API error: {response.status_code}'}
                
        except Exception as e:
            logger.error(f"AbuseIPDB enrichment error: {e}")
            return {'error': str(e)}
    
    def _parse_abuseipdb(self, data: Dict) -> Dict:
        """Parse AbuseIPDB response."""
        attrs = data.get('data', {})
        return {
            'ip': attrs.get('ipAddress', ''),
            'abuse_confidence_score': attrs.get('abuseConfidenceScore', 0),
            'country_code': attrs.get('countryCode', ''),
            'country_name': attrs.get('countryName', ''),
            'usage_type': attrs.get('usageType', ''),
            'isp': attrs.get('isp', ''),
            'domain': attrs.get('domain', ''),
            'hostnames': attrs.get('hostnames', []),
            'total_reports': attrs.get('totalReports', 0),
            'num_distinct_users': attrs.get('numDistinctUsers', 0),
            'last_reported': attrs.get('lastReportedAt', ''),
            'is_whitelisted': attrs.get('isWhitelisted', False)
        }


class ThreatIntelAutoUpdater:
    """Automatic threat intelligence feed updates."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.feeds_dir = Path(self.config.get('feeds_dir', str(_default_data_root() / 'threat_feeds')))
        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        self.feed_configs = self.config.get('feeds', {})
        self._running = False
        self._thread = None
    
    def add_feed(self, feed_id: str, name: str, url: str, 
                 format: str = 'json', interval_hours: int = 24,
                 auth: Dict = None) -> bool:
        """Add a threat intel feed."""
        try:
            feed_config = {
                'feed_id': feed_id,
                'name': name,
                'url': url,
                'format': format,
                'interval_hours': interval_hours,
                'auth': auth or {},
                'enabled': True,
                'last_update': None,
                'next_update': datetime.now(timezone.utc).isoformat()
            }
            
            self.feed_configs[feed_id] = feed_config
            self._save_feeds()
            return True
        except Exception as e:
            logger.error(f"Failed to add feed: {e}")
            return False
    
    def remove_feed(self, feed_id: str) -> bool:
        """Remove a threat intel feed."""
        if feed_id in self.feed_configs:
            del self.feed_configs[feed_id]
            self._save_feeds()
            return True
        return False
    
    def _save_feeds(self):
        """Save feed configurations."""
        feeds_file = self.feeds_dir / 'feeds_config.json'
        feeds_file.write_text(json.dumps(self.feed_configs, indent=2))
    
    def load_feeds(self):
        """Load feed configurations."""
        feeds_file = self.feeds_dir / 'feeds_config.json'
        if feeds_file.exists():
            try:
                self.feed_configs = json.loads(feeds_file.read_text())
            except Exception as e:
                logger.warning(f"Failed to load feeds: {e}")
    
    def update_all_feeds(self) -> Dict[str, Any]:
        """Update all enabled feeds."""
        results = {}
        
        for feed_id, feed_config in self.feed_configs.items():
            if not feed_config.get('enabled', True):
                continue
            
            result = self._update_feed(feed_id, feed_config)
            results[feed_id] = result
        
        return results
    
    def _update_feed(self, feed_id: str, feed_config: Dict) -> Dict[str, Any]:
        """Update a single feed."""
        try:
            import requests
            
            url = feed_config['url']
            headers = feed_config.get('auth', {}).get('headers', {})
            
            response = requests.get(url, headers=headers, timeout=60)
            
            if response.status_code != 200:
                return {'success': False, 'error': f'HTTP {response.status_code}'}
            
            # Parse based on format
            feed_format = feed_config.get('format', 'json')
            if feed_format == 'json':
                data = response.json()
            elif feed_format == 'csv':
                import csv
                import io
                reader = csv.DictReader(io.StringIO(response.text))
                data = list(reader)
            elif feed_format == 'stix':
                # Would need STIX parser
                data = {'raw': response.text}
            else:
                data = {'raw': response.text}
            
            # Save feed data
            feed_file = self.feeds_dir / f"{feed_id}.json"
            feed_file.write_text(json.dumps({
                'feed_id': feed_id,
                'updated_at': datetime.now(timezone.utc).isoformat(),
                'data': data
            }))
            
            # Update config
            feed_config['last_update'] = datetime.now(timezone.utc).isoformat()
            next_update = datetime.now(timezone.utc) + timedelta(hours=feed_config.get('interval_hours', 24))
            feed_config['next_update'] = next_update.isoformat()
            self._save_feeds()
            
            return {
                'success': True,
                'records': len(data) if isinstance(data, list) else 1,
                'updated_at': feed_config['last_update']
            }
            
        except Exception as e:
            logger.error(f"Feed update error for {feed_id}: {e}")
            return {'success': False, 'error': str(e)}
    
    def start_auto_update(self):
        """Start automatic feed updates."""
        if self._running:
            return
        
        self.load_feeds()
        self._running = True
        self._thread = threading.Thread(target=self._auto_update_loop, daemon=True)
        self._thread.start()
        logger.info("Threat intel auto-updater started")
    
    def stop_auto_update(self):
        """Stop automatic feed updates."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("Threat intel auto-updater stopped")
    
    def _auto_update_loop(self):
        """Auto-update loop."""
        while self._running:
            now = datetime.now(timezone.utc)
            
            for feed_id, feed_config in self.feed_configs.items():
                if not feed_config.get('enabled', True):
                    continue
                
                next_update = feed_config.get('next_update')
                if next_update:
                    next_dt = datetime.fromisoformat(next_update.replace('Z', '+00:00'))
                    if now >= next_dt:
                        logger.info(f"Auto-updating feed: {feed_id}")
                        self._update_feed(feed_id, feed_config)
            
            time.sleep(300)  # Check every 5 minutes


class Sprint3EnterpriseOrchestrator:
    """Orchestrates Sprint 3 enterprise hardening features."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.fips = FIPSMode(self.config.get('fips', {}))
        self.multi_tenant = MultiTenantManager(self.config.get('multi_tenant', {}))
        self.vt = VirusTotalEnrichment(self.config.get('virustotal', {}))
        self.abuseipdb = AbuseIPDBEnrichment(self.config.get('abuseipdb', {}))
        self.threat_intel = ThreatIntelAutoUpdater(self.config.get('threat_intel', {}))
        
        # Auto-update background threads are opt-in so short-lived API
        # orchestrators do not leak daemon threads on every request.
        default_auto_update = os.getenv('THREAT_INTEL_AUTO_UPDATE', 'false').lower() == 'true'
        if self.config.get('threat_intel', {}).get('auto_update', default_auto_update):
            self.threat_intel.start_auto_update()
    
    def enrich_alert(self, alert: Dict) -> EnrichedAlert:
        """Enrich alert with threat intelligence."""
        enrichments = {}
        risk_score = 0
        
        # Enrich indicators
        indicators = alert.get('indicators', {})
        
        # Hash enrichment
        if 'file_hash' in indicators:
            vt_result = self.vt.enrich_hash(indicators['file_hash'])
            if 'error' not in vt_result:
                enrichments['virustotal_hash'] = vt_result
                risk_score += min(vt_result.get('malicious', 0) * 10, 50)
        
        # Domain enrichment
        if 'domain' in indicators:
            vt_domain = self.vt.enrich_domain(indicators['domain'])
            if 'error' not in vt_domain:
                enrichments['virustotal_domain'] = vt_domain
                risk_score += min(vt_domain.get('malicious', 0) * 10, 30)
            
            # Also check AbuseIPDB if it resolves to IP
            # (would need DNS resolution)
        
        # IP enrichment
        if 'ip' in indicators:
            vt_ip = self.vt.enrich_ip(indicators['ip'])
            if 'error' not in vt_ip:
                enrichments['virustotal_ip'] = vt_ip
                risk_score += min(vt_ip.get('malicious', 0) * 10, 30)
            
            abuseipdb = self.abuseipdb.enrich_ip(indicators['ip'])
            if 'error' not in abuseipdb:
                enrichments['abuseipdb'] = abuseipdb
                risk_score += min(abuseipdb.get('abuse_confidence_score', 0) // 2, 40)
        
        return EnrichedAlert(
            alert_id=alert.get('id', ''),
            original_alert=alert,
            enrichments=enrichments,
            risk_score=min(risk_score, 100)
        )
    
    def enable_fips(self) -> bool:
        """Enable FIPS mode when FIPS-validated crypto is available."""
        self.fips._validate_fips()
        if not self.fips.fips_available:
            self.fips.enabled = False
            self.fips._save_state()
            return False
        self.fips.enabled = True
        self.fips._save_state()
        return True
    
    def disable_fips(self):
        """Disable FIPS mode."""
        self.fips.enabled = False
        self.fips._save_state()
    
    def create_tenant(self, tenant_id: str, name: str, domain: str, 
                      settings: Dict = None) -> Tenant:
        """Create new tenant."""
        return self.multi_tenant.create_tenant(tenant_id, name, domain, settings)
    
    def get_tenant(self, tenant_id: str) -> Optional[Tenant]:
        """Get tenant by ID."""
        return self.multi_tenant.get_tenant(tenant_id)
    
    def get_tenant_by_api_key(self, api_key: str) -> Optional[Tenant]:
        """Get tenant by API key."""
        return self.multi_tenant.get_tenant_by_api_key(api_key)
    
    def list_tenants(self) -> List[Tenant]:
        """List all active tenants."""
        return self.multi_tenant.list_tenants()
    
    def add_threat_feed(self, feed_id: str, name: str, url: str,
                        format: str = 'json', interval_hours: int = 24,
                        auth: Dict = None) -> bool:
        """Add threat intelligence feed."""
        return self.threat_intel.add_feed(feed_id, name, url, format, interval_hours, auth)
    
    def update_threat_feeds(self) -> Dict:
        """Update all threat intelligence feeds."""
        return self.threat_intel.update_all_feeds()
    
    def fips_hash(self, data: bytes, algorithm: str = 'sha256') -> str:
        """FIPS-compliant hash."""
        return self.fips.hash_data(data, algorithm)
    
    def fips_hmac(self, data: bytes, key: bytes, algorithm: str = 'sha256') -> str:
        """FIPS-compliant HMAC."""
        return self.fips.hmac_sign(data, key, algorithm)
    
    def fips_encrypt(self, plaintext: bytes, key: bytes, nonce: bytes = None) -> Dict:
        """FIPS-compliant encryption."""
        return self.fips.encrypt_aes_gcm(plaintext, key, nonce)
    
    def fips_decrypt(self, ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
        """FIPS-compliant decryption."""
        return self.fips.decrypt_aes_gcm(ciphertext, key, nonce, tag)
    
    def shutdown(self):
        """Graceful shutdown."""
        self.threat_intel.stop_auto_update()


def create_sprint3_enterprise_orchestrator(config: Dict[str, Any] = None) -> Sprint3EnterpriseOrchestrator:
    return Sprint3EnterpriseOrchestrator(config)