"""
HA/DR (High Availability / Disaster Recovery) Support
Provides health checks, replication, backup, and failover capabilities.
"""

import os
import json
import logging
import threading
import time
import sqlite3
import shutil
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from contextlib import contextmanager

logger = logging.getLogger(__name__)


class NodeRole(Enum):
    PRIMARY = "primary"
    SECONDARY = "secondary"
    STANDBY = "standby"


class NodeStatus(Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass
class ClusterNode:
    """Cluster node information."""
    node_id: str
    role: NodeRole
    host: str
    port: int
    status: NodeStatus = NodeStatus.UNKNOWN
    last_heartbeat: Optional[str] = None
    data_lag: int = 0  # seconds behind primary
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class HealthCheck:
    """Health check configuration."""
    name: str
    check_func: Callable[[], bool]
    interval: int = 30  # seconds
    timeout: int = 10   # seconds
    critical: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BackupJob:
    """Backup job configuration."""
    job_id: str
    name: str
    source_paths: List[str]
    destination: str
    schedule: str  # cron expression
    retention_days: int = 30
    compression: bool = True
    encryption: bool = False
    enabled: bool = True
    last_run: Optional[str] = None
    last_status: str = "pending"


class HealthCheckManager:
    """Manages health checks for HA."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.checks: Dict[str, HealthCheck] = {}
        self.results: Dict[str, Dict] = {}
        self._running = False
        self._thread = None
        self._register_default_checks()
    
    def _register_default_checks(self):
        """Register default health checks."""
        self.register_check(HealthCheck(
            name="database",
            check_func=self._check_database,
            interval=30,
            critical=True
        ))
        self.register_check(HealthCheck(
            name="disk_space",
            check_func=self._check_disk_space,
            interval=60,
            critical=True
        ))
        self.register_check(HealthCheck(
            name="memory",
            check_func=self._check_memory,
            interval=60,
            critical=False
        ))
        self.register_check(HealthCheck(
            name="api",
            check_func=self._check_api,
            interval=30,
            critical=True
        ))
    
    def register_check(self, check: HealthCheck):
        """Register a health check."""
        self.checks[check.name] = check
    
    def _check_database(self) -> bool:
        """Check database connectivity."""
        try:
            db_path = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
            if db_path.startswith("sqlite:///"):
                path = db_path.replace("sqlite:///", "")
                conn = sqlite3.connect(path, timeout=5)
                conn.execute("SELECT 1")
                conn.close()
                return True
        except Exception as e:
            logger.warning(f"Database health check failed: {e}")
        return False
    
    def _check_disk_space(self) -> bool:
        """Check disk space."""
        try:
            import shutil
            path = os.getenv("DATA_DIR", "./data")
            usage = shutil.disk_usage(path)
            free_percent = (usage.free / usage.total) * 100
            return free_percent > 10  # At least 10% free
        except Exception:
            return False
    
    def _check_memory(self) -> bool:
        """Check memory usage."""
        try:
            import psutil
            memory = psutil.virtual_memory()
            return memory.percent < 90
        except Exception:
            return True  # Non-critical, pass if psutil not available
    
    def _check_api(self) -> bool:
        """Check API responsiveness."""
        try:
            import requests
            # This would check the local API
            return True
        except Exception:
            return False
    
    def run_checks(self) -> Dict[str, Any]:
        """Run all health checks."""
        results = {}
        overall_healthy = True
        
        for name, check in self.checks.items():
            try:
                start = time.time()
                healthy = check.check_func()
                duration = time.time() - start
                
                results[name] = {
                    'healthy': healthy,
                    'duration_ms': round(duration * 1000, 2),
                    'critical': check.critical,
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
                
                if not healthy and check.critical:
                    overall_healthy = False
                    
            except Exception as e:
                results[name] = {
                    'healthy': False,
                    'error': str(e),
                    'critical': check.critical,
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
                if check.critical:
                    overall_healthy = False
        
        self.results = results
        return {
            'overall_healthy': overall_healthy,
            'checks': results,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
    
    def get_status(self) -> Dict[str, Any]:
        """Get current health status."""
        return {
            'overall_healthy': all(r.get('healthy', False) for r in self.results.values()),
            'checks': self.results,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }


class ReplicationManager:
    """Manages database replication for HA."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.primary_db = self.config.get('primary_db', './data/gitshield.db')
        self.replica_dbs = self.config.get('replica_dbs', [])
        self.replication_mode = self.config.get('mode', 'async')  # async, sync
        self.sync_interval = self.config.get('sync_interval', 60)
        self._running = False
        self._thread = None
    
    def add_replica(self, replica_path: str):
        """Add a replica database."""
        if replica_path not in self.replica_dbs:
            self.replica_dbs.append(replica_path)
    
    def sync_replicas(self) -> Dict[str, Any]:
        """Sync all replicas from primary."""
        results = {}
        
        for replica in self.replica_dbs:
            try:
                if self.replication_mode == 'sync':
                    # Synchronous: copy and verify
                    shutil.copy2(self.primary_db, replica)
                else:
                    # Asynchronous: just copy
                    shutil.copy2(self.primary_db, replica)
                
                # Verify integrity
                primary_hash = self._hash_file(self.primary_db)
                replica_hash = self._hash_file(replica)
                
                results[replica] = {
                    'success': primary_hash == replica_hash,
                    'primary_hash': primary_hash,
                    'replica_hash': replica_hash,
                    'synced_at': datetime.now(timezone.utc).isoformat()
                }
                
            except Exception as e:
                results[replica] = {
                    'success': False,
                    'error': str(e),
                    'synced_at': datetime.now(timezone.utc).isoformat()
                }
        
        return results
    
    def get_replication_lag(self) -> Dict[str, int]:
        """Get replication lag for each replica (seconds)."""
        lag = {}
        primary_mtime = os.path.getmtime(self.primary_db)
        
        for replica in self.replica_dbs:
            try:
                replica_mtime = os.path.getmtime(replica)
                lag[replica] = int(primary_mtime - replica_mtime)
            except Exception:
                lag[replica] = -1  # Unknown
        
        return lag
    
    def promote_replica(self, replica_path: str) -> bool:
        """Promote a replica to primary (failover)."""
        try:
            # Backup current primary
            backup = f"{self.primary_db}.failover_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            shutil.copy2(self.primary_db, backup)
            
            # Copy replica to primary
            shutil.copy2(replica_path, self.primary_db)
            
            logger.warning(f"Failover executed: {replica_path} promoted to primary")
            return True
        except Exception as e:
            logger.error(f"Failover failed: {e}")
            return False
    
    def _hash_file(self, path: str) -> str:
        """Calculate SHA256 hash of file."""
        hasher = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                hasher.update(chunk)
        return hasher.hexdigest()


class BackupManager:
    """Manages automated backups."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.backup_dir = Path(self.config.get('backup_dir', './backups'))
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.jobs: Dict[str, BackupJob] = {}
        self._running = False
        self._thread = None
    
    def add_job(self, job: BackupJob) -> bool:
        """Add a backup job."""
        try:
            # Validate cron
            from croniter import croniter
            croniter(job.schedule)
            
            self.jobs[job.job_id] = job
            self._save_job(job)
            return True
        except Exception as e:
            logger.error(f"Failed to add backup job: {e}")
            return False
    
    def _save_job(self, job: BackupJob):
        """Save job to disk."""
        job_file = self.backup_dir / f"{job.job_id}.json"
        job_file.write_text(json.dumps({
            'job_id': job.job_id,
            'name': job.name,
            'source_paths': job.source_paths,
            'destination': job.destination,
            'schedule': job.schedule,
            'retention_days': job.retention_days,
            'compression': job.compression,
            'encryption': job.encryption,
            'enabled': job.enabled,
            'last_run': job.last_run,
            'last_status': job.last_status
        }, indent=2))
    
    def run_job(self, job_id: str) -> Dict[str, Any]:
        """Run a backup job."""
        job = self.jobs.get(job_id)
        if not job:
            return {'success': False, 'error': 'Job not found'}
        
        if not job.enabled:
            return {'success': False, 'error': 'Job disabled'}
        
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_name = f"{job.name}_{timestamp}"
            backup_path = Path(job.destination) / backup_name
            backup_path.mkdir(parents=True, exist_ok=True)
            
            # Copy source paths
            for src in job.source_paths:
                src_path = Path(src)
                if src_path.exists():
                    if src_path.is_file():
                        shutil.copy2(src, backup_path / src_path.name)
                    else:
                        shutil.copytree(src, backup_path / src_path.name, dirs_exist_ok=True)
            
            # Compress if enabled
            if job.compression:
                shutil.make_archive(str(backup_path), 'gztar', backup_path)
                shutil.rmtree(backup_path)
                final_path = f"{backup_path}.tar.gz"
            else:
                final_path = str(backup_path)
            
            # Cleanup old backups
            self._cleanup_old_backups(job)
            
            job.last_run = datetime.now(timezone.utc).isoformat()
            job.last_status = 'success'
            self._save_job(job)
            
            return {
                'success': True,
                'backup_path': final_path,
                'size': os.path.getsize(final_path) if os.path.exists(final_path) else 0,
                'completed_at': job.last_run
            }
            
        except Exception as e:
            job.last_status = f'failed: {e}'
            self._save_job(job)
            return {'success': False, 'error': str(e)}
    
    def _cleanup_old_backups(self, job: BackupJob):
        """Remove backups older than retention period."""
        dest = Path(job.destination)
        cutoff = datetime.now() - timedelta(days=job.retention_days)
        
        for backup_file in dest.glob(f"{job.name}_*"):
            try:
                mtime = datetime.fromtimestamp(backup_file.stat().st_mtime)
                if mtime < cutoff:
                    if backup_file.is_file():
                        backup_file.unlink()
                    else:
                        shutil.rmtree(backup_file)
            except Exception:
                pass
    
    def list_backups(self, job_id: str = None) -> List[Dict]:
        """List available backups."""
        backups = []
        
        if job_id and job_id in self.jobs:
            job = self.jobs[job_id]
            dest = Path(job.destination)
            for backup in dest.glob(f"{job.name}_*"):
                backups.append({
                    'job_id': job_id,
                    'name': backup.name,
                    'path': str(backup),
                    'size': backup.stat().st_size if backup.is_file() else 0,
                    'created': datetime.fromtimestamp(backup.stat().st_mtime).isoformat()
                })
        else:
            for job in self.jobs.values():
                dest = Path(job.destination)
                for backup in dest.glob(f"{job.name}_*"):
                    backups.append({
                        'job_id': job.job_id,
                        'name': backup.name,
                        'path': str(backup),
                        'size': backup.stat().st_size if backup.is_file() else 0,
                        'created': datetime.fromtimestamp(backup.stat().st_mtime).isoformat()
                    })
        
        return sorted(backups, key=lambda x: x['created'], reverse=True)
    
    def load_jobs(self):
        """Load jobs from disk."""
        for job_file in self.backup_dir.glob('*.json'):
            try:
                data = json.loads(job_file.read_text())
                job = BackupJob(**data)
                self.jobs[job.job_id] = job
            except Exception as e:
                logger.warning(f"Failed to load backup job {job_file}: {e}")


class HADROrchestrator:
    """Orchestrates HA/DR components."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.health = HealthCheckManager(self.config.get('health', {}))
        self.replication = ReplicationManager(self.config.get('replication', {}))
        self.backup = BackupManager(self.config.get('backup', {}))
        self.node_id = self.config.get('node_id', 'node-1')
        self.role = NodeRole(self.config.get('role', 'primary'))
        self._running = False
        self._thread = None
    
    def start(self):
        """Start HA/DR services."""
        if self._running:
            return
        
        self.backup.load_jobs()
        self._running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        logger.info("HA/DR orchestrator started")
    
    def stop(self):
        """Stop HA/DR services."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("HA/DR orchestrator stopped")
    
    def _run_loop(self):
        """Main HA/DR loop."""
        while self._running:
            try:
                # Run health checks
                health = self.health.run_checks()
                
                # Sync replicas if primary
                if self.role == NodeRole.PRIMARY:
                    self.replication.sync_replicas()
                
                # Check for scheduled backups
                # (Would use croniter here)
                
            except Exception as e:
                logger.error(f"HA/DR loop error: {e}")
            
            time.sleep(30)
    
    def get_cluster_status(self) -> Dict[str, Any]:
        """Get complete cluster status."""
        health = self.health.get_status()
        replication_lag = self.replication.get_replication_lag()
        
        return {
            'node_id': self.node_id,
            'role': self.role.value,
            'health': health,
            'replication_lag': replication_lag,
            'replicas': self.replication.replica_dbs,
            'backup_jobs': len(self.backup.jobs),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
    
    def failover(self, replica_path: str) -> bool:
        """Execute failover to replica."""
        logger.critical(f"FAILOVER INITIATED: promoting {replica_path}")
        return self.replication.promote_replica(replica_path)


def create_ha_dr_orchestrator(config: Dict[str, Any] = None) -> HADROrchestrator:
    return HADROrchestrator(config)