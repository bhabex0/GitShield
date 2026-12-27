"""
eBPF/Kernel Sensors - Runtime Protection Without Agents
Provides system call monitoring, file access tracking, network monitoring
"""

import os
import json
import logging
import threading
import time
import subprocess
import queue
import socket
import struct
from pathlib import Path
from typing import Dict, List, Optional, Any, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from enum import Enum
import ctypes
import ctypes.util

logger = logging.getLogger(__name__)


class SyscallEventType(Enum):
    # File operations
    OPEN = "open"
    OPENAT = "openat"
    CREAT = "creat"
    READ = "read"
    WRITE = "write"
    CLOSE = "close"
    UNLINK = "unlink"
    UNLINKAT = "unlinkat"
    RENAME = "rename"
    RENAMEAT = "renameat"
    LINK = "link"
    SYMLINK = "symlink"
    MKDIR = "mkdir"
    RMDIR = "rmdir"
    CHMOD = "chmod"
    CHOWN = "chown"
    
    # Process
    EXECVE = "execve"
    FORK = "fork"
    CLONE = "clone"
    EXIT = "exit"
    KILL = "kill"
    PTRACE = "ptrace"
    
    # Network
    SOCKET = "socket"
    CONNECT = "connect"
    ACCEPT = "accept"
    BIND = "bind"
    LISTEN = "listen"
    SEND = "send"
    RECV = "recv"
    SENDTO = "sendto"
    RECVFROM = "recvfrom"
    
    # Memory
    MMAP = "mmap"
    MUNMAP = "munmap"
    MPROTECT = "mprotect"
    MBRANCH = "mbranch"
    
    # Capabilities
    CAPSET = "capset"
    CAPGET = "capget"
    SETUID = "setuid"
    SETGID = "setgid"


@dataclass
class SyscallEvent:
    timestamp: str
    pid: int
    tid: int
    uid: int
    gid: int
    comm: str  # process name
    syscall: SyscallEventType
    args: Dict[str, Any] = field(default_factory=dict)
    return_value: int = 0
    latency_ns: int = 0
    cgroup: str = ""
    container_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FileAccessEvent:
    timestamp: str
    pid: int
    uid: int
    path: str
    operation: str  # read, write, create, delete, execute
    size: int = 0
    result: str = "success"  # success, denied, error
    process_name: str = ""
    container_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class NetworkEvent:
    timestamp: str
    pid: int
    uid: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str  # tcp, udp, icmp
    direction: str  # inbound, outbound
    bytes: int = 0
    process_name: str = ""
    container_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


class BPFProgram:
    """eBPF program wrapper."""
    
    def __init__(self, name: str, source: str, attach_type: str = "kprobe"):
        self.name = name
        self.source = source
        self.attach_type = attach_type
        self.loaded = False
        self.fd = -1
        self.link_fd = -1
    
    def load(self) -> bool:
        """Load BPF program into kernel.

        Real kernel loading (libbpf/bcc) is not implemented in this build.
        Return False so callers never mistake placeholder programs for live
        kernel instrumentation.
        """
        logger.warning(
            "BPF program %s not loaded: real eBPF loader (libbpf/bcc) is not implemented",
            self.name,
        )
        self.loaded = False
        return False
    
    def attach(self, target: str = "") -> bool:
        """Attach BPF program to hook point."""
        logger.info(f"Attaching BPF program {self.name} to {target or self.attach_type}")
        return True
    
    def detach(self) -> bool:
        """Detach BPF program."""
        logger.info(f"Detaching BPF program: {self.name}")
        return True
    
    def unload(self) -> bool:
        """Unload BPF program."""
        logger.info(f"Unloading BPF program: {self.name}")
        self.loaded = False
        return True


class BPFMap:
    """eBPF map wrapper for data exchange."""
    
    def __init__(self, name: str, map_type: str = "hash", 
                 key_size: int = 8, value_size: int = 64, max_entries: int = 10240):
        self.name = name
        self.map_type = map_type
        self.key_size = key_size
        self.value_size = value_size
        self.max_entries = max_entries
        self.fd = -1
        self.data: Dict = {}  # Simulated data
    
    def update(self, key: bytes, value: bytes) -> bool:
        """Update map entry."""
        self.data[key] = value
        return True
    
    def lookup(self, key: bytes) -> Optional[bytes]:
        """Lookup map entry."""
        return self.data.get(key)
    
    def delete(self, key: bytes) -> bool:
        """Delete map entry."""
        if key in self.data:
            del self.data[key]
            return True
        return False
    
    def get_all(self) -> Dict[bytes, bytes]:
        """Get all entries."""
        return dict(self.data)


class EBPFSensorManager:
    """
    Manages eBPF sensors for runtime monitoring.
    Supports both real eBPF (when available) and simulated fallback.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.programs: Dict[str, BPFProgram] = {}
        self.maps: Dict[str, BPFMap] = {}
        self.event_queue: queue.Queue = queue.Queue(maxsize=50000)
        self.callbacks: List[Callable[[Any], None]] = []
        
        self._running = False
        self._worker_thread = None
        self._poll_thread = None
        self.mode = "stopped"  # "real", "simulation", "unavailable", "stopped"
        self.recent_events: List[Any] = []
        
        # Event counters
        self.stats = {
            'syscalls': 0,
            'file_access': 0,
            'network': 0,
            'errors': 0
        }
        
        # Filtering
        self.filter_pids: Set[int] = set()
        self.filter_uids: Set[int] = set()
        self.filter_comms: Set[str] = set()
        self.filter_paths: Set[str] = set()
        
        # Initialize built-in programs
        self._init_programs()
    
    def _init_programs(self):
        """Initialize standard eBPF programs."""
        # Syscall trace program
        self.programs['syscall_trace'] = BPFProgram(
            name='syscall_trace',
            source='''
            SEC("tracepoint/syscalls/sys_enter_openat")
            int trace_openat(struct trace_event_raw_sys_enter *ctx) {
                // Trace file opens
                return 0;
            }
            ''',
            attach_type='tracepoint'
        )
        
        # File access monitoring
        self.programs['file_monitor'] = BPFProgram(
            name='file_monitor',
            source='''
            SEC("kprobe/vfs_write")
            int trace_vfs_write(struct pt_regs *ctx) {
                // Monitor file writes
                return 0;
            }
            ''',
            attach_type='kprobe'
        )
        
        # Network monitoring
        self.programs['net_monitor'] = BPFProgram(
            name='net_monitor',
            source='''
            SEC("kprobe/tcp_connect")
            int trace_tcp_connect(struct pt_regs *ctx) {
                // Monitor TCP connections
                return 0;
            }
            ''',
            attach_type='kprobe'
        )
        
        # Process execution
        self.programs['exec_monitor'] = BPFProgram(
            name='exec_monitor',
            source='''
            SEC("tracepoint/sched/sched_process_exec")
            int trace_exec(struct trace_event_raw_sched_process_exec *ctx) {
                // Monitor process execution
                return 0;
            }
            ''',
            attach_type='tracepoint'
        )
        
        # Initialize maps
        self.maps['syscall_events'] = BPFMap('syscall_events', 'ringbuf', 0, 256, 65536)
        self.maps['file_events'] = BPFMap('file_events', 'ringbuf', 0, 256, 65536)
        self.maps['net_events'] = BPFMap('net_events', 'ringbuf', 0, 256, 65536)
        self.maps['process_events'] = BPFMap('process_events', 'ringbuf', 0, 256, 65536)
        
        # Config maps
        self.maps['filter_pids'] = BPFMap('filter_pids', 'hash', 4, 4, 1024)
        self.maps['filter_uids'] = BPFMap('filter_uids', 'hash', 4, 4, 1024)
        self.maps['filter_comms'] = BPFMap('filter_comms', 'hash', 16, 1, 1024)
    
    def stop(self):
        """Stop eBPF sensors."""
        self._running = False
        
        for prog in self.programs.values():
            prog.detach()
            prog.unload()
        
        for thread in (self._worker_thread, self._poll_thread):
            if thread and thread.is_alive():
                thread.join(timeout=5)
        self._worker_thread = None
        self._poll_thread = None
        if self.mode in ("real", "simulation"):
            self.mode = "stopped"
        
        logger.info("eBPF sensors stopped")
    
    def _apply_filters(self):
        """Apply filtering rules to BPF maps."""
        try:
            for pid in self.filter_pids:
                self.maps['filter_pids'].update(
                    pid.to_bytes(4, 'little'), b'\x01'
                )
            for uid in self.filter_uids:
                self.maps['filter_uids'].update(
                    uid.to_bytes(4, 'little'), b'\x01'
                )
            for comm in self.filter_comms:
                self.maps['filter_comms'].update(
                    comm.encode()[:15], b'\x01'
                )
        except Exception as e:
            logger.error(f"Failed to apply filters: {e}")
    
    def add_filter(self, pids: List[int] = None, uids: List[int] = None, 
                   comms: List[str] = None, paths: List[str] = None):
        """Add filtering rules."""
        if pids:
            self.filter_pids.update(pids)
        if uids:
            self.filter_uids.update(uids)
        if comms:
            self.filter_comms.update(comms)
        if paths:
            self.filter_paths.update(paths)
        
        if self._running:
            self._apply_filters()
    
    def register_callback(self, callback: Callable[[Any], None]):
        """Register event callback."""
        self.callbacks.append(callback)
    
    def is_available(self) -> bool:
        """Whether real kernel eBPF instrumentation is available."""
        return False

    def start(self, simulate: Optional[bool] = None) -> bool:
        """Start sensors.

        Real eBPF loading is not implemented in this build.  Simulation mode
        only starts when explicitly requested (``simulate=True`` or config
        ``simulation: true``) and is always labelled as simulation.
        """
        if self._running:
            return True

        if simulate is None:
            simulate = bool(self.config.get('simulation', self.config.get('simulate_events', False)))

        if not simulate:
            self._try_load_real_bpf()
            if not any(p.loaded for p in self.programs.values()):
                self.mode = "unavailable"
                logger.warning(
                    "eBPF sensors unavailable: real libbpf/bcc loader is not implemented. "
                    "Set simulation=true to run labelled synthetic telemetry."
                )
                return False
        else:
            self._start_simulation()
            self.mode = "simulation"

        self._running = True
        self._worker_thread = threading.Thread(target=self._process_loop, daemon=True)
        self._worker_thread.start()
        self._poll_thread = threading.Thread(target=self._poll_maps, daemon=True)
        self._poll_thread.start()
        if self.mode == "simulation":
            # Seed a small labelled batch so the dashboard has telemetry immediately.
            for _ in range(80):
                if len(self.recent_events) >= 3:
                    break
                self._generate_simulated_events()
        logger.info("eBPF sensor manager started in %s mode", self.mode)
        return True
    
    def _try_load_real_bpf(self):
        """Try to load real eBPF programs using bcc or libbpf."""
        try:
            from bcc import BPF  # noqa: F401
            logger.warning("BCC Python bindings present but kernel program loader is not implemented")
        except ImportError:
            pass
        
        try:
            import libbpf  # noqa: F401
            logger.warning("libbpf present but kernel program loader is not implemented")
        except ImportError:
            pass
    
    def _start_simulation(self):
        """Start simulation mode for testing."""
        self.config['simulate_events'] = True
        logger.info("Starting eBPF simulation mode (synthetic events)")
    
    def _poll_maps(self):
        """Poll BPF maps for events."""
        while self._running:
            try:
                # In real implementation, would poll ring buffers
                # Synthetic events are only generated in explicit simulation mode
                if self.mode == "simulation" and self.config.get('simulate_events', True):
                    self._generate_simulated_events()
                
                time.sleep(1)
            except Exception as e:
                logger.error(f"Map polling error: {e}")
                time.sleep(5)
    
    def _generate_simulated_events(self):
        """Generate simulated events for testing."""
        import random
        
        # Simulate file access
        if random.random() < 0.1:
            event = FileAccessEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                pid=random.randint(1000, 50000),
                uid=random.randint(1000, 2000),
                path=random.choice([
                    '/etc/passwd', '/etc/shadow', '/home/user/.ssh/id_rsa',
                    '/var/www/html/config.php', '/tmp/secret.txt',
                    '/opt/app/config.yaml', '/root/.aws/credentials'
                ]),
                operation=random.choice(['read', 'write', 'create', 'delete']),
                size=random.randint(100, 1000000),
                result=random.choice(['success', 'success', 'success', 'denied']),
                process_name=random.choice(['python', 'node', 'java', 'bash', 'cat', 'vim']),
                container_id=random.choice(['', 'abc123', 'def456']) if random.random() < 0.3 else ''
            )
            self._queue_event(event)
            self.stats['file_access'] += 1
        
        # Simulate network
        if random.random() < 0.05:
            event = NetworkEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                pid=random.randint(1000, 50000),
                uid=random.randint(1000, 2000),
                src_ip=f"10.0.{random.randint(0,255)}.{random.randint(1,254)}",
                src_port=random.randint(1024, 65535),
                dst_ip=f"{random.choice(['8.8.8.8', '1.1.1.1', '192.168.1.1', '10.0.0.1'])}",
                dst_port=random.choice([80, 443, 22, 3306, 5432, 6379, 27017]),
                protocol='tcp',
                direction='outbound',
                bytes=random.randint(100, 100000),
                process_name=random.choice(['python', 'curl', 'wget', 'apt', 'docker']),
                container_id=random.choice(['', 'abc123']) if random.random() < 0.3 else ''
            )
            self._queue_event(event)
            self.stats['network'] += 1
    
    def _process_loop(self):
        """Process events from queue."""
        while self._running:
            try:
                # Process callbacks
                self._drain_queue()
                time.sleep(0.01)
            except Exception as e:
                logger.error(f"Event processing error: {e}")
                time.sleep(1)
    
    def _drain_queue(self):
        """Process events from queue."""
        processed = 0
        while processed < 100:
            try:
                event = self.event_queue.get_nowait()
                for callback in self.callbacks:
                    try:
                        callback(event)
                    except Exception as e:
                        logger.error(f"Callback error: {e}")
                processed += 1
            except queue.Empty:
                break
    
    def _queue_event(self, event: Any):
        """Queue event for processing."""
        self.recent_events.append(event)
        if len(self.recent_events) > 500:
            self.recent_events = self.recent_events[-500:]
        try:
            self.event_queue.put_nowait(event)
        except queue.Full:
            self.stats['errors'] += 1
    
    def get_stats(self) -> Dict:
        """Get sensor statistics."""
        stats = dict(self.stats)
        stats.update({
            'mode': self.mode,
            'running': self._running,
            'available': self.is_available(),
            'simulation': self.mode == 'simulation',
            'recent_event_count': len(self.recent_events),
        })
        return stats
    
    def get_recent_events(self, event_type: str = None, limit: int = 100) -> List[Any]:
        """Return recent captured/simulated events as serializable dicts."""
        events = self.recent_events
        if event_type:
            events = [e for e in events if getattr(e, 'event_type', None) == event_type or
                      str(getattr(e, 'event_type', '')).lower().endswith(str(event_type).lower())]
        result = []
        for event in events[-max(1, min(limit, 500)):]:
            if hasattr(event, '__dict__'):
                item = dict(event.__dict__)
                if hasattr(item.get('event_type'), 'value'):
                    item['event_type'] = item['event_type'].value
                item['simulated'] = self.mode == 'simulation'
                result.append(item)
            else:
                result.append(event)
        return result


class SystemCallMonitor:
    """
    High-level system call monitoring using auditd or eBPF.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.sensor = EBPFSensorManager(config)
        self.rules: List['SyscallRule'] = []
        self.alerts: List[Dict] = []
    
    def add_rule(self, rule: 'SyscallRule'):
        """Add syscall monitoring rule."""
        self.rules.append(rule)
    
    def start(self, simulate: Optional[bool] = None):
        """Start monitoring."""
        self.sensor.register_callback(self._handle_event)
        return self.sensor.start(simulate=simulate)
    
    def stop(self):
        """Stop monitoring."""
        self.sensor.stop()
    
    def _handle_event(self, event: Any):
        """Handle event from sensor."""
        for rule in self.rules:
            if rule.matches(event):
                alert = {
                    'rule_id': rule.rule_id,
                    'rule_name': rule.name,
                    'severity': rule.severity,
                    'event': event,
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
                self.alerts.append(alert)
                
                if rule.callback:
                    rule.callback(alert)


class SyscallRule:
    """Rule for syscall monitoring."""
    
    def __init__(self, rule_id: str, name: str, severity: str = 'medium'):
        self.rule_id = rule_id
        self.name = name
        self.severity = severity
        self.syscalls: Set[SyscallEventType] = set()
        self.pids: Set[int] = set()
        self.uids: Set[int] = set()
        self.paths: Set[str] = set()
        self.comms: Set[str] = set()
        self.conditions: List[Callable[[Any], bool]] = []
        self.callback: Optional[Callable[[Dict], None]] = None
    
    def add_syscall(self, syscall: SyscallEventType):
        self.syscalls.add(syscall)
    
    def add_path_pattern(self, pattern: str):
        self.paths.add(pattern)
    
    def add_condition(self, condition: Callable[[Any], bool]):
        self.conditions.append(condition)
    
    def matches(self, event: Any) -> bool:
        """Check if event matches rule."""
        # Check syscall type
        if self.syscalls and hasattr(event, 'syscall'):
            if event.syscall not in self.syscalls:
                return False
        
        # Check PID
        if self.pids and hasattr(event, 'pid'):
            if event.pid not in self.pids:
                return False
        
        # Check UID
        if self.uids and hasattr(event, 'uid'):
            if event.uid not in self.uids:
                return False
        
        # Check process name
        if self.comms and hasattr(event, 'comm'):
            if event.comm not in self.comms:
                return False
        
        # Check path patterns
        if self.paths and hasattr(event, 'path'):
            import fnmatch
            if not any(fnmatch.fnmatch(event.path, p) for p in self.paths):
                return False
        
        # Check custom conditions
        for condition in self.conditions:
            if not condition(event):
                return False
        
        return True


def create_ebpf_sensor_manager(config: Dict = None) -> EBPFSensorManager:
    return EBPFSensorManager(config)


def create_syscall_monitor(config: Dict = None) -> SystemCallMonitor:
    return SystemCallMonitor(config)