"""
Graph Database Layer - Embedded Kuzu for Attack Paths, Data Lineage, Identity Graphs
No external dependencies - pure Python with optional Kuzu native module
"""

import os
import json
import logging
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from enum import Enum

logger = logging.getLogger(__name__)


class NodeType(Enum):
    # Identity
    USER = "User"
    SERVICE_ACCOUNT = "ServiceAccount"
    ROLE = "Role"
    GROUP = "Group"
    IDENTITY_PROVIDER = "IdentityProvider"
    
    # Cloud Resources
    AWS_ACCOUNT = "AWSAccount"
    AWS_ROLE = "AWSRole"
    AWS_POLICY = "AWSPolicy"
    S3_BUCKET = "S3Bucket"
    EC2_INSTANCE = "EC2Instance"
    IAM_USER = "IAMUser"
    KMS_KEY = "KMSKey"
    
    GCP_PROJECT = "GCPProject"
    GCP_SERVICE_ACCOUNT = "GCPServiceAccount"
    GCP_BUCKET = "GCPBucket"
    GCP_INSTANCE = "GCPInstance"
    
    AZURE_SUBSCRIPTION = "AzureSubscription"
    AZURE_RESOURCE_GROUP = "AzureResourceGroup"
    AZURE_STORAGE = "AzureStorage"
    AZURE_KEYVAULT = "AzureKeyVault"
    
    # Kubernetes
    K8S_CLUSTER = "K8sCluster"
    K8S_NAMESPACE = "K8sNamespace"
    K8S_POD = "K8sPod"
    K8S_SERVICE_ACCOUNT = "K8sServiceAccount"
    K8S_ROLE = "K8sRole"
    K8S_ROLE_BINDING = "K8sRoleBinding"
    
    # Data
    DATABASE = "Database"
    TABLE = "Table"
    COLUMN = "Column"
    DATA_STORE = "DataStore"
    DATA_CLASSIFICATION = "DataClassification"
    
    # Code
    REPOSITORY = "Repository"
    FILE = "File"
    FUNCTION = "Function"
    COMMIT = "Commit"
    BRANCH = "Branch"
    PR = "PullRequest"
    
    # Vulnerabilities
    VULNERABILITY = "Vulnerability"
    CVE = "CVE"
    FINDING = "Finding"
    
    # Network
    NETWORK = "Network"
    SUBNET = "Subnet"
    SECURITY_GROUP = "SecurityGroup"
    FIREWALL_RULE = "FirewallRule"
    LOAD_BALANCER = "LoadBalancer"
    
    # Secrets
    SECRET = "Secret"
    API_KEY = "ApiKey"
    CERTIFICATE = "Certificate"


class EdgeType(Enum):
    # Identity
    HAS_ROLE = "HAS_ROLE"
    MEMBER_OF = "MEMBER_OF"
    ASSUMES_ROLE = "ASSUMES_ROLE"
    FEDERATED_WITH = "FEDERATED_WITH"
    
    # Permissions
    HAS_PERMISSION = "HAS_PERMISSION"
    GRANTS_ACCESS = "GRANTS_ACCESS"
    CAN_READ = "CAN_READ"
    CAN_WRITE = "CAN_WRITE"
    CAN_DELETE = "CAN_DELETE"
    CAN_ADMIN = "CAN_ADMIN"
    
    # Cloud
    CONTAINS = "CONTAINS"
    DEPLOYED_IN = "DEPLOYED_IN"
    MANAGED_BY = "MANAGED_BY"
    ENCRYPTED_WITH = "ENCRYPTED_WITH"
    
    # Data Flow
    FLOWS_TO = "FLOWS_TO"
    TRANSFORMED_BY = "TRANSFORMED_BY"
    DERIVED_FROM = "DERIVED_FROM"
    CONTAINS_DATA = "CONTAINS_DATA"
    CLASSIFIED_AS = "CLASSIFIED_AS"
    
    # Code
    COMMITTED_TO = "COMMITTED_TO"
    MODIFIED_IN = "MODIFIED_IN"
    CALLS = "CALLS"
    DEPENDS_ON = "DEPENDS_ON"
    INTRODUCED_IN = "INTRODUCED_IN"
    FIXED_IN = "FIXED_IN"
    
    # Vulnerabilities
    HAS_VULNERABILITY = "HAS_VULNERABILITY"
    EXPLOITS = "EXPLOITS"
    MITIGATES = "MITIGATES"
    
    # Network
    CONNECTS_TO = "CONNECTS_TO"
    ALLOWS_TRAFFIC = "ALLOWS_TRAFFIC"
    BLOCKS_TRAFFIC = "BLOCKS_TRAFFIC"
    EXPOSES = "EXPOSES"
    
    # Secrets
    USES_SECRET = "USES_SECRET"
    STORES_SECRET = "STORES_SECRET"
    ROTATES_SECRET = "ROTATES_SECRET"


@dataclass
class GraphNode:
    id: str
    type: NodeType
    properties: Dict[str, Any] = field(default_factory=dict)
    labels: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class GraphEdge:
    source: str
    target: str
    type: EdgeType
    properties: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class AttackPath:
    path_id: str
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    risk_score: float
    entry_point: str
    crown_jewel: str
    techniques: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)


class GraphDatabase:
    """
    Embedded graph database using SQLite with recursive CTEs for traversal.
    Optionally uses Kuzu if available for better performance.
    """
    
    def __init__(self, db_path: str = "./data/graph.db"):
        self.db_path = db_path
        self.use_kuzu = False
        self._kuzu_conn = None
        self._init_db()
        self._try_load_kuzu()
    
    def _try_load_kuzu(self):
        """Try to load Kuzu native module."""
        try:
            import kuzu
            self._kuzu_db = kuzu.Database(self.db_path + ".kuzu")
            self._kuzu_conn = kuzu.Connection(self._kuzu_db)
            self._init_kuzu_schema()
            self.use_kuzu = True
            logger.info("Kuzu graph database loaded successfully")
        except ImportError:
            logger.info("Kuzu not available, using SQLite fallback")
        except Exception as e:
            logger.warning(f"Kuzu initialization failed: {e}")
    
    def _init_kuzu_schema(self):
        """Initialize Kuzu schema."""
        if not self._kuzu_conn:
            return
        
        # Create node tables
        for node_type in NodeType:
            self._kuzu_conn.execute(f"CREATE NODE TABLE IF NOT EXISTS {node_type.value} (id STRING, properties STRING, labels STRING, created_at STRING, updated_at STRING, PRIMARY KEY (id))")
        
        # Create edge tables
        for edge_type in EdgeType:
            self._kuzu_conn.execute(f"CREATE REL TABLE IF NOT EXISTS {edge_type.value} (FROM {edge_type.value.split('_')[0]} TO {edge_type.value.split('_')[-1]}, properties STRING, created_at STRING)")
    
    def _init_db(self):
        """Initialize SQLite schema."""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS nodes (
                    id TEXT PRIMARY KEY,
                    type TEXT NOT NULL,
                    properties TEXT NOT NULL,
                    labels TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                
                CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(type);
                
                CREATE TABLE IF NOT EXISTS edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    target TEXT NOT NULL,
                    type TEXT NOT NULL,
                    properties TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(source, target, type),
                    FOREIGN KEY (source) REFERENCES nodes(id),
                    FOREIGN KEY (target) REFERENCES nodes(id)
                );
                
                CREATE INDEX IF NOT EXISTS idx_edges_source ON edges(source);
                CREATE INDEX IF NOT EXISTS idx_edges_target ON edges(target);
                CREATE INDEX IF NOT EXISTS idx_edges_type ON edges(type);
                
                CREATE TABLE IF NOT EXISTS attack_paths (
                    path_id TEXT PRIMARY KEY,
                    nodes TEXT NOT NULL,
                    edges TEXT NOT NULL,
                    risk_score REAL,
                    entry_point TEXT,
                    crown_jewel TEXT,
                    techniques TEXT,
                    mitre_techniques TEXT,
                    created_at TEXT NOT NULL
                );
            """)
            # Deduplicate legacy rows then enforce one edge per (source,target,type).
            conn.execute("DELETE FROM edges WHERE id NOT IN (SELECT MIN(id) FROM edges GROUP BY source, target, type)")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_edges_source_target_type ON edges(source, target, type)")
    
    # ==================== Node Operations ====================
    
    def upsert_node(self, node: GraphNode) -> bool:
        """Insert or update a node."""
        try:
            if self.use_kuzu and self._kuzu_conn:
                props = json.dumps(node.properties)
                labels = json.dumps(node.labels)
                self._kuzu_conn.execute(
                    f"MERGE (n:{node.type.value} {{id: $id}}) SET n.properties = $props, n.labels = $labels, n.updated_at = $updated",
                    {"id": node.id, "props": props, "labels": labels, "updated": node.updated_at}
                )
                return True
            
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    INSERT INTO nodes (id, type, properties, labels, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        type = excluded.type,
                        properties = excluded.properties,
                        labels = excluded.labels,
                        updated_at = excluded.updated_at
                """, (
                    node.id, node.type.value, json.dumps(node.properties),
                    json.dumps(node.labels), node.created_at, node.updated_at
                ))
            return True
        except Exception as e:
            logger.error(f"Failed to upsert node {node.id}: {e}")
            return False
    
    def get_node(self, node_id: str) -> Optional[GraphNode]:
        """Get node by ID."""
        try:
            if self.use_kuzu and self._kuzu_conn:
                result = self._kuzu_conn.execute(f"MATCH (n) WHERE n.id = $id RETURN n", {"id": node_id})
                # Kuzu result parsing would go here
                pass
            
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
                if row:
                    return GraphNode(
                        id=row['id'],
                        type=NodeType(row['type']),
                        properties=json.loads(row['properties']),
                        labels=json.loads(row['labels']) if row['labels'] else [],
                        created_at=row['created_at'],
                        updated_at=row['updated_at']
                    )
            return None
        except Exception as e:
            logger.error(f"Failed to get node {node_id}: {e}")
            return None
    
    def delete_node(self, node_id: str) -> bool:
        """Delete node and its edges."""
        try:
            if self.use_kuzu and self._kuzu_conn:
                self._kuzu_conn.execute(f"MATCH (n) WHERE n.id = $id DETACH DELETE n", {"id": node_id})
                return True
            
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("DELETE FROM edges WHERE source = ? OR target = ?", (node_id, node_id))
                conn.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
            return True
        except Exception as e:
            logger.error(f"Failed to delete node {node_id}: {e}")
            return False
    
    # ==================== Edge Operations ====================
    
    def upsert_edge(self, edge: GraphEdge) -> bool:
        """Insert or update an edge."""
        try:
            if self.use_kuzu and self._kuzu_conn:
                props = json.dumps(edge.properties)
                self._kuzu_conn.execute(
                    f"MATCH (a), (b) WHERE a.id = $src AND b.id = $tgt MERGE (a)-[r:{edge.type.value}]->(b) SET r.properties = $props, r.updated_at = $updated",
                    {"src": edge.source, "tgt": edge.target, "props": props, "updated": edge.created_at}
                )
                return True
            
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    INSERT INTO edges (source, target, type, properties, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(source, target, type) DO UPDATE SET
                        properties = excluded.properties,
                        created_at = excluded.created_at
                """, (
                    edge.source, edge.target, edge.type.value,
                    json.dumps(edge.properties), edge.created_at
                ))
            return True
        except Exception as e:
            logger.error(f"Failed to upsert edge {edge.source}->{edge.target}: {e}")
            return False
    
    def get_edges(self, source: str = None, target: str = None, edge_type: EdgeType = None) -> List[GraphEdge]:
        """Query edges with filters."""
        edges = []
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                query = "SELECT * FROM edges WHERE 1=1"
                params = []
                
                if source:
                    query += " AND source = ?"
                    params.append(source)
                if target:
                    query += " AND target = ?"
                    params.append(target)
                if edge_type:
                    query += " AND type = ?"
                    params.append(edge_type.value)
                
                for row in conn.execute(query, params).fetchall():
                    edges.append(GraphEdge(
                        source=row['source'],
                        target=row['target'],
                        type=EdgeType(row['type']),
                        properties=json.loads(row['properties']) if row['properties'] else {},
                        created_at=row['created_at']
                    ))
        except Exception as e:
            logger.error(f"Failed to get edges: {e}")
        return edges
    
    # ==================== Graph Traversal ====================
    
    def find_paths(self, start: str, end: str, max_depth: int = 6, 
                   edge_types: List[EdgeType] = None) -> List[List[str]]:
        """Find all paths between two nodes using recursive CTE."""
        paths = []
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                
                edge_filter = ""
                if edge_types:
                    placeholders = ",".join(["?" for _ in edge_types])
                    edge_filter = f"AND type IN ({placeholders})"
                
                query = f"""
                    WITH RECURSIVE path_finder(path, current, depth, visited) AS (
                        SELECT 
                            CAST(? AS TEXT) as path,
                            ? as current,
                            0 as depth,
                            CAST(? AS TEXT) as visited
                        UNION ALL
                        SELECT 
                            pf.path || '->' || e.target,
                            e.target,
                            pf.depth + 1,
                            pf.visited || ',' || e.target
                        FROM path_finder pf
                        JOIN edges e ON pf.current = e.source
                        WHERE pf.depth < ?
                        AND pf.current != ?
                        AND pf.visited NOT LIKE '%' || e.target || '%'
                        {edge_filter}
                    )
                    SELECT path FROM path_finder WHERE current = ?
                """
                
                params = [start, start, start, max_depth, end]
                if edge_types:
                    params.extend([et.value for et in edge_types])
                params.append(end)
                
                for row in conn.execute(query, params).fetchall():
                    paths.append(row['path'].split('->'))
                    
        except Exception as e:
            logger.error(f"Path finding failed: {e}")
        return paths
    
    def find_attack_paths(self, entry_points: List[str], crown_jewels: List[str],
                          max_depth: int = 6) -> List[AttackPath]:
        """Find attack paths from entry points to crown jewels."""
        attack_paths = []
        
        for entry in entry_points:
            for jewel in crown_jewels:
                paths = self.find_paths(entry, jewel, max_depth)
                for path_nodes in paths:
                    # Build edges for this path
                    edges = []
                    for i in range(len(path_nodes) - 1):
                        path_edges = self.get_edges(source=path_nodes[i], target=path_nodes[i+1])
                        edges.extend(path_edges)
                    
                    # Get node objects
                    nodes = [self.get_node(nid) for nid in path_nodes]
                    nodes = [n for n in nodes if n]
                    
                    # Calculate risk score based on path
                    risk_score = self._calculate_path_risk(nodes, edges)
                    
                    attack_paths.append(AttackPath(
                        path_id=f"attack_{entry}_{jewel}_{len(attack_paths)}",
                        nodes=nodes,
                        edges=edges,
                        risk_score=risk_score,
                        entry_point=entry,
                        crown_jewel=jewel,
                        techniques=self._extract_techniques(edges),
                        mitre_techniques=self._extract_mitre_techniques(edges)
                    ))
        
        # Sort by risk score descending
        attack_paths.sort(key=lambda p: p.risk_score, reverse=True)
        return attack_paths
    
    def _calculate_path_risk(self, nodes: List[GraphNode], edges: List[GraphEdge]) -> float:
        """Calculate risk score for attack path."""
        score = 0.0
        
        # Base score from edge types
        edge_weights = {
            EdgeType.ASSUMES_ROLE: 0.9,
            EdgeType.HAS_PERMISSION: 0.8,
            EdgeType.CAN_READ: 0.6,
            EdgeType.CAN_WRITE: 0.7,
            EdgeType.CAN_ADMIN: 0.95,
            EdgeType.CONNECTS_TO: 0.5,
            EdgeType.ALLOWS_TRAFFIC: 0.6,
            EdgeType.EXPOSES: 0.8,
            EdgeType.USES_SECRET: 0.7,
            EdgeType.FLOWS_TO: 0.5,
        }
        
        for edge in edges:
            score += edge_weights.get(edge.type, 0.3)
        
        # Boost for sensitive nodes
        for node in nodes:
            if node.type in [NodeType.DATABASE, NodeType.SECRET, NodeType.API_KEY, 
                           NodeType.CERTIFICATE, NodeType.KMS_KEY, NodeType.AZURE_KEYVAULT]:
                score += 0.5
            if node.properties.get('publicly_accessible'):
                score += 0.4
            if node.properties.get('contains_pii') or node.properties.get('contains_secrets'):
                score += 0.6
        
        # Normalize to 0-100
        return min(score * 10, 100)
    
    def _extract_techniques(self, edges: List[GraphEdge]) -> List[str]:
        """Extract attack techniques from edges."""
        techniques = set()
        edge_to_technique = {
            EdgeType.ASSUMES_ROLE: "Privilege Escalation via Role Assumption",
            EdgeType.HAS_PERMISSION: "Excessive Permissions",
            EdgeType.CAN_READ: "Data Exfiltration",
            EdgeType.CAN_WRITE: "Data Manipulation",
            EdgeType.CAN_ADMIN: "Admin Access Abuse",
            EdgeType.CONNECTS_TO: "Lateral Movement",
            EdgeType.ALLOWS_TRAFFIC: "Network Pivot",
            EdgeType.EXPOSES: "Public Exposure",
            EdgeType.USES_SECRET: "Credential Theft",
        }
        for edge in edges:
            if edge.type in edge_to_technique:
                techniques.add(edge_to_technique[edge.type])
        return list(techniques)
    
    def _extract_mitre_techniques(self, edges: List[GraphEdge]) -> List[str]:
        """Extract MITRE ATT&CK technique IDs."""
        mitre = set()
        edge_to_mitre = {
            EdgeType.ASSUMES_ROLE: "T1078",      # Valid Accounts
            EdgeType.HAS_PERMISSION: "T1078",    # Valid Accounts
            EdgeType.CONNECTS_TO: "T1021",       # Remote Services
            EdgeType.ALLOWS_TRAFFIC: "T1021",    # Remote Services
            EdgeType.EXPOSES: "T1190",           # Exploit Public-Facing Application
            EdgeType.USES_SECRET: "T1555",       # Credentials from Password Stores
            EdgeType.FLOWS_TO: "T1020",          # Automated Exfiltration
        }
        for edge in edges:
            if edge.type in edge_to_mitre:
                mitre.add(edge_to_mitre[edge.type])
        return list(mitre)
    
    # ==================== Data Lineage ====================
    
    def add_data_lineage(self, source: str, target: str, transformation: str = "",
                         metadata: Dict = None) -> bool:
        """Add data flow edge for lineage tracking."""
        edge = GraphEdge(
            source=source,
            target=target,
            type=EdgeType.FLOWS_TO,
            properties={
                'transformation': transformation,
                **(metadata or {})
            }
        )
        return self.upsert_edge(edge)
    
    def get_data_lineage(self, node_id: str, direction: str = "both", 
                         max_depth: int = 10) -> Dict:
        """Get upstream and/or downstream data lineage.

        Traverses ``FLOWS_TO`` and ``DERIVED_FROM`` edges.  ``upstream`` walks
        incoming edges back to data sources; ``downstream`` walks outgoing
        edges to data consumers/sinks.
        """
        lineage_edges = [EdgeType.FLOWS_TO, EdgeType.DERIVED_FROM]
        result: Dict[str, Any] = {
            'node_id': node_id,
            'direction': direction,
            'upstream': [],
            'downstream': [],
        }

        def walk(start: str, reverse: bool) -> List[List[str]]:
            found: List[List[str]] = []
            queue = [(start, [start])]
            visited = {start}
            while queue:
                current, path = queue.pop(0)
                if len(path) - 1 >= max_depth:
                    continue
                if reverse:
                    edges = [e for et in lineage_edges for e in self.get_edges(target=current, edge_type=et)]
                    next_nodes = [e.source for e in edges]
                else:
                    edges = [e for et in lineage_edges for e in self.get_edges(source=current, edge_type=et)]
                    next_nodes = [e.target for e in edges]
                for nxt in next_nodes:
                    if nxt in visited:
                        continue
                    new_path = path + [nxt]
                    found.append(new_path)
                    visited.add(nxt)
                    queue.append((nxt, new_path))
            return found

        if direction in ("upstream", "both"):
            result['upstream'] = walk(node_id, reverse=True)
        if direction in ("downstream", "both"):
            result['downstream'] = walk(node_id, reverse=False)
        return result

    def get_summary(self) -> Dict[str, Any]:
        """Return graph counts and node/edge type distribution."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                node_count = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
                edge_count = conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
                node_types = {
                    row[0]: row[1]
                    for row in conn.execute("SELECT type, COUNT(*) FROM nodes GROUP BY type").fetchall()
                }
                edge_types = {
                    row[0]: row[1]
                    for row in conn.execute("SELECT type, COUNT(*) FROM edges GROUP BY type").fetchall()
                }
            return {
                'nodes': node_count,
                'edges': edge_count,
                'node_types': node_types,
                'edge_types': edge_types,
                'backend': 'kuzu' if getattr(self, 'use_kuzu', False) else 'sqlite',
            }
        except Exception as e:
            logger.error(f"Graph summary failed: {e}")
            return {'nodes': 0, 'edges': 0, 'node_types': {}, 'edge_types': {}, 'backend': 'sqlite', 'error': str(e)}
    
    def get_impact_radius(self, node_id: str, max_depth: int = 5) -> List[str]:
        """Get all nodes impacted by a change to this node (downstream)."""
        impacted = set()
        
        def traverse(current: str, depth: int):
            if depth > max_depth:
                return
            edges = self.get_edges(source=current, edge_type=EdgeType.FLOWS_TO)
            for edge in edges:
                if edge.target not in impacted:
                    impacted.add(edge.target)
                    traverse(edge.target, depth + 1)
        
        traverse(node_id, 0)
        return list(impacted)
    
    # ==================== Identity Graph ====================
    
    def build_identity_graph(self, identity_data: Dict) -> int:
        """Build identity graph from cloud provider data."""
        count = 0
        
        # Add users
        for user in identity_data.get('users', []):
            node = GraphNode(
                id=f"user:{user['id']}",
                type=NodeType.USER,
                properties={
                    'name': user.get('name'),
                    'email': user.get('email'),
                    'status': user.get('status'),
                    'mfa_enabled': user.get('mfa_enabled', False),
                    'last_login': user.get('last_login'),
                    'provider': identity_data.get('provider', 'unknown')
                }
            )
            self.upsert_node(node)
            count += 1
            
            # Add group memberships
            for group in user.get('groups', []):
                group_node = GraphNode(
                    id=f"group:{group['id']}",
                    type=NodeType.GROUP,
                    properties={'name': group.get('name'), 'provider': identity_data.get('provider')}
                )
                self.upsert_node(group_node)
                self.upsert_edge(GraphEdge(
                    source=f"user:{user['id']}",
                    target=f"group:{group['id']}",
                    type=EdgeType.MEMBER_OF
                ))
                count += 1
        
        # Add roles
        for role in identity_data.get('roles', []):
            node = GraphNode(
                id=f"role:{role['id']}",
                type=NodeType.ROLE,
                properties={
                    'name': role.get('name'),
                    'permissions': role.get('permissions', []),
                    'provider': identity_data.get('provider')
                }
            )
            self.upsert_node(node)
            count += 1
            
            # Role assignments
            for assignment in role.get('assignments', []):
                self.upsert_edge(GraphEdge(
                    source=f"user:{assignment['user_id']}",
                    target=f"role:{role['id']}",
                    type=EdgeType.HAS_ROLE,
                    properties={'assigned_at': assignment.get('assigned_at')}
                ))
        
        return count
    
    # ==================== Persistence ====================
    
    def export_graph(self, format: str = "json") -> str:
        """Export entire graph."""
        if format == "json":
            nodes = []
            edges = []
            
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                for row in conn.execute("SELECT * FROM nodes").fetchall():
                    nodes.append(dict(row))
                for row in conn.execute("SELECT * FROM edges").fetchall():
                    edges.append(dict(row))
            
            return json.dumps({'nodes': nodes, 'edges': edges}, indent=2)
        
        return ""
    
    def import_graph(self, data: str, format: str = "json") -> bool:
        """Import graph from an export or a simple JSON payload.

        Accepts both the export format (properties/labels serialized as JSON
        strings, timestamps present) and lightweight user payloads such as
        ``{"nodes": [{"id": "...", "type": "User", "name": "alice"}], "edges": [...]}``.
        Returns False on malformed input instead of raising.
        """
        if format != "json":
            return False
        try:
            graph = json.loads(data) if isinstance(data, str) else data
        except Exception:
            return False
        if not isinstance(graph, dict):
            return False

        def _as_properties(value: Any) -> Dict[str, Any]:
            if isinstance(value, str):
                if not value.strip():
                    return {}
                try:
                    value = json.loads(value)
                except Exception:
                    return {}
            return value if isinstance(value, dict) else {}

        def _as_labels(value: Any) -> List[str]:
            if isinstance(value, str):
                try:
                    value = json.loads(value) if value.strip() else []
                except Exception:
                    return []
            if isinstance(value, (list, tuple)):
                return [str(item) for item in value]
            return []

        reserved = {'id', 'type', 'properties', 'labels', 'created_at', 'updated_at'}
        try:
            for node_data in graph.get('nodes', []) or []:
                if not isinstance(node_data, dict) or not node_data.get('id') or not node_data.get('type'):
                    return False
                properties = _as_properties(node_data.get('properties'))
                # Preserve simple top-level attributes (e.g. "name") in properties.
                for key, value in node_data.items():
                    if key not in reserved:
                        properties.setdefault(key, value)
                node = GraphNode(
                    id=str(node_data['id']),
                    type=NodeType(node_data['type']),
                    properties=properties,
                    labels=_as_labels(node_data.get('labels')),
                )
                if node_data.get('created_at'):
                    node.created_at = str(node_data['created_at'])
                if node_data.get('updated_at'):
                    node.updated_at = str(node_data['updated_at'])
                if not self.upsert_node(node):
                    return False

            for edge_data in graph.get('edges', []) or []:
                if (not isinstance(edge_data, dict) or not edge_data.get('source')
                        or not edge_data.get('target') or not edge_data.get('type')):
                    return False
                edge_properties = _as_properties(edge_data.get('properties'))
                for key, value in edge_data.items():
                    if key not in {'source', 'target', 'type', 'properties', 'created_at'}:
                        edge_properties.setdefault(key, value)
                edge = GraphEdge(
                    source=str(edge_data['source']),
                    target=str(edge_data['target']),
                    type=EdgeType(edge_data['type']),
                    properties=edge_properties,
                )
                if edge_data.get('created_at'):
                    edge.created_at = str(edge_data['created_at'])
                if not self.upsert_edge(edge):
                    return False
            return True
        except (KeyError, TypeError, ValueError):
            return False
    
    def close(self):
        """Close connections."""
        if self._kuzu_conn:
            self._kuzu_conn.close()
        if hasattr(self, '_kuzu_db'):
            self._kuzu_db.close()


def create_graph_db(db_path: str = "./data/graph.db") -> GraphDatabase:
    return GraphDatabase(db_path)