"""
Attack Path Analysis - Chains Vulnerabilities + Permissions + Network Paths
CIEM (Cloud Infrastructure Entitlement Management) + KSPM (Kubernetes Security Posture Management)
"""

import os
import json
import logging
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict, deque
from enum import Enum
import heapq

logger = logging.getLogger(__name__)


class NodeType(Enum):
    # Identity
    USER = "User"
    SERVICE_ACCOUNT = "ServiceAccount"
    ROLE = "Role"
    GROUP = "Group"
    IDENTITY_PROVIDER = "IdentityProvider"
    
    # Cloud
    AWS_ACCOUNT = "AWSAccount"
    AWS_ROLE = "AWSRole"
    AWS_POLICY = "AWSPolicy"
    S3_BUCKET = "S3Bucket"
    EC2_INSTANCE = "EC2Instance"
    IAM_USER = "IAMUser"
    KMS_KEY = "KMSKey"
    LAMBDA = "Lambda"
    RDS = "RDS"
    EKS_CLUSTER = "EKSCluster"
    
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
    K8S_CLUSTER_ROLE = "K8sClusterRole"
    K8S_CLUSTER_ROLE_BINDING = "K8sClusterRoleBinding"
    K8S_SECRET = "K8sSecret"
    K8S_CONFIGMAP = "K8sConfigMap"
    
    # Network
    VPC = "VPC"
    SUBNET = "Subnet"
    SECURITY_GROUP = "SecurityGroup"
    NACL = "NACL"
    ROUTE_TABLE = "RouteTable"
    INTERNET_GATEWAY = "InternetGateway"
    NAT_GATEWAY = "NATGateway"
    LOAD_BALANCER = "LoadBalancer"
    WAF = "WAF"
    
    # Data
    DATABASE = "Database"
    TABLE = "Table"
    SECRET = "Secret"
    CERTIFICATE = "Certificate"
    
    # Vulnerability
    VULNERABILITY = "Vulnerability"
    CVE = "CVE"
    EXPLOIT = "Exploit"
    
    # Crown Jewels
    CROWN_JEWEL = "CrownJewel"


class EdgeType(Enum):
    # Identity
    ASSUMES_ROLE = "AssumesRole"
    HAS_ROLE = "HasRole"
    MEMBER_OF = "MemberOf"
    FEDERATED_WITH = "FederatedWith"
    IMPERSONATES = "Impersonates"
    
    # Permissions
    HAS_PERMISSION = "HasPermission"
    GRANTS_ACCESS = "GrantsAccess"
    CAN_READ = "CanRead"
    CAN_WRITE = "CanWrite"
    CAN_DELETE = "CanDelete"
    CAN_ADMIN = "CanAdmin"
    CAN_IMPERSONATE = "CanImpersonate"
    CAN_ASSUME_ROLE = "CanAssumeRole"
    CAN_PASS_ROLE = "CanPassRole"
    
    # Cloud
    CONTAINS = "Contains"
    DEPLOYED_IN = "DeployedIn"
    MANAGED_BY = "ManagedBy"
    ENCRYPTED_WITH = "EncryptedWith"
    ATTACHED_TO = "AttachedTo"
    ASSOCIATED_WITH = "AssociatedWith"
    
    # Network
    CONNECTS_TO = "ConnectsTo"
    ALLOWS_TRAFFIC = "AllowsTraffic"
    BLOCKS_TRAFFIC = "BlocksTraffic"
    ROUTES_TO = "RoutesTo"
    EXPOSES = "Exposes"
    PROTECTED_BY = "ProtectedBy"
    
    # Kubernetes
    RUNS_IN = "RunsIn"
    BINDS_TO = "BindsTo"
    MOUNTS = "Mounts"
    ACCESSES = "Accesses"
    
    # Vulnerability
    HAS_VULNERABILITY = "HasVulnerability"
    EXPLOITS = "Exploits"
    MITIGATES = "Mitigates"
    DETECTED_ON = "DetectedOn"
    
    # Data
    STORES = "Stores"
    ENCRYPTS = "Encrypts"
    DECRYPTS = "Decrypts"
    ACCESSED_BY = "AccessedBy"


@dataclass
class AttackGraphNode:
    node_id: str
    node_type: NodeType
    name: str
    properties: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    is_entry_point: bool = False
    is_crown_jewel: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackGraphEdge:
    source: str
    target: str
    edge_type: EdgeType
    weight: float = 1.0
    properties: Dict[str, Any] = field(default_factory=dict)
    mitre_techniques: List[str] = field(default_factory=list)


@dataclass
class AttackPath:
    path_id: str
    nodes: List[AttackGraphNode]
    edges: List[AttackGraphEdge]
    total_risk: float
    entry_point: str
    crown_jewel: str
    techniques: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    steps: List[Dict] = field(default_factory=list)


class AttackGraph:
    """
    Graph-based attack path analysis for cloud and Kubernetes environments.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.nodes: Dict[str, AttackGraphNode] = {}
        self.edges: Dict[str, List[AttackGraphEdge]] = defaultdict(list)
        self.reverse_edges: Dict[str, List[AttackGraphEdge]] = defaultdict(list)
        self.entry_points: Set[str] = set()
        self.crown_jewels: Set[str] = set()
        
        # Edge weights for path finding
        self.edge_weights = {
            EdgeType.ASSUMES_ROLE: 0.9,
            EdgeType.HAS_ROLE: 0.8,
            EdgeType.MEMBER_OF: 0.7,
            EdgeType.FEDERATED_WITH: 0.8,
            EdgeType.IMPERSONATES: 0.95,
            EdgeType.HAS_PERMISSION: 0.7,
            EdgeType.GRANTS_ACCESS: 0.8,
            EdgeType.CAN_READ: 0.5,
            EdgeType.CAN_WRITE: 0.7,
            EdgeType.CAN_DELETE: 0.8,
            EdgeType.CAN_ADMIN: 0.95,
            EdgeType.CAN_IMPERSONATE: 0.9,
            EdgeType.CAN_ASSUME_ROLE: 0.9,
            EdgeType.CAN_PASS_ROLE: 0.85,
            EdgeType.CONTAINS: 0.3,
            EdgeType.DEPLOYED_IN: 0.4,
            EdgeType.MANAGED_BY: 0.5,
            EdgeType.ENCRYPTED_WITH: 0.6,
            EdgeType.ATTACHED_TO: 0.4,
            EdgeType.CONNECTS_TO: 0.5,
            EdgeType.ALLOWS_TRAFFIC: 0.6,
            EdgeType.EXPOSES: 0.8,
            EdgeType.ROUTES_TO: 0.5,
            EdgeType.PROTECTED_BY: 0.4,
            EdgeType.RUNS_IN: 0.5,
            EdgeType.BINDS_TO: 0.6,
            EdgeType.MOUNTS: 0.7,
            EdgeType.ACCESSES: 0.6,
            EdgeType.HAS_VULNERABILITY: 0.9,
            EdgeType.EXPLOITS: 0.95,
            EdgeType.STORES: 0.6,
            EdgeType.ENCRYPTS: 0.5,
            EdgeType.ACCESSED_BY: 0.7,
        }
    
    def add_node(self, node: AttackGraphNode):
        """Add node to graph."""
        self.nodes[node.node_id] = node
        if node.is_entry_point:
            self.entry_points.add(node.node_id)
        if node.is_crown_jewel:
            self.crown_jewels.add(node.node_id)
    
    def add_edge(self, edge: AttackGraphEdge):
        """Add edge to graph."""
        edge.weight = self.edge_weights.get(edge.edge_type, 0.5)
        self.edges[edge.source].append(edge)
        self.reverse_edges[edge.target].append(edge)
    
    def add_node_batch(self, nodes: List[AttackGraphNode]):
        for node in nodes:
            self.add_node(node)
    
    def add_edge_batch(self, edges: List[AttackGraphEdge]):
        for edge in edges:
            self.add_edge(edge)
    
    def find_attack_paths(self, max_paths: int = 100, max_depth: int = 10) -> List[AttackPath]:
        """
        Find attack paths from entry points to crown jewels using modified Dijkstra.
        """
        attack_paths = []
        
        for entry_id in self.entry_points:
            for jewel_id in self.crown_jewels:
                paths = self._find_paths_dijkstra(entry_id, jewel_id, max_depth)
                attack_paths.extend(paths)
                
                if len(attack_paths) >= max_paths:
                    break
        
        # Sort by risk score
        attack_paths.sort(key=lambda p: p.total_risk, reverse=True)
        return attack_paths[:max_paths]
    
    def _find_paths_dijkstra(self, start: str, target: str, max_depth: int) -> List[AttackPath]:
        """Find paths using modified Dijkstra with risk scoring."""
        paths = []
        
        # Priority queue: (negative_risk, path_nodes, path_edges, current_risk)
        pq = [(0, [start], [], 0.0)]
        visited = set()
        
        while pq and len(paths) < 50:
            neg_risk, path_nodes, path_edges, current_risk = heapq.heappop(pq)
            current = path_nodes[-1]
            
            if current == target:
                # Found path to crown jewel
                attack_path = self._build_attack_path(path_nodes, path_edges)
                paths.append(attack_path)
                continue
            
            if len(path_nodes) >= max_depth:
                continue
            
            # Avoid cycles
            state = (current, tuple(path_nodes[-3:]))  # Limited memory
            if state in visited:
                continue
            visited.add(state)
            
            # Expand neighbors
            for edge in self.edges.get(current, []):
                if edge.target not in path_nodes:  # Avoid cycles
                    new_risk = current_risk + edge.weight
                    new_path_nodes = path_nodes + [edge.target]
                    new_path_edges = path_edges + [edge]
                    heapq.heappush(pq, (-new_risk, new_path_nodes, new_path_edges, new_risk))
        
        return paths
    
    def _build_attack_path(self, path_nodes: List[str], path_edges: List) -> AttackPath:
        """Build AttackPath object from nodes and edges."""
        # Review item H36: the nodes comprehension was UNGUARDED (the old
        # filtered `nodes`/`edges`/`total_risk` locals above were computed
        # but never used), so any path touching a dangling node id - group/
        # service nodes that never made it into self.nodes - raised KeyError.
        # Everything is now filtered to known nodes; empty/degenerate paths
        # degrade honestly instead of crashing the whole analysis.
        known_nodes = [self.nodes[nid] for nid in path_nodes if nid in self.nodes]
        known_edges = [e for e in path_edges
                       if e.source in self.nodes and e.target in self.nodes]

        # Extract MITRE techniques
        mitre = set()
        techniques = set()
        for edge in path_edges:
            techniques.update(self._edge_to_technique(edge.edge_type))
            mitre.update(edge.mitre_techniques)
            mitre.update(self._edge_to_mitre(edge.edge_type))
        
        # Build steps
        steps = []
        for i, edge in enumerate(path_edges):
            steps.append({
                'step': i + 1,
                'from': edge.source,
                'to': edge.target,
                'action': edge.edge_type.value,
                'mitre': self._edge_to_mitre(edge.edge_type),
                'risk': edge.weight
            })
        
        return AttackPath(
            path_id=f"attack_{hashlib.md5(''.join(path_nodes).encode()).hexdigest()[:8]}",
            nodes=known_nodes,
            edges=known_edges,
            total_risk=sum(e.weight for e in known_edges),
            entry_point=path_nodes[0] if path_nodes else "",
            crown_jewel=path_nodes[-1] if path_nodes else "",
            techniques=list(techniques),
            mitre_techniques=list(mitre),
            steps=steps
        )
    
    def _edge_to_technique(self, edge_type: EdgeType) -> List[str]:
        mapping = {
            EdgeType.ASSUMES_ROLE: "Privilege Escalation via Role Assumption",
            EdgeType.CAN_ASSUME_ROLE: "Privilege Escalation via Role Assumption",
            EdgeType.CAN_PASS_ROLE: "Privilege Escalation via PassRole",
            EdgeType.IMPERSONATES: "Privilege Escalation via Impersonation",
            EdgeType.CAN_ADMIN: "Admin Access Abuse",
            EdgeType.CAN_WRITE: "Data Manipulation",
            EdgeType.CAN_DELETE: "Data Destruction",
            EdgeType.CONNECTS_TO: "Lateral Movement",
            EdgeType.ALLOWS_TRAFFIC: "Network Pivot",
            EdgeType.EXPOSES: "Public Exposure",
            EdgeType.EXPLOITS: "Vulnerability Exploitation",
            EdgeType.ACCESSES: "Data Access",
            EdgeType.BINDS_TO: "Privilege Escalation via Binding",
        }
        return [mapping.get(edge_type, "")] if edge_type in mapping else []
    
    def _edge_to_mitre(self, edge_type: EdgeType) -> List[str]:
        mapping = {
            EdgeType.ASSUMES_ROLE: "T1078",      # Valid Accounts
            EdgeType.CAN_ASSUME_ROLE: "T1078",
            EdgeType.CAN_PASS_ROLE: "T1078",
            EdgeType.IMPERSONATES: "T1078",
            EdgeType.CAN_ADMIN: "T1078",
            EdgeType.CAN_WRITE: "T1005",         # Data from Local System
            EdgeType.CAN_DELETE: "T1485",        # Data Destruction
            EdgeType.CONNECTS_TO: "T1021",       # Remote Services
            EdgeType.ALLOWS_TRAFFIC: "T1021",
            EdgeType.EXPOSES: "T1190",           # Exploit Public-Facing Application
            EdgeType.ACCESSES: "T1005",
            EdgeType.BINDS_TO: "T1078",
            EdgeType.EXPLOITS: "T1190",
            EdgeType.HAS_VULNERABILITY: "T1190",
        }
        return [mapping.get(edge_type, "")] if edge_type in mapping else []


class AWSGraphBuilder:
    """Build attack graph from AWS environment."""
    
    def __init__(self, graph: AttackGraph):
        self.graph = graph
    
    def build_from_aws(self, aws_data: Dict) -> int:
        """Build graph from AWS data."""
        count = 0
        
        # Accounts
        for account in aws_data.get('accounts', []):
            node = AttackGraphNode(
                node_id=f"aws_account:{account['id']}",
                node_type=NodeType.AWS_ACCOUNT,
                name=account.get('name', account['id']),
                properties={
                    'account_id': account['id'],
                    'email': account.get('email'),
                    'status': account.get('status')
                }
            )
            self.graph.add_node(node)
            count += 1
        
        # IAM Users
        for user in aws_data.get('iam_users', []):
            node = AttackGraphNode(
                node_id=f"aws_iam_user:{user['arn']}",
                node_type=NodeType.IAM_USER,
                name=user.get('name', user['arn']),
                properties={
                    'arn': user['arn'],
                    'created': user.get('create_date'),
                    'mfa_enabled': user.get('mfa_enabled', False),
                    'access_keys': user.get('access_keys', [])
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # User -> Groups
            for group in user.get('groups', []):
                group_id = f"aws_iam_group:{group['arn']}"
                self.graph.add_edge(AttackGraphEdge(
                    source=f"aws_iam_user:{user['arn']}",
                    target=group_id,
                    edge_type=EdgeType.MEMBER_OF
                ))
            
            # User -> Policies
            for policy in user.get('policies', []):
                policy_id = f"aws_iam_policy:{policy['arn']}"
                self.graph.add_edge(AttackGraphEdge(
                    source=f"aws_iam_user:{user['arn']}",
                    target=policy_id,
                    edge_type=EdgeType.HAS_PERMISSION
                ))
        
        # IAM Roles
        for role in aws_data.get('iam_roles', []):
            node = AttackGraphNode(
                node_id=f"aws_iam_role:{role['arn']}",
                node_type=NodeType.AWS_ROLE,
                name=role.get('name', role['arn']),
                properties={
                    'arn': role['arn'],
                    'created': role.get('create_date'),
                    'max_session_duration': role.get('max_session_duration'),
                    'trust_policy': role.get('trust_policy'),
                    'permissions_boundary': role.get('permissions_boundary')
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # Role trust relationships
            trust_policy = role.get('trust_policy', {})
            for statement in trust_policy.get('Statement', []):
                principal = statement.get('Principal', {})
                if 'AWS' in principal:
                    for arn in (principal['AWS'] if isinstance(principal['AWS'], list) else [principal['AWS']]):
                        self.graph.add_edge(AttackGraphEdge(
                            source=f"aws_iam_role:{arn}",
                            target=f"aws_iam_role:{role['arn']}",
                            edge_type=EdgeType.ASSUMES_ROLE,
                            mitre_techniques=["T1078"]
                        ))
                if 'Service' in principal:
                    for svc in (principal['Service'] if isinstance(principal['Service'], list) else [principal['Service']]):
                        self.graph.add_edge(AttackGraphEdge(
                            source=f"aws_service:{svc}",
                            target=f"aws_iam_role:{role['arn']}",
                            edge_type=EdgeType.ASSUMES_ROLE
                        ))
        
        # IAM Policies
        for policy in aws_data.get('iam_policies', []):
            node = AttackGraphNode(
                node_id=f"aws_iam_policy:{policy['arn']}",
                node_type=NodeType.AWS_POLICY,
                name=policy.get('name', policy['arn']),
                properties={
                    'arn': policy['arn'],
                    'document': policy.get('document'),
                    'attachment_count': policy.get('attachment_count', 0)
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # Policy -> Roles/Users (handled above)
        
        # S3 Buckets
        for bucket in aws_data.get('s3_buckets', []):
            node = AttackGraphNode(
                node_id=f"aws_s3_bucket:{bucket['arn']}",
                node_type=NodeType.S3_BUCKET,
                name=bucket.get('name', bucket['arn']),
                properties={
                    'arn': bucket['arn'],
                    'region': bucket.get('region'),
                    'created': bucket.get('creation_date'),
                    'public_access': bucket.get('public_access', False),
                    'encryption': bucket.get('encryption', False),
                    'versioning': bucket.get('versioning', False),
                    'logging': bucket.get('logging', False),
                    'public_read': bucket.get('public_read', False),
                    'public_write': bucket.get('public_write', False)
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # Mark as crown jewel if contains sensitive data
            if bucket.get('contains_pii') or bucket.get('contains_secrets'):
                self.graph.nodes[f"aws_s3_bucket:{bucket['arn']}"].is_crown_jewel = True
                self.graph.crown_jewels.add(f"aws_s3_bucket:{bucket['arn']}")
        
        # EC2 Instances
        for instance in aws_data.get('ec2_instances', []):
            node = AttackGraphNode(
                node_id=f"aws_ec2:{instance['id']}",
                node_type=NodeType.EC2_INSTANCE,
                name=instance.get('name', instance['id']),
                properties={
                    'instance_id': instance['id'],
                    'type': instance.get('instance_type'),
                    'state': instance.get('state'),
                    'vpc_id': instance.get('vpc_id'),
                    'subnet_id': instance.get('subnet_id'),
                    'security_groups': instance.get('security_groups', []),
                    'iam_role': instance.get('iam_role'),
                    'public_ip': instance.get('public_ip'),
                    'private_ip': instance.get('private_ip')
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # Instance -> Security Groups
            for sg in instance.get('security_groups', []):
                self.graph.add_edge(AttackGraphEdge(
                    source=f"aws_ec2:{instance['id']}",
                    target=f"aws_sg:{sg['id']}",
                    edge_type=EdgeType.ATTACHED_TO
                ))
            
            # Instance -> IAM Role
            if instance.get('iam_role'):
                self.graph.add_edge(AttackGraphEdge(
                    source=f"aws_ec2:{instance['id']}",
                    target=f"aws_iam_role:{instance['iam_role']}",
                    edge_type=EdgeType.HAS_ROLE
                ))
        
        # Security Groups
        for sg in aws_data.get('security_groups', []):
            node = AttackGraphNode(
                node_id=f"aws_sg:{sg['id']}",
                node_type=NodeType.SECURITY_GROUP,
                name=sg.get('name', sg['id']),
                properties={
                    'group_id': sg['id'],
                    'vpc_id': sg.get('vpc_id'),
                    'ingress_rules': sg.get('ingress', []),
                    'egress_rules': sg.get('egress', []),
                    'public_access': self._check_public_access(sg)
                }
            )
            self.graph.add_node(node)
            count += 1
            
            if sg.get('public_access'):
                self.graph.nodes[f"aws_sg:{sg['id']}"].is_entry_point = True
                self.graph.entry_points.add(f"aws_sg:{sg['id']}")
        
        # KMS Keys
        for key in aws_data.get('kms_keys', []):
            node = AttackGraphNode(
                node_id=f"aws_kms:{key['arn']}",
                node_type=NodeType.KMS_KEY,
                name=key.get('description', key['arn']),
                properties={
                    'arn': key['arn'],
                    'key_id': key['key_id'],
                    'state': key.get('state'),
                    'key_usage': key.get('key_usage'),
                    'origin': key.get('origin'),
                    'deletion_window': key.get('deletion_window')
                }
            )
            self.graph.add_node(node)
            count += 1
        
        # Lambda Functions
        for func in aws_data.get('lambda_functions', []):
            node = AttackGraphNode(
                node_id=f"aws_lambda:{func['arn']}",
                node_type=NodeType.LAMBDA,
                name=func.get('name', func['arn']),
                properties={
                    'arn': func['arn'],
                    'runtime': func.get('runtime'),
                    'role': func.get('role'),
                    'vpc_config': func.get('vpc_config'),
                    'environment_vars': func.get('environment', {}),
                    'timeout': func.get('timeout')
                }
            )
            self.graph.add_node(node)
            count += 1
            
            if func.get('role'):
                self.graph.add_edge(AttackGraphEdge(
                    source=f"aws_lambda:{func['arn']}",
                    target=f"aws_iam_role:{func['role']}",
                    edge_type=EdgeType.HAS_ROLE
                ))
        
        # RDS Instances
        for db in aws_data.get('rds_instances', []):
            node = AttackGraphNode(
                node_id=f"aws_rds:{db['arn']}",
                node_type=NodeType.RDS,
                name=db.get('id', db['arn']),
                properties={
                    'arn': db['arn'],
                    'engine': db.get('engine'),
                    'instance_class': db.get('instance_class'),
                    'vpc_id': db.get('vpc_id'),
                    'publicly_accessible': db.get('publicly_accessible', False),
                    'encrypted': db.get('encrypted', False),
                    'kms_key': db.get('kms_key_id')
                }
            )
            self.graph.add_node(node)
            count += 1
            
            if db.get('publicly_accessible'):
                self.graph.nodes[f"aws_rds:{db['arn']}"].is_entry_point = True
                self.graph.entry_points.add(f"aws_rds:{db['arn']}")
            
            if db.get('contains_pii'):
                self.graph.nodes[f"aws_rds:{db['arn']}"].is_crown_jewel = True
                self.graph.crown_jewels.add(f"aws_rds:{db['arn']}")
        
        return count
    
    def _check_public_access(self, sg: Dict) -> bool:
        for rule in sg.get('ingress', []):
            for cidr in rule.get('cidr_blocks', []):
                if cidr in ['0.0.0.0/0', '::/0']:
                    return True
        return False


class K8SGraphBuilder:
    """Build attack graph from Kubernetes environment."""
    
    def __init__(self, graph: AttackGraph):
        self.graph = graph
    
    def build_from_k8s(self, k8s_data: Dict) -> int:
        count = 0
        
        # Clusters
        for cluster in k8s_data.get('clusters', []):
            node = AttackGraphNode(
                node_id=f"k8s_cluster:{cluster['name']}",
                node_type=NodeType.K8S_CLUSTER,
                name=cluster['name'],
                properties={
                    'version': cluster.get('version'),
                    'endpoint': cluster.get('endpoint'),
                    'managed': cluster.get('managed', False)
                }
            )
            self.graph.add_node(node)
            count += 1
        
        # Namespaces
        for ns in k8s_data.get('namespaces', []):
            node = AttackGraphNode(
                node_id=f"k8s_ns:{ns['name']}",
                node_type=NodeType.K8S_NAMESPACE,
                name=ns['name'],
                properties={
                    'labels': ns.get('labels', {}),
                    'annotations': ns.get('annotations', {}),
                    'status': ns.get('status')
                }
            )
            self.graph.add_node(node)
            count += 1
        
        # Pods
        for pod in k8s_data.get('pods', []):
            node = AttackGraphNode(
                node_id=f"k8s_pod:{pod['namespace']}/{pod['name']}",
                node_type=NodeType.K8S_POD,
                name=f"{pod['namespace']}/{pod['name']}",
                properties={
                    'namespace': pod['namespace'],
                    'labels': pod.get('labels', {}),
                    'annotations': pod.get('annotations', {}),
                    'containers': pod.get('containers', []),
                    'service_account': pod.get('service_account', 'default'),
                    'host_network': pod.get('host_network', False),
                    'host_pid': pod.get('host_pid', False),
                    'host_ipc': pod.get('host_ipc', False),
                    'privileged': pod.get('privileged', False),
                    'capabilities': pod.get('capabilities', []),
                    'read_only_root_fs': pod.get('read_only_root_fs', False),
                    'run_as_user': pod.get('run_as_user'),
                    'run_as_non_root': pod.get('run_as_non_root', True)
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # Pod -> Service Account
            sa = pod.get('service_account', 'default')
            self.graph.add_edge(AttackGraphEdge(
                source=f"k8s_pod:{pod['namespace']}/{pod['name']}",
                target=f"k8s_sa:{pod['namespace']}/{sa}",
                edge_type=EdgeType.RUNS_IN
            ))
            
            # Check for privileged pods
            if pod.get('privileged') or pod.get('host_network'):
                self.graph.nodes[f"k8s_pod:{pod['namespace']}/{pod['name']}"].is_entry_point = True
                self.graph.entry_points.add(f"k8s_pod:{pod['namespace']}/{pod['name']}")
        
        # Service Accounts
        for sa in k8s_data.get('service_accounts', []):
            node = AttackGraphNode(
                node_id=f"k8s_sa:{sa['namespace']}/{sa['name']}",
                node_type=NodeType.K8S_SERVICE_ACCOUNT,
                name=f"{sa['namespace']}/{sa['name']}",
                properties={
                    'namespace': sa['namespace'],
                    'secrets': sa.get('secrets', []),
                    'image_pull_secrets': sa.get('image_pull_secrets', []),
                    'automount_service_account_token': sa.get('automount_service_account_token', True)
                }
            )
            self.graph.add_node(node)
            count += 1
        
        # Roles
        for role in k8s_data.get('roles', []):
            node = AttackGraphNode(
                node_id=f"k8s_role:{role['namespace']}/{role['name']}",
                node_type=NodeType.K8S_ROLE,
                name=f"{role['namespace']}/{role['name']}",
                properties={
                    'namespace': role['namespace'],
                    'rules': role.get('rules', []),
                    'aggregation_rule': role.get('aggregation_rule')
                }
            )
            self.graph.add_node(node)
            count += 1
            
            # Role -> Resources
            for rule in role.get('rules', []):
                for resource in rule.get('resources', []):
                    for verb in rule.get('verbs', []):
                        edge_type = self._verb_to_edge(verb)
                        if edge_type:
                            res_id = f"k8s_resource:{role['namespace']}/{resource}"
                            self.graph.add_edge(AttackGraphEdge(
                                source=f"k8s_role:{role['namespace']}/{role['name']}",
                                target=res_id,
                                edge_type=edge_type
                            ))
        
        # RoleBindings
        for rb in k8s_data.get('role_bindings', []):
            for subject in rb.get('subjects', []):
                sub_id = self._subject_to_id(subject, rb['namespace'])
                self.graph.add_edge(AttackGraphEdge(
                    source=sub_id,
                    target=f"k8s_role:{rb['namespace']}/{rb['role_ref']['name']}",
                    edge_type=EdgeType.BINDS_TO
                ))
        
        # ClusterRoles
        for cr in k8s_data.get('cluster_roles', []):
            node = AttackGraphNode(
                node_id=f"k8s_clusterrole:{cr['name']}",
                node_type=NodeType.K8S_CLUSTER_ROLE,
                name=cr['name'],
                properties={
                    'rules': cr.get('rules', []),
                    'aggregation_rule': cr.get('aggregation_rule')
                }
            )
            self.graph.add_node(node)
            count += 1
        
        # ClusterRoleBindings
        for crb in k8s_data.get('cluster_role_bindings', []):
            for subject in crb.get('subjects', []):
                sub_id = self._subject_to_id(subject, '')
                self.graph.add_edge(AttackGraphEdge(
                    source=sub_id,
                    target=f"k8s_clusterrole:{crb['role_ref']['name']}",
                    edge_type=EdgeType.BINDS_TO
                ))
        
        # Secrets
        for secret in k8s_data.get('secrets', []):
            node = AttackGraphNode(
                node_id=f"k8s_secret:{secret['namespace']}/{secret['name']}",
                node_type=NodeType.K8S_SECRET,
                name=f"{secret['namespace']}/{secret['name']}",
                properties={
                    'namespace': secret['namespace'],
                    'type': secret.get('type'),
                    'data_keys': list(secret.get('data', {}).keys())
                }
            )
            self.graph.add_node(node)
            count += 1
            node.is_crown_jewel = True
            self.graph.crown_jewels.add(node.node_id)
        
        return count
    
    def _verb_to_edge(self, verb: str) -> Optional[EdgeType]:
        mapping = {
            'get': EdgeType.CAN_READ,
            'list': EdgeType.CAN_READ,
            'watch': EdgeType.CAN_READ,
            'create': EdgeType.CAN_WRITE,
            'update': EdgeType.CAN_WRITE,
            'patch': EdgeType.CAN_WRITE,
            'delete': EdgeType.CAN_DELETE,
            'deletecollection': EdgeType.CAN_DELETE,
            'impersonate': EdgeType.CAN_IMPERSONATE,
            'bind': EdgeType.CAN_ADMIN,
            'escalate': EdgeType.CAN_ADMIN,
            '*': EdgeType.CAN_ADMIN,
        }
        return mapping.get(verb, EdgeType.CAN_READ)
    
    def _subject_to_id(self, subject: Dict, namespace: str) -> str:
        kind = subject.get('kind', '').lower()
        name = subject.get('name', '')
        ns = subject.get('namespace', namespace)
        
        if kind == 'user':
            return f"k8s_user:{name}"
        elif kind == 'group':
            return f"k8s_group:{name}"
        elif kind == 'serviceaccount':
            return f"k8s_sa:{ns}/{name}"
        return f"k8s_unknown:{name}"


class CIEMAnalyzer:
    """Cloud Infrastructure Entitlement Management - analyzes excessive permissions."""
    
    def __init__(self, graph: AttackGraph):
        self.graph = graph
    
    def analyze_excessive_permissions(self) -> List[Dict]:
        """Find identities with excessive permissions."""
        findings = []
        
        for node_id, node in self.graph.nodes.items():
            if node.node_type in [NodeType.USER, NodeType.SERVICE_ACCOUNT, 
                                  NodeType.IAM_USER, NodeType.GCP_SERVICE_ACCOUNT,
                                  NodeType.K8S_SERVICE_ACCOUNT]:
                
                # Calculate effective permissions
                permissions = self._get_effective_permissions(node_id)
                
                # Check for admin access
                admin_perms = [p for p in permissions if 'admin' in p.lower() or '*' in p]
                if admin_perms and not self._is_justified(node_id, admin_perms):
                    findings.append({
                        'finding_id': f"ciem_admin_{node.node_id}",
                        'type': 'EXCESSIVE_ADMIN',
                        'identity': node_id,
                        'identity_name': node.name,
                        'permissions': admin_perms,
                        'severity': 'critical',
                        'recommendation': 'Remove admin permissions or justify with break-glass procedure'
                    })
                
                # Check for unused permissions
                unused = self._find_unused_permissions(node_id)
                if unused:
                    findings.append({
                        'finding_id': f"ciem_unused_{node.node_id}",
                        'type': 'UNUSED_PERMISSIONS',
                        'identity': node_id,
                        'identity_name': node.name,
                        'unused_permissions': unused[:20],  # Limit
                        'severity': 'medium',
                        'recommendation': 'Remove unused permissions following least privilege'
                    })
                
                # Check for risky combinations
                risky = self._find_risky_combinations(node_id, permissions)
                for combo in risky:
                    findings.append({
                        'finding_id': f"ciem_combo_{node.node_id}_{hashlib.md5(str(combo).encode()).hexdigest()[:8]}",
                        'type': 'RISKY_COMBINATION',
                        'identity': node_id,
                        'identity_name': node.name,
                        'permissions': combo,
                        'severity': 'high',
                        'recommendation': 'Separate duties or add guardrails'
                    })
        
        return findings
    
    def _get_effective_permissions(self, node_id: str) -> List[str]:
        """Get all effective permissions for an identity."""
        permissions = []
        visited = set()
        
        def traverse(current: str):
            if current in visited:
                return
            visited.add(current)
            
            for edge in self.graph.edges.get(current, []):
                if edge.edge_type in [EdgeType.HAS_PERMISSION, EdgeType.GRANTS_ACCESS,
                                      EdgeType.CAN_READ, EdgeType.CAN_WRITE,
                                      EdgeType.CAN_DELETE, EdgeType.CAN_ADMIN]:
                    permissions.append(edge.edge_type.value)
                traverse(edge.target)
        
        traverse(node_id)
        return permissions
    
    def _is_justified(self, node_id: str, admin_perms: List[str]) -> bool:
        """Check if admin permissions are justified."""
        node = self.graph.nodes.get(node_id)
        if not node:
            return False
        
        # Check for break-glass tags
        return node.properties.get('break_glass', False) or node.properties.get('justified_admin', False)
    
    def _find_unused_permissions(self, node_id: str) -> List[str]:
        """Find unused permissions (simplified - would need CloudTrail/access logs in reality)."""
        # In real implementation, would check CloudTrail/Cloud Audit logs
        # For now, return empty
        return []
    
    def _find_risky_combinations(self, node_id: str, permissions: List[str]) -> List[List[str]]:
        """Find risky permission combinations."""
        risky = []
        
        # Define risky combos
        risky_combos = [
            {'s3:PutObject', 'iam:PassRole'},  # Can upload code and pass role to execute
            {'ec2:RunInstances', 'iam:PassRole'},  # Can launch instances with any role
            {'lambda:CreateFunction', 'iam:PassRole'},  # Can create lambda with any role
            {'iam:CreateUser', 'iam:AttachUserPolicy'},  # Can create users and grant permissions
            {'kms:Decrypt', 'kms:Encrypt'},  # Full key control
        ]
        
        perm_set = set(permissions)
        for combo in risky_combos:
            if combo.issubset(perm_set):
                risky.append(list(combo))
        
        return risky


class KSPMAnalyzer:
    """Kubernetes Security Posture Management."""
    
    def __init__(self, graph: AttackGraph):
        self.graph = graph
    
    def analyze(self) -> List[Dict]:
        """Analyze Kubernetes security posture."""
        findings = []
        
        # Check for privileged pods
        for node_id, node in self.graph.nodes.items():
            if node.node_type == NodeType.K8S_POD:
                props = node.properties
                
                if props.get('privileged'):
                    findings.append({
                        'finding_id': f"kspm_privileged_{node.node_id}",
                        'type': 'PRIVILEGED_POD',
                        'resource': node.node_id,
                        'severity': 'critical',
                        'message': 'Pod runs in privileged mode',
                        'recommendation': 'Remove privileged flag, use specific capabilities instead'
                    })
                
                if props.get('host_network'):
                    findings.append({
                        'finding_id': f"kspm_host_net_{node.node_id}",
                        'type': 'HOST_NETWORK',
                        'resource': node.node_id,
                        'severity': 'high',
                        'message': 'Pod uses host network namespace',
                        'recommendation': 'Remove hostNetwork unless absolutely necessary'
                    })
                
                if props.get('host_pid'):
                    findings.append({
                        'finding_id': f"kspm_host_pid_{node.node_id}",
                        'type': 'HOST_PID',
                        'resource': node.node_id,
                        'severity': 'high',
                        'message': 'Pod uses host PID namespace',
                        'recommendation': 'Remove hostPID unless absolutely necessary'
                    })
                
                if props.get('capabilities'):
                    dangerous_caps = ['SYS_ADMIN', 'SYS_MODULE', 'SYS_RAWIO', 'CAP_DAC_OVERRIDE', 'CAP_SYS_PTRACE']
                    for cap in props.get('capabilities', []):
                        if cap in dangerous_caps:
                            findings.append({
                                'finding_id': f"kspm_cap_{node.node_id}_{cap}",
                                'type': 'DANGEROUS_CAPABILITY',
                                'resource': node.node_id,
                                'capability': cap,
                                'severity': 'high',
                                'message': f'Pod has dangerous capability: {cap}',
                                'recommendation': f'Drop {cap} capability'
                            })
                
                if not props.get('read_only_root_fs', False):
                    findings.append({
                        'finding_id': f"kspm_ro_fs_{node.node_id}",
                        'type': 'WRITABLE_ROOT_FS',
                        'resource': node.node_id,
                        'severity': 'medium',
                        'message': 'Pod root filesystem is writable',
                        'recommendation': 'Set readOnlyRootFilesystem: true'
                    })
                
                if props.get('run_as_user') == 0:
                    findings.append({
                        'finding_id': f"kspm_root_{node.node_id}",
                        'type': 'RUNS_AS_ROOT',
                        'resource': node.node_id,
                        'severity': 'high',
                        'message': 'Pod runs as root user (UID 0)',
                        'recommendation': 'Set runAsNonRoot: true and runAsUser to non-zero'
                    })
        
        # Check RBAC issues
        for node_id, node in self.graph.nodes.items():
            if node.node_type == NodeType.K8S_ROLE or node.node_type == NodeType.K8S_CLUSTER_ROLE:
                rules = node.properties.get('rules', [])
                for rule in rules:
                    if '*' in rule.get('resources', []) and '*' in rule.get('verbs', []):
                        findings.append({
                            'finding_id': f"kspm_wildcard_{node.node_id}",
                            'type': 'WILDCARD_PERMISSIONS',
                            'resource': node.node_id,
                            'severity': 'critical',
                            'message': 'Role has wildcard permissions (* on * resources)',
                            'recommendation': 'Restrict to specific resources and verbs'
                        })
        
        # Check for service accounts with excessive permissions
        for node_id, node in self.graph.nodes.items():
            if node.node_type == NodeType.K8S_SERVICE_ACCOUNT:
                # Check bindings
                bindings = self._get_bindings(node_id)
                for binding in bindings:
                    role = self.graph.nodes.get(binding.target)
                    if role and role.node_type in [NodeType.K8S_ROLE, NodeType.K8S_CLUSTER_ROLE]:
                        rules = role.properties.get('rules', [])
                        for rule in rules:
                            if '*' in rule.get('resources', []) and '*' in rule.get('verbs', []):
                                findings.append({
                                    'finding_id': f"kspm_sa_admin_{node.node_id}",
                                    'type': 'SERVICE_ACCOUNT_CLUSTER_ADMIN',
                                    'service_account': node_id,
                                    'role': role.node_id,
                                    'severity': 'critical',
                                    'message': 'Service account bound to cluster-admin equivalent role',
                                    'recommendation': 'Use least privilege roles for service accounts'
                                })
        
        return findings
    
    def _get_bindings(self, sa_id: str) -> List:
        bindings = []
        for edge in self.graph.edges.get(sa_id, []):
            if edge.edge_type == EdgeType.BINDS_TO:
                bindings.append(edge)
        return bindings


def create_attack_graph(config: Dict = None) -> AttackGraph:
    return AttackGraph(config)


def create_aws_graph_builder(graph: AttackGraph) -> AWSGraphBuilder:
    return AWSGraphBuilder(graph)


def create_k8s_graph_builder(graph: AttackGraph) -> K8SGraphBuilder:
    return K8SGraphBuilder(graph)


def create_ciem_analyzer(graph: AttackGraph) -> CIEMAnalyzer:
    return CIEMAnalyzer(graph)


def create_kspm_analyzer(graph: AttackGraph) -> KSPMAnalyzer:
    return KSPMAnalyzer(graph)