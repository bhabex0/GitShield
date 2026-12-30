"""
ML-Enhanced Detection Module for GitShield.
Integrates ML models for anomaly detection, secret classification, and threat scoring.
"""

import re
import json
import pickle
import hashlib
import asyncio
import logging
import subprocess
import time
import numpy as np
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional, Tuple, Callable
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict
from enum import Enum

# Import PatternManager from patterns module
from security_audit.detection.patterns import PatternManager
from security_audit.detection.custom_rules import CustomRuleEngine

logger = logging.getLogger(__name__)


class MLModelType(str, Enum):
    """Types of ML models supported."""
    ISOLATION_FOREST = "isolation_forest"
    RANDOM_FOREST = "random_forest"
    GRADIENT_BOOSTING = "gradient_boosting"
    NEURAL_NETWORK = "neural_network"
    BERT_EMBEDDING = "bert_embedding"
    SENTENCE_TRANSFORMER = "sentence_transformer"
    CUSTOM = "custom"


class ThreatCategory(str, Enum):
    """Threat categories for ML classification."""
    SECRET_LEAK = "secret_leak"
    CREDENTIAL_THEFT = "credential_theft"
    CODE_INJECTION = "code_injection"
    DATA_EXFILTRATION = "data_exfiltration"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    INSIDER_THREAT = "insider_threat"
    MALWARE = "malware"
    PHISHING = "phishing"
    CRYPTO_MINING = "crypto_mining"
    UNKNOWN = "unknown"


@dataclass
class MLFeatureVector:
    """Feature vector for ML model input."""
    # Code features
    code_length: float = 0.0
    line_count: int = 0
    char_entropy: float = 0.0
    token_count: int = 0
    unique_tokens: int = 0
    avg_token_length: float = 0.0
    max_token_length: int = 0
    special_char_ratio: float = 0.0
    uppercase_ratio: float = 0.0
    digit_ratio: float = 0.0
    symbol_ratio: float = 0.0
    
    # Pattern features
    pattern_matches: int = 0
    regex_matches: int = 0
    keyword_count: int = 0
    
    # Structural features
    has_imports: bool = False
    has_functions: bool = False
    has_classes: bool = False
    has_comments: bool = False
    nesting_depth: int = 0
    cyclomatic_complexity: int = 0
    
    # Context features
    file_extension_risk: float = 0.0
    path_risk: float = 0.0
    repo_risk: float = 0.0
    author_risk: float = 0.0
    
    # Temporal features
    time_since_last_commit: float = 0.0
    commit_frequency: float = 0.0
    author_commit_count: int = 0
    
    # Network/Context features
    ip_reputation_score: float = 0.0
    geo_anomaly_score: float = 0.0
    time_anomaly_score: float = 0.0
    
    def to_array(self) -> np.ndarray:
        """Convert to numpy array for model input."""
        return np.array([
            self.code_length, self.line_count, self.char_entropy, self.token_count,
            self.unique_tokens, self.avg_token_length, self.max_token_length,
            self.special_char_ratio, self.uppercase_ratio, self.digit_ratio,
            self.symbol_ratio, self.pattern_matches, self.regex_matches,
            self.keyword_count, float(self.has_imports), float(self.has_functions),
            float(self.has_classes), float(self.has_comments), self.nesting_depth,
            self.cyclomatic_complexity, self.file_extension_risk, self.path_risk,
            self.repo_risk, self.author_risk, self.time_since_last_commit,
            self.commit_frequency, float(self.author_commit_count),
            self.ip_reputation_score, self.geo_anomaly_score, self.time_anomaly_score
        ], dtype=np.float32)
    
    @classmethod
    def feature_names(cls) -> List[str]:
        """Get feature names for interpretability."""
        return [
            "code_length", "line_count", "char_entropy", "token_count",
            "unique_tokens", "avg_token_length", "max_token_length",
            "special_char_ratio", "uppercase_ratio", "digit_ratio",
            "symbol_ratio", "pattern_matches", "regex_matches",
            "keyword_count", "has_imports", "has_functions",
            "has_classes", "has_comments", "nesting_depth",
            "cyclomatic_complexity", "file_extension_risk", "path_risk",
            "repo_risk", "author_risk", "time_since_last_commit",
            "commit_frequency", "author_commit_count",
            "ip_reputation_score", "geo_anomaly_score", "time_anomaly_score"
        ]


@dataclass
class MLThreatPrediction:
    """ML model prediction result."""
    threat_category: ThreatCategory
    confidence: float
    severity_score: float  # 0-100
    anomaly_score: float
    feature_importance: Dict[str, float]
    explanation: str
    model_version: str
    inference_time_ms: float
    feature_vector: MLFeatureVector = None


@dataclass
class MLModelConfig:
    """Configuration for ML model."""
    model_type: MLModelType
    model_path: str
    threshold: float = 0.5
    feature_names: List[str] = None
    class_names: List[str] = None
    input_dim: int = 30
    hyperparameters: Dict[str, Any] = None
    preprocessing: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.feature_names is None:
            self.feature_names = MLFeatureVector.feature_names()
        if self.class_names is None:
            self.class_names = [c.value for c in ThreatCategory]


class MLDetector:
    """
    ML-enhanced detection for GitShield.
    Provides anomaly detection, threat classification, and risk scoring.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.models: Dict[str, Any] = {}
        self.scalers: Dict[str, Any] = {}
        self.encoders: Dict[str, Any] = {}
        self.feature_extractors: Dict[str, Callable] = {}
        self.model_configs: Dict[str, MLModelConfig] = {}
        self.is_trained = False
        self.feature_names = MLFeatureVector.feature_names()
        self._load_models()
    
    def _load_models(self):
        """Load pre-trained models."""
        model_dir = Path(self.config.get("model_dir", "./models"))
        if not model_dir.exists():
            logger.warning(f"Model directory not found: {model_dir}")
            return
        
        # Try to load each model
        for model_file in model_dir.glob("*.pkl"):
            try:
                with open(model_file, "rb") as f:
                    model_data = pickle.load(f)
                model_name = model_file.stem
                self.models[model_name] = pickle.load(model_file)
                logger.info(f"Loaded model: {model_name}")
            except Exception as e:
                logger.warning(f"Failed to load model {model_file}: {e}")
    
    def register_model(self, name: str, model: Any, config: MLModelConfig):
        """Register a new ML model."""
        self.models[name] = model
        self.model_configs[name] = config
        logger.info(f"Registered model: {name}")
    
    def extract_features(self, code: str, context: Dict[str, Any] = None) -> MLFeatureVector:
        """Extract features from code for ML inference."""
        features = MLFeatureVector()
        context = context or {}
        
        # Code features
        features.code_length = len(code)
        features.line_count = code.count('\n') + 1
        features.char_entropy = self._calculate_entropy(code)
        features.token_count = len(code.split())
        
        # Tokenize
        tokens = re.findall(r'\b\w+\b|[^\w\s]', code)
        features.token_count = len(tokens)
        features.unique_tokens = len(set(tokens))
        if tokens:
            features.avg_token_length = np.mean([len(t) for t in tokens])
            features.max_token_length = max(len(t) for t in tokens)
        
        # Character ratios
        total_chars = len(code)
        if total_chars > 0:
            features.special_char_ratio = len(re.findall(r'[^\w\s]', code)) / total_chars
            features.uppercase_ratio = len(re.findall(r'[A-Z]', code)) / total_chars
            features.digit_ratio = len(re.findall(r'\d', code)) / total_chars
            features.symbol_ratio = len(re.findall(r'[^\w\s]', code)) / total_chars
        
        # Pattern matches
        features.pattern_matches = len(re.findall(r'(?i)(password|secret|token|key|credential|api[_-]?key|secret)', code))
        features.regex_matches = len(re.findall(r'[A-Za-z0-9+/=]{32,}', code))
        
        # Keywords
        keywords = ['password', 'secret', 'token', 'key', 'credential', 'api', 'token', 'auth', 'secret', 'key']
        features.keyword_count = sum(1 for kw in keywords if kw.lower() in code.lower())
        
        # Structural features
        features.has_imports = bool(re.search(r'^(?:import|from|require|include|use)\s', code, re.MULTILINE))
        features.has_functions = bool(re.search(r'(?:function|def|func|fn)\s+\w+\s*\(', code))
        features.has_classes = bool(re.search(r'(?:class|struct|interface)\s+\w+', code))
        features.has_comments = bool(re.search(r'(//|#|/\*|<!--)', code))
        
        # Nesting depth (approximate)
        features.nesting_depth = max(code.count('{') - code.count('}'), code.count('(') - code.count(')'), 0)
        
        # Cyclomatic complexity (simplified)
        features.cyclomatic_complexity = len(re.findall(r'\b(?:if|else|elif|for|while|switch|case|catch|finally|try|except|else\s+if)\b', code)) + 1
        
        # File extension risk
        ext = Path(context.get('file_path', '')).suffix.lower()
        risk_map = {
            '.env': 1.0, '.env.production': 1.0,
            '.pem': 0.9, '.key': 0.9, '.p12': 0.9, '.pfx': 0.9,
            '.env.local': 0.8,  # dedup (audit 2026-12-30, F601): the earlier
            # '.env.local': 1.0 entry was shadowed by this one - 0.8 was and
            # remains the effective risk value, so behavior is unchanged.
            '.tf': 0.7, '.tfvars': 0.8, '.hcl': 0.7,
            '.yaml': 0.6, '.yml': 0.6, '.json': 0.5,
            '.py': 0.4, '.js': 0.4, '.ts': 0.4,
            '.java': 0.3, '.go': 0.3, '.rb': 0.3,
        }
        features.file_extension_risk = risk_map.get(ext, 0.1)
        
        # Path risk
        path = context.get('file_path', '').lower()
        risk_paths = ['.env', 'secret', 'secret', 'credential', 'key', 'token', 'password', 'secret', 'private', 'cert', 'key']
        features.path_risk = 1.0 if any(r in path for r in risk_paths) else 0.0
        
        # Context features
        features.repo_risk = context.get('repo_risk', 0.0)
        features.author_risk = context.get('author_risk', 0.0)
        features.ip_reputation_score = context.get('ip_reputation', 0.0)
        features.geo_anomaly_score = context.get('geo_anomaly', 0.0)
        features.time_anomaly_score = context.get('time_anomaly', 0.0)
        
        return features
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0
        freq = defaultdict(int)
        for char in text:
            freq[char] += 1
        length = len(text)
        entropy = -sum((count/length) * np.log2(count/length) for count in freq.values())
        return entropy
    
    def predict(self, code: str, context: Dict[str, Any] = None, model_name: str = "default") -> MLThreatPrediction:
        """Run ML inference on code."""
        start_time = time.time()
        
        # Extract features
        features = self.extract_features(code, context)
        
        # Get model
        model = self.models.get(model_name)
        if model is None:
            # Use rule-based fallback
            return self._rule_based_prediction(code, context)
        
        # Prepare features
        X = features.to_array().reshape(1, -1)
        
        # Scale if scaler exists
        if model_name in self.scalers:
            X = self.scalers[model_name].transform(X)
        
        # Predict
        try:
            if hasattr(model, 'predict_proba'):
                probs = model.predict_proba(X)[0]
                pred_idx = np.argmax(probs)
                confidence = float(probs[pred_idx])
            else:
                pred = model.predict(X)[0]
                pred_idx = pred if isinstance(pred, int) else 0
                confidence = 0.8
            
            threat_category = ThreatCategory(list(ThreatCategory)[pred_idx].value) if pred_idx < len(ThreatCategory) else ThreatCategory.UNKNOWN
            
            # Calculate severity score
            severity_score = confidence * 100
            
            # Anomaly score (if available)
            anomaly_score = 0.0
            if hasattr(model, 'decision_function'):
                try:
                    anomaly_score = float(model.decision_function(features.to_array().reshape(1, -1))[0])
                except:
                    pass
            
            # Feature importance
            feature_importance = {}
            if hasattr(model, 'feature_importances_'):
                importances = model.feature_importances_
                feature_names = MLFeatureVector.feature_names()
                for i, imp in enumerate(importances):
                    if i < len(feature_names):
                        feature_importance[feature_names[i]] = float(imp)
            
            # Generate explanation
            explanation = self._generate_explanation(features, threat_category, confidence)
            
            return MLThreatPrediction(
                threat_category=threat_category,
                confidence=float(confidence),
                severity_score=severity_score,
                anomaly_score=float(anomaly_score),
                feature_importance=feature_importance,
                explanation=explanation,
                model_version=self.config.get("model_version", "1.0"),
                inference_time_ms=(time.time() - start_time) * 1000,
                feature_vector=features
            )
        except Exception as e:
            logger.error(f"ML prediction failed: {e}")
            return self._rule_based_prediction(code, context)
    
    def _rule_based_prediction(self, code: str, context: Dict[str, Any] = None) -> MLThreatPrediction:
        """Fallback rule-based prediction when ML model unavailable."""
        features = self.extract_features(code, context)
        
        # Simple rule-based scoring
        score = 0.0
        category = ThreatCategory.UNKNOWN
        
        # Check for secrets
        if features.pattern_matches > 0 or features.regex_matches > 0:
            score += 50
            category = ThreatCategory.SECRET_LEAK
        
        # Check for high entropy
        if features.char_entropy > 4.5:
            score += 30
            if category == ThreatCategory.UNKNOWN:
                category = ThreatCategory.SECRET_LEAK
        
        # Check for code injection patterns
        injection_patterns = [
            r'(?i)(union\s+select|drop\s+table|insert\s+into|delete\s+from)',
            r'(?i)(<script|javascript:|onload=|onerror=)',
            r'(?i)(eval\(|exec\(|system\()',
        ]
        for pattern in injection_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                score += 40
                category = ThreatCategory.CODE_INJECTION
                break
        
        # Check for path traversal
        if re.search(r'\.\./|\.\.\\', code):
            score += 30
            category = ThreatCategory.DATA_EXFILTRATION
        
        # Normalize score
        severity_score = min(score, 100)
        confidence = min(score / 100, 1.0)
        
        return MLThreatPrediction(
            threat_category=category,
            confidence=confidence,
            severity_score=severity_score,
            anomaly_score=0.0,
            feature_importance={},
            explanation=f"Rule-based analysis: {category.value} (score: {severity_score:.1f})",
            model_version="rule-based-v1",
            inference_time_ms=0,
            feature_vector=features
        )
    
    def _generate_explanation(self, features: MLFeatureVector, category: ThreatCategory, confidence: float) -> str:
        """Generate human-readable explanation."""
        parts = []
        
        if features.pattern_matches > 0:
            parts.append(f"Detected {features.pattern_matches} secret patterns")
        if features.regex_matches > 0:
            parts.append(f"Found {features.regex_matches} high-entropy strings")
        if features.char_entropy > 4.5:
            parts.append(f"High entropy ({features.char_entropy:.2f})")
        if features.keyword_count > 0:
            parts.append(f"Found {features.keyword_count} sensitive keywords")
        if features.special_char_ratio > 0.3:
            parts.append("High special character ratio")
        
        explanation = f"ML Model Prediction: {category.value} (confidence: {confidence:.2f}). "
        explanation += "; ".join(parts) if parts else "No specific indicators found"
        
        return explanation
    
    async def analyze_file(self, file_path: str, content: str, context: Dict[str, Any] = None) -> List[MLThreatPrediction]:
        """Analyze a file with multiple models."""
        context = context or {}
        context['file_path'] = file_path
        
        predictions = []
        
        # Run all available models
        for model_name in self.models:
            pred = self.predict(content, context, model_name)
            predictions.append(pred)
        
        return predictions
    
    def train_model(self, training_data: List[Tuple[str, str]], model_name: str = "custom", model_type: MLModelType = MLModelType.RANDOM_FOREST):
        """Train a new model on labeled data."""
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.preprocessing import StandardScaler
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import classification_report
        
        logger.info(f"Training {model_type.value} model: {model_name}")
        
        # Extract features and labels
        X = []
        y = []
        
        for code, label in training_data:
            features = self.extract_features(code)
            X.append(features.to_array())
            y.append(label)
        
        X = np.array(X)
        y = np.array(y)
        
        # Split
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        
        # Scale
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        # Train
        if model_type == MLModelType.RANDOM_FOREST:
            model = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
        elif model_type == MLModelType.GRADIENT_BOOSTING:
            from sklearn.ensemble import GradientBoostingClassifier
            model = GradientBoostingClassifier(n_estimators=100, max_depth=5, random_state=42)
        elif model_type == MLModelType.ISOLATION_FOREST:
            from sklearn.ensemble import IsolationForest
            model = IsolationForest(contamination=0.1, random_state=42)
        else:
            raise ValueError(f"Unsupported model type: {model_type}")
        
        model.fit(X_train_scaled, y_train)
        
        # Evaluate
        y_pred = model.predict(X_test_scaled)
        report = classification_report(y_test, y_pred)
        logger.info(f"Model {model_name} trained:\n{report}")
        
        # Save
        self.models[model_name] = model
        self.scalers[model_name] = scaler
        self.model_configs[model_name] = MLModelConfig(
            model_type=model_type,
            model_path=f"./models/{model_name}.pkl",
            feature_names=self.feature_names
        )
        
        # Save to disk
        model_dir = Path(self.config.get("model_dir", "./models"))
        model_dir.mkdir(parents=True, exist_ok=True)
        with open(model_dir / f"{model_name}.pkl", "wb") as f:
            pickle.dump({
                'model': model,
                'scaler': scaler,
                'config': self.model_configs[model_name]
            }, f)
        
        self.is_trained = True
        logger.info(f"Model {model_name} trained and saved")
        return report


# ============================================================
# GIT HISTORY ANALYZER
# ============================================================

class GitHistoryAnalyzer:
    """Analyzes Git history for suspicious patterns."""
    
    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)
        self._validate_repo()
    
    def _validate_repo(self):
        if not (self.repo_path / ".git").exists():
            raise ValueError(f"Not a Git repository: {self.repo_path}")
    
    def get_commit_history(self, file_path: Optional[str] = None, max_commits: int = 1000) -> List[Dict[str, Any]]:
        """Get commit history for a file or entire repo."""
        cmd = ["git", "log", "--pretty=format:%H|%an|%ae|%ad|%s", "--date=iso"]
        if file_path:
            cmd.append("--")
            cmd.append(file_path)
        cmd.append(f"-{max_commits}")
        
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        commits = []
        
        for line in result.stdout.strip().split('\n'):
            if not line:
                continue
            parts = line.split('|', 4)
            if len(parts) == 5:
                commits.append({
                    'hash': parts[0],
                    'author': parts[1],
                    'email': parts[2],
                    'date': parts[3],
                    'message': parts[4]
                })
        return commits
    
    def get_file_history(self, file_path: str) -> List[Dict[str, Any]]:
        """Get detailed history for a specific file."""
        cmd = ["git", "log", "--pretty=format:%H|%an|%ae|%ad|%s", "--date=iso", "--follow", "--", file_path]
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        
        history = []
        for line in result.stdout.strip().split('\n'):
            if not line:
                continue
            parts = line.split('|', 4)
            if len(parts) == 5:
                history.append({
                    'commit_hash': parts[0],
                    'author': parts[1],
                    'email': parts[2],
                    'date': parts[3],
                    'message': parts[4]
                })
        return history
    
    def get_file_blame(self, file_path: str) -> List[Dict[str, Any]]:
        """Get git blame for a file."""
        cmd = ["git", "blame", "-w", "--", file_path]
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        
        blame = []
        for line in result.stdout.strip().split('\n'):
            if not line:
                continue
            # Parse git blame output
            match = re.match(r'^([a-f0-9]+)\s+\((.*?)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[\+\-]\d{4}\s+(\d+)\)\s*(.*)', line)
            if match:
                blame.append({
                    'commit': match.group(1),
                    'author': match.group(2),
                    'line_number': int(match.group(3)),
                    'content': match.group(4)
                })
        return blame
    
    def get_contributors(self, file_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get list of contributors with statistics."""
        cmd = ["git", "shortlog", "-sne"]
        if file_path:
            cmd.append("--")
            cmd.append(file_path)
        
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        
        contributors = []
        for line in result.stdout.strip().split('\n'):
            if not line:
                continue
            match = re.match(r'\s*(\d+)\s+(.+?)\s+<(.+)>', line)
            if match:
                contributors.append({
                    'commit_count': int(match.group(1)),
                    'name': match.group(2),
                    'email': match.group(3)
                })
        return contributors
    
    def detect_suspicious_commits(self, max_commits: int = 1000) -> List[Dict[str, Any]]:
        """Detect potentially suspicious commits."""
        commits = self.get_commit_history(max_commits=max_commits)
        suspicious = []
        
        for commit in commits:
            # Check for suspicious patterns in commit message
            msg = commit['message'].lower()
            
            # Check for suspicious patterns
            suspicious_patterns = [
                (r'remove|delete|clean.*secret|remove.*key|delete.*key|clean.*credential', 'credential_cleanup'),
                (r'fix.*leak|fix.*exposure|remove.*leak', 'leak_remediation'),
                (r'temp|temp|tmp|test|debug|poc|poc|exploit', 'suspicious_commit'),
                (r'force.?push|--force', 'force_push'),
                (r'reset.*hard|rebase.*-i|amend', 'history_rewrite'),
            ]
            
            for pattern, category in suspicious_patterns:
                if re.search(pattern, commit['message'], re.IGNORECASE):
                    return {
                        'commit_hash': commit['hash'],
                        'author': commit['author'],
                        'email': commit['email'],
                        'date': commit['date'],
                        'message': commit['message'],
                        'category': category
                    }
        
        return suspicious
    
    def find_secret_history(self, pattern: str, file_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Find commits that introduced/removed a specific pattern."""
        cmd = ["git", "log", "-p", "-S", pattern, "--pretty=format:%H|%an|%ae|%ad|%s", "--date=iso"]
        if file_path:
            cmd.append("--")
            cmd.append(file_path)
        
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        
        results = []
        current_commit = None
        
        for line in result.stdout.split('\n'):
            if line.startswith('commit '):
                # Parse commit header
                pass
            # Simplified - in production, parse the full git log -p output
        
        return []
    
    def get_staged_files(self) -> List[str]:
        """Get list of staged files."""
        cmd = ["git", "diff", "--cached", "--name-only"]
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        return [f for f in result.stdout.strip().split('\n') if f]
    
    def get_unstaged_files(self) -> List[str]:
        """Get list of unstaged changed files."""
        cmd = ["git", "diff", "--name-only"]
        result = subprocess.run(cmd, cwd=self.repo_path, capture_output=True, text=True)
        return [f for f in result.stdout.strip().split('\n') if f]


# ============================================================
# STAGED FILE ANALYZER
# ============================================================

class StagedFileAnalyzer:
    """Analyzes staged files for pre-commit scanning."""
    
    def __init__(self, repo_path: str, detector: Any = None):
        self.repo_path = Path(repo_path)
        self.detector = detector
        self.git = GitHistoryAnalyzer(repo_path)
    
    def get_staged_changes(self) -> Dict[str, str]:
        """Get staged file contents."""
        staged = self.git.get_staged_files()
        changes = {}
        
        for file_path in staged:
            full_path = self.repo_path / file_path
            if full_path.exists() and full_path.is_file():
                try:
                    with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                        changes[file_path] = f.read()
                except Exception as e:
                    logger.warning(f"Could not read {file_path}: {e}")
        
        return changes
    
    def analyze_staged(self) -> Dict[str, Any]:
        """Analyze all staged files for secrets/issues."""
        changes = self.get_staged_changes()
        results = {
            'files_scanned': len(changes),
            'findings': [],
            'blocked_files': [],
            'warnings': []
        }
        
        for file_path, content in changes.items():
            # Use detector if available
            if self.detector:
                findings = self.detector.detect_secrets(content)
                for finding in findings:
                    finding['file'] = file_path
                    results['findings'].append(finding)
                    if finding.get('severity') in ['critical', 'high']:
                        results['blocked_files'].append(file_path)
            else:
                # Fallback to pattern matching
                pass
        
        return results
    
    def scan_staged_for_secrets(self) -> List[Dict[str, Any]]:
        """Scan staged files specifically for secrets."""
        changes = self.get_staged_changes()
        findings = []
        
        # Common secret patterns for staged files
        secret_patterns = [
            (r'(?i)(aws[_-]?access[_-]?key|aws[_-]?secret[_-]?key)\s*[:=]\s*[\'"]?([A-Za-z0-9/+=]{20,})[\'"]?', 'AWS Credentials'),
            (r'(?i)(?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9]{36,}', 'GitHub Token'),
            (r'(?i)sk_live_[a-zA-Z0-9]{24}', 'Stripe Secret Key'),
            (r'(?i)sk_test_[a-zA-Z0-9]{24}', 'Stripe Test Key'),
            (r'(?i)ghp_[a-zA-Z0-9]{36}', 'GitHub PAT'),
            (r'(?i)glpat-[a-zA-Z0-9_\-]{20}', 'GitLab PAT'),
            (r'(?i)xoxb-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24}', 'Slack Bot Token'),
            (r'(?i)xoxp-[0-9]{10,}-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24}', 'Slack User Token'),
        ]
        
        for file_path, content in self.get_staged_changes().items():
            for pattern, label in secret_patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE)
                for match in matches:
                    line_no = content[:match.start()].count('\n') + 1
                    findings.append({
                        'file': file_path,
                        'line': line_no,
                        'type': label,
                        'severity': 'critical',
                        'match': match.group()[:100],
                        'rule': 'staged_secret_detection'
                    })
        
        return findings


# ============================================================
# ENHANCED DETECTION ENGINE (Integrating all components)
# ============================================================

class EnhancedDetectionEngine:
    """
    Enhanced Detection Engine combining all detection capabilities:
    - 2000+ regex patterns
    - Custom rules engine
    - ML model inference
    - Git history analysis
    - Staged file analysis
    - Custom script alerts
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        
        # Initialize components
        self.pattern_manager = PatternManager()
        self.custom_rules_engine = CustomRuleEngine()
        self.ml_detector = MLDetector(self.config.get('ml', {}))
        self.git_analyzer = None
        self.staged_analyzer = None
        
        # Initialize git analyzer if repo path provided
        repo_path = self.config.get('repo_path')
        if repo_path:
            try:
                self.git_analyzer = GitHistoryAnalyzer(repo_path)
                self.staged_analyzer = StagedFileAnalyzer(repo_path)
            except Exception as e:
                logger.warning(f"Could not initialize git analyzer: {e}")
        
        # Load custom rules
        self._load_custom_rules()
        
        # Alerting
        self.alert_handlers: List[Callable] = []
        self.custom_alert_scripts: Dict[str, str] = {}
        
        logger.info("Enhanced Detection Engine initialized")
    
    def _load_custom_rules(self):
        """Load custom rules from config."""
        rules_dir = Path(self.config.get('custom_rules_path', './custom_rules'))
        if rules_dir.exists():
            for rule_file in rules_dir.glob("*.json"):
                try:
                    self.custom_rules_engine.import_rules(str(rule_file))
                except Exception as e:
                    logger.warning(f"Failed to load custom rules from {rule_file}: {e}")
    
    def add_alert_handler(self, handler: Callable):
        """Add an alert handler."""
        self.alert_handlers.append(handler)
    
    def add_custom_alert_script(self, name: str, script: str):
        """Register a custom alert script."""
        self.custom_alert_scripts[name] = script
    
    async def detect(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run all detection methods on an event."""
        detections = []
        
        # Extract content from event
        content = event.get('content', '')
        file_path = event.get('file_path', '')
        context = {
            'file_path': file_path,
            'repo_path': self.config.get('repo_path'),
            'author': event.get('author'),
            'repository': event.get('repository'),
            'ip_hash': event.get('ip_hash'),
            'repo_risk': 0.5,
            'author_risk': 0.5
        }
        
        # 1. Pattern-based detection (2000+ patterns)
        pattern_detections = self._detect_patterns(content, context)
        detections.extend(pattern_detections)
        
        # 2. Custom rules
        custom_detections = self.custom_rules_engine.evaluate(
            event.get('content', ''), 
            {'event': event}
        )
        detections.extend(custom_detections)
        
        # 3. ML-based detection
        if self.ml_detector.models:
            ml_predictions = self.ml_detector.analyze_file(
                file_path=context.get('file_path', ''),
                content=content,
                context=context
            )
            for pred in ml_predictions:
                detections.append({
                    'type': 'ml_detection',
                    'threat_category': pred.threat_category.value,
                    'confidence': pred.confidence,
                    'severity_score': pred.severity_score,
                    'explanation': pred.explanation,
                    'feature_importance': pred.feature_importance,
                    'model_version': pred.model_version
                })
        
        # 3. Git history analysis (if available)
        if self.git_analyzer and file_path:
            git_findings = self._analyze_git_context(file_path, context)
            detections.extend(git_findings)
        
        # 4. Staged file analysis (for pre-commit)
        if self.staged_analyzer and context.get('is_staged'):
            staged_findings = self.staged_analyzer.scan_staged_for_secrets()
            for finding in staged_findings:
                finding['source'] = 'staged_file_analysis'
                detections.append(finding)
        
        # 5. Custom script alerts
        script_alerts = await self._run_custom_alert_scripts(context)
        detections.extend(script_alerts)
        
        # Trigger alerts
        await self._trigger_alerts(detections, context)
        
        return detections
    
    def _detect_patterns(self, content: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run 2000+ pattern detection."""
        detections = []
        
        for pattern in self.pattern_manager.get_enabled_patterns():
            try:
                compiled = self.pattern_manager.get_compiled(pattern.id)
                if not compiled:
                    continue
                
                matches = compiled.finditer(content)
                for match in matches:
                    detections.append({
                        'type': 'pattern_match',
                        'pattern_id': pattern.id,
                        'pattern_name': pattern.name,
                        'category': pattern.category.value,
                        'severity': pattern.severity.value,
                        'match': match.group()[:200],
                        'line': content[:match.start()].count('\n') + 1,
                        'column': match.start() - content.rfind('\n', 0, match.start()),
                        'confidence': pattern.confidence,
                        'context': context
                    })
            except Exception as e:
                logger.warning(f"Pattern {pattern.id} failed: {e}")
        
        return detections
    
    def _analyze_git_context(self, file_path: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze Git history for the file."""
        findings = []
        
        if not self.git_analyzer:
            return findings
        
        try:
            # Get file history
            history = self.git_analyzer.get_file_history(file_path)
            
            # Check for suspicious commits
            suspicious = self.git_analyzer.detect_suspicious_commits()
            for s in suspicious:
                findings.append({
                    'type': 'git_suspicious_commit',
                    'commit': s,
                    'severity': 'high' if s['category'] in ['credential_cleanup', 'force_push'] else 'medium'
                })
            
            # Check blame for recent changes
            blame = self.git_analyzer.get_file_blame(file_path)
            # Could add analysis of who added suspicious lines
            
        except Exception as e:
            logger.warning(f"Git analysis failed for {file_path}: {e}")
        
        return findings
    
    async def _run_custom_alert_scripts(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run custom alert scripts."""
        alerts = []
        
        for name, script in self.custom_alert_scripts.items():
            try:
                # Create a safe execution environment
                namespace = {
                    'context': context,
                    'json': json,
                    're': re,
                    'datetime': datetime,
                    'result': None
                }
                
                exec(script, namespace)
                
                if namespace.get('result'):
                    alerts.append({
                        'type': 'custom_script',
                        'script_name': name,
                        'result': namespace['result']
                    })
            except Exception as e:
                logger.error(f"Custom alert script {name} failed: {e}")
        
        return alerts
    
    async def _trigger_alerts(self, detections: List[Dict[str, Any]], context: Dict[str, Any]):
        """Trigger alert handlers."""
        for handler in self.alert_handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(detections, context)
                else:
                    handler(detections, context)
            except Exception as e:
                logger.error(f"Alert handler failed: {e}")
    
    def scan_staged_files(self) -> Dict[str, Any]:
        """Scan staged files for pre-commit hook."""
        if not self.staged_analyzer:
            return {'error': 'Git analyzer not initialized'}
        
        return self.staged_analyzer.analyze_staged()
    
    def get_git_insights(self, file_path: str) -> Dict[str, Any]:
        """Get comprehensive Git insights for a file."""
        if not self.git_analyzer:
            return {'error': 'Git analyzer not initialized'}
        
        insights = {
            'file_path': file_path,
            'history': self.git_analyzer.get_file_history(file_path)[:10],
            'blame': self.git_analyzer.get_file_blame(file_path)[:20],
            'contributors': self.git_analyzer.get_contributors(file_path),
            'suspicious_commits': self.git_analyzer.detect_suspicious_commits()[:10]
        }
        
        return insights
    
    def get_detection_stats(self) -> Dict[str, Any]:
        """Get detection engine statistics."""
        return {
            'patterns_loaded': len(self.pattern_manager.get_enabled_patterns()),
            'custom_rules': len(self.custom_rules_engine.rules),
            'ml_models_loaded': len(self.ml_detector.models),
            'git_analyzer_active': self.git_analyzer is not None,
            'staged_analyzer_active': self.staged_analyzer is not None,
            'custom_scripts': len(self.custom_alert_scripts),
            'alert_handlers': len(self.alert_handlers)
        }