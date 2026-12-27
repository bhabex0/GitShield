"""
Detection module exports for GitShield.
"""

from security_audit.detection.engine import DetectionEngine, DetectionRule, DetectionContext
from security_audit.detection.patterns import (
    SecretPattern,
    PatternSeverity,
    PatternCategory,
    PatternManager,
    PatternCompiler,
    BUILTIN_PATTERNS,
)
from security_audit.detection.custom_rules import (
    CustomRule,
    CustomRuleEngine,
    RuleAction,
    RuleSeverity,
    RuleStatus,
    TriggerType,
    RULE_TEMPLATES,
    get_rule_template,
    list_rule_templates,
    create_rule_from_template,
)
from security_audit.detection.ml_detector import (
    MLDetector,
    MLFeatureVector,
    MLThreatPrediction,
    MLModelConfig,
    MLModelType,
    ThreatCategory,
    GitHistoryAnalyzer,
    StagedFileAnalyzer,
    EnhancedDetectionEngine,
)

__all__ = [
    # Engine
    "DetectionEngine",
    "DetectionRule",
    "DetectionContext",
    
    # Patterns
    "SecretPattern",
    "PatternSeverity",
    "PatternCategory",
    "PatternManager",
    "PatternCompiler",
    "BUILTIN_PATTERNS",
    
    # Custom Rules
    "CustomRule",
    "CustomRuleEngine",
    "RuleAction",
    "RuleSeverity",
    "RuleStatus",
    "TriggerType",
    "RULE_TEMPLATES",
    "get_rule_template",
    "list_rule_templates",
    "create_rule_from_template",
    
    # ML
    "MLDetector",
    "MLFeatureVector",
    "MLThreatPrediction",
    "MLModelConfig",
    "MLModelType",
    "ThreatCategory",
    "GitHistoryAnalyzer",
    "StagedFileAnalyzer",
    "EnhancedDetectionEngine",
]

# Version
__version__ = "2.0.0"