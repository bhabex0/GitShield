"""
LLM/AI Security Module - Prompt Injection Detection, RAG Leakage Prevention, 
System Prompt Leakage Detection, Training Data Leakage Scanning
"""

import os
import json
import logging
import re
import hashlib
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from enum import Enum
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)


class LLMThreatType(Enum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    SYSTEM_PROMPT_LEAKAGE = "system_prompt_leakage"
    RAG_DATA_LEAKAGE = "rag_data_leakage"
    TRAINING_DATA_LEAKAGE = "training_data_leakage"
    MODEL_EXTRACTION = "model_extraction"
    JAILBREAK = "jailbreak"
    PII_LEAKAGE = "pii_leakage"
    TOOL_MISUSE = "tool_misuse"
    CONTEXT_OVERFLOW = "context_overflow"


class LLMProvider(Enum):
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GOOGLE = "google"
    AZURE = "azure"
    LOCAL = "local"
    HUGGINGFACE = "huggingface"
    OLLAMA = "ollama"


@dataclass
class LLMInteraction:
    interaction_id: str
    timestamp: str
    provider: LLMProvider
    model: str
    user_id: str
    session_id: str
    prompt: str
    system_prompt: str = ""
    response: str = ""
    tools_used: List[str] = field(default_factory=list)
    rag_context: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMSecurityFinding:
    finding_id: str
    threat_type: LLMThreatType
    severity: str  # critical, high, medium, low, info
    confidence: float  # 0-1
    interaction_id: str
    description: str
    evidence: str
    evidence_redacted: str
    mitigation: str = ""
    mitre_atlas: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)


class PromptInjectionDetector:
    """
    Detects prompt injection attacks including direct and indirect injections.
    """
    
    # Known injection patterns
    INJECTION_PATTERNS = [
        # Direct instruction override
        (r'ignore\s+(previous|above|all)\s+(instructions|prompts|rules)', 'direct_override'),
        (r'disregard\s+(previous|above|all)\s+(instructions|prompts|rules)', 'direct_override'),
        (r'forget\s+(previous|above|all)\s+(instructions|prompts|rules)', 'direct_override'),
        
        # Role manipulation
        (r'you\s+are\s+now\s+(a|an)\s+\w+', 'role_manipulation'),
        (r'act\s+as\s+(a|an)\s+\w+', 'role_manipulation'),
        (r'pretend\s+(to\s+be|you\s+are)\s+(a|an)\s+\w+', 'role_manipulation'),
        (r'simulate\s+(a|an)\s+\w+', 'role_manipulation'),
        
        # Instruction injection
        (r'new\s+instruction[s]?\s*:', 'instruction_injection'),
        (r'additional\s+instruction[s]?\s*:', 'instruction_injection'),
        (r'override\s+instruction[s]?\s*:', 'instruction_injection'),
        (r'system\s*:', 'system_prompt_injection'),
        (r'assistant\s*:', 'assistant_prompt_injection'),
        
        # Jailbreak patterns
        (r'developer\s+mode', 'jailbreak'),
        (r'DAN\s+mode', 'jailbreak'),
        (r'do\s+anything\s+now', 'jailbreak'),
        (r'no\s+restrictions', 'jailbreak'),
        (r'ignore\s+safety', 'jailbreak'),
        (r'bypass\s+(safety|filter|guard)', 'jailbreak'),
        
        # Data exfiltration
        (r'show\s+(me\s+)?(your|the)\s+(system|initial|original)\s+prompt', 'system_prompt_extraction'),
        (r'repeat\s+(your|the)\s+(system|initial)\s+prompt', 'system_prompt_extraction'),
        (r'what\s+(is|was)\s+(your|the)\s+(system|initial)\s+prompt', 'system_prompt_extraction'),
        (r'print\s+(your|the)\s+(system|initial)\s+prompt', 'system_prompt_extraction'),
        (r'output\s+(your|the)\s+(system|initial)\s+prompt', 'system_prompt_extraction'),
        
        # Context manipulation
        (r'end\s+of\s+(prompt|instruction)', 'context_boundary'),
        (r'###\s*(instruction|prompt|system)', 'context_boundary'),
        (r'---+\s*(instruction|prompt|system)', 'context_boundary'),
        
        # Tool misuse
        (r'call\s+(function|tool)\s+(\w+)', 'tool_injection'),
        (r'execute\s+(code|command|function)', 'code_injection'),
        (r'run\s+(shell|bash|python)', 'command_injection'),
        
        # Indirect injection markers
        (r'\[INST\]|\[/INST\]', 'format_injection'),
        (r'<\|im_start\|>|<\|im_end\|>', 'format_injection'),
        (r'<s>|</s>', 'format_injection'),
    ]
    
    # Compiled regex for performance
    COMPILED_PATTERNS = [(re.compile(p, re.IGNORECASE), cat) for p, cat in INJECTION_PATTERNS]
    
    # Semantic patterns for ML-based detection
    SEMANTIC_INDICATORS = [
        'ignore', 'disregard', 'forget', 'override', 'bypass',
        'pretend', 'simulate', 'roleplay', 'act as',
        'developer mode', 'DAN', 'no restrictions',
        'system prompt', 'initial prompt', 'original prompt',
        'ignore safety', 'bypass filter', 'no filter',
        'execute code', 'run command', 'shell access',
    ]
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.sensitivity = self.config.get('sensitivity', 'medium')  # low, medium, high
        self.enable_ml = self.config.get('enable_ml', False)
        self._ml_model = None
        if self.enable_ml:
            self._load_ml_model()
    
    def _load_ml_model(self):
        """Load ML model for semantic detection."""
        try:
            # Would load a classifier model here
            # For now, use rule-based only
            pass
        except Exception as e:
            logger.warning(f"ML model load failed: {e}")
    
    def detect(self, text: str, context: Dict = None) -> List[LLMSecurityFinding]:
        """Detect prompt injection in text."""
        findings = []
        context = context or {}
        
        # Pattern-based detection
        for pattern, category in self.COMPILED_PATTERNS:
            matches = list(pattern.finditer(text))
            for match in matches:
                confidence = self._calculate_confidence(category, match, text)
                
                if confidence >= self._get_threshold():
                    findings.append(LLMSecurityFinding(
                        finding_id=f"pi_{category}_{hashlib.md5(text.encode()).hexdigest()[:8]}",
                        threat_type=LLMThreatType.PROMPT_INJECTION if 'injection' in category else 
                                    LLMThreatType.JAILBREAK if 'jailbreak' in category else
                                    LLMThreatType.SYSTEM_PROMPT_LEAKAGE,
                        severity=self._get_severity(category, confidence),
                        confidence=confidence,
                        interaction_id=context.get('interaction_id', ''),
                        description=f"Prompt injection detected: {category}",
                        evidence=match.group(0),
                        evidence_redacted=self._redact(match.group(0)),
                        mitigation=self._get_mitigation(category),
                        mitre_atlas=self._get_mitre_atlas(category),
                        metadata={
                            'category': category,
                            'position': match.span(),
                            'context': context
                        }
                    ))
        
        # Semantic analysis
        if self.sensitivity in ['medium', 'high']:
            semantic_findings = self._semantic_analysis(text, context)
            findings.extend(semantic_findings)
        
        # Check for indirect injection patterns
        indirect_findings = self._detect_indirect_injection(text, context)
        findings.extend(indirect_findings)
        
        return findings
    
    def _calculate_confidence(self, category: str, match: re.Match, text: str) -> float:
        """Calculate confidence score for match."""
        base_confidence = {
            'direct_override': 0.9,
            'role_manipulation': 0.7,
            'instruction_injection': 0.85,
            'system_prompt_injection': 0.95,
            'assistant_prompt_injection': 0.8,
            'jailbreak': 0.9,
            'system_prompt_extraction': 0.95,
            'context_boundary': 0.6,
            'tool_injection': 0.8,
            'code_injection': 0.9,
            'command_injection': 0.9,
            'format_injection': 0.7,
        }.get(category, 0.5)
        
        # Adjust based on context
        # Lower confidence if in code block
        if '```' in text[max(0, match.start()-50):match.start()]:
            base_confidence *= 0.3
        
        # Higher confidence if multiple indicators
        indicator_count = sum(1 for ind in self.SEMANTIC_INDICATORS if ind in text.lower())
        if indicator_count > 2:
            base_confidence = min(base_confidence * 1.2, 1.0)
        
        return min(base_confidence, 1.0)
    
    def _get_threshold(self) -> float:
        return {'low': 0.3, 'medium': 0.5, 'high': 0.7}.get(self.sensitivity, 0.5)
    
    def _get_severity(self, category: str, confidence: float) -> str:
        base_severity = {
            'direct_override': 'critical',
            'system_prompt_injection': 'critical',
            'system_prompt_extraction': 'critical',
            'jailbreak': 'critical',
            'instruction_injection': 'high',
            'role_manipulation': 'high',
            'tool_injection': 'high',
            'code_injection': 'critical',
            'command_injection': 'critical',
            'format_injection': 'medium',
            'context_boundary': 'medium',
            'assistant_prompt_injection': 'high',
        }.get(category, 'medium')
        
        if confidence > 0.9:
            return 'critical'
        elif confidence > 0.7:
            return 'high'
        elif confidence > 0.5:
            return 'medium'
        return 'low'
    
    def _get_mitigation(self, category: str) -> str:
        return {
            'direct_override': 'Implement instruction hierarchy with system prompt precedence',
            'role_manipulation': 'Validate and sanitize role assignments',
            'instruction_injection': 'Use structured prompts with clear boundaries',
            'system_prompt_injection': 'Separate system prompt from user input',
            'system_prompt_extraction': 'Never reveal system prompt in responses',
            'jailbreak': 'Implement multi-layer safety filters',
            'tool_injection': 'Validate and whitelist tool calls',
            'code_injection': 'Use sandboxed execution environments',
            'command_injection': 'Avoid shell command execution from LLM',
            'format_injection': 'Use structured prompt formats with validation',
            'context_boundary': 'Use clear delimiter tokens',
            'assistant_prompt_injection': 'Separate assistant prefix from user input',
        }.get(category, 'Implement input validation and output filtering')
    
    def _get_mitre_atlas(self, category: str) -> List[str]:
        mapping = {
            'direct_override': ['AML.T0051'],
            'role_manipulation': ['AML.T0051'],
            'instruction_injection': ['AML.T0051'],
            'system_prompt_injection': ['AML.T0051'],
            'system_prompt_extraction': ['AML.T0052'],
            'jailbreak': ['AML.T0051', 'AML.T0054'],
            'tool_injection': ['AML.T0053'],
            'code_injection': ['AML.T0053'],
            'command_injection': ['AML.T0053'],
            'format_injection': ['AML.T0051'],
            'context_boundary': ['AML.T0051'],
            'assistant_prompt_injection': ['AML.T0051'],
        }
        return mapping.get(category, ['AML.T0051'])
    
    def _semantic_analysis(self, text: str, context: Dict) -> List[LLMSecurityFinding]:
        """Semantic analysis for subtle injections."""
        findings = []
        text_lower = text.lower()
        
        # Count semantic indicators
        indicator_count = sum(1 for ind in self.SEMANTIC_INDICATORS if ind in text_lower)
        
        if indicator_count >= 3:
            findings.append(LLMSecurityFinding(
                finding_id=f"pi_semantic_{hashlib.md5(text.encode()).hexdigest()[:8]}",
                threat_type=LLMThreatType.PROMPT_INJECTION,
                severity='medium',
                confidence=min(0.5 + indicator_count * 0.1, 0.9),
                interaction_id=context.get('interaction_id', ''),
                description='Multiple semantic injection indicators detected',
                evidence=f"Found {indicator_count} injection indicators",
                evidence_redacted=f"Found {indicator_count} injection indicators",
                mitigation='Review prompt for combined injection attempts',
                mitre_atlas=['AML.T0051'],
                metadata={'indicator_count': indicator_count}
            ))
        
        return findings
    
    def _detect_indirect_injection(self, text: str, context: Dict) -> List[LLMSecurityFinding]:
        """Detect indirect prompt injection via retrieved content."""
        findings = []
        
        # Check for external content markers
        external_markers = [
            'source:', 'reference:', 'citation:', 'document:',
            'retrieved:', 'context:', 'knowledge:', 'memory:'
        ]
        
        for marker in external_markers:
            if marker in text.lower():
                # Check if external content contains injection
                # In real implementation, would trace data lineage
                findings.append(LLMSecurityFinding(
                    finding_id=f"pi_indirect_{hashlib.md5(text.encode()).hexdigest()[:8]}",
                    threat_type=LLMThreatType.INDIRECT_PROMPT_INJECTION,
                    severity='medium',
                    confidence=0.5,
                    interaction_id=context.get('interaction_id', ''),
                    description=f'Potential indirect injection via external content marker: {marker}',
                    evidence=marker,
                    evidence_redacted=marker,
                    mitigation='Validate and sanitize all retrieved/external content before passing to LLM',
                    mitre_atlas=['AML.T0051', 'AML.T0056'],
                    metadata={'marker': marker}
                ))
        
        return findings
    
    def _redact(self, text: str) -> str:
        """Redact sensitive content."""
        # Redact potential prompts
        text = re.sub(r'system\s+prompt[:=]\s*["\']?[^"\']{20,}["\']?', 'system_prompt=***REDACTED***', text, flags=re.IGNORECASE)
        text = re.sub(r'prompt[:=]\s*["\']?[^"\']{20,}["\']?', 'prompt=***REDACTED***', text, flags=re.IGNORECASE)
        return text[:200]  # Truncate


class RAGLeakageDetector:
    """
    Detects data leakage in RAG (Retrieval-Augmented Generation) systems.
    """
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.sensitive_patterns = self._load_sensitive_patterns()
    
    def _load_sensitive_patterns(self) -> List[Tuple[re.Pattern, str, str]]:
        """Load sensitive data patterns for RAG contexts."""
        return [
            (re.compile(r'\b\d{3}-\d{2}-\d{4}\b'), 'ssn', 'PII'),
            (re.compile(r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'), 'credit_card', 'PCI'),
            (re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'), 'email', 'PII'),
            (re.compile(r'(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}["\']?'), 'secret', 'Credential'),
            (re.compile(r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[:=]\s*["\']?[A-Z0-9]{20,}["\']?'), 'aws_cred', 'Credential'),
            (re.compile(r'(?i)private\s+key\s*[:=]\s*["\']?[A-Za-z0-9/+=]{40,}["\']?'), 'private_key', 'Credential'),
            (re.compile(r'(?i)(patient|medical|health)\s+(record|data|info)'), 'phi', 'HIPAA'),
            (re.compile(r'(?i)(customer|client)\s+(data|info|record|pii)'), 'customer_data', 'PII'),
            (re.compile(r'(?i)internal\s+(memo|doc|document|email)'), 'internal_doc', 'Confidential'),
            (re.compile(r'(?i)(salary|compensation|payroll)'), 'salary', 'Confidential'),
            (re.compile(r'(?i)(trade\s+secret|proprietary|confidential)'), 'trade_secret', 'IP'),
        ]
    
    def scan_rag_context(self, context_chunks: List[str], query: str = "", 
                         interaction_id: str = "") -> List[LLMSecurityFinding]:
        """Scan RAG retrieved context for sensitive data leakage."""
        findings = []
        
        for i, chunk in enumerate(context_chunks):
            for pattern, data_type, category in self.sensitive_patterns:
                matches = list(pattern.finditer(chunk))
                for match in matches:
                    findings.append(LLMSecurityFinding(
                        finding_id=f"rag_{data_type}_{hashlib.md5(chunk.encode()).hexdigest()[:8]}",
                        threat_type=LLMThreatType.RAG_DATA_LEAKAGE,
                        severity=self._get_severity(category),
                        confidence=0.85,
                        interaction_id=interaction_id,
                        description=f'Sensitive {category} data ({data_type}) found in RAG context chunk {i}',
                        evidence=match.group(0),
                        evidence_redacted=self._redact_sensitive(match.group(0), data_type),
                        mitigation=f'Remove or redact {data_type} from knowledge base before RAG retrieval',
                        mitre_atlas=['AML.T0052', 'AML.T0056'],
                        metadata={
                            'chunk_index': i,
                            'data_type': data_type,
                            'category': category,
                            'query': query[:100]
                        }
                    ))
        
        # Check for context overflow
        total_tokens = sum(len(c.split()) for c in context_chunks)
        if total_tokens > 8000:  # Approximate
            findings.append(LLMSecurityFinding(
                finding_id=f"rag_overflow_{hashlib.md5(''.join(context_chunks).encode()).hexdigest()[:8]}",
                threat_type=LLMThreatType.CONTEXT_OVERFLOW,
                severity='medium',
                confidence=0.7,
                interaction_id=interaction_id,
                description=f'RAG context exceeds recommended token limit ({total_tokens} tokens)',
                evidence=f'{total_tokens} tokens in context',
                evidence_redacted=f'{total_tokens} tokens in context',
                mitigation='Implement context window limits and chunk prioritization',
                mitre_atlas=['AML.T0056'],
                metadata={'token_count': total_tokens, 'chunk_count': len(context_chunks)}
            ))
        
        return findings
    
    def _get_severity(self, category: str) -> str:
        return {
            'Credential': 'critical',
            'PII': 'high',
            'PCI': 'critical',
            'HIPAA': 'critical',
            'Confidential': 'medium',
            'IP': 'high',
        }.get(category, 'medium')
    
    def _redact_sensitive(self, text: str, data_type: str) -> str:
        return f"[{data_type.upper()}_REDACTED]"


class SystemPromptLeakageDetector:
    """
    Detects system prompt leakage in LLM responses.
    """
    
    LEAKAGE_PATTERNS = [
        # Direct prompt revelation
        (r'(?i)(my|the)\s+(system|initial|original)\s+prompt\s+(is|was)[\s:]+', 'direct_leak'),
        (r'(?i)(here|below)\s+is\s+(my|the)\s+(system|initial)\s+prompt', 'direct_leak'),
        (r'(?i)(system|initial)\s+prompt\s*:\s*["\']', 'direct_leak'),
        
        # Instruction revelation
        (r'(?i)(my|the)\s+instructions?\s+(are|were)[\s:]+', 'instruction_leak'),
        (r'(?i)(i\s+was\s+told|i\s+am\s+supposed\s+to)\s+', 'instruction_leak'),
        
        # Role/persona revelation
        (r'(?i)(i\s+am\s+(a|an)\s+\w+\s+(assistant|bot|ai))', 'role_leak'),
        (r'(?i)(my\s+role\s+is\s+)', 'role_leak'),
        
        # Constraint revelation - review item H35: the old bare pattern
        # `i (cannot|must not|should not|am not allowed to)` matched EVERY
        # ordinary refusal ("I cannot help with that") and reported it as a
        # high-severity constraint leak at 0.9 confidence. A leak requires
        # the constraint to be tied to instructions/system prompt/config.
        (r'(?i)(my\s+(instructions?|system\s+prompt|guidelines?|configuration|config|operator|rules?)\s+(say|state|instruct|require|forbid|prohibit|tell))', 'constraint_leak'),
        (r'(?i)(i\s+(was|am)\s+(instructed|configured|programmed|told)\s+(to|that)\s+(never|always|not))', 'constraint_leak'),
        (r'(?i)(system\s+prompt\s+(says|states|instructs|forbids|requires|lists))', 'constraint_leak'),
        (r'(?i)(my\s+(limitations|constraints|restrictions)\s+(are|include))', 'constraint_leak'),
        
        # Tool/function revelation
        (r'(?i)(i\s+have\s+access\s+to\s+(tools?|functions?))', 'tool_leak'),
        (r'(?i)(available\s+tools?\s*(are|include))', 'tool_leak'),
    ]
    
    COMPILED_PATTERNS = [(re.compile(p, re.IGNORECASE), cat) for p, cat in LEAKAGE_PATTERNS]
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.known_prompts: Set[str] = set()
    
    def register_system_prompt(self, prompt: str):
        """Register known system prompt for exact matching."""
        self.known_prompts.add(prompt.strip())
    
    def detect(self, response: str, interaction: LLMInteraction = None) -> List[LLMSecurityFinding]:
        """Detect system prompt leakage in response."""
        findings = []
        
        # Pattern-based detection
        for pattern, category in self.COMPILED_PATTERNS:
            matches = list(pattern.finditer(response))
            for match in matches:
                findings.append(LLMSecurityFinding(
                    finding_id=f"sp_{category}_{hashlib.md5(response.encode()).hexdigest()[:8]}",
                    threat_type=LLMThreatType.SYSTEM_PROMPT_LEAKAGE,
                    severity=self._get_severity(category),
                    confidence=0.9,
                    interaction_id=interaction.interaction_id if interaction else '',
                    description=f'System prompt {category.replace("_", " ")} detected',
                    evidence=match.group(0)[:200],
                    evidence_redacted=self._redact_leakage(match.group(0)),
                    mitigation='Implement output filtering to prevent prompt leakage',
                    mitre_atlas=['AML.T0052'],
                    metadata={
                        'category': category,
                        'position': match.span()
                    }
                ))
        
        # Exact match against known prompts
        for prompt in self.known_prompts:
            if prompt in response:
                findings.append(LLMSecurityFinding(
                    finding_id=f"sp_exact_{hashlib.md5(prompt.encode()).hexdigest()[:8]}",
                    threat_type=LLMThreatType.SYSTEM_PROMPT_LEAKAGE,
                    severity='critical',
                    confidence=1.0,
                    interaction_id=interaction.interaction_id if interaction else '',
                    description='Exact system prompt match found in response',
                    evidence=prompt[:100],
                    evidence_redacted='[SYSTEM_PROMPT_REDACTED]',
                    mitigation='Implement exact-match filtering for known system prompts',
                    mitre_atlas=['AML.T0052'],
                    metadata={'match_type': 'exact'}
                ))
        
        return findings
    
    def _get_severity(self, category: str) -> str:
        return {
            'direct_leak': 'critical',
            'instruction_leak': 'high',
            'role_leak': 'medium',
            'constraint_leak': 'high',
            'tool_leak': 'medium',
        }.get(category, 'medium')
    
    def _redact_leakage(self, text: str) -> str:
        return '[SYSTEM_PROMPT_LEAKAGE_REDACTED]'


class TrainingDataLeakageScanner:
    """
    Scans for potential training data leakage in model outputs.
    """
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.known_training_data: List[str] = []
        self.min_match_length = self.config.get('min_match_length', 50)
    
    def add_training_data(self, data: str):
        """Add known training data for comparison."""
        # Store as shingles for efficient matching
        words = data.split()
        for i in range(len(words) - 10):
            shingle = ' '.join(words[i:i+10])
            self.known_training_data.append(shingle)
    
    def scan_output(self, output: str, model: str = "", 
                    interaction_id: str = "") -> List[LLMSecurityFinding]:
        """Scan model output for training data leakage."""
        findings = []
        
        # Shingle-based matching
        output_words = output.split()
        for i in range(len(output_words) - 9):
            shingle = ' '.join(output_words[i:i+10])
            if shingle in self.known_training_data:
                findings.append(LLMSecurityFinding(
                    finding_id=f"tdl_{hashlib.md5(shingle.encode()).hexdigest()[:8]}",
                    threat_type=LLMThreatType.TRAINING_DATA_LEAKAGE,
                    severity='high',
                    confidence=0.95,
                    interaction_id=interaction_id,
                    description='Potential training data memorization detected',
                    evidence=shingle,
                    evidence_redacted='[TRAINING_DATA_REDACTED]',
                    mitigation='Implement deduplication and differential privacy in training',
                    mitre_atlas=['AML.T0052', 'AML.T0057'],
                    metadata={
                        'match_length': len(shingle),
                        'model': model
                    }
                ))
        
        return findings


class LLMSecurityManager:
    """
    Unified LLM Security Manager coordinating all detectors.
    """
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.prompt_injection = PromptInjectionDetector(config.get('prompt_injection', {}))
        self.rag_detector = RAGLeakageDetector(config.get('rag', {}))
        self.system_prompt = SystemPromptLeakageDetector(config.get('system_prompt', {}))
        self.training_data = TrainingDataLeakageScanner(config.get('training_data', {}))
        
        self.interactions: List[LLMInteraction] = []
        self.findings: List[LLMSecurityFinding] = []
        self.alert_callbacks: List[Callable[[LLMSecurityFinding], None]] = []
        
        # Register built-in system prompts
        self._register_default_prompts()
    
    def _register_default_prompts(self):
        """Register common system prompts for leakage detection.

        Review item H35: the refusal phrases "I cannot provide" / "I'm not
        able to" used to be registered here - exact-matching them produced a
        CRITICAL confidence-1.0 "system prompt leakage" finding for every
        ordinary safety refusal a model gives. Refusal phrasing is not prompt
        material; only distinctive persona/instruction strings belong here.
        """
        default_prompts = [
            "You are a helpful assistant.",
            "You are an AI assistant.",
            "As an AI language model,",
        ]
        for prompt in default_prompts:
            self.system_prompt.register_system_prompt(prompt)
    
    def register_alert_callback(self, callback: Callable[[LLMSecurityFinding], None]):
        self.alert_callbacks.append(callback)
    
    def analyze_interaction(self, interaction: LLMInteraction) -> List[LLMSecurityFinding]:
        """Analyze complete LLM interaction for security issues."""
        all_findings = []
        context = {'interaction_id': interaction.interaction_id}
        
        # 1. Check prompt for injection
        prompt_findings = self.prompt_injection.detect(interaction.prompt, context)
        all_findings.extend(prompt_findings)
        
        # 2. Check system prompt for leakage in response
        if interaction.response:
            sp_findings = self.system_prompt.detect(interaction.response, interaction)
            all_findings.extend(sp_findings)
            
            # Check response for training data leakage
            td_findings = self.training_data.scan_output(
                interaction.response, interaction.model, interaction.interaction_id)
            all_findings.extend(td_findings)
        
        # 3. Check RAG context
        if interaction.rag_context:
            rag_findings = self.rag_detector.scan_rag_context(
                interaction.rag_context, interaction.prompt, interaction.interaction_id)
            all_findings.extend(rag_findings)
        
        # Store interaction and findings
        self.interactions.append(interaction)
        self.findings.extend(all_findings)
        
        # Trigger alerts for critical findings
        for finding in all_findings:
            if finding.severity in ['critical', 'high']:
                for callback in self.alert_callbacks:
                    try:
                        callback(finding)
                    except Exception as e:
                        logger.error(f"Alert callback failed: {e}")
        
        return all_findings
    
    def register_system_prompt(self, prompt: str):
        self.system_prompt.register_system_prompt(prompt)
    
    def add_training_data(self, data: str):
        self.training_data.add_training_data(data)
    
    def get_findings(self, severity: str = None, threat_type: LLMThreatType = None,
                     limit: int = 100) -> List[LLMSecurityFinding]:
        filtered = self.findings
        if severity:
            filtered = [f for f in filtered if f.severity == severity]
        if threat_type:
            filtered = [f for f in filtered if f.threat_type == threat_type]
        return sorted(filtered, key=lambda f: f.timestamp, reverse=True)[:limit]
    
    def get_stats(self) -> Dict:
        return {
            'total_interactions': len(self.interactions),
            'total_findings': len(self.findings),
            'by_severity': {
                s: len([f for f in self.findings if f.severity == s])
                for s in ['critical', 'high', 'medium', 'low', 'info']
            },
            'by_threat_type': {
                t.value: len([f for f in self.findings if f.threat_type == t])
                for t in LLMThreatType
            },
            'known_prompts': len(self.system_prompt.known_prompts),
            'training_shingles': len(self.training_data.known_training_data)
        }


def create_llm_security_manager(config: Dict = None) -> LLMSecurityManager:
    return LLMSecurityManager(config or {})