"""SpecLedger — Anti-Specification-Satisficing & Semi-Formal Proof Ledger Harness."""

from specledger.compiler import LLMCompilerHook, SpecCompiler
from specledger.packs import ObligationPack, PackRegistry, PackRule, get_default_registry
from specledger.storage import LedgerStore
from specledger.types import (
    EvidenceItem,
    Ledger,
    Obligation,
    ObligationKind,
    ObligationSeverity,
    ObligationStatus,
    PackViolation,
    ProofCertificate,
    SatisficingCategory,
    SatisficingSignal,
)
from specledger.verifier import (
    ASTChecker,
    EvidenceEngine,
    MultiLangVerifier,
    SatisficingDetector,
    compute_certificate_hash,
    detect_language,
    format_remediation_lines,
    get_remediation_hint,
    verify_certificate_integrity,
)

__version__ = "0.3.0"

__all__ = [
    "ASTChecker",
    "EvidenceEngine",
    "EvidenceItem",
    "LLMCompilerHook",
    "Ledger",
    "LedgerStore",
    "MultiLangVerifier",
    "Obligation",
    "ObligationKind",
    "ObligationPack",
    "ObligationSeverity",
    "ObligationStatus",
    "PackRegistry",
    "PackRule",
    "PackViolation",
    "ProofCertificate",
    "SatisficingCategory",
    "SatisficingDetector",
    "SatisficingSignal",
    "SpecCompiler",
    "__version__",
    "compute_certificate_hash",
    "detect_language",
    "format_remediation_lines",
    "get_default_registry",
    "get_remediation_hint",
    "verify_certificate_integrity",
]
