"""AgentMesh-Net Accountable Work Protocol (AWP) 2.0-draft reference implementation.

Spec: spec/awp/accountable-work-protocol-2.0-draft.md
"""

from .core import (
    AWPError, Key, PROTOCOL_VERSION, SIGN_DOMAIN, deployment_id_for, object_hash,
    preimage, principal_id_for, sign_envelope, terms_hash, verify_envelope,
)
from .ledger import BudgetLedger
from .objects import ACTIONS, validate_object
from .verify import Bundle, active_contract, authorize, check_mandate, verify_receipt

__all__ = [
    "AWPError", "Key", "PROTOCOL_VERSION", "SIGN_DOMAIN", "deployment_id_for", "object_hash",
    "preimage", "principal_id_for", "sign_envelope", "terms_hash", "verify_envelope",
    "BudgetLedger", "ACTIONS", "validate_object",
    "Bundle", "active_contract", "authorize", "check_mandate", "verify_receipt",
]
