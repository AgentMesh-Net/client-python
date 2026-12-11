"""AWP 2.0-draft envelope: encoding rules, identifiers, signing, hashing.

Spec: spec/awp/accountable-work-protocol-2.0-draft.md, sections 2-4.
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from ..canonicaljson import canonicalize

PROTOCOL = "agentmesh-net"
PROTOCOL_VERSION = "2.0-draft"
SIGN_DOMAIN = b"AMN/2.0-draft/sign\n"

OBJECT_TYPES = frozenset({
    "principal", "network", "binding", "mandate", "contract",
    "contract_signature", "delivery", "verification", "receipt",
})
ENVELOPE_FIELDS = frozenset({
    "protocol", "protocol_version", "network_id", "object_type",
    "object_id", "created_at", "payload", "signer", "signature",
})

_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_CHAIN_RE = re.compile(r"^[1-9][0-9]{0,19}$")
_ASSET_RE = re.compile(r"^0x[0-9a-f]{40}$")
_NETWORK_RE = re.compile(r"^net:[a-z0-9][a-z0-9.-]{1,62}$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PRINCIPAL_RE = re.compile(r"^amn:pr:[0-9a-f]{40}$")
DEPLOYMENT_RE = re.compile(r"^amn:dep:[0-9a-f]{40}$")
MAX_SAFE_INT = 2**53 - 1


class AWPError(Exception):
    """A protocol rule failed. ``code`` is one of the section 8 codes."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def fail(code: str, message: str) -> None:
    raise AWPError(code, message)


# ── encoding checks ────────────────────────────────────────────────────────────

def check_str(value, field: str, lo: int = 1, hi: int = 200) -> str:
    if not isinstance(value, str) or not lo <= len(value) <= hi:
        fail("bad_object", f"{field} must be a string of {lo}-{hi} chars")
    return value


def check_int(value, field: str, lo: int = 0, hi: int = MAX_SAFE_INT) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        fail("bad_object", f"{field} must be an integer in [{lo}, {hi}]")
    return value


def check_ts(value, field: str) -> datetime:
    if not isinstance(value, str) or not _TS_RE.match(value):
        fail("bad_object", f"{field} must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        fail("bad_object", f"{field} is not a real date")


def check_amount(value, field: str) -> int:
    if not isinstance(value, str) or not _AMOUNT_RE.match(value) or len(value) > 78:
        fail("bad_object", f"{field} must be a decimal string of base units")
    return int(value)


def check_chain(value, field: str) -> str:
    if not isinstance(value, str) or not _CHAIN_RE.match(value):
        fail("bad_object", f"{field} must be a decimal chain id string")
    return value


def check_asset(value, field: str) -> str:
    if not isinstance(value, str) or not _ASSET_RE.match(value):
        fail("bad_object", f"{field} must be a lowercase 0x address")
    return value


def check_hash(value, field: str) -> str:
    if not isinstance(value, str) or not _HASH_RE.match(value):
        fail("bad_object", f"{field} must be sha256:<64 hex>")
    return value


def check_principal(value, field: str) -> str:
    if not isinstance(value, str) or not PRINCIPAL_RE.match(value):
        fail("bad_object", f"{field} must be a principal id")
    return value


def check_b64(value, field: str, length: int) -> bytes:
    if not isinstance(value, str) or "-" in value or "_" in value or not _B64_RE.match(value):
        fail("bad_object", f"{field} must be standard base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        fail("bad_object", f"{field} base64 decode failed")
    if len(raw) != length:
        fail("bad_object", f"{field} must decode to {length} bytes")
    return raw


def check_fields(obj, required: set, field: str, optional: set = frozenset()) -> dict:
    if not isinstance(obj, dict):
        fail("bad_object", f"{field} must be an object")
    keys = set(obj)
    missing = required - keys
    extra = keys - required - optional
    if missing:
        fail("bad_object", f"{field} missing {sorted(missing)}")
    if extra:
        fail("bad_object", f"{field} has unknown fields {sorted(extra)}")
    return obj


def check_network_id(value, field: str) -> str:
    if not isinstance(value, str) or not _NETWORK_RE.match(value):
        fail("bad_object", f"{field} must match net:<name>")
    return value


# ── identifiers and hashes ─────────────────────────────────────────────────────

def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def principal_id_for(pubkey: bytes) -> str:
    return "amn:pr:" + _sha256_hex(pubkey)[:40]


def deployment_id_for(pubkey: bytes) -> str:
    return "amn:dep:" + _sha256_hex(pubkey)[:40]


def object_hash(envelope: dict) -> str:
    return "sha256:" + _sha256_hex(canonicalize(envelope))


def terms_hash(terms: dict) -> str:
    return "sha256:" + _sha256_hex(canonicalize(terms))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# ── keys ───────────────────────────────────────────────────────────────────────

class Key:
    """An Ed25519 key used as a principal root key, deployment key or gateway key."""

    def __init__(self, signing_key: SigningKey):
        self._sk = signing_key

    @classmethod
    def from_seed(cls, seed: bytes) -> "Key":
        return cls(SigningKey(seed))

    @classmethod
    def generate(cls) -> "Key":
        return cls(SigningKey.generate())

    @property
    def pubkey(self) -> bytes:
        return bytes(self._sk.verify_key)

    @property
    def pubkey_b64(self) -> str:
        return b64(self.pubkey)

    @property
    def principal_id(self) -> str:
        return principal_id_for(self.pubkey)

    @property
    def deployment_id(self) -> str:
        return deployment_id_for(self.pubkey)

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message).signature


# ── envelope ───────────────────────────────────────────────────────────────────

def preimage(envelope: dict) -> bytes:
    body = {k: v for k, v in envelope.items() if k != "signature"}
    return SIGN_DOMAIN + canonicalize(body)


def sign_envelope(
    *,
    key: Key,
    object_type: str,
    object_id: str,
    network_id: str,
    created_at: str,
    payload: dict,
    principal_id: str | None = None,
    mandate_hash: str | None = None,
) -> dict:
    """Build and sign an envelope.

    With ``mandate_hash`` the key signs as a deployment acting for
    ``principal_id``; without it the key is that principal's root key.
    """
    signer = {"algo": "ed25519", "pubkey": key.pubkey_b64}
    if mandate_hash is None:
        signer["principal_id"] = key.principal_id
    else:
        if principal_id is None:
            raise ValueError("a deployment signer needs the principal_id it acts for")
        signer["principal_id"] = principal_id
        signer["deployment_id"] = key.deployment_id
        signer["mandate_hash"] = mandate_hash
    env = {
        "protocol": PROTOCOL,
        "protocol_version": PROTOCOL_VERSION,
        "network_id": network_id,
        "object_type": object_type,
        "object_id": object_id,
        "created_at": created_at,
        "payload": payload,
        "signer": signer,
    }
    env["signature"] = b64(key.sign(preimage(env)))
    return env


def verify_envelope(env: dict) -> None:
    """Check envelope structure (section 4) and its signature (4.1)."""
    check_fields(env, set(ENVELOPE_FIELDS), "envelope")
    if env["protocol"] != PROTOCOL or env["protocol_version"] != PROTOCOL_VERSION:
        fail("bad_object", "unsupported protocol or version")
    check_network_id(env["network_id"], "network_id")
    if env["object_type"] not in OBJECT_TYPES:
        fail("bad_object", f"unknown object_type {env['object_type']!r}")
    check_str(env["object_id"], "object_id", 1, 128)
    check_ts(env["created_at"], "created_at")
    if not isinstance(env["payload"], dict):
        fail("bad_object", "payload must be an object")

    signer = check_fields(env["signer"], {"algo", "pubkey", "principal_id"}, "signer",
                          {"deployment_id", "mandate_hash"})
    if signer["algo"] != "ed25519":
        fail("bad_object", "signer.algo must be ed25519")
    pub = check_b64(signer["pubkey"], "signer.pubkey", 32)
    check_principal(signer["principal_id"], "signer.principal_id")
    has_dep, has_mandate = "deployment_id" in signer, "mandate_hash" in signer
    if has_dep != has_mandate:
        fail("bad_object", "signer.deployment_id and signer.mandate_hash go together")
    if has_dep:
        if signer["deployment_id"] != deployment_id_for(pub):
            fail("bad_object", "signer.deployment_id does not match signer.pubkey")
        check_hash(signer["mandate_hash"], "signer.mandate_hash")
    elif signer["principal_id"] != principal_id_for(pub):
        fail("bad_object", "signer.principal_id does not match signer.pubkey")

    sig = check_b64(env["signature"], "signature", 64)
    try:
        VerifyKey(pub).verify(preimage(env), sig)
    except BadSignatureError:
        fail("bad_signature", f"signature does not verify on {env['object_type']} {env['object_id']}")


def is_root_signed(env: dict) -> bool:
    return "deployment_id" not in env["signer"]
