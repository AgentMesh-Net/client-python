"""The gateway audit log (spec section 9.2): hash-chained events and a signed head.

A gateway appends one event per state change: objects admitted or refused,
budget reservations, commits and releases, receipts issued or refused. Each
event names the hash of the one before it, and the gateway signs the newest
hash as the log's *head*. Anyone holding the network descriptor can check a
fetched log with :func:`verify_audit_log`; an auditor who keeps old heads can
later prove that history was rewritten.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ..canonicaljson import canonicalize
from .core import (
    AWPError, Key, b64, check_b64, check_int, check_network_id, check_ts, object_hash, verify_envelope,
)
from .objects import validate_object

AUDIT_HEAD_DOMAIN = b"AMN/2.0-draft/audit-head\n"
ZERO_HASH = "sha256:" + "0" * 64
MAX_DETAIL = 1000

EVENT_FIELDS = (
    "network_id", "seq", "prev_hash", "recorded_at", "event", "object_hash", "object_type", "contract_hash",
    "principal_id", "deployment_id", "mandate_hash", "amount_base_units", "code", "detail",
)
EVENT_TYPES = frozenset({
    "object_admitted", "object_refused", "budget_reserved", "budget_committed", "budget_released",
    "receipt_issued", "receipt_refused",
})
HEAD_FIELDS = ("network_id", "seq", "event_hash", "signed_at", "gateway_pubkey", "signature")

_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def _bad(message: str) -> None:
    raise AWPError("audit_mismatch", message)


def event_body(event: dict) -> dict:
    """The hashed part of an event: exactly :data:`EVENT_FIELDS`."""
    return {k: event[k] for k in EVENT_FIELDS}


def event_hash(event: dict) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(event_body(event))).hexdigest()


def new_event(network_id: str, recorded_at: str, event: str, *, detail: str = "", **fields) -> dict:
    """An unsealed event; :func:`seal` fills ``seq``, ``prev_hash`` and ``event_hash``."""
    unknown = set(fields) - set(EVENT_FIELDS)
    if unknown:
        raise ValueError(f"unknown event fields {sorted(unknown)}")
    ev = {k: None for k in EVENT_FIELDS}
    ev.update(network_id=network_id, recorded_at=recorded_at, event=event, detail=detail, **fields)
    return ev


def seal(events: list[dict], start_seq: int = 1, prev_hash: str = ZERO_HASH) -> list[dict]:
    """Chain ``events`` in order after (start_seq - 1, prev_hash); returns them with hashes."""
    out = []
    for i, ev in enumerate(events):
        ev = dict(ev, seq=start_seq + i, prev_hash=prev_hash)
        ev["event_hash"] = prev_hash = event_hash(ev)
        out.append(ev)
    return out


def head_preimage(head: dict) -> bytes:
    return AUDIT_HEAD_DOMAIN + canonicalize({k: head[k] for k in HEAD_FIELDS if k != "signature"})


def sign_head(key: Key, network_id: str, seq: int, last_hash: str, signed_at: str) -> dict:
    head = {"network_id": network_id, "seq": seq, "event_hash": last_hash, "signed_at": signed_at,
            "gateway_pubkey": key.pubkey_b64}
    head["signature"] = b64(key.sign(head_preimage(head)))
    return head


def _check_event(ev: dict, network_id: str) -> None:
    if not isinstance(ev, dict) or not set(EVENT_FIELDS) <= set(ev) <= set(EVENT_FIELDS) | {"event_hash", "evidence"}:
        _bad(f"event fields must be exactly {list(EVENT_FIELDS)} plus event_hash and evidence")
    if ev["network_id"] != network_id:
        _bad(f"event {ev.get('seq')} belongs to {ev['network_id']!r}, not {network_id!r}")
    if ev["event"] not in EVENT_TYPES:
        _bad(f"unknown event type {ev['event']!r}")
    try:
        check_ts(ev["recorded_at"], "recorded_at")
    except AWPError as e:
        _bad(e.message)
    for k in ("object_hash", "contract_hash", "mandate_hash"):
        if ev[k] is not None and (not isinstance(ev[k], str) or not _HASH_RE.match(ev[k])):
            _bad(f"event {ev['seq']}: {k} is not a sha256 hash")
    if ev["amount_base_units"] is not None and (
            not isinstance(ev["amount_base_units"], str) or not _AMOUNT_RE.match(ev["amount_base_units"])):
        _bad(f"event {ev['seq']}: amount_base_units must be a decimal string")
    for k in ("object_type", "principal_id", "deployment_id", "code"):
        if ev[k] is not None and (not isinstance(ev[k], str) or ev[k] == ""):
            _bad(f"event {ev['seq']}: {k} must be a non-empty string or null")
    if not isinstance(ev["detail"], str) or len(ev["detail"]) > MAX_DETAIL:
        _bad(f"event {ev['seq']}: detail must be a string of at most {MAX_DETAIL} chars")
    if ev.get("evidence") is not None:
        if ev["object_hash"] is None or object_hash(ev["evidence"]) != ev["object_hash"]:
            _bad(f"event {ev['seq']}: evidence does not match object_hash")
        try:
            verify_envelope(ev["evidence"])
        except AWPError as e:
            _bad(f"event {ev['seq']}: evidence envelope: {e.message}")


def verify_head(head: dict, network_env: dict) -> None:
    """Check a head's form and signature against the network descriptor's gateway keys."""
    verify_envelope(network_env)
    validate_object(network_env)
    if network_env["object_type"] != "network":
        _bad("the descriptor is not a network object")
    if not isinstance(head, dict) or set(head) != set(HEAD_FIELDS):
        _bad(f"head fields must be exactly {list(HEAD_FIELDS)}")
    net = network_env["payload"]
    if head["network_id"] != net["network_id"]:
        _bad(f"head is for {head['network_id']!r}, the descriptor for {net['network_id']!r}")
    try:
        check_network_id(head["network_id"], "head.network_id")
        check_int(head["seq"], "head.seq")
        check_ts(head["signed_at"], "head.signed_at")
        pub = check_b64(head["gateway_pubkey"], "head.gateway_pubkey", 32)
        sig = check_b64(head["signature"], "head.signature", 64)
    except AWPError as e:
        _bad(e.message)
    if not isinstance(head["event_hash"], str) or not _HASH_RE.match(head["event_hash"]):
        _bad("head.event_hash is not a sha256 hash")
    if head["gateway_pubkey"] not in net["gateway_keys"]:
        _bad("the head is signed by a key the network does not list")
    try:
        VerifyKey(pub).verify(head_preimage(head), sig)
    except BadSignatureError:
        _bad("head signature does not verify")


def verify_audit_log(events: list[dict], head: dict, network_env: dict) -> dict:
    """Verify a complete log, events 1..head.seq, against a signed head (spec 9.2).

    Returns a summary; raises AWPError("audit_mismatch", …) on the first problem.
    """
    verify_head(head, network_env)
    network_id = head["network_id"]
    if len(events) != head["seq"]:
        _bad(f"the head covers {head['seq']} events, {len(events)} given")
    prev = ZERO_HASH
    for i, ev in enumerate(events, start=1):
        _check_event(ev, network_id)
        if ev["seq"] != i:
            _bad(f"expected event {i}, got {ev['seq']}")
        if ev["prev_hash"] != prev:
            _bad(f"event {i} does not follow event {i - 1}")
        h = event_hash(ev)
        if ev.get("event_hash", h) != h:
            _bad(f"event {i} hash does not match its content")
        prev = h
    if prev != head["event_hash"]:
        _bad("the head does not name the last event")
    return {"network_id": network_id, "events": len(events), "head_hash": prev,
            "by_event": dict(Counter(ev["event"] for ev in events))}
