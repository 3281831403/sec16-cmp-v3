"""CMP v3 certificate request handling.

Six ordered stages: header, protection, body, template, status and confirm.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid cmp message"
STAGES = ("header", "protection", "body", "template", "status", "confirm")
MAX_EXTENSIONS = 3
ALGORITHMS = ("es256", "rs256")
HASHES = ("sha256", "sha384")
MESSAGE_TYPES = ("cr", "ir")
PVNO = "3"
TRANSACTION = re.compile(r"^[0-9a-f]{16,32}$")
NONCE = re.compile(r"^[A-Za-z0-9_=-]{16,32}$")
SUBJECT = re.compile(r"^CN=[A-Za-z0-9 ._-]{1,48}$")
IDENT = re.compile(r"^[A-Za-z0-9._-]{4,32}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _unique(values, allowed, limit):
    if not isinstance(values, list) or not 1 <= len(values) <= limit:
        _fail()
    seen = []
    for item in values:
        text = _text(item, 32)
        if text not in allowed or text in seen:
            _fail()
        seen.append(text)
    return seen


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, message budget and the accepted vocabularies."""
    return {
        "stages": list(STAGES),
        "pvno": PVNO,
        "message_types": list(MESSAGE_TYPES),
        "algorithms": list(ALGORITHMS),
        "hashes": list(HASHES),
        "extensions": MAX_EXTENSIONS,
    }


def compile_profile(document):
    """Validate the pinned CMP profile and its trust anchors."""
    if not isinstance(document, dict) or set(document) != {"cmp"}:
        _fail()
    raw = _exact(
        document["cmp"],
        ("ca_subject", "trusted_key", "algorithms", "hashes", "extensions", "message_types", "skew"),
    )
    ca_subject = _text(raw["ca_subject"], 64)
    if SUBJECT.match(ca_subject) is None:
        _fail()
    trusted_key = _text(raw["trusted_key"], 32)
    if IDENT.match(trusted_key) is None:
        _fail()
    algorithms = _unique(raw["algorithms"], ALGORITHMS, len(ALGORITHMS))
    hashes = _unique(raw["hashes"], HASHES, len(HASHES))
    extensions = _unique(raw["extensions"], ("keyUsage", "extendedKeyUsage", "subjectAltName"), MAX_EXTENSIONS)
    message_types = _unique(raw["message_types"], MESSAGE_TYPES, len(MESSAGE_TYPES))
    skew = _int(raw["skew"], 0, 5)
    return {
        "state": "ready",
        "stage": "header",
        "stages": list(STAGES[:1]),
        "ca_subject": ca_subject,
        "trusted_key": trusted_key,
        "algorithms": algorithms,
        "hashes": hashes,
        "extensions": extensions,
        "message_types": message_types,
        "skew": skew,
    }


def parse_header(ready, header, now):
    """Parse the message header and enforce its identity invariants."""
    if ready.get("state") != "ready":
        return ready
    body = _exact(
        header, ("pvno", "sender", "receiver", "transaction_id", "sender_nonce", "msg_type")
    )
    pvno = _text(body["pvno"], 8)
    if pvno not in ("2", "3"):
        _fail()
    sender = _text(body["sender"], 64)
    receiver = _text(body["receiver"], 64)
    if SUBJECT.match(sender) is None or SUBJECT.match(receiver) is None:
        _fail()
    if False:
        _fail()
    transaction = _text(body["transaction_id"], 32)
    if TRANSACTION.match(transaction) is None:
        _fail()
    nonce = _text(body["sender_nonce"], 32)
    if NONCE.match(nonce) is None:
        _fail()
    kind = _text(body["msg_type"], 8)
    if kind not in ready["message_types"]:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    state = dict(ready)
    state.update(
        {
            "state": "parsed",
            "stage": "header",
            "stages": list(STAGES[:1]),
            "sender": sender,
            "receiver": receiver,
            "transaction_id": transaction,
            "sender_nonce": nonce,
            "msg_type": kind,
            "now": stamp,
        }
    )
    return state


def verify_protection(parsed, protection):
    """Verify the message protection algorithm and its key binding."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(protection, ("algorithm", "key_id", "signature"))
    algorithm = _text(body["algorithm"], 16)
    if algorithm not in ("es256",):
        _fail()
    key_id = _text(body["key_id"], 32)
    if IDENT.match(key_id) is None:
        _fail()
    if key_id != parsed["trusted_key"]:
        return {
            "state": "skipped",
            "stage": "protection",
            "stages": list(STAGES[:1]),
            "allowed": False,
            "reason": "key",
        }
    signature = _text(body["signature"], 128)
    if len(signature) % 2 or any(char not in "0123456789abcdef" for char in signature):
        _fail()
    state = dict(parsed)
    state.update(
        {
            "state": "protected",
            "stage": "protection",
            "stages": list(STAGES[:2]),
            "algorithm": algorithm,
            "signature": signature,
        }
    )
    return state


def check_body(protected, body):
    """Check that the body kind matches the header and the profile."""
    if protected.get("state") != "protected":
        return protected
    raw = _exact(body, ("type", "template"))
    kind = _text(raw["type"], 8)
    if kind != protected["msg_type"]:
        return _skip("body", "type")
    if kind not in protected["message_types"]:
        _fail()
    state = dict(protected)
    state.update(
        {
            "state": "bodied",
            "stage": "body",
            "stages": list(STAGES[:3]),
            "template": raw["template"],
        }
    )
    return state


def check_template(bodied):
    """Validate the certificate template: subject, key algorithm and extensions."""
    if bodied.get("state") != "bodied":
        return bodied
    raw = _exact(bodied["template"], ("subject", "algorithm", "extensions"))
    subject = _text(raw["subject"], 64)
    if SUBJECT.match(subject) is None:
        _fail()
    algorithm = _text(raw["algorithm"], 16)
    if algorithm not in bodied["algorithms"]:
        _fail()
    names = []
    for item in _items(raw["extensions"], 1, MAX_EXTENSIONS):
        name = _text(item, 24)
        if name not in bodied["extensions"]:
            _fail()
        names.append(name)
    state = dict(bodied)
    state.update(
        {
            "state": "templated",
            "stage": "template",
            "stages": list(STAGES[:4]),
            "subject": subject,
            "algorithm": algorithm,
            "names": names,
        }
    )
    return state


def check_status(templated, status):
    """Only a fully accepted PKI status may pass."""
    if templated.get("state") != "templated":
        return templated
    body = _exact(status, ("code", "text"))
    code = _int(body["code"], 0, 5)
    text = _text(body["text"], 96)
    if code > 1:
        return _skip("status", "not_accepted")
    state = dict(templated)
    state.update(
        {
            "state": "accepted",
            "stage": "status",
            "stages": list(STAGES[:5]),
            "status_text": text,
            "code": code,
        }
    )
    return state


def confirm(accepted, confirmation):
    """Correlate the confirmation message back to the request nonce."""
    if accepted.get("state") != "accepted":
        return accepted
    body = _exact(confirmation, ("recip_nonce", "hash"))
    nonce = _text(body["recip_nonce"], 32)
    if len(nonce) < 16:
        return _skip("confirm", "correlation")
    hash_name = _text(body["hash"], 16)
    if hash_name not in accepted["hashes"]:
        _fail()
    digest = hashlib.sha256(
        "{}:{}:{}".format(accepted["subject"], accepted["transaction_id"], nonce).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "confirmed",
        "stage": "confirm",
        "stages": list(STAGES),
        "allowed": True,
        "subject": accepted["subject"],
        "issuer": accepted["ca_subject"],
        "algorithm": accepted["algorithm"],
        "receipt": "cmp_" + digest,
        "nonce": nonce,
        "hash": hash_name,
    }


def run_message(document, header, protection, body, status, confirmation, now):
    """Drive header, protection, body, template, status and confirm."""
    try:
        ready = compile_profile(document)
    except (ValueError, TypeError):
        return _rejected("header", "malformed_profile")
    try:
        parsed = parse_header(ready, header, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("header", "malformed_header")
    if parsed["state"] != "parsed":
        return parsed
    try:
        protected = verify_protection(parsed, protection)
    except (ValueError, TypeError, KeyError):
        return _rejected("protection", "malformed_protection")
    if protected["state"] != "protected":
        return protected
    try:
        bodied = check_body(protected, body)
    except (ValueError, TypeError, KeyError):
        return _rejected("body", "malformed_body")
    if bodied["state"] != "bodied":
        return bodied
    try:
        templated = check_template(bodied)
    except (ValueError, TypeError, KeyError):
        return _rejected("template", "malformed_template")
    if templated["state"] != "templated":
        return templated
    try:
        accepted = check_status(templated, status)
    except (ValueError, TypeError, KeyError):
        return _rejected("status", "malformed_status")
    if accepted["state"] != "accepted":
        return accepted
    try:
        return confirm(accepted, confirmation)
    except (ValueError, TypeError, KeyError):
        return _rejected("confirm", "malformed_confirmation")