"""Public acceptance tests for CMP v3 message handling."""

from __future__ import annotations

import pytest

from cmpv3 import (
    STAGES,
    check_body,
    check_status,
    check_template,
    compile_profile,
    confirm,
    parse_header,
    profile,
    run_message,
    verify_protection,
)

CA = "CN=CMP CA"
TRUSTED = "ra-key-01"
TID = "0123456789abcdef0123456789abcdef"
NONCE = "n" * 16


def document(**over):
    raw = {
        "ca_subject": CA,
        "trusted_key": TRUSTED,
        "algorithms": ["es256"],
        "hashes": ["sha256"],
        "extensions": ["keyUsage", "extendedKeyUsage", "subjectAltName"],
        "message_types": ["ir", "cr"],
        "skew": 2,
    }
    raw.update(over)
    return {"cmp": raw}


def header(**over):
    raw = {
        "pvno": "3",
        "sender": "CN=RA Client",
        "receiver": CA,
        "transaction_id": TID,
        "sender_nonce": NONCE,
        "msg_type": "ir",
    }
    raw.update(over)
    return raw


def protection(**over):
    raw = {"algorithm": "es256", "key_id": TRUSTED, "signature": "ab" * 16}
    raw.update(over)
    return raw


def template(**over):
    raw = {"subject": "CN=Device One", "algorithm": "es256", "extensions": ["keyUsage"]}
    raw.update(over)
    return raw


def body(**over):
    raw = {"type": "ir", "template": template()}
    raw.update(over)
    return raw


def status(**over):
    raw = {"code": 0, "text": "accepted"}
    raw.update(over)
    return raw


def confirmation(**over):
    raw = {"recip_nonce": NONCE, "hash": "sha256"}
    raw.update(over)
    return raw


def ready(**over):
    return compile_profile(document(**over))


def parsed(**over):
    return parse_header(ready(), header(**over), 1000)


def protected(**over):
    return verify_protection(parsed(), protection(**over))


def bodied(**over):
    return check_body(protected(), body(**over))


def templated(**over):
    return check_template(bodied(**over))


def accepted(**over):
    return check_status(templated(), status(**over))


def test_pvno_and_transaction_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["pvno"] == "3"
    assert front["message_types"] == ["cr", "ir"]
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_header(ready(), header(pvno="2"), 1000)
    with pytest.raises(ValueError):
        parse_header(ready(), header(transaction_id="0123456789abcdef"), 1000)


def test_sender_must_differ_from_receiver():
    with pytest.raises(ValueError):
        parse_header(ready(), header(sender=CA), 1000)
    with pytest.raises(ValueError):
        parse_header(ready(), header(sender_nonce="n" * 14 + "=="), 1000)
    assert parsed()["sender_nonce"] == NONCE


def test_protection_algorithm_follows_profile():
    with pytest.raises(ValueError):
        check_body(verify_protection(parsed(), protection(algorithm="rd384")), body())

    strict = compile_profile(document(algorithms=["rs256"]))
    state = verify_protection(parse_header(strict, header(), 1000), protection(algorithm="rs256"))
    assert state["state"] == "protected" and state["algorithm"] == "rs256"


def test_status_must_be_fully_accepted_and_not_self_issued():
    state = check_status(templated(), status(code=1))
    assert state["state"] == "skipped" and state["reason"] == "not_accepted"
    assert accepted()["state"] == "accepted"

    with pytest.raises(ValueError):
        check_template(bodied(template=template(subject=CA)))


def test_confirmation_is_correlated_and_repeatable():
    wrong = confirm(accepted(), confirmation(recip_nonce="m" * 32))
    assert wrong["state"] == "skipped" and wrong["reason"] == "correlation"

    done = run_message(document(), header(), protection(), body(), status(), confirmation(), 1000)
    assert done["state"] == "confirmed" and done["stages"] == list(STAGES)
    assert done["receipt"].startswith("cmp_") and len(done["receipt"]) == 28
    assert done == run_message(document(), header(), protection(), body(), status(), confirmation(), 1000)