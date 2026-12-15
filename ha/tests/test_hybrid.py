"""Hybrid signatures, Ed25519 and ML-DSA-65 (ADR-0223 to ADR-0225): the same keys and signatures as internal/hybrid,
the hello in the form the hub's challenge asks for, the register taking the hybrid key and refusing a downgrade, and
the release check of "Add host" with a hybrid operator key."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
import pytest

from custom_components.vordr import agent_install as ai, config_flow, hybrid, protocol as p
from custom_components.vordr.client import VordrClient
from custom_components.vordr.const import VERSION

from .conftest import FakeHub, make_release, wait_until
from .test_config_flow import LANGS, start

ROOT = Path(__file__).parents[2]
VECTORS = json.loads((ROOT / "internal" / "hybrid" / "testdata" / "vectors.json").read_text(encoding="utf-8"))
AGENT = b"#!/bin/sh\necho stand-in\n"
FILE = "vordr-agent-linux-amd64"


def b64(text: str) -> bytes:
    return base64.b64decode(text)


def test_the_keys_and_signatures_of_internal_hybrid() -> None:
    """The vectors internal/hybrid writes: the same ML-DSA seed and hybrid key from the same seed, and its signature
    holds here. Each half alone, another message, the Ed25519 key with it and a swapped ML-DSA half do not."""
    seed = bytes.fromhex(VECTORS["seed"])
    assert hybrid.ml_seed(seed).hex() == VECTORS["ml_seed"]
    key = hybrid.PrivateKey(seed)
    pub, msg, sig = b64(VECTORS["public_key"]), b64(VECTORS["message"]), b64(VECTORS["signature"])
    assert len(pub) == hybrid.PUBLIC_KEY_SIZE and len(sig) == hybrid.SIGNATURE_SIZE
    assert key.hybrid == pub and key.classical == pub[:32]
    assert hybrid.verify(pub, msg, sig)
    assert not hybrid.verify(pub, msg + b"x", sig)
    assert not hybrid.verify(pub, msg, sig[:64])
    assert not hybrid.verify(pub[:32], msg, sig)
    assert not hybrid.verify(pub[:32], msg, sig[:64])  # the Ed25519 half signs the bound message, not msg itself
    other = hybrid.PrivateKey(bytes(32))
    assert other.hybrid is not None
    assert not hybrid.verify(pub[:32] + other.hybrid[32:], msg, sig)
    # Signatures made here hold in their own form only.
    assert hybrid.verify(pub, msg, key.sign(msg))
    assert hybrid.verify(key.classical, msg, key.sign_classical(msg))
    assert not hybrid.verify(pub, msg, key.sign_classical(msg))
    assert not hybrid.verify(key.classical, msg, key.sign(msg))


def test_the_hello_takes_the_form_the_challenge_asks_for() -> None:
    """A challenge naming hybrid signatures gets the hybrid key and its signature, one without the Ed25519 key alone:
    what a hub before ADR-0223 checks."""
    key = p.load_private_key(p.new_private_key())
    nonce = bytes(range(32))
    for features, want in ((frozenset({p.FEATURE_HYBRID}), key.hybrid), (frozenset(), key.classical)):
        hello = p.hello(nonce, "ha", key, "1.0.0", p.speaks_hybrid(features, key))
        pub = b64(hello["public_key"])
        assert pub == want
        assert hybrid.verify(pub, p.HELLO_CONTEXT + nonce + b"\x00ha\x00" + pub, b64(hello["signature"]))


def test_without_ml_dsa_the_key_stays_ed25519(monkeypatch: pytest.MonkeyPatch) -> None:
    """Where the cryptography library offers no ML-DSA, the key has no hybrid form, the hello stays Ed25519 even to a
    hub that names hybrid signatures, and no hybrid signature holds (none could be checked)."""
    monkeypatch.setattr(hybrid, "supported", lambda: False)
    key = p.load_private_key(p.new_private_key())
    assert key.hybrid is None
    assert not p.speaks_hybrid(frozenset({p.FEATURE_HYBRID}), key)
    assert p.public_key(key, True) == key.classical
    assert not hybrid.verify(b64(VECTORS["public_key"]), b64(VECTORS["message"]), b64(VECTORS["signature"]))


def client(hass: HomeAssistant, hub: FakeHub, key: hybrid.PrivateKey, name: str = "homeassistant") -> VordrClient:
    return VordrClient(hass, hub.url, hub.cert_pem, name, key, VERSION, lambda _m: None, lambda _s, _r: None)


async def test_the_hub_takes_the_hybrid_key_of_a_known_client(hass: HomeAssistant, fake_hub: FakeHub) -> None:
    """A client the hub knows with its Ed25519 key, from an integration or a hub before ADR-0223, logs in with the
    hybrid key once the hub names hybrid signatures; the register takes it, approval and all (ADR-0225)."""
    key = p.load_private_key(p.new_private_key())
    assert key.hybrid is not None
    fake_hub.hybrid = False
    c = client(hass, fake_hub, key)
    status = await c.wait_for_approval(0.2)
    assert status is not None and status.state == "pending_approval"
    assert c.fingerprint == p.fingerprint(key.classical) == fake_hub.clients["homeassistant"]["fp"]
    fake_hub.clients["homeassistant"]["state"] = "approved"
    fake_hub.hybrid = True
    status = await c.wait_for_approval(0.2)
    assert status is not None and status.state == "approved"
    assert c.fingerprint == p.fingerprint(key.hybrid) == fake_hub.clients["homeassistant"]["fp"] == status.fingerprint


async def test_the_hub_refuses_the_ed25519_key_once_it_has_the_hybrid_one(
    hass: HomeAssistant, fake_hub: FakeHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once the hub holds the hybrid key, a hello with its Ed25519 half alone is a downgrade, refused with a code of
    its own; the config flow shows a text for it that names the way out."""
    seed = p.new_private_key()
    key = p.load_private_key(seed)
    assert key.hybrid is not None
    status = await client(hass, fake_hub, key).wait_for_approval(0.2)
    assert status is not None and status.state == "pending_approval"
    monkeypatch.setattr(hybrid, "supported", lambda: False)  # e.g. a Home Assistant whose library lost ML-DSA
    status = await client(hass, fake_hub, p.load_private_key(seed)).wait_for_approval(0.2)
    assert status is not None and (status.state, status.reason) == ("rejected", "key_downgrade")
    assert "key_downgrade" in config_flow._REJECT_REASONS
    for lang, data in LANGS.items():
        text = data["config"]["abort"]["rejected_key_downgrade"].format(name="homeassistant", fingerprint="f")
        assert "`vordr-hub forget-client homeassistant`" in text and "ML-DSA-65" in text, lang


async def test_an_older_hub_is_shown_the_ed25519_fingerprint(
    hass: HomeAssistant, fake_hub: FakeHub, hass_storage: dict[str, Any]
) -> None:
    """The config flow shows the fingerprint of the key the hello will carry: to a hub that does not name hybrid
    signatures, the Ed25519 key's (test_config_flow covers the hybrid one)."""
    fake_hub.hybrid = False
    result = await start(hass, fake_hub.url, ca=fake_hub.cert_pem)
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    fp = result["description_placeholders"]["fingerprint"]
    await wait_until(lambda: "homeassistant" in fake_hub.clients)
    assert fake_hub.clients["homeassistant"]["fp"] == fp
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done()
    await wait_until(lambda: not fake_hub.conns, describe=lambda: fake_hub.conns)
    seed = hass_storage[config_flow.PENDING_KEYS_STORE]["data"][f"127.0.0.1:{fake_hub.port}"]["homeassistant"]
    assert fp == p.fingerprint(p.load_private_key(seed).classical)


# --- "Add host" with a hybrid operator key


def operator(seed: bytes = b"\x07" * 32) -> hybrid.PrivateKey:
    return hybrid.PrivateKey(seed)


def answer(signer: Any, **over: Any) -> dict[str, Any]:
    """An agent_download_result as the hub sends it for a release signed by signer, for linux/amd64."""
    release = make_release(signer, {("linux", "amd64"): AGENT})
    a: dict[str, Any] = {
        "t": "agent_download_result",
        "request_id": "r1",
        "code": "ok",
        "version": "1.4.0",
        "manifest": base64.b64encode(release.manifest).decode(),
        "manifest_sig": base64.b64encode(release.sig).decode(),
        "hub_key": base64.b64encode(release.hub_key).decode(),
        "expires_at": "2030-01-01T00:15:00Z",
        "downloads": [{"file": FILE, "path": f"/v1/agent-download/{FILE}?token={'a1' * 24}"}],
    }
    if release.hybrid_sig:
        a["manifest_hybrid_sig"] = base64.b64encode(release.hybrid_sig).decode()
        a["manifest_hybrid_key"] = base64.b64encode(release.hybrid_key).decode()
    a.update(over)
    return a


def test_a_hybrid_operator_key_takes_only_the_hybrid_signature() -> None:
    """A hybrid key in Home Assistant takes the release by its hybrid signature, not by the Ed25519 one; without the
    hybrid signature (an older release or hub) the code says so. An Ed25519 key still takes a hybrid release by its
    Ed25519 signature, and the hybrid key the hub sends along is never used."""
    op = operator()
    assert op.hybrid is not None
    hybrid_keys, ed_keys = [op.hybrid], [op.classical]
    assert ai.check_release(answer(op), hybrid_keys, "amd64")[0] == "ok"
    assert ai.check_release(answer(op), ed_keys, "amd64")[0] == "ok"
    without = answer(op)
    del without["manifest_hybrid_sig"], without["manifest_hybrid_key"]
    assert ai.check_release(without, hybrid_keys, "amd64") == ("manifest_not_hybrid", None)
    assert ai.check_release(without, ed_keys, "amd64")[0] == "ok"
    # Another holder's hybrid signature, and the hub's own hybrid key, do not count.
    stranger = operator(b"\x08" * 32)
    forged = answer(op, manifest_hybrid_sig=answer(stranger)["manifest_hybrid_sig"])
    assert ai.check_release(forged, hybrid_keys, "amd64") == ("manifest_signature_invalid", None)
    assert stranger.hybrid is not None
    swapped = answer(stranger, manifest_hybrid_key=base64.b64encode(op.hybrid).decode())
    assert ai.check_release(swapped, hybrid_keys, "amd64") == ("manifest_signature_invalid", None)
    # The Ed25519 signature alone does not hold for the hybrid key, even with the hybrid signature broken.
    broken = answer(op, manifest_hybrid_sig=base64.b64encode(b"\x00" * hybrid.SIGNATURE_SIZE).decode())
    assert ai.check_release(broken, hybrid_keys, "amd64") == ("manifest_signature_invalid", None)
    # A hybrid key next to an Ed25519 backup: the backup's Ed25519 signature is enough, as at the agent.
    assert ai.check_release(without, [op.hybrid, stranger.classical], "amd64") == ("manifest_signature_invalid", None)
    assert ai.check_release(answer(stranger), [op.hybrid, stranger.classical], "amd64")[0] == "ok"
    for lang, data in LANGS.items():
        assert "manifest.hybrid.sig" in data["config_subentries"]["host"]["abort"]["manifest_not_hybrid"], lang


def test_operator_keys_in_either_form(monkeypatch: pytest.MonkeyPatch) -> None:
    """The options take the hybrid key and the Ed25519 key; a backup that is the same holder as the key in either
    form is refused; a hybrid key needs ML-DSA here."""
    op, backup = operator(), operator(b"\x09" * 32)
    assert op.hybrid is not None and backup.hybrid is not None
    enc = lambda k: base64.b64encode(k).decode()  # noqa: E731
    stored, errors = ai.check_operator_keys({"operator_key": enc(op.hybrid), "backup_operator_key": enc(backup.hybrid)})
    assert errors == {} and stored["operator_key"] == enc(op.hybrid)
    assert ai.operator_keys({"operator_keys": stored}).raw() == [op.hybrid, backup.hybrid]
    assert ai.check_operator_keys({"operator_key": enc(op.classical)})[1] == {}
    for same in (op.classical, op.hybrid):
        got = ai.check_operator_keys({"operator_key": enc(op.hybrid), "backup_operator_key": enc(same)})[1]
        assert got == {"backup_operator_key": "backup_equals_operator_key"}
    assert ai.check_operator_keys({"operator_key": enc(op.hybrid[:100])})[1] == {"operator_key": "invalid_operator_key"}
    monkeypatch.setattr(hybrid, "supported", lambda: False)
    assert ai.check_operator_keys({"operator_key": enc(op.hybrid), "backup_operator_key": enc(backup.hybrid)})[1] == {
        "operator_key": "hybrid_key_unsupported",
        "backup_operator_key": "hybrid_key_unsupported",
    }
    assert ai.check_operator_keys({"operator_key": enc(op.classical)})[1] == {}
    for lang, data in LANGS.items():
        assert "ML-DSA-65" in data["options"]["error"]["hybrid_key_unsupported"], lang
