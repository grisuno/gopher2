import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import identity
import image_renderer as ir
from client import SecureSession


def test_secure_session_roundtrip():
    a, b = SecureSession(), SecureSession()
    a.derive_shared_key(b.get_public_key_bytes())
    b.derive_shared_key(a.get_public_key_bytes())
    msg = "hello gopher"
    enc = a.encrypt(msg)
    assert b.decrypt(enc) == msg


def test_identity_sign_verify(tmp_path, monkeypatch):
    monkeypatch.setenv("GOPHER2_HOME", str(tmp_path))
    ident = identity.Identity.load_or_create()
    sig = ident.sign(b"payload")
    assert identity.Identity.verify(ident.public_hex, b"payload", sig)
    assert not identity.Identity.verify(ident.public_hex, b"other", sig)


def test_trust_attestation(tmp_path, monkeypatch):
    monkeypatch.setenv("GOPHER2_HOME", str(tmp_path))
    ident = identity.Identity.load_or_create()
    store = identity.TrustStore()
    att = store.attest("peer:7070", ident)
    assert identity.TrustStore.verify_attestation(att)
    store.set_level(ident.public_hex, 2)
    assert store.score("peer:7070") >= 1


def test_split_inline_animation():
    payload = ("before " + ir.ANIM_BEGIN + "120\x1e" + "A" + ir.FRAME_SEP
               + "B" + ir.ANIM_END + " after")
    prefix, frames, suffix, dur = ir.split_inline_animation(payload)
    assert prefix == "before "
    assert frames == ["A", "B"]
    assert suffix == " after"
    assert dur == 120
    assert ir.split_inline_animation("plain text") is None
