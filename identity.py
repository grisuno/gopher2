#!/usr/bin/env python3
# identity.py
import argparse
import json
import os
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def gopher2_home() -> str:
    return os.environ.get("GOPHER2_HOME") or os.path.join(os.path.expanduser("~"), ".gopher2")


def identity_path() -> str:
    return os.path.join(gopher2_home(), "identity.key")


def trust_path() -> str:
    return os.path.join(gopher2_home(), "trust.json")


def fingerprint(pub_hex: str) -> str:
    raw = bytes.fromhex(pub_hex)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(raw)
    return ":".join(f"{b:02x}" for b in digest.finalize())


class Identity:
    def __init__(self, private_key):
        self._key = private_key

    @classmethod
    def load_or_create(cls, path: str | None = None) -> "Identity":
        path = path or identity_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read()
            return cls(ed25519.Ed25519PrivateKey.from_private_bytes(raw))
        key = ed25519.Ed25519PrivateKey.generate()
        raw = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        return cls(key)

    @property
    def public_hex(self) -> str:
        return self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_hex)

    def sign(self, data: bytes) -> str:
        return self._key.sign(data).hex()

    @staticmethod
    def verify(pub_hex: str, data: bytes, sig_hex: str) -> bool:
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            pub.verify(bytes.fromhex(sig_hex), data)
            return True
        except Exception:
            return False


class TrustStore:
    def __init__(self, path: str | None = None):
        self.path = path or trust_path()
        self.data = self._load()

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    def get(self, peer: str) -> dict:
        entry = self.data.get(peer) or {}
        return {
            "level": int(entry.get("level", 0)),
            "notes": entry.get("notes", ""),
            "attestations": list(entry.get("attestations", [])),
        }

    def set_level(self, peer: str, level: int, notes: str = "") -> dict:
        entry = self.get(peer)
        entry["level"] = max(0, min(3, int(level)))
        entry["notes"] = notes
        self.data[peer] = entry
        self._save()
        return entry

    def attest(self, peer: str, identity: Identity) -> dict:
        ts = int(time.time())
        payload = f"{peer}|{identity.public_hex}|{ts}".encode()
        att = {
            "peer": peer,
            "by": identity.public_hex,
            "ts": ts,
            "sig": identity.sign(payload),
        }
        entry = self.get(peer)
        entry["attestations"].append(att)
        self.data[peer] = entry
        self._save()
        return att

    @staticmethod
    def verify_attestation(att: dict) -> bool:
        try:
            payload = f"{att['peer']}|{att['by']}|{att['ts']}".encode()
            return Identity.verify(att["by"], payload, att["sig"])
        except Exception:
            return False

    def score(self, peer: str) -> int:
        entry = self.get(peer)
        score = entry["level"]
        for att in entry["attestations"]:
            if not self.verify_attestation(att):
                continue
            by = att.get("by", "")
            by_level = self.get(by)["level"] if by in self.data else 0
            if by_level >= 2:
                score += 1
        return score


def main(argv=None):
    parser = argparse.ArgumentParser(description="Gopher 2.0 identity and trust")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="Show your public key and fingerprint")
    p_att = sub.add_parser("attest", help="Sign an attestation for a peer")
    p_att.add_argument("peer", help="host:port or identity handle")
    p_trust = sub.add_parser("trust", help="Set a direct trust level (0-3)")
    p_trust.add_argument("peer")
    p_trust.add_argument("level", type=int)
    p_trust.add_argument("notes", nargs="?", default="")
    p_score = sub.add_parser("score", help="Show a peer's trust score")
    p_score.add_argument("peer")
    args = parser.parse_args(argv)

    if args.cmd == "show":
        ident = Identity.load_or_create()
        print(f"pubkey: {ident.public_hex}")
        print(f"fingerprint: {ident.fingerprint}")
        print(f"home: {gopher2_home()}")
        return 0
    if args.cmd == "attest":
        ident = Identity.load_or_create()
        att = TrustStore().attest(args.peer, ident)
        print(json.dumps(att, indent=1))
        return 0
    if args.cmd == "trust":
        entry = TrustStore().set_level(args.peer, args.level, args.notes)
        print(json.dumps(entry, indent=1))
        return 0
    if args.cmd == "score":
        store = TrustStore()
        print(f"{args.peer}: score={store.score(args.peer)} level={store.get(args.peer)['level']}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
