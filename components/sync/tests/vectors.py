#!/usr/bin/env python3
"""Writes vectors.json: a sync group made without the code it tests.

docs/sync-protocol.md describes the format. Needs a recent version of the Python
package "cryptography". Every key and text is made up, and the same ones come out each time.
"""
import hashlib
import hmac
import json
import pathlib
import struct

from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEVICE, RECOVERY = 1, 2
BOOKMARKS, SETTINGS = 2, 3


def fixed(label, size=32):
    return hashlib.sha256(b"synthetic " + label.encode()).digest()[:size]


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def cbor(value):
    """The deterministic form of RFC 8949 for the types that the format uses."""
    def head(major, number):
        if number < 24:
            return bytes([major << 5 | number])
        for extra, size in enumerate("BHIQ"):
            if number < 1 << 8 * struct.calcsize(size):
                return bytes([major << 5 | 24 + extra]) + struct.pack(">" + size, number)
        raise ValueError(number)

    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    return head(4, len(value)) + b"".join(map(cbor, value))


def extract(salt, key):
    return hmac.digest(salt or bytes(32), key, "sha256")


def expand(key, info, size=32):
    return hmac.digest(key, info + b"\1", "sha256")[:size]


def hkdf(secret, salt, info):
    return expand(extract(salt, secret), info)


KEM = b"HPKE-v1KEM" + struct.pack(">H", 16)
SUITE = b"HPKE-v1HPKE" + struct.pack(">HHH", 16, 1, 2)


def derive_private_key(seed):
    """DeriveKeyPair of RFC 9180. The first candidate is good but for 1 in 2^32 seeds."""
    prk = extract(b"", KEM + b"dkp_prk" + seed)
    number = int.from_bytes(expand(prk, struct.pack(">H", 32) + KEM + b"candidate" + b"\0"), "big")
    return ec.derive_private_key(number, ec.SECP256R1())


def point(private):
    return private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def hpke_seal(recipient, label, info, aad, plaintext):
    ephemeral = derive_private_key(fixed("one-time " + label))
    enc = point(ephemeral)
    prk = extract(b"", KEM + b"eae_prk" + ephemeral.exchange(ec.ECDH(), recipient.public_key()))
    shared = expand(
        prk, struct.pack(">H", 32) + KEM + b"shared_secret" + enc + point(recipient))
    context = (b"\0" + extract(b"", SUITE + b"psk_id_hash") +
               extract(b"", SUITE + b"info_hash" + info))
    secret = extract(shared, SUITE + b"secret")
    key = expand(secret, struct.pack(">H", 32) + SUITE + b"key" + context)
    nonce = expand(secret, struct.pack(">H", 12) + SUITE + b"base_nonce" + context, 12)
    return enc + AESGCM(key).encrypt(nonce, plaintext, aad)


def check_hpke():
    """Compares it with the implementation in the package, which takes no other data."""
    recipient = derive_private_key(fixed("check"))
    suite = hpke.Suite(hpke.KEM.P256, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    sealed = hpke_seal(recipient, "check", b"info", b"", b"synthetic")
    assert suite.decrypt(sealed, recipient, b"info") == b"synthetic"


class Member:
    def __init__(self, label, role=DEVICE):
        self.secret = fixed(label)
        if role == RECOVERY:
            sign = hkdf(self.secret, b"", b"Stainless sync recovery sign 1")
            agree = hkdf(self.secret, b"", b"Stainless sync recovery agree 1")
        else:
            sign, agree = fixed(label + " sign"), fixed(label + " agree")
        self.seeds = [sign, agree]
        self.sign_key, self.agree_key = map(derive_private_key, self.seeds)
        self.public = [role, point(self.sign_key), point(self.agree_key)]
        self.id = sha256(b"Stainless sync member 1", *self.public[1:])[:16]

    def sign(self, message):
        signature = self.sign_key.sign(
            message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return b"".join(part.to_bytes(32, "big") for part in decode_dss_signature(signature))


class Group:
    def __init__(self):
        self.id = fixed("group", 16)
        self.entries = []
        self.hashes = []
        self.keys = []

    def add_entry(self, author, added, removed=(), wrap_for=(), new_recovery=None):
        number = len(self.entries)
        previous_key = b""
        if number == 0 or removed:
            self.keys.append(fixed(f"group key {len(self.keys) + 1}"))
            if number:
                aad = self.id + struct.pack(">Q", len(self.keys))
                key = hkdf(self.keys[-1], self.id, b"Stainless sync previous key 1")
                previous_key = AESGCM(key).encrypt(bytes(12), self.keys[-2], aad)
        epoch = len(self.keys)
        wrapped = [[
            member.id,
            hpke_seal(member.agree_key, f"{number} {index}", b"Stainless sync group key 1",
                      self.id + struct.pack(">Q", epoch) + member.id, self.keys[-1])
        ] for index, member in enumerate(wrap_for)]
        content = cbor([
            1, self.id, number, self.hashes[-1] if number else bytes(32), author.id,
            1800000000 + number, [member.public for member in added],
            [[member.id, last] for member, last in removed], epoch, wrapped, previous_key
        ])
        message = b"Stainless sync entry 1" + content
        self.entries.append(cbor([
            content, author.sign(message),
            new_recovery.sign(message) if new_recovery else b""
        ]))
        self.hashes.append(sha256(message))

    def seal(self, author, kind, data, number=0, previous=0, covers=()):
        key, salt = self.keys[-1], fixed(f"salt {len(self.entries)} {kind} {number}")
        header = cbor([
            1, self.id, author.id, len(self.entries) - 1, self.hashes[-1], len(self.keys),
            hkdf(self.keys[0], self.id, b"Stainless sync name 1" + bytes([kind]))[:8], number, previous,
            sorted([member.id, last] for member, last in covers), salt
        ])
        kind_key = hkdf(key, self.id, b"Stainless sync kind 1" + bytes([kind]))
        # Padme: https://petsymposium.org/popets/2019/popets-2019-0056.php
        size = max(len(data) + 1, 512)
        exponent = size.bit_length() - 1
        step = 1 << exponent - exponent.bit_length()
        size = (size + step - 1) // step * step
        padded = (data + b"\x80").ljust(size, b"\0")
        ciphertext = AESGCM(hkdf(kind_key, salt, b"Stainless sync batch key 1")).encrypt(
            bytes(12), padded, header)
        message = b"Stainless sync data 1" + sha256(header) + sha256(ciphertext)
        return cbor([header, ciphertext, author.sign(message)])


def base32(data):
    """Crockford's, in groups of 4."""
    count = -(-len(data) * 8 // 5)
    bits = int.from_bytes(data, "big") << count * 5 - len(data) * 8
    text = "".join("0123456789ABCDEFGHJKMNPQRSTVWXYZ"[bits >> 5 * index & 31]
                   for index in reversed(range(count)))
    return "-".join(text[start:start + 4] for start in range(0, count, 4))


def recovery_text(key):
    return base32(key + sha256(b"Stainless sync recovery key 1", key)[:3])


def pairing(group, member):
    """The code that a device shows, and the two messages."""
    code = fixed("pairing code", 16)

    def seal(name, content):
        salt = fixed("pairing " + name)
        key = hkdf(code, salt, f"Stainless sync join {name} 1".encode())
        return cbor([salt, AESGCM(key).encrypt(bytes(12), cbor(content), b"")]).hex()

    head = len(group.entries) - 1
    return {
        "code": base32(code),
        "mailbox": hkdf(code, b"", b"Stainless sync mailbox 1")[:16].hex(),
        "name": "Synthetic Mac \u00e9",
        "request": seal("request", [1, member.public, "Synthetic Mac \u00e9"]),
        "answer": seal("answer", [1, group.id, head, group.hashes[head]]),
    }


def request(member):
    """A signed request, and what the server can answer."""
    server, method, path = "https://sync.example.com", "GET", "/v1/batches?after=3"
    body, unix_seconds = b"synthetic body", 1800000100
    signature = member.sign(b"Stainless sync request 1" + cbor([
        server.encode(), method.encode(), path.encode(), unix_seconds, sha256(body)]))
    return {
        "server": server, "method": method, "path": path, "body": body.hex(),
        "unix_seconds": unix_seconds,
        "authorization": "Stainless-Sync " + cbor([member.id, unix_seconds, signature]).hex(),
        "page": cbor([[7], [[12, b"synthetic batch"]], 1, 12]).hex(),
    }


def main():
    check_hpke()
    first, second, third = Member("first"), Member("second"), Member("third")
    recovery, new_recovery = Member("recovery", RECOVERY), Member("new recovery", RECOVERY)
    group = Group()
    data = []

    def seal(author, kind, content, **position):
        sealed = group.seal(author, kind, content, **position)
        data.append({
            "sealed": sealed.hex(), "kind": kind, "content": content.hex(),
            "author": author.id.hex(), "after_entries": len(group.entries),
        })

    group.add_entry(first, [first, recovery], wrap_for=[first, recovery], new_recovery=recovery)
    seal(first, BOOKMARKS, b"synthetic bookmark", number=1)
    group.add_entry(first, [second], wrap_for=[second])
    seal(first, SETTINGS, b"", number=2)
    seal(first, BOOKMARKS, b"synthetic " * 1000, number=3, previous=1)
    # The second device removes the first one, whose third batch does not count, and replaces the
    # recovery key.
    group.add_entry(second, [new_recovery], [(first, 2), (recovery, 0)],
                    [second, new_recovery], new_recovery)
    seal(second, BOOKMARKS, b"another synthetic bookmark", number=1)
    seal(second, BOOKMARKS, b"synthetic snapshot", covers=[(first, 1), (second, 1)])
    # All devices are lost.
    group.add_entry(new_recovery, [third], [(second, 1)], [third, new_recovery])

    def describe(member):
        return {"id": member.id.hex(), "seeds": [seed.hex() for seed in member.seeds]}

    vectors = {
        "devices": [describe(member) for member in (first, second, third)],
        "recovery_keys": [{"id": member.id.hex(), "key": member.secret.hex(),
                           "text": recovery_text(member.secret)}
                          for member in (recovery, new_recovery)],
        "group": group.id.hex(),
        "entries": [entry.hex() for entry in group.entries],
        "head": group.hashes[-1].hex(),
        "group_keys": [key.hex() for key in group.keys],
        "data": data,
        # The last device joins.
        "pairing": pairing(group, third),
        "request": request(third),
    }
    path = pathlib.Path(__file__).with_name("vectors.json")
    path.write_text(json.dumps(vectors, indent=1) + "\n")


if __name__ == "__main__":
    main()
