#!/usr/bin/env python3
"""Verify an OpenPGP v6 key and its certification by a v4 key.

Usage: verify_v6.py V6_KEY V6_FINGERPRINT V4_KEY V4_FINGERPRINT [SUBKEY_FINGERPRINT ...]

Checks both fingerprints, the presence of any specified subkeys, every
ML-DSA-87+Ed448 self-signature (RFC 9580, RFC 9980; both components must verify),
a certification by the Ed25519 primary key in V4_KEY on a self-certified user
ID or attribute, and that the v6 key is neither revoked nor expired.
"""

import base64
import hashlib
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Self

import botan3

# Only digests of at least 256 bits, as RFC 9980, section 5.3.1 requires
HASH = {8: "sha256", 9: "sha384", 10: "sha512", 12: "sha3_256", 14: "sha3_512"}
SALT_LEN = {8: 16, 9: 24, 10: 32, 12: 16, 14: 32}  # RFC 9580, table 23
ALGO = {22: "EdDSALegacy", 31: "ML-DSA-87+Ed448", 36: "ML-KEM-1024+X448"}
ED25519_OID = bytes.fromhex("2b06010401da470f01")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
ED448_SPKI = bytes.fromhex("3043300506032b6571033a00")
ED448_PUB, ED448_SIG = 57, 114  # composite algorithm 31: Ed448 part first,
MLDSA87_PUB, MLDSA87_SIG = 2592, 4627  # then the ML-DSA-87 part
CERTIFICATION = {0x10: "generic", 0x11: "persona", 0x12: "casual", 0x13: "positive"}
REVOCATION = {0x20, 0x28, 0x30}
CAN_SIGN = 0x02
# RFC 9580, table 5, without notation data (20): no critical notation is known here
KNOWN_SUBPACKETS = {2, 3, 4, 5, 6, 7, 9, 11, 12, 16, *range(21, 34), 35, 39}
MALFORMED = (ValueError, IndexError)  # raised when parsing garbled input


class Invalid(Exception):
    pass


def read_packets(path: Path) -> list[tuple[int, bytes]]:
    data = path.read_bytes()
    if data.startswith(b"-----BEGIN PGP"):
        lines = data.decode("ascii").splitlines()
        if lines[0] != "-----BEGIN PGP PUBLIC KEY BLOCK-----":
            raise Invalid("expected ASCII-armored public key")
        try:
            start = next(i for i, line in enumerate(lines) if not line.strip()) + 1
            end = lines.index("-----END PGP PUBLIC KEY BLOCK-----", start)
        except (StopIteration, ValueError):
            raise Invalid("malformed ASCII armor") from None
        if any(line.strip() for line in lines[end + 1 :]):
            raise Invalid("data after ASCII armor")
        if end > start and lines[end - 1].startswith("="):
            end -= 1
        data = base64.b64decode("".join(lines[start:end]), validate=True)
    packets, i = [], 0
    while i < len(data):
        ctb = data[i]
        if ctb & 0xC0 == 0xC0:  # OpenPGP packet format
            tag, first = ctb & 0x3F, data[i + 1]
            if first < 192:
                head, size = 2, first
            elif first < 224:
                head, size = 3, ((first - 192) << 8) + data[i + 2] + 192
            elif first == 255:
                head, size = 6, int.from_bytes(data[i + 2 : i + 6])
            else:
                raise Invalid("partial body length in a key")
        elif ctb & 0x80 and ctb & 3 != 3:  # legacy packet format
            tag, n = (ctb >> 2) & 0xF, 1 << (ctb & 3)
            head, size = 1 + n, int.from_bytes(data[i + 1 : i + 1 + n])
        else:
            raise Invalid(f"bad packet header at offset {i}")
        if i + head + size > len(data):
            raise Invalid("truncated packet")
        packets.append((tag, data[i + head : i + head + size]))
        i += head + size
    return packets


def subpackets(area: bytes) -> dict[int, list[bytes]]:
    found: dict[int, list[bytes]] = {}
    i = 0
    while i < len(area):
        first = area[i]
        if first < 192:
            head, size = 1, first
        elif first < 255:
            head, size = 2, ((first - 192) << 8) + area[i + 1] + 192
        else:
            head, size = 5, int.from_bytes(area[i + 1 : i + 5])
        if not size or i + head + size > len(area):
            raise Invalid("malformed subpacket")
        type_, critical = area[i + head] & 0x7F, area[i + head] & 0x80
        if critical and type_ not in KNOWN_SUBPACKETS:
            raise Invalid(f"unknown critical subpacket {type_}")
        found.setdefault(type_, []).append(area[i + head + 1 : i + head + size])
        i += head + size
    return found


def frame(key: bytes, sig_version: int) -> bytes:
    """Key as hashed by a signature; the framing depends on the signature version."""
    if sig_version == 4:
        return b"\x99" + len(key).to_bytes(2) + key
    return b"\x9b" + len(key).to_bytes(4) + key


def frame_user(tag: int, body: bytes) -> bytes:
    """User ID (tag 13) or user attribute (tag 17) as hashed by a certification."""
    return (b"\xb4" if tag == 13 else b"\xd1") + len(body).to_bytes(4) + body


def fingerprint(key: bytes) -> str:
    sha = hashlib.sha1 if key[0] == 4 else hashlib.sha256
    return sha(frame(key, key[0])).hexdigest().upper()


def key_id(fpr: str) -> str:
    return fpr[-16:] if len(fpr) == 40 else fpr[:16]


def created(key: bytes) -> int:
    return int.from_bytes(key[1:5])


def mpi(data: bytes, offset: int) -> tuple[bytes, int]:
    end = offset + 2 + (int.from_bytes(data[offset : offset + 2]) + 7) // 8
    if end > len(data):
        raise Invalid("truncated MPI")
    return data[offset + 2 : end], end


@dataclass(frozen=True)
class Signature:
    version: int
    type: int
    pkalgo: int
    hashalgo: int
    hashed: dict[int, list[bytes]]
    unhashed: dict[int, list[bytes]]
    left16: bytes
    salt: bytes
    material: bytes
    trailer: bytes

    @classmethod
    def parse(cls, body: bytes) -> Self:
        version, type_, pkalgo, hashalgo = body[:4]
        if version not in (4, 6):
            raise Invalid(f"unsupported signature version {version}")
        width = 2 if version == 4 else 4
        p = 4 + width + int.from_bytes(body[4 : 4 + width])
        hashed, trailer = body[4 + width : p], body[:p]
        q = p + width + int.from_bytes(body[p : p + width])
        unhashed, left16, q = body[p + width : q], body[q : q + 2], q + 2
        salt = b""
        if version == 6:
            salt, q = body[q + 1 : q + 1 + body[q]], q + 1 + body[q]
            if len(salt) != SALT_LEN.get(hashalgo):
                raise Invalid("salt size does not match the hash algorithm")
        return cls(
            version,
            type_,
            pkalgo,
            hashalgo,
            subpackets(hashed),
            subpackets(unhashed),
            left16,
            salt,
            body[q:],
            trailer,
        )

    def issued_by(self, fpr: str) -> bool:
        fprs = self.hashed.get(33, []) + self.unhashed.get(33, [])
        key_ids = self.hashed.get(16, []) + self.unhashed.get(16, [])
        return any(v[1:].hex().upper() == fpr for v in fprs) or any(
            v.hex().upper() == key_id(fpr) for v in key_ids
        )

    def digest(self, data: bytes) -> bytes:
        if self.hashalgo not in HASH:
            raise Invalid(f"unsupported hash algorithm {self.hashalgo}")
        final = bytes([self.version, 0xFF]) + len(self.trailer).to_bytes(4)
        digest = hashlib.new(
            HASH[self.hashalgo], self.salt + data + self.trailer + final
        ).digest()
        if digest[:2] != self.left16:
            raise Invalid("digest does not match the signature")
        return digest

    def check_time(self, key_created: int, signer_created: int = 0) -> str:
        match self.hashed.get(2, []):
            case [stamp]:
                made = int.from_bytes(stamp)
            case _:
                raise Invalid("signature needs exactly one hashed creation time")
        now = time.time()
        if made > now:
            raise Invalid("signature is from the future")
        if made < max(key_created, signer_created):
            raise Invalid("signature predates the key")
        if any(
            (t := int.from_bytes(v)) and made + t <= now for v in self.hashed.get(3, [])
        ):
            raise Invalid("signature has expired")
        if any(
            (t := int.from_bytes(v)) and key_created + t <= now
            for v in self.hashed.get(9, [])
        ):
            raise Invalid("key has expired")
        return f"{HASH[self.hashalgo]}, {time.strftime('%Y-%m-%d', time.gmtime(made))}"


def check(pub: botan3.PublicKey, padding: str, digest: bytes, signature: bytes) -> bool:
    verifier = botan3.PKVerify(pub, padding)
    verifier.update(digest)
    return verifier.check_signature(signature)


def verify_composite(key: bytes, sig: Signature, digest: bytes) -> None:
    if sig.version != 6:
        raise Invalid("expected a v6 composite signature")
    pub = key[10:]
    if key[0] != 6 or key[5] != 31 or sig.pkalgo != 31:
        raise Invalid("not an ML-DSA-87+Ed448 key and signature")
    if (len(pub), len(sig.material)) != (
        ED448_PUB + MLDSA87_PUB,
        ED448_SIG + MLDSA87_SIG,
    ):
        raise Invalid("wrong key or signature size")
    ed = check(
        botan3.PublicKey.load(ED448_SPKI + pub[:ED448_PUB]),
        "Pure",
        digest,
        sig.material[:ED448_SIG],
    )
    ml = check(
        botan3.PublicKey.load_ml_dsa("ML-DSA-8x7", pub[ED448_PUB:]),
        "",
        digest,
        sig.material[ED448_SIG:],
    )
    if not (ed and ml):
        raise Invalid(
            f"composite signature invalid (Ed448 {'ok' if ed else 'BAD'}, "
            f"ML-DSA-87 {'ok' if ml else 'BAD'})"
        )


def verify_ed25519(key: bytes, sig: Signature, digest: bytes) -> None:
    oid_end = 7 + key[6]
    point, _ = mpi(key, oid_end)
    if key[0] != 4 or key[5] != 22 or key[7:oid_end] != ED25519_OID or sig.pkalgo != 22:
        raise Invalid("not an Ed25519 key and signature")
    if len(point) != 33 or point[0] != 0x40:
        raise Invalid("unexpected Ed25519 point encoding")
    r, end = mpi(sig.material, 0)
    s, end = mpi(sig.material, end)
    if end != len(sig.material):
        raise Invalid("trailing data after Ed25519 signature")
    if not check(
        botan3.PublicKey.load(ED25519_SPKI + point[1:]),
        "Pure",
        digest,
        r.rjust(32, b"\0") + s.rjust(32, b"\0"),
    ):
        raise Invalid("Ed25519 signature invalid")


def main(
    v6_path: str, v6_fpr: str, v4_path: str, v4_fpr: str, *subkey_fprs: str
) -> int:
    (tag6, primary), *rest = read_packets(Path(v6_path))
    (tag4, signer), *_ = read_packets(Path(v4_path))
    if (tag6, tag4) != (6, 6):
        raise Invalid("input files must start with a primary key")
    v6_fpr, v4_fpr = v6_fpr.upper(), v4_fpr.upper()
    failures = 0

    def fail(desc: str, reason: object) -> None:
        nonlocal failures
        failures += 1
        print(f"FAIL: {desc}: {reason}", file=sys.stderr)

    def report(desc: str, run: Callable[..., str | None], *args: object) -> bool:
        try:
            detail = run(*args)
        except (Invalid, botan3.BotanException, *MALFORMED) as e:
            fail(desc, e)
            return False
        print(f"PASS: {desc}" + (f" ({detail})" if detail else ""))
        return True

    def self_signature(sig: Signature, data: bytes, key_created: int) -> str:
        verify_composite(primary, sig, sig.digest(data))
        return sig.check_time(key_created, created(primary))

    def back_signature(sigs: list[Signature], subkey: bytes, data: bytes) -> None:
        if not sigs:
            raise Invalid("missing")
        for sig in sigs:
            if sig.type != 0x19:
                raise Invalid(f"embedded signature has type 0x{sig.type:02x}")
            verify_composite(subkey, sig, sig.digest(data))
            sig.check_time(created(subkey))

    def certification(sig: Signature, user: bytes) -> str:
        if sig.version != 4:
            raise Invalid("expected a v4 signature")
        verify_ed25519(signer, sig, sig.digest(frame(primary, 4) + user))
        return sig.check_time(created(primary), created(signer))

    def fingerprint_matches(key: bytes, expected: str) -> str:
        if (actual := fingerprint(key)) != expected:
            raise Invalid(f"got {actual}")
        return ALGO.get(key[5], f"algorithm {key[5]}")

    report(f"v6 fingerprint {v6_fpr}", fingerprint_matches, primary, v6_fpr)
    report(f"v4 fingerprint {v4_fpr}", fingerprint_matches, signer, v4_fpr)
    user = subkey = None
    name = ""
    direct_signature_found = False
    self_certified_users: set[bytes] = set()
    v4_certified_users: set[bytes] = set()
    missing_subkeys = {fpr.upper() for fpr in subkey_fprs}
    unbound_subkeys: dict[int, str] = {}
    for packet_index, (tag, body) in enumerate(rest):
        match tag:
            case 13 | 17:
                user, subkey = frame_user(tag, body), None
                name = (
                    f"user ID {body.decode(errors='replace')!r}"
                    if tag == 13
                    else "user attribute"
                )
                continue
            case 14:
                user, subkey = None, body
                subkey_index = packet_index
                subkey_fpr = fingerprint(subkey)
                missing_subkeys.discard(subkey_fpr)
                unbound_subkeys[subkey_index] = subkey_fpr
                continue
            case 2:
                sig = Signature.parse(body)
            case _ if tag in (12, 21) or tag >= 40:  # trust, padding, non-critical
                continue
            case _:
                raise Invalid(f"unexpected packet with tag {tag}")

        if sig.type in REVOCATION:
            fail("no revocations", f"found revocation signature type 0x{sig.type:02x}")
        elif sig.issued_by(v6_fpr):
            match sig.type:
                case 0x1F if user is None and subkey is None:
                    direct_signature_found = True
                    data = frame(primary, 6)
                    report(
                        "direct key signature",
                        self_signature,
                        sig,
                        data,
                        created(primary),
                    )
                case t if t in CERTIFICATION and user is not None:
                    data = frame(primary, 6) + user
                    if report(
                        f"self-certification of {name}",
                        self_signature,
                        sig,
                        data,
                        created(primary),
                    ):
                        self_certified_users.add(user)
                case 0x18 if subkey is not None:
                    unbound_subkeys.pop(subkey_index, None)
                    data = frame(primary, 6) + frame(subkey, 6)
                    algo = ALGO.get(subkey[5], subkey[5])
                    what = f"subkey {subkey_fpr[:16]} ({algo})"
                    report(
                        f"binding of {what}", self_signature, sig, data, created(subkey)
                    )
                    can_sign = any(f[0] & CAN_SIGN for f in sig.hashed.get(27, []) if f)
                    backs = [
                        Signature.parse(b)
                        for b in sig.hashed.get(32, []) + sig.unhashed.get(32, [])
                    ]
                    if can_sign or backs:
                        report(
                            f"back-signature by {what}",
                            back_signature,
                            backs,
                            subkey,
                            data,
                        )
                case _:
                    fail(
                        f"self-signature type 0x{sig.type:02x}",
                        "unexpected type or position",
                    )
        elif (
            sig.issued_by(v4_fpr)
            and sig.type in CERTIFICATION
            and user is not None
            and report(
                f"{CERTIFICATION[sig.type]} certification of {name} by {v4_fpr}",
                certification,
                sig,
                user,
            )
        ):
            v4_certified_users.add(user)

    if not direct_signature_found:
        fail("direct key signature", "missing")
    for subkey_fpr in sorted(missing_subkeys):
        fail(f"expected subkey {subkey_fpr}", "missing")
    for subkey_fpr in unbound_subkeys.values():
        fail(f"binding of subkey {subkey_fpr[:16]}", "missing")
    if self_certified_users.isdisjoint(v4_certified_users):
        fail(
            f"certification by {v4_fpr}",
            "no valid certification of a self-certified user",
        )
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    try:
        sys.exit(main(*sys.argv[1:]))
    except Invalid as e:
        sys.exit(f"FAIL: {e}")
    except MALFORMED as e:
        sys.exit(f"FAIL: malformed input ({e!r})")
