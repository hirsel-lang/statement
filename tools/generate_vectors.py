"""Writes laws/vectors.hirsel: signed DSSE envelopes and trust documents made with
Python's `cryptography` Ed25519 and a PAE written from the DSSE protocol text, never
with this package. Keys come from fixed seeds, and Ed25519 is deterministic, so the
output is byte-stable.

    python3 -I tools/generate_vectors.py > laws/vectors.hirsel
"""

import base64
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOW = 1_800_000_000
FAR = 2_000_000_000
PAST = 1_700_000_000

ROOT_PT = "application/vnd.hirsel.trust-root+json"
DELEGATION_PT = "application/vnd.hirsel.delegation+json"
INTOTO_PT = "application/vnd.in-toto+json"


def pae(payload_type: str, body: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def seed(label: str) -> Ed25519PrivateKey:
    digest = hashlib.sha256(b"hirsel.statement.vector." + label.encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(digest)


KEYS = {
    name: seed(name)
    for name in ["root1", "root2", "root3", "root4", "rel1", "rel2", "ci1", "revoked1", "other"]
}


def pk(name: str) -> bytes:
    return KEYS[name].public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def envelope(payload_type: str, payload: bytes, signers, keyids=None) -> str:
    message = pae(payload_type, payload)
    sigs = []
    for i, name in enumerate(signers):
        keyid = name if keyids is None else keyids[i]
        entry = {}
        if keyid:
            entry["keyid"] = keyid
        entry["sig"] = b64(KEYS[name].sign(message))
        sigs.append(entry)
    return json.dumps(
        {"payloadType": payload_type, "payload": b64(payload), "signatures": sigs},
        separators=(",", ":"),
    )


def key_entry(name: str, scopes, expires=FAR, keyid=None) -> dict:
    return {"keyid": keyid or name, "ed25519": b64(pk(name)), "scopes": scopes, "expires": expires}


def doc(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def root_doc(sequence, keys, threshold=2, revoked=None, expires=FAR) -> bytes:
    d = {
        "_type": "https://hirsel.ai/statement/root/v1",
        "sequence": sequence,
        "expires": expires,
        "threshold": threshold,
        "scopes": ["*"],
        "keys": keys,
    }
    if revoked is not None:
        d["revoked"] = [b64(pk(n)) for n in revoked]
    return doc(d)


def delegation(delegator, role, sequence, scopes, keys, threshold=1, expires=FAR, **extra) -> bytes:
    d = {
        "_type": "https://hirsel.ai/statement/delegation/v1",
        "delegator": delegator,
        "role": role,
        "sequence": sequence,
        "expires": expires,
        "threshold": threshold,
        "scopes": scopes,
        "keys": keys,
    }
    d.update(extra)
    return doc(d)


def statement(name: str, artifact: bytes) -> bytes:
    return doc(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": name, "digest": {"sha256": hashlib.sha256(artifact).hexdigest()}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"builder": {"id": "https://hirsel.ai/ci"}},
        }
    )


out = {}
hexes = {}

for name in KEYS:
    hexes["PK_" + name.upper()] = pk(name).hex()

# DSSE protocol.md test vector: ECDSA P-256, deterministic RFC 6979, raw r || s.
x = 46950820868899156662930047687818585632848591499744589407958293238635476079160
y = 5640078356564379163099075877009565129882514886557779369047442380624545832820
hexes["DSSE_SPEC_P256_KEY"] = "04" + x.to_bytes(32, "big").hex() + y.to_bytes(32, "big").hex()

HELLO = b"hello world"
HELLO_PT = "http://example.com/HelloWorld"
out["HELLO_ROOT12"] = envelope(HELLO_PT, HELLO, ["root1", "root2"])
out["HELLO_ROOT1_TWICE"] = envelope(HELLO_PT, HELLO, ["root1", "root1"], keyids=["root1", ""])
out["HELLO_ROOT1_AS_TWO_IDS"] = envelope(HELLO_PT, HELLO, ["root1", "root1"], keyids=["root1", "root2"])
out["HELLO_NO_KEYID"] = envelope(HELLO_PT, HELLO, ["root2"], keyids=[""])
out["HELLO_WRONG_HINT"] = envelope(HELLO_PT, HELLO, ["root1"], keyids=["root2"])
# The same root1 signature in URL-safe unpadded base64 for payload and sig.
message = pae(HELLO_PT, HELLO)
out["HELLO_URLSAFE"] = json.dumps(
    {
        "payloadType": HELLO_PT,
        "payload": base64.urlsafe_b64encode(HELLO).decode().rstrip("="),
        "signatures": [{"keyid": "root1", "sig": base64.urlsafe_b64encode(KEYS["root1"].sign(message)).decode().rstrip("=")}],
    },
    separators=(",", ":"),
)
# A signature over a different payload type: PAE binds the type.
out["HELLO_TYPE_SWAP"] = json.dumps(
    {
        "payloadType": "http://example.com/Other",
        "payload": b64(HELLO),
        "signatures": [{"keyid": "root1", "sig": b64(KEYS["root1"].sign(message))}],
    },
    separators=(",", ":"),
)
# Raw concatenation instead of PAE: the classic ambiguity DSSE closes.
out["HELLO_NO_PAE"] = json.dumps(
    {
        "payloadType": HELLO_PT,
        "payload": b64(HELLO),
        "signatures": [{"keyid": "root1", "sig": b64(KEYS["root1"].sign(HELLO_PT.encode() + HELLO))}],
    },
    separators=(",", ":"),
)

ARTIFACT = b"hirsel artifact\n"
hexes["ARTIFACT_SHA256"] = hashlib.sha256(ARTIFACT).hexdigest()
stmt_stable = statement("hirsel-stable.tar", ARTIFACT)
out["STMT_ROOT12"] = envelope(INTOTO_PT, stmt_stable, ["root1", "root2"])
out["STMT_REL1"] = envelope(INTOTO_PT, stmt_stable, ["rel1"])
out["STMT_REL2"] = envelope(INTOTO_PT, stmt_stable, ["rel2"])
out["STMT_CI1"] = envelope(INTOTO_PT, statement("hirsel-nightly.tar", ARTIFACT), ["ci1"])
out["STMT_WRONG_TYPE"] = envelope("application/json", stmt_stable, ["root1"])

root_keys = [key_entry(n, ["*"]) for n in ["root1", "root2", "root3"]]
root1 = root_doc(1, root_keys, revoked=["revoked1"])
out["ROOT1_DOC"] = root1.decode()
hexes["ROOT1_DIGEST"] = hashlib.sha256(root1).hexdigest()
root2 = root_doc(2, [key_entry(n, ["*"]) for n in ["root2", "root3", "root4"]], revoked=["revoked1", "root1"])
out["ROOT2_ROTATION"] = envelope(ROOT_PT, root2, ["root2", "root3"])
out["ROOT2_ONLY_NEW"] = envelope(ROOT_PT, root2, ["root3", "root4"], keyids=["root3", "root4"])
out["ROOT2_ONLY_OLD"] = envelope(ROOT_PT, root2, ["root1", "root2"])
out["ROOT3_SKIP"] = envelope(ROOT_PT, root_doc(3, root_keys), ["root1", "root2"])
out["ROOT2_DOC"] = root2.decode()

release_keys = [key_entry("rel1", ["release/*"]), key_entry("rel2", ["release/stable/*"])]
release = delegation("root", "release", 5, ["release/*"], release_keys)
hexes["RELEASE_DIGEST"] = hashlib.sha256(release).hexdigest()
out["DEL_RELEASE"] = envelope(DELEGATION_PT, release, ["root1", "root2"])
out["DEL_RELEASE_ONE_SIG"] = envelope(DELEGATION_PT, release, ["root1"])
out["DEL_RELEASE_SAME_KEY_TWICE"] = envelope(DELEGATION_PT, release, ["root1", "root1"], keyids=["root1", ""])
out["DEL_RELEASE_SEQ4"] = envelope(DELEGATION_PT, delegation("root", "release", 4, ["release/*"], release_keys), ["root1", "root2"])
out["DEL_RELEASE_SEQ5_FORK"] = envelope(
    DELEGATION_PT, delegation("root", "release", 5, ["release/*"], release_keys, expires=FAR + 1), ["root1", "root2"]
)
out["DEL_RELEASE_EXPIRED"] = envelope(
    DELEGATION_PT, delegation("root", "release", 6, ["release/*"], release_keys, expires=PAST), ["root1", "root2"]
)
out["DEL_RELEASE_REL1_EXPIRED"] = envelope(
    DELEGATION_PT,
    delegation("root", "release", 6, ["release/*"], [key_entry("rel1", ["release/*"], expires=PAST), release_keys[1]]),
    ["root1", "root2"],
)
out["DEL_RELEASE_REVOKED"] = envelope(
    DELEGATION_PT,
    delegation("root", "release", 6, ["release/*"], [key_entry("revoked1", ["release/*"])]),
    ["root1", "root2"],
)
out["DEL_RELEASE_BY_ROOT4"] = envelope(DELEGATION_PT, release, ["root2", "root4"])
out["DEL_RELEASE_UNKNOWN_MEMBER"] = envelope(
    DELEGATION_PT, delegation("root", "release", 6, ["release/*"], release_keys, note="x"), ["root1", "root2"]
)
out["DEL_RELEASE_DUP_KEY"] = envelope(
    DELEGATION_PT,
    delegation("root", "release", 6, ["release/*"], [key_entry("rel1", ["release/*"]), key_entry("rel1", ["release/*"], keyid="rel1b")]),
    ["root1", "root2"],
)
out["DEL_RELEASE_ZERO_THRESHOLD"] = envelope(
    DELEGATION_PT, delegation("root", "release", 6, ["release/*"], release_keys, threshold=0), ["root1", "root2"]
)
out["DEL_RELEASE_BAD_SCOPE"] = envelope(
    DELEGATION_PT, delegation("root", "release", 6, ["release/*/x"], release_keys), ["root1", "root2"]
)

ci_keys = [key_entry("ci1", ["release/nightly/*"])]
out["DEL_CI"] = envelope(DELEGATION_PT, delegation("release", "ci", 2, ["release/nightly/*"], ci_keys), ["rel1"])
out["DEL_CI_BY_REL2"] = envelope(DELEGATION_PT, delegation("release", "ci", 2, ["release/nightly/*"], ci_keys), ["rel2"])
out["DEL_CI_ESCALATE"] = envelope(
    DELEGATION_PT, delegation("release", "ci", 2, ["*"], [key_entry("ci1", ["*"])]), ["rel1"]
)
out["DEL_CI_SIBLING"] = envelope(
    DELEGATION_PT, delegation("release", "ci", 2, ["docs/*"], [key_entry("ci1", ["docs/*"])]), ["rel1"]
)
out["DEL_CI_WRONG_DELEGATOR"] = envelope(
    DELEGATION_PT, delegation("root", "ci", 2, ["release/nightly/*"], ci_keys), ["rel1"]
)
out["DEL_BACK_TO_RELEASE"] = envelope(
    DELEGATION_PT,
    delegation("ci", "release", 7, ["release/nightly/*"], [key_entry("rel1", ["release/nightly/*"])]),
    ["ci1"],
)
out["DEL_CI_AS_STATEMENT"] = out["DEL_CI"]


def hirsel_string(s: str) -> str:
    assert "\\(" not in s
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


print("// Generated by tools/generate_vectors.py with Python cryptography; do not edit.")
print("// Ed25519 keys come from SHA-256(\"hirsel.statement.vector.\" + name) seeds.")
print()
print(f"pub const NOW: u64 = {NOW}")
print(f"pub const FAR: u64 = {FAR}")
print(f"pub const PAST: u64 = {PAST}")
for name, value in hexes.items():
    print()
    print(f"pub const {name}: String = {hirsel_string(value)}")
for name, value in out.items():
    print()
    print(f"pub const {name}: String =")
    print(f"    {hirsel_string(value)}")
