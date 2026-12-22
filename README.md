# Hirsel statement

`hirsel.ai/statement@1.0.0` parses and verifies bounded DSSE signed envelopes,
in-toto statements and delegated Ed25519 trust chains. It depends only on
toolchain `std@1`, is pure, and reads no ambient clock: every expiry check
takes an explicit `now_unix_s`, and every parser is capped by `Limits`.

## API

### `pae`

- `pae.encode(payload_type, payload)` is the DSSE v1 pre-authentication
  encoding `DSSEv1 SP LEN(type) SP type SP LEN(body) SP body`. It is the only
  message DSSE signatures cover.
- `pae.domain_separate(domain, parts)` frames a domain string and a list of
  byte parts unambiguously: the tag `hirsel.statement.domain.v1`, a zero byte,
  then big-endian 64-bit lengths before the domain, the part count and each
  part. Different `(domain, parts)` never share a frame.

### `envelope`

- `envelope.defaults()` returns the default `Limits`: 128 KiB envelope,
  96 KiB payload, 16 signatures, 256 subjects and delegation depth 8.
- `envelope.parse_json(input, limits)` parses DSSE JSON. It refuses
  oversized or non-UTF-8 input, non-objects, duplicate known members, empty or
  over-limit signature lists and payloads over the cap. It ignores unknown
  members as DSSE requires. Base64 may be standard or URL-safe, padded or
  unpadded, and must be canonical.
- `envelope.to_json(env)` writes compact JSON with standard padded base64.
  `keyid` is omitted when empty.
- `envelope.signing_message(env)` is `pae.encode` of the envelope.
- `envelope.verify_threshold(env, keyring, threshold, limits)` returns
  `Verified` when at least `threshold` distinct keyring keys have valid
  signatures. Each key counts once, however many signatures it made. The
  keyring must have unique ids and unique public keys. `keyid` is only a hint:
  a hinted signature is tried against the keys with that id, and an unhinted
  one against all keys. Keys are `Ed25519` (32 bytes, weak points refused) or
  `EcdsaP256` (65-byte uncompressed SEC1, over SHA-256). A 64-byte P-256
  signature is always read as raw `r||s`; any other length must be strict
  ASN.1 DER, which the Go and Python DSSE libraries write.
- `envelope.verify_ed25519(env, public_key, limits)` is the single-key case.
  It ignores hints and returns the payload.
- `envelope.verify_signature`, `envelope.decode_payload`,
  `envelope.check_keyring` and `envelope.decode_base64` are the building
  blocks the verifiers use.

### `attestation`

- `attestation.parse_statement(payload, limits)` parses an in-toto
  Statement v1 (v0.1 is also accepted). Subjects must be non-empty, at most
  `max_subjects`, and uniquely named; unnamed (`""`, `"_"`) subjects may
  repeat. Each subject needs a non-empty digest set with no repeated
  algorithm. Digests for known algorithms (`sha256`, `sha512`, `sha1`,
  `gitCommit`, `dirHash`, …) must be lowercase hex of the right length.
  `predicateType` must be non-empty. `predicate`, if present, must be an
  object and is kept as raw JSON. Unknown fields are ignored.
- `attestation.format_statement(stmt)` writes the statement back as compact
  JSON.
- `attestation.verify_subject_sha256(stmt, name, artifact)` and
  `attestation.verify_subject_digest(stmt, name, algorithm, expected)` match
  an artifact against a named subject.
- `attestation.open_statement(env, keyring, threshold, limits)` checks the
  `application/vnd.in-toto+json` payload type, verifies the threshold and
  parses the statement.

### `trust`

Trust is a root document followed by a chain of delegation documents, each
carried in its own DSSE envelope. Both kinds of document have the shape:

```json
{"_type": "https://hirsel.ai/statement/root/v1", "sequence": 1,
 "expires": 2000000000, "threshold": 2, "scopes": ["*"],
 "keys": [{"keyid": "root1", "ed25519": "<base64>", "scopes": ["*"],
           "expires": 2000000000}],
 "revoked": ["<base64 public key>"]}
```

Delegations use `_type` `https://hirsel.ai/statement/delegation/v1`, add
`delegator` and `role`, and have no `revoked`. Parsing is strict: unknown or
duplicate members, duplicate key ids or public keys, weak keys and
thresholds outside `1..=keys` are refused. A scope is printable ASCII and may
end in `*`, which matches any suffix.

- `trust.parse_root(payload, limits)` and `trust.parse_delegation` parse
  these documents. The root is a trust anchor: the caller supplies it out of
  band, and it is not verified against itself.
- `trust.verify_delegated(env, root, chain, required_scope, now_unix_s,
  floors, limits)` walks the chain from the root. For each link it checks:
  - the delegator is the previous role, and the role is new to the chain;
  - its scopes lie within the delegator's scopes;
  - it is signed by a threshold of the delegator's keys that are unexpired,
    unrevoked, and scoped to cover everything the link grants;
  - it is unexpired;
  - its sequence is not below the role's floor in `floors`. An equal
    sequence with a different digest is `Equivocation`.

  The statement envelope must then be signed by a threshold of the last
  role's keys covering `required_scope`. The result's `checkpoints` carry the
  sequence and digest of each document, to store as the next `floors`.
- `trust.rotate_root(current, next, now_unix_s, limits)` accepts a new root
  only at exactly `sequence + 1` and only when it is signed by both the old
  and the new root thresholds.
- `trust.valid_scope` and `trust.scope_within` are the scope rules.

Trust payload types are distinct from statement payload types, and a trust
document is never accepted as the statement being verified.

## Verification

```sh
hirsel test . --all --frozen --rerun --test-timeout 300 -j 2
```

CI runs the laws, packs this package, and verifies the downstream
example against the archive. The shared consumer audit in
[testing](https://github.com/hirsel-lang/testing/tree/e5cdc5b55c300f0ea3665cba276db0fedf40c428/tools/consumer)
requires every export to reach no authority.

| Module | Reached authority |
|---|---|
| `pae` | Pure |
| `envelope` | Pure |
| `attestation` | Pure |
| `trust` | Pure |

## Test vectors

- The [DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
  PAE example and its ECDSA P-256 signed envelope, verified byte-for-byte.
- RFC 8032 Ed25519 test vectors 1–3.
- The in-toto attestation Go reference statement and its digest-length table
  (`go/v1/resource_descriptor.go`), with the writer's output equal to the
  reference bytes.
- [Published cases](laws/published.hirsel) after the Go and Python DSSE
  libraries' own tests: several signers, hints, a wrong key, one bad signature
  among good ones, and a P-256 signature beside its negated twin.
- DER envelopes signed by go-securesystemslib and securesystemslib themselves.
- [Wycheproof](laws/wycheproof.hirsel)'s DER cases for P-256 with SHA-256.
- The complete statements printed in the in-toto specification. Seven of them
  shorten a digest to a placeholder and are refused.
- Offline Ed25519 envelopes, roots and delegations in [vectors](laws/vectors.hirsel) use public test seeds and an independent Python cryptography oracle.

[Packed example](examples/consumer/main.hirsel) · [Workflow](.github/workflows/laws.yml)
