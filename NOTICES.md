# DSSE

secure-systems-lab/dsse b24f6483c3f94ec903fe8c90cecae1309db3fd16 protocol.md and implementation/signing_spec.py. Copyright 2021 Google LLC, Apache-2.0 (laws/LICENSE-DSSE). The single HelloWorld example is supplemented with two hand-derived byte length cases.

`laws/published.hirsel` holds envelopes signed again with the reference projects' public test keys, plus one key derived for these tests, by Python cryptography 41.0.7:

- secure-systems-lab/securesystemslib 9ca63342ea0f65b73ad00071347e59ba723789bb, `tests/data/pems/ed25519_private.pem` and `ecdsa_private.pem`, and the cases of `tests/test_dsse.py`. Copyright 2016 Santiago Torres, MIT (laws/LICENSE-SECURESYSTEMSLIB).
- secure-systems-lab/go-securesystemslib d00bb749e5a1eac84985930709efa631448d3792, the ECDSA key and the cases of `dsse/sign_test.go` and `dsse/verify_test.go`. Copyright 2021 NYU Secure Systems Lab, MIT (laws/LICENSE-GO-SECURESYSTEMSLIB).

# in-toto

in-toto/attestation e3812a5945cb419e3829a416ea7fbed3e725bae2: the complete statements printed under `spec/predicates/`, unchanged, in `laws/published.hirsel`. Copyright 2021 in-toto Developers, Apache-2.0 (full text in laws/LICENSE-DSSE).
