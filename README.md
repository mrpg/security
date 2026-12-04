# Security

This repository contains _Dr_ Max Grossmann’s public keys and references to some supporting tools.

Please see [my main security page](https://max.pm/security/) for more information.

## OpenPGP key

Key ID `0x1636BA9B`. Fingerprint `A09A92FC5015EE861A7098511999861C1636BA9B`.

| File | Contents |
| --- | --- |
| [`1636BA9B.asc`](1636BA9B.asc) | Primary public key: Ed25519 signing, with Cv25519 and Kyber/ML-KEM encryption subkeys. |
| [`1636BA9B.bin`](1636BA9B.bin) | Binary form of the primary public key. |
| [`archive/1636BA9B-compat.asc`](archive/1636BA9B-compat.asc) | Compatibility copy without the Kyber/ML-KEM subkeys, for older GnuPG versions. |

## OpenPGP v6 key

This is a newer OpenPGP key that I plan to make my default key in the near future.

Fingerprint `C1E8235A94BE2427043C08EEF79F9481E44A587ACC5B0D2631BE34C3A8B949BC`. You are free to keep using `0x1636BA9B` as we wait for software support to improve.

| File | Contents |
| --- | --- |
| [`C1E8235A94BE2427.asc`](C1E8235A94BE2427.asc) | RFC 9580 v6 public key with RFC 9980 post-quantum hybrid algorithms: ML-DSA-87+Ed448 primary key (certification only), ML-DSA-87+Ed448 signing and authentication subkeys, and an ML-KEM-1024+X448 encryption subkey. The user ID is certified by `0x1636BA9B`. |

## Post-quantum signatures

This key is for detached file signatures, not encryption.

| Scheme | Public key | Authentication |
| --- | --- | --- |
| SLH-DSA-SHAKE-256s | [`slhdsa-2026.pem`](slhdsa-2026.pem) | GnuPG signature: [`slhdsa-2026.pem.sig`](slhdsa-2026.pem.sig)<br>Signature over the primary GnuPG key: [`1636BA9B.asc.slhdsa`](1636BA9B.asc.slhdsa) |

## Tools

| Directory/file | Purpose |
| --- | --- |
| `slhdsa-cli/` | Botan scripts to generate, store, sign with, and verify SLH-DSA keys. Submodule. |
| `openpgpjs/` | OpenPGP.js, used for browser-based message encryption. Submodule. |
| `check.sh` | Checks prerequisites, file integrity, GPG and Botan signatures, the OpenPGP v6 key, and submodule state, including the archived files. |
| `verify_v6.py` | Verifies the OpenPGP v6 key: fingerprint, ML-DSA-87+Ed448 self-signatures, and the certification by `0x1636BA9B`. Needs `python3-botan`. |

## Archive

[`archive/`](archive/) holds older material that I keep for reference and for verifying existing signatures. If possible, please use the keys and tools above instead.

| File/directory | Contents |
| --- | --- |
| [`archive/1636BA9B-compat.asc`](archive/1636BA9B-compat.asc) | Compatibility copy of `0x1636BA9B` without the Kyber/ML-KEM subkeys, for older GnuPG versions. |
| [`archive/dilithium-2026.pem`](archive/dilithium-2026.pem) | Dilithium-8x7-r3 (round 3) public key for detached file signatures. Superseded by SLH-DSA. |
| [`archive/dilithium-2026.pem.sig`](archive/dilithium-2026.pem.sig) | GnuPG signature over the Dilithium public key. |
| [`archive/1636BA9B.asc.botansig`](archive/1636BA9B.asc.botansig) | Dilithium signature over the primary GnuPG key. |
| `archive/botan-dilithium-signing/` | Botan scripts to generate, store, sign with, and verify Dilithium keys. Submodule. |

## Retired keys

The following keys are retired and must not be used. Their secret keys are no longer available.

1. `8821A8E3203B685B9DB62F993DC851A4538AC884`, a RSA-12288 key created 2013-09-06
2. `E23B09EE06054227C3CE0A8E0004E15C4E12BF79`, a RSA-4096 key created 2014-04-25

Copies of these public keys are not provided, since they are obsolete. Some keyservers may show the second key as revoked in 2017. This is only due to the way revocation certificates work with OpenPGP; the revocation was only submitted in 2026. There is no indication of compromise.

*Note*: Upon request I am able to prove that `8821A8E3203B685B9DB62F993DC851A4538AC884` signed `E23B09EE06054227C3CE0A8E0004E15C4E12BF79`, which signed `A09A92FC5015EE861A7098511999861C1636BA9B`, which in turn signed `C1E8235A94BE2427043C08EEF79F9481E44A587ACC5B0D2631BE34C3A8B949BC`, the most recent OpenPGP v6 key. Therefore, there is an unbroken chain of trust going back to 2013.

## License

This repository is released under CC0 1.0; see [`LICENSE`](LICENSE).
