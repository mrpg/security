# Security

This repository contains _Dr_ Max Grossmann’s public keys and some supporting tools.

Please see [my main security page](https://max.pm/security/) for additional information.

Every commit in this repository is supposed to be signed by one of the OpenPGP keys below.

## OpenPGP key

Key ID `0x1636BA9B`. Fingerprint `A09A92FC5015EE861A7098511999861C1636BA9B`.

| File | Contents |
| --- | --- |
| [`1636BA9B.asc`](1636BA9B.asc) | Public key: Ed25519 primary key for certification and signing, with three encryption subkeys: Cv25519, ML-KEM-768+X25519 ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)) and ML-KEM-1024+X448 (GnuPG’s Kyber format). |
| [`1636BA9B.bin`](1636BA9B.bin) | The same key in binary form. |
| [`1636BA9B.asc.slhdsa`](1636BA9B.asc.slhdsa) | [SLH-DSA signature](#slh-dsa-signing-key) over `1636BA9B.asc`. |
| [`archive/1636BA9B-compat.asc`](archive/1636BA9B-compat.asc) | Compatibility copy without the two post-quantum subkeys, for older GnuPG versions. |

## OpenPGP v6 key

I plan to make this newer key my default soon. Until software support improves, you can keep using `0x1636BA9B`.

Fingerprint `C1E8235A94BE2427043C08EEF79F9481E44A587ACC5B0D2631BE34C3A8B949BC`.

| File | Contents |
| --- | --- |
| [`C1E8235A94BE2427.asc`](C1E8235A94BE2427.asc) | [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580) v6 public key with RFC 9980 post-quantum hybrid algorithms: ML-DSA-87+Ed448 primary key (certification only), ML-DSA-87+Ed448 signing and authentication subkeys, and an ML-KEM-1024+X448 encryption subkey. The user ID is certified by `0x1636BA9B`. |
| [`C1E8235A94BE2427.asc.slhdsa`](C1E8235A94BE2427.asc.slhdsa) | [SLH-DSA signature](#slh-dsa-signing-key) over `C1E8235A94BE2427.asc`. |

## SLH-DSA signing key

I sign software releases and other files with SLH-DSA-SHAKE-256s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)), a hash-based post-quantum signature scheme. The signature for `FILE` is the detached file `FILE.slhdsa`.

`0x1636BA9B` signed the public key [`slhdsa-2026.pem`](slhdsa-2026.pem) in [`slhdsa-2026.pem.sig`](slhdsa-2026.pem.sig). Confirm the OpenPGP key’s full fingerprint `A09A92FC5015EE861A7098511999861C1636BA9B` through an independent source you trust.

```sh
gpg --import 1636BA9B.asc
gpg --verify slhdsa-2026.pem.sig slhdsa-2026.pem
```

Once GnuPG reports a good signature from that fingerprint, verify files with OpenSSL 3.5 or newer.

```sh
openssl pkeyutl -verify -pubin -inkey slhdsa-2026.pem -in FILE -sigfile FILE.slhdsa
```

## Tools and miscellaneous files

| Directory/file | Purpose |
| --- | --- |
| `check.sh` | Checks every key and signature file above, and that the submodules are at their recorded commits. Needs Git, GnuPG, OpenSSL 3.5+, Python 3.11+ and `python3-botan`. |
| `verify_v6.py` | Verifies the v6 key for `check.sh`. |
| `slhdsa-cli/` | [OpenSSL scripts](https://github.com/mrpg/slhdsa-cli) to generate SLH-DSA keys and to sign and verify files. Submodule. |
| `openpgpjs/` | OpenPGP.js, used for [browser-based message encryption](https://max.pm/contact/#encrypt). Submodule. |
| `signal.txt` | My half of the Signal safety number: it appears in the safety number of every chat with me. |

## Retired keys

The following keys are retired and must not be used. Their secret keys are no longer available.

1. `8821A8E3203B685B9DB62F993DC851A4538AC884`, an RSA-12288 key created 2013-09-06
2. `E23B09EE06054227C3CE0A8E0004E15C4E12BF79`, an RSA-4096 key created 2014-04-25

Copies of these public keys are not provided, since they are obsolete. The second key’s revocation is dated 2017-12-17, when the certificate was created, but was only published in 2026. There is no indication of compromise.

*Note*: Upon request I can prove an unbroken chain of certifications going back to 2013: the RSA-12288 key signed the RSA-4096 key, which signed `0x1636BA9B`, which in turn signed the OpenPGP v6 key. The last two certifications are included in the key files above. All of them verify, but current OpenPGP software rejects the chain: the 2014 certifications use SHA-1, and the RSA-4096 key is revoked.

## License

This repository is released under CC0 1.0; see [`LICENSE`](LICENSE).
