# Security policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2.x | ✅ |
| 0.1.x | ❌ — superseded; its bundle verification did not match the signers |

## Reporting a vulnerability

Email **security@govplane.io** with a description, affected versions and, if you
have one, a reproduction. Please do not open a public issue for anything
affecting signature verification, key handling or the canonical form.

We will acknowledge within three working days and keep you updated until it is
resolved. If you would like credit in the release notes, say so.

## What this SDK guarantees, and what it does not

A verified signature says a bundle is **unchanged since a key signed it**. It
does not say the key lived in a hardware module.

| Path | Signer | In FIPS scope |
| ---- | ------ | ------------- |
| Bundles from Govplane Cloud | AWS KMS, ECDSA P-256, FIPS 140-3 Level 3 HSM | Yes |
| `govplane sign` / `build --signed` | a developer machine, software crypto | **No** |

A developer signing a bundle on a laptop is performing software cryptography,
and no amount of engineering changes that. It is not a defect — it is what "no
network dependency, no vendor lock-in" means in practice.

## Notes on the design

- **HMAC is refused from Govplane Cloud.** Verifying it requires the secret that
  signed it, which would have to leave the HSM.
- **Ed25519 is rejected**, not merely unimplemented. Nothing produced it and AWS
  KMS cannot.
- **A signature nobody checked is never reported as verified.** Loading a signed
  bundle with no configured key fails unless `allow_unsigned=True` is set
  deliberately.
- **HMAC comparison is constant time** (`hmac.compare_digest`).
- **The remote source refuses redirects**, so an `Authorization` header carrying
  a runtime key is never replayed at another host.
- **`base_url` must be `http` or `https`**, so a value taken from configuration
  cannot turn a policy fetch into a local file read.
- **Credentials never appear in `status()` output**, which is expected to reach
  health endpoints and logs.
