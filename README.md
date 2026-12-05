# SPARKFIDO2

A 100% SPARK client library for FIDO2 / CTAP2 / CTAPHID hardware
authenticators (WebAuthn passkeys and OpenSSH security-key credentials),
built with FIPS 140-3 & post-quantum crypto agility by default.
Transport-agnostic and crypto-agnostic: zero C, zero I/O, zero heap
allocation, depending only on `Interfaces`.

## Architecture

- **`FIDO2`** (`src/fido2.ads`, `src/fido2.adb`): Core fixed-size byte types,
  big-endian helpers, crypto-agile COSE algorithm & key types:
  - `OKP / Ed25519` (`-8`, crv 6, 32-byte public key)
  - `EC2 / P-256` (`-7` ES256 and `-25` ECDH-ES+HKDF-256, crv 1, 32-byte X/Y)
  - `EC2 / P-384` (`-35` ES384, crv 2, 48-byte X/Y)
  - `AKP / FIPS 204 ML-DSA` per RFC 9881 (`kty = 7`, raw public key in label `-1`):
    - `ML-DSA-44` (`-48`, 1,312B pubkey / 2,420B sig)
    - `ML-DSA-65` (`-49`, 1,952B pubkey / 3,309B sig)
    - `ML-DSA-87` (`-50`, 2,592B pubkey / 4,627B sig)
  - CTAP2 status mapping, constant-time equality, and explicit `Scrub`
    zeroization with `pragma Inspection_Point`.
- **`FIDO2.CBOR`** (`src/fido2-cbor.ads`, `src/fido2-cbor.adb`): Deterministic
  canonical CBOR (RFC 8949 / CTAP2 §6) encoder, decoder, and non-recursive
  bounded-stack skipper. Rejects non-canonical integer encodings, indefinite
  lengths, reserved additional-info codes, inflated-count bombs, and
  over-nested hostile USB payloads.
- **`FIDO2.CTAPHID`** (`src/fido2-ctaphid.ads`, `src/fido2-ctaphid.adb`):
  USB HID 64-byte packet framing (CTAP 2.1 §11.2.9) up to the full 7,609-byte
  CTAPHID wire maximum (accommodating multi-KB ML-DSA-87 signatures and
  attestations). Implements `CTAPHID_INIT` (nonce verification, rejecting CID
  `0` and broadcast CID `0xFFFF_FFFF`), multi-packet `CTAPHID_CBOR`
  fragmentation and reassembly with strict sequence monotonicity
  (`SEQ = 0, 1, 2, ...`), `CTAPHID_KEEPALIVE` (`Processing` / `UP_Needed`)
  dispatch without corrupting reassembly state, `CTAPHID_CANCEL`,
  `CTAPHID_WINK`, `CTAPHID_PING`, stale wrong-CID packet discard, and bounded
  keepalive and stale-packet budgets.
- **`FIDO2.Auth_Data`** (`src/fido2-auth_data.ads`, `src/fido2-auth_data.adb`):
  WebAuthn / CTAP2 `authenticatorData` parser (`Parse` and zero-copy in-place
  `Parse_At`), extracting `rpIdHash`, bit-exact flags (`UP`/`UV`/`BE`/`BS`/
  `AT`/`ED`), big-endian `signCount`, attested credential data, validated
  COSE public keys (Ed25519, P-256, P-384, and RFC 9881 ML-DSA-44/65/87), and
  canonical CBOR extension-map bounds.
- **`FIDO2.SSH`** (`src/fido2-ssh.ads`, `src/fido2-ssh.adb`): OpenSSH
  `PROTOCOL.u2f` wire encoders and decoders for `sk-ssh-ed25519@openssh.com`
  and `sk-ecdsa-sha2-nistp256@openssh.com` public-key blobs and signature
  blobs (including strict DER ECDSA P-256 to OpenSSH `mpint` conversion).
- **`FIDO2.CTAP2`** (`src/fido2-ctap2.ads`, `src/fido2-ctap2.adb`):
  - `Get_Info` (`0x04`): versions, extensions, AAGUID, tri-state options,
    `maxMsgSize`, `pinUvAuthProtocols`, `algorithms` (`0x0A`: Ed25519, ES256,
    ES384, ML-DSA-44/65/87), `minPINLength`, `firmwareVersion`.
  - `ClientPIN` (`0x06`): PIN/UV Auth Protocol v1 and v2 (`Get_PIN_Retries`,
    `Get_Key_Agreement`, `Get_PIN_Token` subcommand `0x05`, and CTAP 2.1
    `Get_PIN_Token_With_Permissions` subcommand `0x09` with permissions
    bitmask and optional RP ID binding).
  - `CredentialManagement` (`0x0A` standard and `0x41` preview):
    `Get_Creds_Metadata`, `Enumerate_RPs_Begin`/`Next`,
    `Enumerate_Credentials_Begin`/`Next` (supporting resident SSH keys under
    `rpId = "ssh:"` and WebAuthn passkeys).
  - `Make_Credential` (`0x01`): crypto-agile ordered `pubKeyCredParams`
    negotiation defaulting to `Default_Agile_Algorithms` (`[ML-DSA-65,
    ML-DSA-87, Ed25519, ES384, ES256]`) so PQC tokens negotiate FIPS 204
    ML-DSA automatically while classical tokens seamlessly fall back to
    Ed25519 -> ES384 -> ES256; callers may override explicitly (e.g.
    `Single_Algorithm (COSE_EdDSA)`). Supports `rk`, `uv`, `hmac-secret`, and
    full in-place `authData` parsing.
  - `Get_Assertion` (`0x02`) & `Get_Next_Assertion` (`0x08`): SSH and
    WebAuthn assertion signing, in-place `authData` parsing, signatures up to
    4,627 bytes (Ed25519, DER ES256/ES384, ML-DSA-44/65/87), and `hmac-secret`
    v1/v2 extension encryption/decryption.

## Transports & Crypto Hooks

`FIDO2.CTAPHID` performs no I/O: callers populate a `CTAPHID.Channel` with:
- `Send_Report (Report : in HID_Report; OK : out Boolean)` — 64-byte HID OUT
- `Recv_Report (Report : out HID_Report; OK : out Boolean)` — 64-byte HID IN
- `On_Keepalive (State : in Keepalive_Status)` — optional callback for
  `Processing` / `UP_Needed` (e.g. compositor prompt *"Touch your key"*).

`FIDO2.CTAP2` performs no direct crypto: callers populate a
`CTAP2.Crypto_Ops` callback record implementing FIPS 140-3 approved
primitives (`SHA256`, `HMAC_SHA256`, `HKDF_SHA256`, `AES_256_CBC_Encrypt`,
`AES_256_CBC_Decrypt`, `P256_Keygen`, `P256_ECDH`, `Random_Bytes`). On
CuBit, `hwkey.svc` binds these directly to `SPARKTLSCrypto`.

## Build, Proof, and Tests

```sh
gprbuild -P sparkfido2.gpr
gnatprove -P sparkfido2.gpr --report=statistics

# Unit & mock-authenticator test suite
gprbuild -P tests/tests.gpr
tests/bin/test_cbor && tests/bin/test_ctaphid && tests/bin/test_auth_ssh && tests/bin/test_ctap2_mock

# Third-party standards KATs, CVE-class adversarial suite, host OpenSSH, and
# independent Python (cbor2 + Yubico python-fido2 + cryptography) interop
gprbuild -P tests/third-party/third_party.gpr
tests/third-party/bin/test_kat_vectors
python3 tests/third-party/run_third_party.py
```

(`run_third_party.py` requires `ssh-keygen`, `python3`, `cbor2`, `fido2`, and
`cryptography`, e.g. via
`nix shell --impure --expr 'let pkgs = import <nixpkgs> {}; in pkgs.python3.withPackages (p: [p.fido2 p.cbor2 p.cryptography])'`.)

## Verification Status

All 6 packages in `src/` are `SPARK_Mode => On` and verified with
`gnatprove -P sparkfido2.gpr` at `--level=2` (`--prover=z3,cvc5`):

- **2,383 total checks** (539 flow, 1,844 prover), **0 unproved**, **0
  justified**, **0 `pragma Assume`**, **0 errors**, **0 warnings**.
- **Silver + Gold-level properties proved**:
  - `FIDO2.CBOR`: exact canonical head wire invariants (`Canonical_Head_At`,
    `Head_Well_Formed`), cursor monotonicity and strict forward progress,
    buffer prefix preservation, and ghost round-trip lemmas
    (`Lemma_Head_Unique`, `Lemma_Head_Roundtrip`, `Lemma_Uint_Roundtrip`,
    `Lemma_Negint_Roundtrip`, `Lemma_Bool_Roundtrip`, `Lemma_Bytes_Roundtrip`).
  - `FIDO2.CTAPHID`: exact 64-byte INIT/CONT packet framing with zero-padding,
    channel allocation rejecting `CID = 0` and `Broadcast_CID`, reassembly
    sequence monotonicity and exact payload byte-count accounting,
    non-corruption of reassembly state/buffer under interleaved
    `CTAPHID_KEEPALIVE` and wrong-CID packets, and `Lemma_Single_Packet_Roundtrip`.
  - `FIDO2.Auth_Data` & `FIDO2.SSH`: exact `rpIdHash`, flags bit-decoding,
    big-endian `signCount`, attested credential data extraction, strict COSE
    key validation across Ed25519 / P-256 / P-384 / FIPS 204 ML-DSA-44/65/87,
    exact OpenSSH `PROTOCOL.u2f` wire lengths and field offsets, safe
    canonical DER ECDSA parsing, and `Lemma_Ed25519_Sig_Roundtrip`.
  - `FIDO2.CTAP2`: zeroization postconditions on `Wipe_PIN_Token`, failed
    `Get_PIN_Token` / `Get_PIN_Token_With_Permissions`, `Wipe_Assertion_Secrets`,
    and scrubbed transient secrets (ephemeral P-256 private keys, ECDH shared
    secrets, derived AES/HMAC keys, PIN digests, decrypted plaintexts) on every
    exit path via `pragma Inspection_Point`.

### Host Test & Third-Party Interop Results

- **Unit & mock-authenticator tests (`tests/`)**: 159/159 checks PASS
  (`test_cbor` 63, `test_ctaphid` 23, `test_auth_ssh` 37, `test_ctap2_mock` 36).
- **Standards KATs & CVE-class adversarial corpus (`tests/third-party/test_kat_vectors`)**:
  336/336 checks PASS (RFC 8949 Appendix A CBOR vectors + non-canonical/indefinite
  rejections, RFC 8152/9053/9881 COSE_Key vectors for Ed25519/P-256/P-384/ML-DSA-44/65/87,
  WebAuthn `authenticatorData` KATs with exhaustive byte-offset truncation sweep,
  and CBOR/DER/CTAPHID CVE-class adversarial payloads).
- **Host OpenSSH cross-check (`tests/third-party/run_third_party.py`)**:
  6/6 checks PASS — `FIDO2.SSH` wire public-key & signature blobs verified
  directly by host `ssh-keygen -l` and `ssh-keygen -Y verify` for both
  `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`
  (including tamper rejection).
- **Independent CTAP2 / CTAPHID / CBOR interop (`tests/third-party/run_third_party.py`)**:
  28/28 CTAPHID/CTAP2 commands PASS against an independent Python virtual
  authenticator built on `cbor2`, Yubico `python-fido2` (`fido2.cbor`,
  `PinProtocolV1`/`PinProtocolV2`, `AuthenticatorData`), and OpenSSL-backed
  `cryptography` (real NIST P-256 ECDH, Ed25519, ECDSA P-256/P-384, `hmac-secret`
  v1 & v2, and ML-DSA-65), with all 22 CTAP2 requests strictly validated as
  canonical CBOR by both `cbor2` and Yubico `fido2.cbor`.

Live hardware testing against a physical YubiKey over Linux hidraw / CuBit
`xhci.drv` is separate from these host mock and third-party interop tests.
