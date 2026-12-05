#!/usr/bin/env python3
"""Independent third-party conformance & interop cross-checks for SPARKFIDO2.

Cross-Check A — Real host OpenSSH (`ssh-keygen -l` & `ssh-keygen -Y verify`):
  Generates real Ed25519 and NIST P-256 keys/signatures with Python
  `cryptography`, encodes OpenSSH PROTOCOL.u2f public-key and signature wire
  blobs via SPARKFIDO2's `FIDO2.SSH`, wraps them in OpenSSH SSHSIG armor, and
  verifies them directly with the host's real `ssh-keygen`.

Cross-Check B — Independent CTAP2 / CTAPHID / CBOR Virtual Authenticator:
  Drives SPARKFIDO2's actual 64-byte CTAPHID USB HID reports from
  `fido2_interop_cli ctap2-interop` directly into an independent Python CTAP2
  virtual authenticator backed by `cbor2`, Yubico `python-fido2`
  (`fido2.cbor`, `fido2.ctap2.pin`, `fido2.cose`, `fido2.webauthn`), and
  OpenSSL-backed `cryptography` (real NIST P-256 ECDH, AES-256-CBC,
  HKDF-SHA-256, HMAC-SHA-256, Ed25519, ECDSA P-256/P-384).

  Every single CTAP2 CBOR request emitted by SPARKFIDO2 is strictly validated
  for canonical CBOR against BOTH `cbor2.dumps(..., canonical=True)` AND
  Yubico's `fido2.cbor.encode(...)`.
"""

import base64
import hashlib
import hmac
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fido2 import cbor as yubico_cbor
from fido2.cose import CoseKey
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.webauthn import AuthenticatorData

HERE = Path(__file__).resolve().parent
CLI_BIN = HERE / "bin" / "fido2_interop_cli"


def ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def wrap_sshsig(pubkey_blob: bytes, sig_blob: bytes, namespace: str = "file") -> str:
    body = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + ssh_string(pubkey_blob)
        + ssh_string(namespace.encode("ascii"))
        + ssh_string(b"")
        + ssh_string(b"sha512")
        + ssh_string(sig_blob)
    )
    b64 = base64.b64encode(body).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    return (
        "-----BEGIN SSH SIGNATURE-----\n"
        + "\n".join(lines)
        + "\n-----END SSH SIGNATURE-----\n"
    )


def run_openssh_cross_check() -> int:
    """Verify FIDO2.SSH blobs directly against host `ssh-keygen -l` and `-Y verify`."""
    checks = 0
    msg = b"CuBit SPARKFIDO2 third-party OpenSSH PROTOCOL.u2f verification payload\n"
    tampered = msg + b"!"
    app = b"ssh:"
    namespace = "file"
    sk_flags = 0x05  # UP | UV
    sk_counter = 0x00001337

    sshsig_to_sign = (
        b"SSHSIG"
        + ssh_string(namespace.encode("ascii"))
        + ssh_string(b"")
        + ssh_string(b"sha512")
        + ssh_string(hashlib.sha512(msg).digest())
    )
    # PROTOCOL.u2f authenticator signed input:
    # SHA256(application) || byte(flags) || uint32_be(counter) || SHA256(message)
    u2f_payload = (
        hashlib.sha256(app).digest()
        + bytes([sk_flags])
        + struct.pack(">I", sk_counter)
        + hashlib.sha256(sshsig_to_sign).digest()
    )

    with tempfile.TemporaryDirectory(prefix="sparkfido2_ssh_") as tmpdir:
        tmp = Path(tmpdir)

        # 1. Real Ed25519 -> FIDO2.SSH -> host ssh-keygen -l & -Y verify
        ed_priv = ed25519.Ed25519PrivateKey.generate()
        ed_pub_raw = ed_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        ed_sig_raw = ed_priv.sign(u2f_payload)

        proc = subprocess.run(
            [str(CLI_BIN), "ssh-encode"],
            input=f"ed25519\n{app.hex()}\n{ed_pub_raw.hex()}\n{ed_sig_raw.hex()}\n{sk_flags}\n{sk_counter}\n",
            text=True,
            capture_output=True,
            check=True,
        )
        pub_hex, sig_hex = proc.stdout.strip().splitlines()
        ed_pub_blob = bytes.fromhex(pub_hex)
        ed_sig_blob = bytes.fromhex(sig_hex)

        ed_pub_line = f"sk-ssh-ed25519@openssh.com {base64.b64encode(ed_pub_blob).decode('ascii')} test@cubit\n"
        (tmp / "ed.pub").write_text(ed_pub_line)
        (tmp / "ed_signers").write_text(f"test@cubit {ed_pub_line}")
        (tmp / "ed.sig").write_text(wrap_sshsig(ed_pub_blob, ed_sig_blob, namespace))

        fp = subprocess.run(
            ["ssh-keygen", "-l", "-f", str(tmp / "ed.pub")],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "ED25519-SK" in fp.stdout, f"unexpected ssh-keygen -l output: {fp.stdout}"
        checks += 1

        ver = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(tmp / "ed_signers"),
                "-I",
                "test@cubit",
                "-n",
                namespace,
                "-s",
                str(tmp / "ed.sig"),
            ],
            input=msg,
            capture_output=True,
            check=True,
        )
        assert b"Good" in ver.stdout, f"ssh-keygen -Y verify failed: {ver.stdout} {ver.stderr}"
        checks += 1

        bad = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(tmp / "ed_signers"),
                "-I",
                "test@cubit",
                "-n",
                namespace,
                "-s",
                str(tmp / "ed.sig"),
            ],
            input=tampered,
            capture_output=True,
        )
        assert bad.returncode != 0, "ssh-keygen MUST reject tampered Ed25519-SK message"
        checks += 1

        # 2. Real ECDSA P-256 (DER) -> FIDO2.SSH -> host ssh-keygen -l & -Y verify
        ec_priv = ec.generate_private_key(ec.SECP256R1())
        nums = ec_priv.public_key().public_numbers()
        ec_x = nums.x.to_bytes(32, "big")
        ec_y = nums.y.to_bytes(32, "big")
        ec_der_sig = ec_priv.sign(u2f_payload, ec.ECDSA(hashes.SHA256()))

        proc = subprocess.run(
            [str(CLI_BIN), "ssh-encode"],
            input=f"ecdsa-p256\n{app.hex()}\n{ec_x.hex()}\n{ec_y.hex()}\n{ec_der_sig.hex()}\n{sk_flags}\n{sk_counter}\n",
            text=True,
            capture_output=True,
            check=True,
        )
        pub_hex, sig_hex = proc.stdout.strip().splitlines()
        ec_pub_blob = bytes.fromhex(pub_hex)
        ec_sig_blob = bytes.fromhex(sig_hex)

        ec_pub_line = f"sk-ecdsa-sha2-nistp256@openssh.com {base64.b64encode(ec_pub_blob).decode('ascii')} test@cubit\n"
        (tmp / "ec.pub").write_text(ec_pub_line)
        (tmp / "ec_signers").write_text(f"test@cubit {ec_pub_line}")
        (tmp / "ec.sig").write_text(wrap_sshsig(ec_pub_blob, ec_sig_blob, namespace))

        fp = subprocess.run(
            ["ssh-keygen", "-l", "-f", str(tmp / "ec.pub")],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "ECDSA-SK" in fp.stdout, f"unexpected ssh-keygen -l output: {fp.stdout}"
        checks += 1

        ver = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(tmp / "ec_signers"),
                "-I",
                "test@cubit",
                "-n",
                namespace,
                "-s",
                str(tmp / "ec.sig"),
            ],
            input=msg,
            capture_output=True,
            check=True,
        )
        assert b"Good" in ver.stdout, f"ssh-keygen -Y verify failed: {ver.stdout} {ver.stderr}"
        checks += 1

        bad = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(tmp / "ec_signers"),
                "-I",
                "test@cubit",
                "-n",
                namespace,
                "-s",
                str(tmp / "ec.sig"),
            ],
            input=tampered,
            capture_output=True,
        )
        assert bad.returncode != 0, "ssh-keygen MUST reject tampered ECDSA-SK message"
        checks += 1

    print(f"cross_check_openssh: ALL {checks} host ssh-keygen checks PASSED")
    return checks


class IndependentVirtualAuthenticator:
    """CTAPHID + CTAP2 virtual authenticator built on cbor2, Yubico fido2, and cryptography."""

    BROADCAST_CID = 0xFFFFFFFF
    ALLOC_CID = 0x0042CAFE
    CMD_PING = 0x81
    CMD_INIT = 0x86
    CMD_WINK = 0x88
    CMD_CBOR = 0x90
    CMD_CANCEL = 0x91
    CMD_KEEPALIVE = 0xBB

    def __init__(self) -> None:
        self.pin = b"654321"
        self.pin_token_v1 = os.urandom(16)
        self.pin_token_v2 = os.urandom(32)
        self.hmac_secret_key = bytes([0x77] * 32)
        self.aaguid = bytes.fromhex("2fc0579f811347eab116bb5a8db9202a")

        # Real OpenSSL P-256 keypair for ClientPIN & hmac-secret key agreement
        self.ka_priv = ec.generate_private_key(ec.SECP256R1())
        ka_nums = self.ka_priv.public_key().public_numbers()
        self.ka_cose = {
            1: 2,
            3: -25,
            -1: 1,
            -2: ka_nums.x.to_bytes(32, "big"),
            -3: ka_nums.y.to_bytes(32, "big"),
        }

        # Real Ed25519, P-256, P-384 signing keys for assertions & attested credentials
        self.ed_priv = ed25519.Ed25519PrivateKey.generate()
        self.ed_pub = self.ed_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.ec256_priv = ec.generate_private_key(ec.SECP256R1())
        ec256_n = self.ec256_priv.public_key().public_numbers()
        self.ec256_x = ec256_n.x.to_bytes(32, "big")
        self.ec256_y = ec256_n.y.to_bytes(32, "big")

        self.ec384_priv = ec.generate_private_key(ec.SECP384R1())
        ec384_n = self.ec384_priv.public_key().public_numbers()
        self.ec384_x = ec384_n.x.to_bytes(48, "big")
        self.ec384_y = ec384_n.y.to_bytes(48, "big")

        self.ml65_pub = bytes([(i * 11 + 3) & 0xFF for i in range(1952)])
        self.ml65_sig = bytes([(i * 13 + 7) & 0xFF for i in range(3309)])

        self.proto_v1 = PinProtocolV1()
        self.proto_v2 = PinProtocolV2()

        # Reassembly state for incoming CTAPHID packets from SPARKFIDO2
        self.rx_active = False
        self.rx_cid = 0
        self.rx_cmd = 0
        self.rx_expected = 0
        self.rx_seq = 0
        self.rx_buf = bytearray()

        self.canonical_cbor_checked = 0
        self.commands_handled = 0

    def _frame_packets(self, cid: int, cmd: int, payload: bytes) -> list[bytes]:
        pkts = []
        first = payload[:57]
        init_pkt = struct.pack(">IBH", cid, cmd, len(payload)) + first
        pkts.append(init_pkt.ljust(64, b"\x00"))
        off = 57
        seq = 0
        while off < len(payload):
            chunk = payload[off : off + 59]
            cont = struct.pack(">IB", cid, seq) + chunk
            pkts.append(cont.ljust(64, b"\x00"))
            off += 59
            seq += 1
        return pkts

    def _keepalive_pkt(self, code: int) -> bytes:
        return (struct.pack(">IBHB", self.ALLOC_CID, self.CMD_KEEPALIVE, 1, code)).ljust(64, b"\x00")

    def _assert_canonical_cbor(self, raw: bytes) -> dict:
        """Strictly verify SPARKFIDO2 emitted canonical CBOR per BOTH cbor2 AND Yubico fido2.cbor."""
        decoded_cbor2 = cbor2.loads(raw)
        reenc_cbor2 = cbor2.dumps(decoded_cbor2, canonical=True)
        assert reenc_cbor2 == raw, (
            f"Non-canonical CBOR vs cbor2!\n  got:      {raw.hex()}\n  expected: {reenc_cbor2.hex()}"
        )
        decoded_yubico = yubico_cbor.decode(raw)
        reenc_yubico = yubico_cbor.encode(decoded_yubico)
        assert reenc_yubico == raw, (
            f"Non-canonical CBOR vs Yubico fido2.cbor!\n  got:      {raw.hex()}\n  expected: {reenc_yubico.hex()}"
        )
        assert decoded_cbor2 == decoded_yubico
        self.canonical_cbor_checked += 1
        return decoded_yubico

    def _derive_shared_secret(self, proto_num: int, peer_cose: dict) -> bytes:
        # Validate peer COSE key using Yubico's CoseKey parser too!
        cose_obj = CoseKey.parse(peer_cose)
        assert cose_obj[1] == 2 and cose_obj[3] == -25 and cose_obj[-1] == 1
        peer_pub = ec.EllipticCurvePublicNumbers(
            int.from_bytes(peer_cose[-2], "big"),
            int.from_bytes(peer_cose[-3], "big"),
            ec.SECP256R1(),
        ).public_key()
        shared_point_x = self.ka_priv.exchange(ec.ECDH(), peer_pub)
        proto = self.proto_v2 if proto_num == 2 else self.proto_v1
        return proto.kdf(shared_point_x)

    def _verify_auth_param(self, proto_num: int, msg: bytes, param: bytes) -> bool:
        if proto_num == 1:
            return self.proto_v1.authenticate(self.pin_token_v1, msg) == param
        if proto_num == 2:
            return self.proto_v2.authenticate(self.pin_token_v2, msg) == param
        return False

    def feed_report(self, report: bytes) -> list[bytes]:
        assert len(report) == 64
        cid = struct.unpack(">I", report[0:4])[0]
        tag = report[4]

        if cid == self.BROADCAST_CID and tag == self.CMD_INIT:
            nonce = report[7:15]
            payload = nonce + struct.pack(">IBBBBB", self.ALLOC_CID, 2, 5, 7, 1, 0x05)
            self.commands_handled += 1
            return self._frame_packets(self.BROADCAST_CID, self.CMD_INIT, payload)

        assert cid == self.ALLOC_CID, f"unexpected CID {cid:#x}"

        if tag & 0x80:
            assert not self.rx_active, "INIT arrived mid-reassembly"
            bcnt = struct.unpack(">H", report[5:7])[0]
            self.rx_cid = cid
            self.rx_cmd = tag
            self.rx_expected = bcnt
            self.rx_seq = 0
            self.rx_buf = bytearray(report[7 : 7 + min(57, bcnt)])
            self.rx_active = len(self.rx_buf) < bcnt
        else:
            assert self.rx_active and tag == self.rx_seq, f"bad CONT seq {tag} vs {self.rx_seq}"
            rem = self.rx_expected - len(self.rx_buf)
            self.rx_buf.extend(report[5 : 5 + min(59, rem)])
            self.rx_seq += 1
            if len(self.rx_buf) >= self.rx_expected:
                self.rx_active = False

        if self.rx_active:
            return []

        return self._dispatch_message(self.rx_cmd, bytes(self.rx_buf))

    def _dispatch_message(self, cmd: int, payload: bytes) -> list[bytes]:
        self.commands_handled += 1
        if cmd == self.CMD_PING:
            return self._frame_packets(self.ALLOC_CID, self.CMD_PING, payload)
        if cmd == self.CMD_WINK:
            return self._frame_packets(self.ALLOC_CID, self.CMD_WINK, b"")
        if cmd == self.CMD_CANCEL:
            return []  # CTAPHID_CANCEL has no response
        assert cmd == self.CMD_CBOR, f"unexpected CTAPHID cmd {cmd:#x}"
        return self._handle_ctap2(payload)

    def _handle_ctap2(self, payload: bytes) -> list[bytes]:
        ctap_cmd = payload[0]
        body = payload[1:]

        if ctap_cmd == 0x04:  # GetInfo
            assert body == b""
            info = {
                1: ["U2F_V2", "FIDO_2_0", "FIDO_2_1"],
                2: ["credProtect", "hmac-secret"],
                3: self.aaguid,
                4: {
                    "rk": True,
                    "up": True,
                    "uv": False,
                    "credMgmt": True,
                    "clientPin": True,
                    "pinUvAuthToken": True,
                },
                5: 6144,
                6: [2, 1],
                10: [
                    {"alg": -49, "type": "public-key"},
                    {"alg": -50, "type": "public-key"},
                    {"alg": -8, "type": "public-key"},
                    {"alg": -35, "type": "public-key"},
                    {"alg": -7, "type": "public-key"},
                ],
                13: 4,
                14: 0x00050701,
            }
            return self._frame_packets(self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode(info))

        if ctap_cmd == 0x06:  # ClientPIN
            req = self._assert_canonical_cbor(body)
            proto_n = req[1]
            sub = req[2]
            if sub == 1:  # getPinRetries
                return self._frame_packets(
                    self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode({3: 8, 4: False})
                )
            if sub == 2:  # getKeyAgreement
                return self._frame_packets(
                    self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode({1: self.ka_cose})
                )
            if sub in (5, 9):
                proto = self.proto_v2 if proto_n == 2 else self.proto_v1
                shared = self._derive_shared_secret(proto_n, req[3])
                pin_hash = proto.decrypt(shared, req[6])
                if pin_hash != hashlib.sha256(self.pin).digest()[:16]:
                    return self._frame_packets(self.ALLOC_CID, self.CMD_CBOR, b"\x31")
                if sub == 9:
                    assert req[9] == 0x07 and req[10] == "ssh:"
                tok = self.pin_token_v2 if proto_n == 2 else self.pin_token_v1
                enc_tok = proto.encrypt(shared, tok)
                return self._frame_packets(
                    self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode({2: enc_tok})
                )
            raise AssertionError(f"unexpected ClientPIN subcmd {sub}")

        if ctap_cmd in (0x0A, 0x41):  # CredentialManagement (0x0A & 0x41 preview)
            req = self._assert_canonical_cbor(body)
            sub = req[1]
            if sub in (1, 2):
                assert self._verify_auth_param(req[3], bytes([sub]), req[4]), "CM authParam mismatch"
            elif sub == 4:
                msg = bytes([4]) + yubico_cbor.encode(req[2])
                assert self._verify_auth_param(req[3], msg, req[4]), "CM subcmd 4 authParam mismatch"

            if sub == 1:
                resp = {1: 2, 2: 23}
            elif sub == 2:
                resp = {3: {"id": "ssh:"}, 4: hashlib.sha256(b"ssh:").digest(), 5: 2}
            elif sub == 3:
                resp = {
                    3: {"id": "github.com", "name": "GitHub"},
                    4: hashlib.sha256(b"github.com").digest(),
                }
            elif sub == 4:
                resp = {
                    6: {"id": b"\x01\x02\x03\x04", "name": "openssh-ed25519"},
                    7: {"id": b"\xc1" * 16, "type": "public-key"},
                    8: {1: 1, 3: -8, -1: 6, -2: self.ed_pub},
                    9: 2,
                    10: 2,
                }
            elif sub == 5:
                resp = {
                    6: {"id": b"\x05\x06\x07\x08", "name": "openssh-p256"},
                    7: {"id": b"\xc2" * 16, "type": "public-key"},
                    8: {1: 2, 3: -7, -1: 1, -2: self.ec256_x, -3: self.ec256_y},
                }
            else:
                raise AssertionError(f"unexpected CM subcmd {sub}")
            return self._frame_packets(self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode(resp))

        if ctap_cmd == 0x01:  # MakeCredential
            req = self._assert_canonical_cbor(body)
            assert self._verify_auth_param(req[9], req[1], req[8]), "MC authParam mismatch"
            rp_id = req[2]["id"]
            want_hs = bool(req.get(6, {}).get("hmac-secret", False))
            # Simulate PQC-capable RP vs classical-only fallback on "ssh:"
            supported = (-49, -50, -8, -35, -7) if rp_id != "ssh:" else (-8, -35, -7)
            chosen = next(p["alg"] for p in req[4] if p["alg"] in supported)

            if chosen == -49:
                cose_pub = {1: 7, 3: -49, -1: self.ml65_pub}
            elif chosen == -8:
                cose_pub = {1: 1, 3: -8, -1: 6, -2: self.ed_pub}
            elif chosen == -35:
                cose_pub = {1: 2, 3: -35, -1: 2, -2: self.ec384_x, -3: self.ec384_y}
            else:
                cose_pub = {1: 2, 3: -7, -1: 1, -2: self.ec256_x, -3: self.ec256_y}

            flags = 0x45 | (0x80 if want_hs else 0x00)
            cred_id = b"\x7e" * 16
            ad = (
                hashlib.sha256(rp_id.encode("utf-8")).digest()
                + bytes([flags])
                + struct.pack(">I", 1)
                + self.aaguid
                + struct.pack(">H", len(cred_id))
                + cred_id
                + yubico_cbor.encode(cose_pub)
                + (yubico_cbor.encode({"hmac-secret": True}) if want_hs else b"")
            )
            # Cross-check classical authData with Yubico's AuthenticatorData parser!
            if chosen in (-8, -7, -35):
                parsed_ad = AuthenticatorData(ad)
                assert parsed_ad.credential_data.credential_id == cred_id

            pkts = [self._keepalive_pkt(1), self._keepalive_pkt(2)]
            resp = {1: "packed", 2: ad, 3: {}}
            pkts.extend(
                self._frame_packets(self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode(resp))
            )
            return pkts

        if ctap_cmd == 0x02:  # GetAssertion
            req = self._assert_canonical_cbor(body)
            assert self._verify_auth_param(req[7], req[2], req[6]), "GA authParam mismatch"
            rp_id = req[1]
            cdh = req[2]
            hs_ext = req.get(4, {}).get("hmac-secret")

            flags = 0x05 | (0x80 if hs_ext else 0x00)
            ext_bytes = b""
            if hs_ext:
                hs_proto_n = hs_ext.get(4, 1)
                proto = self.proto_v2 if hs_proto_n == 2 else self.proto_v1
                shared = self._derive_shared_secret(hs_proto_n, hs_ext[1])
                assert proto.authenticate(shared, hs_ext[2]) == hs_ext[3], "hmac-secret saltAuth mismatch"
                salts = proto.decrypt(shared, hs_ext[2])
                assert len(salts) in (32, 64)
                out = hmac.new(self.hmac_secret_key, salts[:32], hashlib.sha256).digest()
                if len(salts) == 64:
                    out += hmac.new(self.hmac_secret_key, salts[32:64], hashlib.sha256).digest()
                ext_bytes = yubico_cbor.encode({"hmac-secret": proto.encrypt(shared, out)})

            ad = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", 42) + ext_bytes
            if rp_id == "ssh:":
                sig = self.ed_priv.sign(ad + cdh)
                resp = {
                    1: {"id": b"\xc1" * 16, "type": "public-key"},
                    2: ad,
                    3: sig,
                    4: {"id": b"\x01\x02\x03\x04", "name": "openssh-ed25519"},
                    5: 2,
                }
            elif rp_id == "pqc.cubit":
                resp = {2: ad, 3: self.ml65_sig}
            else:
                sig = self.ec256_priv.sign(ad + cdh, ec.ECDSA(hashes.SHA256()))
                resp = {2: ad, 3: sig}
            return self._frame_packets(self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode(resp))

        if ctap_cmd == 0x08:  # GetNextAssertion
            assert body == b""
            ad = hashlib.sha256(b"ssh:").digest() + bytes([0x05]) + struct.pack(">I", 43)
            sig = self.ec256_priv.sign(ad + bytes([0x4B] * 32), ec.ECDSA(hashes.SHA256()))
            resp = {
                1: {"id": b"\xc2" * 16, "type": "public-key"},
                2: ad,
                3: sig,
            }
            return self._frame_packets(self.ALLOC_CID, self.CMD_CBOR, b"\x00" + yubico_cbor.encode(resp))

        raise AssertionError(f"unsupported CTAP2 cmd {ctap_cmd:#x}")


def run_ctap2_interop() -> tuple[int, int]:
    auth = IndependentVirtualAuthenticator()
    proc = subprocess.Popen(
        [str(CLI_BIN), "ctap2-interop"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    done = False
    for raw_line in proc.stdout:
        line = raw_line.strip()
        if line == "DONE:OK":
            done = True
            break
        assert line.startswith("TX:"), f"unexpected CLI output: {line}"
        report = bytes.fromhex(line[3:])
        for resp_pkt in auth.feed_report(report):
            proc.stdin.write("RX:" + resp_pkt.hex() + "\n")
            proc.stdin.flush()

    proc.stdin.close()
    rc = proc.wait(timeout=15)
    stderr_out = proc.stderr.read()
    assert rc == 0 and done, f"ctap2-interop failed (rc={rc}): {stderr_out}"
    print(
        f"cross_check_ctap2_interop: ALL {auth.commands_handled} CTAPHID/CTAP2 commands PASSED "
        f"({auth.canonical_cbor_checked} requests strictly verified canonical by cbor2 + Yubico fido2.cbor)"
    )
    return auth.commands_handled, auth.canonical_cbor_checked


def main() -> int:
    run_openssh_cross_check()
    run_ctap2_interop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
