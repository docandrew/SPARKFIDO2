#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export NO_COLOR=1

echo "== Toolchain versions =="
gnat --version | head -n 1
gprbuild --version | head -n 1
gnatprove --version
ssh -V 2>&1
python3 --version

echo "== Build SPARKFIDO2 library =="
gprbuild -P sparkfido2.gpr

echo "== SPARK Level-2 Proofs (GNATprove, 0 unproved, 0 pragma Assume) =="
gnatprove -P sparkfido2.gpr -j0 --warnings=error --report=statistics

echo "== Core unit & mock tests =="
gprbuild -P tests/tests.gpr
tests/bin/test_cbor
tests/bin/test_ctaphid
tests/bin/test_auth_ssh
tests/bin/test_ctap2_mock

echo "== Third-party KATs & CVE-class adversarial corpus =="
gprbuild -P tests/third-party/third_party.gpr
tests/third-party/bin/test_kat_vectors

echo "== Third-party OpenSSH (ssh-keygen -Y verify) & CTAP2/CBOR interop =="
python3 tests/third-party/run_third_party.py

echo "== ALL SPARKFIDO2 CI GATES PASSED =="
