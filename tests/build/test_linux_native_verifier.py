import hashlib
import io
import json
from pathlib import Path

import pytest


def test_native_setup_does_not_bundle_provider_publication() -> None:
    from tools.release.release_plan import _dependencies

    root = Path(__file__).resolve().parents[2]
    verifier = "tools/release/linux_native_verifier.py"
    publication = "endpoint_server/installation_lifecycle/linux_sources.py"
    paths = (
        "pc_agent/pyinstaller_linux_setup.spec",
        "pc_agent/platform/linux/installation_coordinator.py",
        verifier,
        publication,
    )
    native_setup = _dependencies({path: (root / path).read_bytes() for path in paths})["alt_native"]

    assert verifier in native_setup
    assert publication not in native_setup


def test_provider_adapter_returns_verified_source_binding(monkeypatch, tmp_path) -> None:
    from endpoint_server.installation_lifecycle.linux_sources import VerifiedRPM
    from tools.release import agent_alt_native as publisher
    from tools.release.linux_native_verifier import VerifiedNativeRPM

    key = tmp_path / "publisher.asc"
    package = tmp_path / "endpoint-agent.rpm"
    proof = VerifiedNativeRPM(
        nevra="endpoint-agent-3.2.205-alt1.x86_64", signer_fingerprint=publisher.PUBLISHER,
        source_revision="a" * 40, frozen_manifest_sha256="b" * 64,
        sha256="c" * 64, version="3.2.205", package="endpoint-agent",
    )

    def verifier_factory(public_key):
        assert public_key == key

        def verify(path, expected_full_signer):
            assert (path, expected_full_signer) == (package, publisher.PUBLISHER)
            return proof

        return verify

    monkeypatch.setattr(publisher, "NativeRPMVerifier", verifier_factory)
    assert publisher._publication_verifier(key)(package, publisher.PUBLISHER) == VerifiedRPM(
        proof.nevra, proof.signer_fingerprint, proof.source_revision, proof.frozen_manifest_sha256,
    )


def test_digest_only_and_header_only_are_not_native_signatures():
    from tools.release import linux_native_verifier as v
    good = 'Header V4 RSA/SHA256 Signature, key ID 48370631: OK\n V4 RSA/SHA256 Signature, key ID 48370631: OK\n'
    v.require_signatures(good)
    for invalid in ('MD5 digest: OK', good.splitlines()[0], good.replace('48370631', '12345678'), good + 'BAD signature'):
        with pytest.raises(v.VerificationError):
            v.require_signatures(invalid)


def test_signed_source_manifest_covers_exact_package_bytes_and_common_source():
    from tools.release import linux_native_verifier as v
    raw = b'hello'
    manifest = {'schema_version': 'endpoint_linux_native_source_v1', 'version': '3.2.178',
        'source_revision': 'a' * 40, 'core_manifest_sha256': 'b' * 64,
        'packages': {'endpoint-agent': {'/opt/a': {'sha256': hashlib.sha256(raw).hexdigest(), 'mode': '0755'}},
                     'endpoint-agent-user-sensor': {}}}
    metadata = json.dumps(manifest).encode()
    payload = {'/opt/a': {'sha256': hashlib.sha256(raw).hexdigest(), 'mode': '0755'}}
    result = v.inspect_source(metadata, 'endpoint-agent', '3.2.178', payload, core_manifest_digest='b' * 64)
    assert result == ('a' * 40, hashlib.sha256(metadata).hexdigest())
    for changed in ({}, {**payload, '/foreign': payload['/opt/a']}, {'/opt/a': {**payload['/opt/a'], 'mode': '0777'}}):
        with pytest.raises(v.VerificationError):
            v.inspect_source(metadata, 'endpoint-agent', '3.2.178', changed, core_manifest_digest='b' * 64)


def test_cpio_reader_rejects_symlink_and_traversal_without_extracting():
    from tools.release import linux_native_verifier as v
    def archive(name, mode):
        encoded = name.encode() + b'\0'
        fields = [1, mode, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(encoded), 0]
        header = b'070701' + ''.join(f'{x:08x}' for x in fields).encode()
        return io.BytesIO(header + encoded + b'\0' * (-(110 + len(encoded)) % 4))
    for name, mode in (('./../../etc/passwd', 0o100644), ('./opt/link', 0o120777)):
        with pytest.raises(v.VerificationError):
            v.read_cpio(archive(name, mode))
