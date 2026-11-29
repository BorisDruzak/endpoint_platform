import json
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def test_witness_signs_measured_facts_after_challenge(monkeypatch):
    from tools.canary import lab_source_witness_host as host

    ids = {k: str(uuid4()) for k in ("environment_id", "device_id", "generation_id", "dmi_uuid", "release_id")}
    binding = host.Binding(vmid=546, drive="E", collector_sha256="a" * 64,
                           source="3.2.205", **ids)
    challenge = dict(ids, nonce=str(uuid4()), phase="assignment", issued_at=100,
                     sequence=1, event_id=str(uuid4()), target_sha256=host.TARGET, assignment_id=None)
    sample = {k: challenge[k] for k in ("device_id", "generation_id", "dmi_uuid", "event_id", "sequence")}
    sample.update(foundation_version=binding.source, core_version=binding.source, observer_version="1.0.11",
                  foundation_msi_sha256=host.SOURCES[binding.source][1], windows_edition="EnterpriseSEval",
                  windows_build="26100.9457")
    monkeypatch.setattr(host, "measure", lambda _: sample.copy())
    monkeypatch.setattr(host.time, "time", lambda: 103)
    witness = host.Witness(binding)
    response = witness.respond(challenge)
    evidence = response["evidence"]
    assert evidence["windows_build"] == "26100.9457"
    assert evidence["issued_at"] == 100 and evidence["collected_at"] == 103
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(witness.public_key)).verify(
        bytes.fromhex(response["signature"]), json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("ascii"))
    for update in ({"windows_edition": "Professional"}, {"release_id": str(uuid4())},
                   {"issued_at": 0}, {"phase": "native_start"}, {"event_id": str(uuid4())}):
        with pytest.raises(ValueError):
            witness.respond({**challenge, **update})
    for field, wrong in (("observer_version", "1.0.16"), ("sequence", True), ("foundation_msi_sha256", "f"*64),
                         ("device_id", str(uuid4())), ("core_version", "3.2.277")):
        monkeypatch.setattr(host, "measure", lambda _, f=field, w=wrong: {**sample, f:w})
        with pytest.raises(ValueError):
            witness.respond(challenge)
