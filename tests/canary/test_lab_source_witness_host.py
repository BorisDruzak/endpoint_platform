import json
from pathlib import Path
from dataclasses import replace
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


def test_290_host_is_pinned_to_exact_vm548_source_and_target(monkeypatch, tmp_path):
    from tools.canary import lab_source_witness_host as host

    binding = host.Binding(
        vmid=548, drive="E", source="3.2.277", target="3.2.290",
        collector_sha256="6a8b4cd4fdd77837344a4b6ee3e61c0fa61970626af5acc56412a09810b11125",
        environment_id="4c7850af-a160-4d0f-8b9c-6f2223d722b1",
        device_id="ac5431f8-aaf5-4d4f-8f0a-2574914f312b",
        generation_id="4b5536e6-1a09-53f2-b3b0-8c3e71e7c889",
        dmi_uuid="894f9f83-f5d5-48ce-a93c-fe7ed30dab71",
        release_id="3e159644-6852-4816-bdc1-d1ff525e9f05",
    )
    challenge = {key: getattr(binding, key) for key in
                 ("environment_id", "device_id", "generation_id", "dmi_uuid", "release_id")}
    challenge.update(nonce=str(uuid4()), phase="assignment", issued_at=100, sequence=6, event_id=str(uuid4()),
                     target_sha256="2c88f4c86f432c3b24c9993c449ade88c748fa76573b288206cd73d8a2951e22",
                     assignment_id=None)
    sample = {k: challenge[k] for k in ("device_id", "generation_id", "dmi_uuid", "event_id", "sequence")}
    sample.update(foundation_version=binding.source, core_version=binding.source, observer_version="1.0.13",
                  foundation_msi_sha256=host.SOURCES[binding.source][1], windows_edition="Professional",
                  windows_build="19045.6456")
    monkeypatch.setattr(host, "measure", lambda _: sample.copy())
    monkeypatch.setattr(host.time, "time", lambda: 103)
    witness = host.Witness(binding)
    assert witness.respond(challenge)["evidence"]["target_sha256"] == host.TARGETS["3.2.290"]
    for change in ({"vmid": 549}, {"drive": "F"}, {"source": "3.2.205"},
                   {"collector_sha256": "a4df9d6f34edf920115c2bf4f051fced2d014aeaa6edb24a44c8dc75ffa7dee3"},
                   {"release_id": str(uuid4())}, {"generation_id": str(uuid4())}, {"dmi_uuid": str(uuid4())}):
        with pytest.raises(ValueError, match="exact VM548/549"):
            replace(binding, **change)
    with pytest.raises(ValueError, match="does not identify the target"):
        witness.respond(dict(challenge, target_sha256=host.TARGET))
    sample["windows_edition"] = "EnterpriseS"
    with pytest.raises(ValueError, match="reviewed VM548 profile"):
        witness.respond(challenge)
    collector = Path(host.__file__).with_name(host.COLLECTOR)
    assert len(host.collector_body_sha256(binding, collector)) == 64
    tampered = tmp_path / host.COLLECTOR
    tampered.write_bytes(collector.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="adjacent collector source differs"):
        host.collector_body_sha256(binding, tampered)
