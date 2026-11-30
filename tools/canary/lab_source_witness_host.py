"""Read and attest a fixed Windows source profile on a trusted Proxmox Lab node.

Run on the hypervisor with the reviewed collector beside this file. The guest
must have its signed copy on the specified read-only optical drive. The first
stdout line contains the ephemeral public key. Each subsequent input line is
the data object of a Console-issued challenge. Only the public signed reply is
written. Closing stdin discards the key. There is no arbitrary signing mode.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


TARGET = "bf83e5b2ce23c599c7791bc4b71081bc1fc5269f2dfb9ee3d0f8e240803969e2"
TARGETS = {"3.2.287": TARGET, "3.2.290": "2c88f4c86f432c3b24c9993c449ade88c748fa76573b288206cd73d8a2951e22"}
VM548_290_BINDING = (
    548, "E", "3.2.277", "6a8b4cd4fdd77837344a4b6ee3e61c0fa61970626af5acc56412a09810b11125",
    "4c7850af-a160-4d0f-8b9c-6f2223d722b1", "ac5431f8-aaf5-4d4f-8f0a-2574914f312b",
    "4b5536e6-1a09-53f2-b3b0-8c3e71e7c889", "894f9f83-f5d5-48ce-a93c-fe7ed30dab71",
    "3e159644-6852-4816-bdc1-d1ff525e9f05",
)
VM548_290_COLLECTOR_SOURCE_SHA256 = "b8ef6ed8cabf5538b6fcad9f9361959febb68311d470aca95b95cd24779a01da"
SOURCES = {
    "3.2.205": ("1.0.11", "689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f"),
    "3.2.277": ("1.0.13", "1a611f6b6435d5cc644490af59ba6fcc8e70342bb1a0000651da75c5ee7c3f82"),
}
COLLECTOR = "Collect-WindowsLabSourceProfile.ps1"
CHALLENGE_KEYS = {"nonce", "phase", "issued_at", "environment_id", "device_id", "generation_id",
                  "event_id", "sequence", "release_id", "target_sha256", "assignment_id", "dmi_uuid"}


@dataclass(frozen=True)
class Binding:
    vmid: int
    drive: str
    collector_sha256: str
    source: str
    environment_id: str
    device_id: str
    generation_id: str
    dmi_uuid: str
    release_id: str
    target: str = "3.2.287"

    def __post_init__(self):
        if not (100 <= self.vmid <= 999999999 and re.fullmatch("[D-Z]", self.drive)
                and re.fullmatch("[0-9a-f]{64}", self.collector_sha256) and self.source in SOURCES):
            raise ValueError("invalid Lab guest or collector binding")
        for field in ("environment_id", "device_id", "generation_id", "dmi_uuid", "release_id"):
            canonical_uuid(getattr(self, field))
        if self.target not in TARGETS:
            raise ValueError("unknown Lab target")
        if self.target == "3.2.290" and (
            self.vmid, self.drive, self.source, self.collector_sha256, self.environment_id, self.device_id,
            self.generation_id, self.dmi_uuid, self.release_id,
        ) != VM548_290_BINDING:
            raise ValueError("Setup 3.2.290 requires the exact VM548/549 Lab binding")


def canonical_uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("invalid UUID")


def collector_body_sha256(binding, path):
    raw = path.read_bytes()
    if binding.target == "3.2.290" and hashlib.sha256(raw).hexdigest() != VM548_290_COLLECTOR_SOURCE_SHA256:
        raise ValueError("adjacent collector source differs from the reviewed VM548 source")
    reviewed = raw.decode("utf-8-sig").replace("\r\n", "\n").rstrip("\n")
    return hashlib.sha256(reviewed.encode("utf-8")).hexdigest()


def measure(binding):
    config = subprocess.run(["/usr/sbin/qm", "config", str(binding.vmid), "--current"],
                            capture_output=True, check=True, timeout=15, text=True).stdout
    if not re.search(r"^smbios1: (?:[^\n]*,)?uuid=" + re.escape(binding.dmi_uuid) + r"(?:,|$)", config, re.M):
        raise ValueError("hypervisor DMI does not match binding")
    body_sha = collector_body_sha256(binding, Path(__file__).with_name(COLLECTOR))
    # Drive and both hashes are strictly bounded before use. No challenge data
    # is interpolated into the guest command and the collector takes no input.
    command = r"""
$ErrorActionPreference='Stop'
$path='DRIVE:\Collect-WindowsLabSourceProfile.ps1'
if (([IO.DriveInfo]::new('DRIVE:\')).DriveType -ne 'CDRom') { throw 'optical media required' }
if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne 'SIGNED_SHA') { throw 'collector hash mismatch' }
$sig=Get-AuthenticodeSignature -LiteralPath $path
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne '4D4C23389F5FF77BC4EB32044761019EAE8FB776' -or !$sig.TimeStamperCertificate) { throw 'untrusted collector' }
$text=[IO.File]::ReadAllText($path)
$marker=$text.LastIndexOf('# SIG # Begin signature block',[StringComparison]::Ordinal)
if ($marker -lt 1) { throw 'missing signature block' }
$body=$text.Substring(0,$marker).Replace("`r`n","`n").TrimEnd([char]10)
$sha=[Security.Cryptography.SHA256]::Create()
try { $hex=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($body))).Replace('-','') } finally { $sha.Dispose() }
if ($hex -ne 'BODY_SHA') { throw 'unexpected collector source' }
& $path
if ($LASTEXITCODE) { exit $LASTEXITCODE }
""".replace("DRIVE", binding.drive).replace("SIGNED_SHA", binding.collector_sha256).replace("BODY_SHA", body_sha)
    argv = ["/usr/sbin/qm", "guest", "exec", str(binding.vmid), "--timeout", "60", "--",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "AllSigned", "-Command", command]
    reply = json.loads(subprocess.run(argv, capture_output=True, check=True, timeout=70).stdout)
    if reply.get("exited") != 1 or reply.get("exitcode") != 0 or reply.get("out-truncated"):
        raise ValueError("guest source measurement failed or timed out")
    sample = json.loads(reply["out-data"])
    if sample.get("schema_version") != "windows_setup_lab_source_v1" or sample.get("architecture") != "amd64":
        raise ValueError("unexpected source collector result")
    return sample


class Witness:
    def __init__(self, binding):
        self.binding = binding
        self._key = Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def respond(self, challenge):
        if not isinstance(challenge, dict) or set(challenge) != CHALLENGE_KEYS:
            raise ValueError("invalid challenge fields")
        binding = self.binding
        for field in ("environment_id", "device_id", "generation_id", "release_id", "dmi_uuid"):
            if challenge[field] != getattr(binding, field):
                raise ValueError("challenge belongs to another binding")
        for field in ("nonce", "event_id"):
            canonical_uuid(challenge[field])
        phase = challenge["phase"]
        if phase == "native_start":
            canonical_uuid(challenge["assignment_id"])
        elif phase != "assignment" or challenge["assignment_id"] is not None:
            raise ValueError("invalid witness phase")
        issued = challenge["issued_at"]
        sequence = challenge["sequence"]
        if (type(issued) is not int or not 0 <= time.time() - issued <= 90 or
                type(sequence) is not int or sequence < 1 or challenge["target_sha256"] != TARGETS[binding.target]):
            raise ValueError("challenge is stale or does not identify the target")
        sample = measure(binding)
        collected = int(time.time())
        if not 0 <= collected - issued <= 90:
            raise ValueError("challenge expired during collection")
        if type(sample.get("sequence")) is not int or any(sample.get(f) != challenge[f]
                for f in ("device_id", "generation_id", "event_id", "sequence", "dmi_uuid")):
            raise ValueError("guest identity or installation event differs")
        observer, msi = SOURCES[binding.source]
        expected = {"core_version": binding.source, "foundation_version": binding.source,
                    "observer_version": observer, "foundation_msi_sha256": msi}
        if any(sample.get(k) != v for k, v in expected.items()):
            raise ValueError("guest source or installed observer differs")
        edition, build = sample.get("windows_edition"), sample.get("windows_build")
        if (not isinstance(edition, str) or not re.fullmatch(r"[A-Za-z0-9]{1,64}", edition)
                or not isinstance(build, str) or not re.fullmatch(r"[1-9][0-9]{0,8}\.(?:0|[1-9][0-9]{0,8})", build)):
            raise ValueError("invalid observed Windows profile")
        if binding.target == "3.2.290" and (edition, build) != ("Professional", "19045.6456"):
            raise ValueError("guest Windows profile differs from the reviewed VM548 profile")
        evidence = dict(challenge, **expected, windows_edition=edition, windows_build=build,
                        schema_version="windows_setup_lab_source_v1", collected_at=collected)
        canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("ascii")
        return {"evidence": evidence, "signature": self._key.sign(canonical).hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmid", required=True, type=int)
    parser.add_argument("--target", choices=tuple(TARGETS), default="3.2.287")
    for field in ("drive", "collector-sha256", "source", "environment-id", "device-id", "generation-id",
                  "dmi-uuid", "release-id"):
        parser.add_argument("--" + field, required=True)
    witness = Witness(Binding(**vars(parser.parse_args())))
    print(json.dumps({"public_key": witness.public_key}), flush=True)
    for line in sys.stdin:
        try:
            if len(line) > 4096:
                raise ValueError("challenge too large")
            response = witness.respond(json.loads(line))
        except (KeyError, TypeError, OSError, ValueError, subprocess.SubprocessError):
            response = {"error": "source_witness_refused"}
        print(json.dumps(response, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
