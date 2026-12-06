"""Reviewed native Setup receipts shipped with the protected provider release."""

from asyncio import to_thread
from hashlib import file_digest
import json
from pathlib import Path

from pydantic import Field
from sqlalchemy import select

from endpoint_contracts.base import ContractModelV1
from endpoint_contracts.setup_updates import SetupReleaseManifestV1, SourceRevision
from endpoint_contracts.updates import UpdateIdentifierV1
from endpoint_server.db.models import WindowsSetupRelease
from .models import SetupRelease
from .service import SetupConflict


class VerifiedSetupReceipt(ContractModelV1):
    manifest: SetupReleaseManifestV1
    product_code: str = Field(pattern=r'^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$')
    publisher: str = Field(min_length=1, max_length=512)
    setup_source_revision: SourceRevision | None = None


class VerifiedSetupRegistration(ContractModelV1):
    release_identifier: UpdateIdentifierV1


def reviewed_receipts() -> tuple[VerifiedSetupReceipt, ...]:
    path = Path(__file__).with_name('reviewed_windows_setup_receipts.json')
    return tuple(VerifiedSetupReceipt.model_validate(item) for item in json.loads(path.read_bytes()))


def claimed_receipt(manifest: SetupReleaseManifestV1) -> VerifiedSetupReceipt | None:
    receipts = reviewed_receipts()
    for receipt in receipts:
        if receipt.manifest == manifest:
            return receipt
    # Keep the protected version and artifact identities reserved for reviewed
    # manifests, including when multiple Setup builds install that version.
    names = ('release_identifier', 'version', 'artifact_name', 'sha256')
    return next((receipt for receipt in receipts
        if any(getattr(receipt.manifest, key) == getattr(manifest, key) for key in names)), None)


def _matches_pe(path: Path, manifest: SetupReleaseManifestV1, *, verify_sha256: bool) -> bool:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size != manifest.size:
            return False
        with path.open('rb') as stream:
            dos = stream.read(64)
            pe_offset = int.from_bytes(dos[60:64], 'little')
            if dos[:2] != b'MZ' or not 64 <= pe_offset <= manifest.size - 26:
                return False
            stream.seek(pe_offset)
            pe = stream.read(26)
            sections = int.from_bytes(pe[6:8], 'little')
            optional_length = int.from_bytes(pe[20:22], 'little')
            if (pe[:6] != b'PE\x00\x00\x64\x86' or pe[24:26] != b'\x0b\x02'
                    or not 1 <= sections <= 96 or optional_length < 112
                    or pe_offset + 24 + optional_length + sections * 40 > manifest.size):
                return False
            if verify_sha256:
                stream.seek(0)
                return file_digest(stream, 'sha256').hexdigest() == manifest.sha256
            return True
    except OSError:
        return False


async def require_reviewed_native(session, receipt: VerifiedSetupReceipt, *, artifact_root, lock: bool) -> None:
    manifest = receipt.manifest
    setup_source_revision = receipt.setup_source_revision or manifest.source_revision
    query = select(WindowsSetupRelease).where(WindowsSetupRelease.artifact_identifier == manifest.artifact_name)
    if lock:
        query = query.with_for_update()
    native = await session.scalar(query)
    if (native is None or native.retired_at is not None
            or native.filename != manifest.artifact_name
            or native.filename != f'EndpointAgentSetup-{native.version}-x64.exe'
            or native.agent_version != manifest.version or native.setup_sha256 != manifest.sha256
            or native.source_commit != setup_source_revision or native.msi_source_commit != manifest.source_revision
            or native.msi_sha256 != manifest.msi_sha256 or native.product_code != receipt.product_code
            or native.authenticode_status != 'valid' or native.msi_authenticode_status != 'valid'
            or native.authenticode_publisher != receipt.publisher or native.msi_authenticode_publisher != receipt.publisher):
        raise SetupConflict('Reviewed native Setup metadata is unavailable or differs')
    if not await to_thread(_matches_pe, Path(artifact_root) / manifest.artifact_name, manifest,
                           verify_sha256=not lock):
        raise SetupConflict('Reviewed native Setup executable is unavailable or differs')


async def available_reviewed_manifests(session, *, artifact_root):
    manifests = []
    for receipt in reviewed_receipts():
        manifest = receipt.manifest
        registered = await session.scalar(select(SetupRelease.id).where(
            (SetupRelease.release_identifier == manifest.release_identifier)
            | (SetupRelease.artifact_name == manifest.artifact_name)))
        if registered is not None:
            continue
        try:
            await require_reviewed_native(session, receipt, artifact_root=artifact_root, lock=False)
        except SetupConflict:
            continue
        manifests.append(manifest.model_dump())
    return manifests
