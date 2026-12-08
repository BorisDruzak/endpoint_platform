"""Schema two authenticates every shared dependency without changing v1."""
import hashlib
import os
from types import SimpleNamespace

import pytest


def records(module):
    return [{'path': path, 'file': ids[0], 'component': ids[1],
             'size': 3, 'sha256': hashlib.sha256(b'exe').hexdigest()}
            for path, ids in module.FOUNDATION_EXECUTABLES.items()]


def test_schema_two_accepts_complete_shared_inventory_and_v1_rejects_it():
    from pc_agent.platform.windows import msi_inventory as module
    from pc_agent.platform.windows.foundation_layout import shared_binding
    rows = records(module)
    path = '_foundation-runtime/python312.dll'
    file, component = shared_binding(path)
    rows.append(dict(path=path, file=file, component=component, size=3,
                     sha256=hashlib.sha256(b'dll').hexdigest()))
    assert module._foundation_records(rows, schema=2) == tuple(rows)
    with pytest.raises(module.ProvenanceConflict):
        module._foundation_records(rows)
    with pytest.raises(module.ProvenanceConflict):
        module._foundation_records(records(module), schema=2)


@pytest.mark.parametrize('defect', ['missing', 'escape', 'case_alias', 'wrong_binding'])
def test_schema_two_rejects_incomplete_or_ambiguous_inventory(defect):
    from pc_agent.platform.windows import msi_inventory as module
    from pc_agent.platform.windows.foundation_layout import shared_binding
    rows = records(module)
    path = '_foundation-runtime/python312.dll'
    file, component = shared_binding(path)
    row = dict(path=path, file=file, component=component, size=3, sha256='a' * 64)
    rows.append(row)
    if defect == 'missing':
        rows.pop(0)
    elif defect == 'escape':
        row['path'] = '_foundation-runtime/../outside.dll'
    elif defect == 'case_alias':
        rows.append({**row, 'path': path.upper()})
    else:
        row['component'] = 'foreign'
    with pytest.raises(module.ProvenanceConflict):
        module._foundation_records(rows, schema=2)


def test_shared_namespace_extra_file_is_rejected_before_byte_read(tmp_path, monkeypatch):
    from pc_agent.platform.windows import msi_inventory as module
    from pc_agent.platform.windows.foundation_layout import shared_binding
    from pc_agent.platform.windows import update_transaction
    rows = records(module)
    shared = tmp_path / '_foundation-runtime'
    shared.mkdir()
    (shared / 'python312.dll').write_bytes(b'dll')
    path = '_foundation-runtime/python312.dll'
    file, component = shared_binding(path)
    rows.append(dict(path=path, file=file, component=component, size=3,
                     sha256=hashlib.sha256(b'dll').hexdigest()))
    for row in rows[:8]:
        (tmp_path / row['path']).write_bytes(b'exe')
    monkeypatch.setattr(update_transaction, '_assert_state_security', lambda *_: None)
    expected = SimpleNamespace(foundation_files=tuple(rows), foundation_schema=2)
    with module.verified_foundation_bytes(expected, tmp_path):
        pass
    (shared / 'foreign.dll').write_bytes(b'injected')
    with pytest.raises(module.ProvenanceConflict):
        with module.verified_foundation_bytes(expected, tmp_path):
            pytest.fail('extra shared dependency admitted')


def test_empty_shared_metadata_is_verified_as_an_existing_regular_file(tmp_path, monkeypatch):
    from pc_agent.platform.windows import msi_inventory as module, update_transaction
    from pc_agent.platform.windows.foundation_layout import shared_binding
    rows = records(module)
    path = '_foundation-runtime/pydantic.dist-info/REQUESTED'
    file, component = shared_binding(path)
    rows.append(dict(path=path, file=file, component=component, size=0,
                     sha256=hashlib.sha256(b'').hexdigest()))
    for row in rows:
        leaf = tmp_path / row['path']
        leaf.parent.mkdir(parents=True, exist_ok=True)
        leaf.write_bytes(b'' if row['size'] == 0 else b'exe')
    monkeypatch.setattr(update_transaction, '_assert_state_security', lambda *_: None)
    expected = SimpleNamespace(foundation_files=tuple(rows), foundation_schema=2)
    with module.verified_foundation_bytes(expected, tmp_path):
        pass
    (tmp_path / path).unlink()
    with pytest.raises((OSError, module.ProvenanceConflict)):
        with module.verified_foundation_bytes(expected, tmp_path):
            pytest.fail('missing empty resource admitted')
    rows[0]['size'] = 0
    with pytest.raises(module.ProvenanceConflict):
        module._foundation_records(rows, schema=2)


@pytest.mark.parametrize('name', ['python312.dll', 'module.pyd', 'worker.exe'])
def test_empty_shared_binaries_remain_invalid(name):
    from pc_agent.platform.windows import msi_inventory as module
    from pc_agent.platform.windows.foundation_layout import shared_binding
    path = '_foundation-runtime/' + name
    file, component = shared_binding(path)
    rows = records(module) + [dict(path=path, file=file, component=component, size=0,
                                    sha256=hashlib.sha256(b'').hexdigest())]
    with pytest.raises(module.ProvenanceConflict):
        module._foundation_records(rows, schema=2)


@pytest.mark.skipif(os.name != 'nt', reason='native deny-write/delete pins')
def test_all_explicit_shared_byte_proofs_remain_pinned_across_metadata_checkpoints(tmp_path, monkeypatch):
    from pc_agent.platform.windows import msi_inventory as module, durable_state, update_transaction
    from pc_agent.platform.windows.foundation_layout import shared_binding
    rows = records(module)
    for index in range(40):
        path = '_foundation-runtime/dependency-%s.dll' % index
        file, component = shared_binding(path)
        rows.append(dict(path=path, file=file, component=component, size=3,
                         sha256=hashlib.sha256(b'exe').hexdigest()))
    for row in rows:
        path = tmp_path / row['path']
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b'exe')
    monkeypatch.setattr(update_transaction, '_assert_state_security', lambda *_: None)
    original = durable_state._verify_copy_bytes
    reads = []
    def verify(*args):
        reads.append(1)
        return original(*args)
    monkeypatch.setattr(durable_state, '_verify_copy_bytes', verify)
    expected = SimpleNamespace(foundation_files=tuple(rows), foundation_schema=2)
    with module.package_read_scope(), module.immutable_foundation_reads(expected, tmp_path):
        for _ in range(2):
            with module.verified_foundation_bytes(expected, tmp_path):
                pass
            module._PHASE_READS.get().invalidate()
        assert len(module._PHASE_READS.get().pins) == len(rows)
        import os
        if os.name == 'nt':
            with pytest.raises(PermissionError):
                (tmp_path / rows[-1]['path']).write_bytes(b'blocked while pinned')
    assert len(reads) == len(rows)
    (tmp_path / rows[-1]['path']).write_bytes(b'all pins closed')


@pytest.mark.skipif(os.name != 'nt', reason='native Windows identity and ChangeTime guards')
@pytest.mark.parametrize('invariant', ['path_identity', 'handle_identity', 'change_time'])
def test_foundation_pin_failure_keeps_rejection_and_identifies_safe_slot(tmp_path, monkeypatch, invariant):
    import stat
    from pc_agent.platform.windows import msi_inventory as module, update_transaction
    rows = records(module)
    for row in rows:
        (tmp_path / row['path']).write_bytes(b'exe')
    expected = SimpleNamespace(foundation_files=tuple(rows))
    monkeypatch.setattr(update_transaction, '_assert_state_security', lambda *_: None)
    leaf = tmp_path / rows[0]['path']
    try:
        with pytest.raises(module.ProvenanceConflict, match='^PROVENANCE_CONFLICT$') as caught:
            with module.verified_foundation_bytes(expected, tmp_path):
                if invariant == 'path_identity':
                    before = leaf.stat()
                    os.utime(leaf, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
                elif invariant == 'change_time':
                    from datetime import UTC, datetime, timedelta
                    import msvcrt
                    import ntsecuritycon
                    import win32con
                    import win32file
                    import win32timezone  # noqa: F401 - native FILETIME conversion
                    # Exercise native metadata on the isolated fixture while
                    # the production byte and identity pin is held.
                    with leaf.open('rb') as observed:
                        handle = msvcrt.get_osfhandle(observed.fileno())
                        original = win32file.GetFileInformationByHandleEx(handle, win32file.FileBasicInfo)
                        changed = original['ChangeTime'] + timedelta(seconds=1)
                        unchanged = datetime(1601, 1, 1, tzinfo=UTC)
                        writer = win32file.CreateFile(
                            str(leaf), ntsecuritycon.FILE_WRITE_ATTRIBUTES,
                            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
                            None, win32con.OPEN_EXISTING, 0, None,
                        )
                        try:
                            win32file.SetFileInformationByHandle(
                                writer, win32file.FileBasicInfo,
                                {'CreationTime': unchanged, 'LastAccessTime': unchanged,
                                 'LastWriteTime': unchanged, 'ChangeTime': changed, 'FileAttributes': 0},
                            )
                        finally:
                            writer.Close()
                        assert win32file.GetFileInformationByHandleEx(
                            handle, win32file.FileBasicInfo,
                        )['ChangeTime'] == changed
                else:
                    real_fstat = module.os.fstat
                    def different_handle(descriptor):
                        observed = real_fstat(descriptor)
                        fields = {name: getattr(observed, name) for name in dir(observed) if name.startswith('st_')}
                        return SimpleNamespace(**{**fields, 'st_ino': observed.st_ino + 1})
                    monkeypatch.setattr(module.os, 'fstat', different_handle)
        assert getattr(caught.value, 'foundation_invariant', None) == invariant
        assert getattr(caught.value, 'foundation_slot_sha256', None) == hashlib.sha256(rows[0]['path'].encode()).hexdigest()
        # Diagnostic data never changes the public exception or authorizes work.
        assert str(caught.value) == 'PROVENANCE_CONFLICT'
    finally:
        leaf.chmod(stat.S_IREAD | stat.S_IWRITE)
