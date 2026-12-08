"""Windows DACL policy for protected Endpoint Agent state."""

from __future__ import annotations

import os
import stat
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


SYSTEM_PRINCIPAL = "SYSTEM"
ADMINISTRATORS_PRINCIPAL = "Administrators"
LOCAL_SERVICE_PRINCIPAL = "LOCAL SERVICE"
SERVICE_PRINCIPAL = "NT SERVICE\\EndpointAgent"
UPDATER_PRINCIPAL = "NT SERVICE\\EndpointAgentUpdater"
USERS_PRINCIPAL = "Users"
MACHINE_DATA_ROOT = Path(r"C:\ProgramData\Endpoint Platform\Agent")
TRAY_STATUS_ROOT = Path(r"C:\ProgramData\Endpoint Platform\Tray")
EXPECTED_PRINCIPALS = (
    SYSTEM_PRINCIPAL,
    ADMINISTRATORS_PRINCIPAL,
    SERVICE_PRINCIPAL,
    UPDATER_PRINCIPAL,
)


class WindowsAclError(RuntimeError):
    """The protected Windows DACL could not be applied or inspected."""


@contextmanager
def _selector_owner_privilege(security):
    """Borrow an already-held restore privilege from the effective token only."""
    import win32api

    access = security.TOKEN_QUERY | security.TOKEN_ADJUST_PRIVILEGES
    try:
        token = security.OpenThreadToken(win32api.GetCurrentThread(), access, True)
    except Exception as error:
        if getattr(error, "winerror", None) != 1008:  # ERROR_NO_TOKEN
            raise
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), access)
    try:
        restore = security.LookupPrivilegeValue(None, "SeRestorePrivilege")
        attributes = dict(security.GetTokenInformation(token, security.TokenPrivileges)).get(restore)
        previous = []
        if attributes is not None and not attributes & security.SE_PRIVILEGE_ENABLED:
            previous = security.AdjustTokenPrivileges(
                token, False, [(restore, attributes | security.SE_PRIVILEGE_ENABLED)])
            if win32api.GetLastError() == 1300:  # ERROR_NOT_ALL_ASSIGNED
                raise WindowsAclError("selector owner privilege is unavailable")
        try:
            # An effective token without this privilege still undergoes normal
            # Windows owner checks; never fall back to the process token.
            yield
        finally:
            if previous:
                security.AdjustTokenPrivileges(token, False, previous)
    finally:
        token.Close()


def preserve_state_file_permissions(source: Path, temporary: Path) -> None:
    """Carry an existing selector's owner and exact DACL to an empty temporary.

    Only the privileged selector writer uses this boundary. ProgramData writers
    apply their own service DACL, without trying to adopt a SYSTEM-owned leaf.
    """
    for path in (source, temporary):
        details = path.lstat()
        if stat.S_ISLNK(details.st_mode) or getattr(details, "st_file_attributes", 0) & 0x400:
            raise WindowsAclError("state permission source is a reparse point")
        if not stat.S_ISREG(details.st_mode):
            raise WindowsAclError("state permission source is not a regular file")
    if os.name != "nt":
        temporary.chmod(stat.S_IMODE(source.stat().st_mode))
        return
    win32security, _rights = PyWin32AclAdapter._modules()
    try:
        information = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
        descriptor = win32security.GetNamedSecurityInfo(str(source), win32security.SE_FILE_OBJECT, information)
        dacl = descriptor.GetSecurityDescriptorDacl()
        owner = descriptor.GetSecurityDescriptorOwner()
        if dacl is None or owner is None:
            raise WindowsAclError("state permission source has no owner or DACL")
        protected = descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
        information |= (win32security.PROTECTED_DACL_SECURITY_INFORMATION if protected
                        else win32security.UNPROTECTED_DACL_SECURITY_INFORMATION)
        with _selector_owner_privilege(win32security):
            win32security.SetNamedSecurityInfo(str(temporary), win32security.SE_FILE_OBJECT,
                information, owner, None, dacl, None)
    except WindowsAclError:
        raise
    except Exception as error:
        raise WindowsAclError("could not preserve state owner and DACL") from error


def assert_state_file_permissions_match(template: Path, path: Path) -> None:
    """Validate a reserved privileged leaf against the selector ACL it carries."""
    for leaf in (template, path):
        details = leaf.lstat()
        if not stat.S_ISREG(details.st_mode) or getattr(details, "st_file_attributes", 0) & 0x400:
            raise WindowsAclError("reserved state permissions contain an unsafe leaf")
    if os.name != "nt":
        if stat.S_IMODE(template.stat().st_mode) != stat.S_IMODE(path.stat().st_mode):
            raise WindowsAclError("reserved state permissions differ")
        return
    win32security, _rights = PyWin32AclAdapter._modules()
    def permissions(leaf):
        descriptor = win32security.GetNamedSecurityInfo(str(leaf), win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
        owner, dacl = descriptor.GetSecurityDescriptorOwner(), descriptor.GetSecurityDescriptorDacl()
        if owner is None or dacl is None:
            raise WindowsAclError("reserved state permissions are missing")
        aces = []
        for index in range(dacl.GetAceCount()):
            ace = dacl.GetAce(index)
            if len(ace) != 3:
                raise WindowsAclError("reserved state permissions have unsupported ACEs")
            aces.append((*ace[:-1], win32security.ConvertSidToStringSid(ace[-1])))
        return (win32security.ConvertSidToStringSid(owner),
            descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED, aces)
    try:
        if permissions(template) != permissions(path):
            raise WindowsAclError("reserved state permissions differ")
    except WindowsAclError:
        raise
    except Exception as error:
        raise WindowsAclError("could not inspect reserved state permissions") from error


class AclAdapter(Protocol):
    def protect_directory(self, path: Path) -> None: ...
    def protect_claim(self, path: Path) -> None: ...
    def protect_credential(self, path: Path) -> None: ...
    def protect_machine_data_file(self, path: Path) -> None: ...
    def protect_update_path(self, path: Path) -> None: ...
    def assert_protected_file(self, path: Path) -> None: ...


@dataclass(frozen=True, slots=True)
class AccessRule:
    principal: str
    rights: str


DIRECTORY_ACL = (
    AccessRule(SYSTEM_PRINCIPAL, "full_control"),
    AccessRule(ADMINISTRATORS_PRINCIPAL, "full_control"),
    AccessRule(SERVICE_PRINCIPAL, "modify"),
    AccessRule(UPDATER_PRINCIPAL, "modify"),
)
MACHINE_DATA_ACL = (
    AccessRule(SYSTEM_PRINCIPAL, "full_control"),
    AccessRule(ADMINISTRATORS_PRINCIPAL, "full_control"),
    AccessRule(SERVICE_PRINCIPAL, "modify"),
    AccessRule(UPDATER_PRINCIPAL, "write_delete"),
)
CREDENTIAL_ACL = (
    AccessRule(SYSTEM_PRINCIPAL, "full_control"),
    AccessRule(ADMINISTRATORS_PRINCIPAL, "full_control"),
    AccessRule(SERVICE_PRINCIPAL, "read"),
    # The updater can atomically replace a credential but cannot read it.
    AccessRule(UPDATER_PRINCIPAL, "write"),
)
OPERATOR_DIAGNOSTICS_ACL = (
    AccessRule(SYSTEM_PRINCIPAL, "full_control"),
    AccessRule(ADMINISTRATORS_PRINCIPAL, "full_control"),
    AccessRule(USERS_PRINCIPAL, "read"),
)
TRAY_STATUS_ACL = (
    AccessRule(SYSTEM_PRINCIPAL, "full_control"),
    AccessRule(ADMINISTRATORS_PRINCIPAL, "full_control"),
    # The runtime runs as LocalService.  Its well-known SID is available even
    # while an MSI deferred action cannot resolve a virtual service account.
    AccessRule(LOCAL_SERVICE_PRINCIPAL, "modify"),
    AccessRule(USERS_PRINCIPAL, "read"),
)


class PyWin32AclAdapter:
    """Apply explicit DACLs without importing pywin32 on non-Windows hosts."""

    def protect_directory(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        self._apply(path, DIRECTORY_ACL)

    def protect_credential(self, path: Path) -> None:
        self._apply(path, CREDENTIAL_ACL)

    def protect_machine_data_file(self, path: Path) -> None:
        """Protect a service-managed data file after an atomic replacement."""
        self._apply(path, MACHINE_DATA_ACL)

    def protect_update_path(self, path: Path) -> None:
        """Make agent-created update handoff state readable by the fixed worker only."""
        self._apply(path, DIRECTORY_ACL)

    def protect_installer_update_path(self, path: Path) -> None:
        """Create updater-compatible ownership when Setup writes before LocalService."""
        self._apply(path, DIRECTORY_ACL, system_owner=True)

    def prepare_core_update_directories(
        self, updates: Path, *, existing_only: bool = False, include_downloads: bool = True,
    ) -> bool:
        """Validate fixed OTA storage; repair only exact LocalService inheritance."""
        self._require_windows()
        updates = updates.absolute()
        if updates.name.casefold() != "updates":
            raise WindowsAclError("Core update directory is not the fixed namespace")
        downloads = updates / "downloads"
        security, rights = self._modules()
        try:
            parent = _validate_existing_machine_data_acl(updates.parent, security, rights)
            root_mode = _core_update_directory_mode(updates, security, rights, parent)
            if not include_downloads:
                if existing_only:
                    return root_mode == "protected"
                self._prepare_core_update_directory(updates, root_mode, parent, security, rights)
                return True
            child_parent = None
            if root_mode == "protected":
                child_parent = security.GetNamedSecurityInfo(
                    str(updates), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION,
                )
            # Validate both existing paths before any DACL or transfer-lock write.
            # A partial updates directory cannot already have a downloads subtree.
            if root_mode != "protected" and (downloads.exists() or downloads.is_symlink()):
                raise WindowsAclError("Core downloads exist under an unprepared updates directory")
            child_mode = _core_update_directory_mode(downloads, security, rights, child_parent)
            if existing_only:
                return root_mode == child_mode == "protected"
            for path, mode, parent_descriptor in (
                (updates, root_mode, parent), (downloads, child_mode, child_parent),
            ):
                if mode == "protected":
                    continue
                if parent_descriptor is None:
                    parent_descriptor = security.GetNamedSecurityInfo(
                        str(path.parent), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION,
                    )
                self._prepare_core_update_directory(path, mode, parent_descriptor, security, rights)
        except WindowsAclError:
            raise
        except Exception as error:
            raise WindowsAclError("Core update directory ACL validation failed") from error
        return True

    def _prepare_core_update_directory(self, path, mode, parent_descriptor, security, rights) -> None:
        if mode == "protected":
            return
        if mode == "missing":
            path.mkdir()
        self._protect_core_update_directory(path, parent_descriptor, security, rights)

    @staticmethod
    def _protect_core_update_directory(path, parent_descriptor, security, rights) -> None:
        import win32con
        import win32file

        # SetSecurityInfo on a MAXIMUM_ALLOWED handle does not propagate ACEs
        # to children. The handle also binds the ACL check and write to one object.
        open_reparse_point = 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT
        handle = win32file.CreateFile(
            str(path), win32con.MAXIMUM_ALLOWED,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
            None, win32con.OPEN_EXISTING,
            win32con.FILE_FLAG_BACKUP_SEMANTICS | open_reparse_point, None,
        )
        try:
            attributes = win32file.GetFileInformationByHandle(handle)[0]
            if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or not attributes & stat.FILE_ATTRIBUTE_DIRECTORY:
                raise WindowsAclError("Core update path is not a plain directory")
            read_info = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
            descriptor = security.GetSecurityInfo(handle, security.SE_FILE_OBJECT, read_info)
            if _core_update_descriptor_mode(descriptor, security, rights, parent_descriptor) != "inherited":
                raise WindowsAclError("Core update directory changed during preparation")

            flags = security.OBJECT_INHERIT_ACE | security.CONTAINER_INHERIT_ACE
            acl = security.ACL()
            for sid, mask in _strict_update_masks(security, rights).items():
                acl.AddAccessAllowedAceEx(security.ACL_REVISION, flags, mask, security.ConvertStringSidToSid(sid))
            security.SetSecurityInfo(
                handle, security.SE_FILE_OBJECT,
                security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
                None, None, acl, None,
            )
            descriptor = security.GetSecurityInfo(handle, security.SE_FILE_OBJECT, read_info)
            if _core_update_descriptor_mode(descriptor, security, rights, parent_descriptor) != "protected":
                raise WindowsAclError("Core update directory protection was not established")
        finally:
            handle.Close()

    def protect_operator_diagnostics(self, path: Path) -> None:
        """Make installer results readable without allowing ordinary-user tampering."""
        if os.name != "nt":
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(stat.S_IRWXU)
            return
        if path.exists():
            self._reject_reparse_point(path)
            if not path.is_dir():
                raise WindowsAclError("installer diagnostics path is not a directory")
        else:
            path.mkdir(parents=True)
        self._reject_reparse_point(path)
        win32security, _ntsecuritycon = self._modules()
        _assert_trusted_owner(path, win32security)
        self._apply(path, OPERATOR_DIAGNOSTICS_ACL)

    def protect_tray_status_directory(self, path: Path) -> None:
        """Make the fixed public tray directory readable but not writable by users."""
        if path.exists():
            self._reject_reparse_point(path)
            if not path.is_dir():
                raise WindowsAclError("tray status path is not a directory")
        else:
            path.mkdir(parents=True)
        self._reject_reparse_point(path)
        self._apply(path, TRAY_STATUS_ACL)

    def protect_tray_status_file(self, path: Path) -> None:
        """Restore the public-read DACL after atomic status replacement."""
        self._reject_reparse_point(path)
        self._apply(path, TRAY_STATUS_ACL)

    def protect_claim(self, path: Path) -> None:
        self._apply(path, CREDENTIAL_ACL)

    def assert_protected_file(self, path: Path) -> None:
        if not path.is_file():
            raise WindowsAclError("protected enrollment material is missing")
        self._require_windows()
        self._reject_reparse_point(path)
        win32security, _ntsecuritycon = self._modules()
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                str(path), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
            )
            dacl = descriptor.GetSecurityDescriptorDacl()
            if dacl is None:
                raise WindowsAclError("protected enrollment material has no DACL")
            allowed = _allowed_sid_strings(dacl, win32security)
        except WindowsAclError:
            raise
        except Exception as error:
            raise WindowsAclError("could not inspect enrollment material DACL") from error
        if not allowed or not allowed.issubset(_expected_sid_strings(win32security)):
            raise WindowsAclError("enrollment material is not protected")

    def assert_inventory_assignment_file(self, path: Path) -> None:
        """Protect installer input before any Endpoint service accounts exist."""
        self._require_windows()
        self._reject_reparse_point(path)
        win32security, _ = self._modules()
        trusted = {"S-1-5-18", "S-1-5-32-544"}
        try:
            descriptor = win32security.GetNamedSecurityInfo(
                str(path), win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
            )
            owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
            dacl = descriptor.GetSecurityDescriptorDacl()
            protected = descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
            if owner not in trusted or not protected or dacl is None or dacl.GetAceCount() == 0:
                raise WindowsAclError("inventory assignment ACL is invalid")
            for index in range(dacl.GetAceCount()):
                ace = dacl.GetAce(index)
                if (ace[0][0] != win32security.ACCESS_ALLOWED_ACE_TYPE
                    or win32security.ConvertSidToStringSid(ace[2]) not in trusted):
                    raise WindowsAclError("inventory assignment ACL is invalid")
        except WindowsAclError:
            raise
        except Exception as error:
            raise WindowsAclError("could not inspect inventory assignment ACL") from error

    def _apply(self, path: Path, rules: tuple[AccessRule, ...], *, system_owner: bool = False) -> None:
        if os.name != "nt":
            # Test hosts cannot model Windows virtual accounts.  Restrict the
            # local fallback so accidental broad POSIX access is still avoided.
            if path.is_dir():
                path.chmod(stat.S_IRWXU)
            else:
                path.chmod(stat.S_IRUSR | stat.S_IWUSR)
            return
        win32security, ntsecuritycon = self._modules()
        acl = win32security.ACL()
        rights = {
            "full_control": ntsecuritycon.FILE_ALL_ACCESS,
            "modify": ntsecuritycon.FILE_GENERIC_READ
            | ntsecuritycon.FILE_GENERIC_WRITE
            | ntsecuritycon.DELETE,
            "read": ntsecuritycon.FILE_GENERIC_READ,
            "write": ntsecuritycon.FILE_GENERIC_WRITE,
            "write_delete": ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.DELETE,
        }
        try:
            for rule in rules:
                if rule.principal == SYSTEM_PRINCIPAL:
                    sid = win32security.ConvertStringSidToSid("S-1-5-18")
                elif rule.principal == ADMINISTRATORS_PRINCIPAL:
                    sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
                elif rule.principal == LOCAL_SERVICE_PRINCIPAL:
                    sid = win32security.ConvertStringSidToSid("S-1-5-19")
                elif rule.principal == USERS_PRINCIPAL:
                    sid = win32security.ConvertStringSidToSid("S-1-5-32-545")
                else:
                    sid, _domain, _kind = win32security.LookupAccountName(
                        None, rule.principal
                    )
                inheritance = 0
                if path.is_dir():
                    inheritance = (
                        win32security.OBJECT_INHERIT_ACE
                        | win32security.CONTAINER_INHERIT_ACE
                    )
                acl.AddAccessAllowedAceEx(
                    win32security.ACL_REVISION, inheritance, rights[rule.rights], sid
                )
            self._set_protected_dacl(path, win32security, acl, system_owner=system_owner)
        except Exception as error:  # pywin32 exposes several platform-specific errors
            raise WindowsAclError("could not apply Endpoint Agent DACL") from error

    @staticmethod
    def _set_protected_dacl(path, security, acl, *, system_owner):
        information = security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION
        owner = None
        if system_owner:
            information |= security.OWNER_SECURITY_INFORMATION
            owner = security.ConvertStringSidToSid("S-1-5-18")
        with _selector_owner_privilege(security) if system_owner else nullcontext():
            security.SetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, information, owner, None, acl, None)

    @staticmethod
    def _modules():
        try:
            import ntsecuritycon  # type: ignore[import-not-found]
            import win32security  # type: ignore[import-not-found]
        except ImportError as error:
            raise WindowsAclError("pywin32 is required for Windows ACLs") from error
        return win32security, ntsecuritycon

    @staticmethod
    def _require_windows() -> None:
        if os.name != "nt":
            raise WindowsAclError("protected-file ACL inspection requires Windows")

    @staticmethod
    def _reject_reparse_point(path: Path) -> None:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
        if path.is_symlink() or attributes & 0x400:
            raise WindowsAclError("protected enrollment material must not be a reparse point")


def _validate_strict_update_dacl(
    descriptor, win32security, rights=None, *, allow_child_inheritance: bool = False,
) -> None:
    """Require Task 11's protected DACL, including only a directory's child ACEs."""
    control, _revision = descriptor.GetSecurityDescriptorControl()
    if not control & win32security.SE_DACL_PROTECTED:
        raise ValueError("wrong owner or ACL on update path")
    dacl = descriptor.GetSecurityDescriptorDacl()
    expected_flags = 0
    if allow_child_inheritance:
        expected_flags = (
            win32security.OBJECT_INHERIT_ACE
            | win32security.CONTAINER_INHERIT_ACE
        )
    if _update_ace_masks(dacl, win32security, expected_flags) != _strict_update_masks(win32security, rights):
        raise ValueError("wrong owner or ACL on update path")


def _strict_update_masks(security, rights) -> dict[str, int]:
    rights = security if rights is None else rights
    expected = {"S-1-5-18": rights.FILE_ALL_ACCESS, "S-1-5-32-544": rights.FILE_ALL_ACCESS}
    modify = rights.FILE_GENERIC_READ | rights.FILE_GENERIC_WRITE | rights.DELETE
    for principal in EXPECTED_PRINCIPALS[2:]:
        sid, _domain, _kind = security.LookupAccountName(None, principal)
        expected[security.ConvertSidToStringSid(sid)] = modify
    return expected


def _update_ace_masks(dacl, security, flags) -> dict[str, int]:
    if dacl is None or dacl.GetAceCount() != 4:
        raise ValueError("wrong owner or ACL on update path")
    observed = {}
    for index in range(dacl.GetAceCount()):
        ace = dacl.GetAce(index)
        if len(ace) != 3 or ace[0] != (security.ACCESS_ALLOWED_ACE_TYPE, flags):
            raise ValueError("wrong owner or ACL on update path")
        sid = security.ConvertSidToStringSid(ace[2])
        if sid in observed:
            raise ValueError("wrong owner or ACL on update path")
        observed[sid] = ace[1]
    return observed


def _core_update_directory_mode(path, security, rights, inherited_parent) -> str:
    try:
        path.lstat()
    except FileNotFoundError:
        return "missing"
    _assert_nonreparse_directory(path)
    descriptor = security.GetNamedSecurityInfo(
        str(path), security.SE_FILE_OBJECT,
        security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION,
    )
    return _core_update_descriptor_mode(descriptor, security, rights, inherited_parent)


def _core_update_descriptor_mode(descriptor, security, rights, inherited_parent) -> str:
    owner = security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
    if descriptor.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED:
        if owner in {"S-1-5-18", "S-1-5-19"}:
            _validate_strict_update_dacl(descriptor, security, rights, allow_child_inheritance=True)
            return "protected"
        raise WindowsAclError("Core update directory owner is unexpected")
    if owner != "S-1-5-19" or inherited_parent is None:
        raise WindowsAclError("Core update directory inheritance is not attributable to LocalService")
    inheritance = security.OBJECT_INHERIT_ACE | security.CONTAINER_INHERIT_ACE
    parent_masks = _update_ace_masks(inherited_parent.GetSecurityDescriptorDacl(), security, inheritance)
    if _update_ace_masks(descriptor.GetSecurityDescriptorDacl(), security, inheritance | security.INHERITED_ACE) != parent_masks:
        raise WindowsAclError("Core update directory inheritance differs from its parent")
    return "inherited"


def _assert_nonreparse_directory(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise WindowsAclError("machine data path element is missing") from error
    if path.is_symlink() or getattr(details, "st_file_attributes", 0) & 0x400:
        raise WindowsAclError("machine data path contains a reparse point")
    if not path.is_dir():
        raise WindowsAclError("machine data path element is not a directory")


def _assert_trusted_owner(path: Path, win32security) -> None:
    try:
        descriptor = win32security.GetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION,
        )
        owner = win32security.ConvertSidToStringSid(
            descriptor.GetSecurityDescriptorOwner()
        )
    except Exception as error:
        raise WindowsAclError("could not inspect machine data owner") from error
    if owner not in {"S-1-5-18", "S-1-5-32-544"}:
        raise WindowsAclError("machine data path lacks a trusted owner")


def _prepare_trusted_directory_chain(
    path: Path, trusted_root: Path, win32security
) -> list[Path]:
    path = path.absolute()
    trusted_root = trusted_root.absolute()
    try:
        relative = path.relative_to(trusted_root)
    except ValueError as error:
        raise WindowsAclError("machine data path is outside its trusted root") from error

    # Reject redirection from the volume root through the trusted root before
    # creating any missing service-owned descendants.
    ancestor_chain = list(path.parents)[::-1] + [path]
    for candidate in ancestor_chain:
        try:
            candidate.lstat()
        except FileNotFoundError:
            continue
        _assert_nonreparse_directory(candidate)

    trusted_chain = [trusted_root]
    current = trusted_root
    for part in relative.parts:
        current = current / part
        trusted_chain.append(current)
    for candidate in trusted_chain:
        try:
            candidate.lstat()
        except FileNotFoundError:
            candidate.mkdir()
        _assert_nonreparse_directory(candidate)
        _assert_trusted_owner(candidate, win32security)
    return trusted_chain


def replace_machine_data_acl(
    path: Path,
    *,
    win32security,
    ntsecuritycon,
    trusted_root: Path | None = None,
) -> None:
    """Replace, rather than extend, the machine data root DACL."""
    trusted_chain = _prepare_trusted_directory_chain(
        path, trusted_root or path.parent, win32security
    )
    acl = win32security.ACL()
    rights = {
        "full_control": ntsecuritycon.FILE_ALL_ACCESS,
        "modify": (
            ntsecuritycon.FILE_GENERIC_READ
            | ntsecuritycon.FILE_GENERIC_WRITE
            | ntsecuritycon.DELETE
        ),
        "write_delete": ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.DELETE,
    }
    inheritance = (
        win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    )
    try:
        # Close the validation-to-write window as far as the path API permits.
        for candidate in trusted_chain:
            _assert_nonreparse_directory(candidate)
            _assert_trusted_owner(candidate, win32security)
        for rule in MACHINE_DATA_ACL:
            if rule.principal == SYSTEM_PRINCIPAL:
                sid = win32security.ConvertStringSidToSid("S-1-5-18")
            elif rule.principal == ADMINISTRATORS_PRINCIPAL:
                sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
            else:
                sid, _domain, _kind = win32security.LookupAccountName(
                    None, rule.principal
                )
            acl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION, inheritance, rights[rule.rights], sid
            )
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            acl,
            None,
        )
    except Exception as error:
        raise WindowsAclError("could not replace machine data DACL") from error


def _assert_machine_data_parent_authority(path: Path, win32security):
    """Reject effective namespace/ACL writers above the protected data root."""
    trusted = {"S-1-5-18", "S-1-5-32-544",
               "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
    for parent in path.parents:
        try:
            parent.lstat()
        except FileNotFoundError:
            continue
        _assert_nonreparse_directory(parent)
        descriptor = win32security.GetNamedSecurityInfo(str(parent), win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
        owner, dacl = descriptor.GetSecurityDescriptorOwner(), descriptor.GetSecurityDescriptorDacl()
        if owner is None or win32security.ConvertSidToStringSid(owner) not in trusted or dacl is None:
            raise WindowsAclError("machine data parent authority is not trusted")
        for index in range(dacl.GetAceCount()):
            ace = dacl.GetAce(index)
            if len(ace) != 3 or ace[0][0] != win32security.ACCESS_ALLOWED_ACE_TYPE:
                raise WindowsAclError("machine data parent ACE is not supported")
            if ace[0][1] & win32security.INHERIT_ONLY_ACE:
                continue
            # Same effective DELETE_CHILD/DELETE/WRITE_DAC/WRITE_OWNER and
            # generic writer boundary used by the existing installer fence.
            if win32security.ConvertSidToStringSid(ace[2]) not in trusted and ace[1] & 0x500D0040:
                raise WindowsAclError("machine data parent permits untrusted replacement")


def _machine_data_service_sid(principal):
    # These fixed virtual identities also protect the installer mutex/fences.
    # Account-name lookup fails after the old SCM registrations are removed.
    from .update_transaction import _SERVICE_SIDS
    return {SERVICE_PRINCIPAL:_SERVICE_SIDS[0],UPDATER_PRINCIPAL:_SERVICE_SIDS[1]}[principal]


def _validate_machine_data_leaf_acl(name, descriptor, win32security, ntsecuritycon):
    """Read-only policy check, including supported inherited data-file ACEs."""
    dacl = descriptor.GetSecurityDescriptorDacl()
    if dacl is None:
        raise WindowsAclError("enrollment leaf has no DACL")
    credential = name in {"device-credential", "endpoint-ca.crt"}
    service_sid = _machine_data_service_sid(SERVICE_PRINCIPAL)
    updater_sid = _machine_data_service_sid(UPDATER_PRINCIPAL)
    modify = ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.DELETE
    expected = {"S-1-5-18": ntsecuritycon.FILE_ALL_ACCESS,
                "S-1-5-32-544": ntsecuritycon.FILE_ALL_ACCESS,
                service_sid: ntsecuritycon.FILE_GENERIC_READ if credential else modify,
                updater_sid: ntsecuritycon.FILE_GENERIC_WRITE if credential else modify}
    observed = {}
    for index in range(dacl.GetAceCount()):
        ace = dacl.GetAce(index)
        if (len(ace) != 3 or ace[0][0] != win32security.ACCESS_ALLOWED_ACE_TYPE
            or ace[0][1] & ~(win32security.INHERITED_ACE | win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE)):
            raise WindowsAclError("enrollment leaf ACE is not supported")
        sid = win32security.ConvertSidToStringSid(ace[2])
        if sid in observed:
            raise WindowsAclError("enrollment leaf ACE is duplicated")
        observed[sid] = ace[1]
    installer_policy = dict(expected)
    if not credential:
        installer_policy[updater_sid] = ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.DELETE
    if observed != expected and observed != installer_policy:
        # WindowsProvisioner persists origin with protect_credential(). Preserve
        # that exact protected, explicit policy alongside older mutable origins.
        if name == "endpoint-origin":
            provisioned_origin_policy = dict(expected)
            provisioned_origin_policy[service_sid] = ntsecuritycon.FILE_GENERIC_READ
            provisioned_origin_policy[updater_sid] = ntsecuritycon.FILE_GENERIC_WRITE
            if (observed == provisioned_origin_policy
                and descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
                and all(dacl.GetAce(index)[0][1] == 0 for index in range(dacl.GetAceCount()))):
                return
        raise WindowsAclError("enrollment leaf DACL is not an approved policy")


def _validate_existing_machine_data_acl(path: Path, win32security, ntsecuritycon):
    """Accept the exact installer or provisioning policy without propagating ACEs."""
    for candidate in reversed((path, *path.parents)):
        _assert_nonreparse_directory(candidate)
    _assert_machine_data_parent_authority(path, win32security)
    for candidate in (path.parent.parent, path.parent, path):
        _assert_trusted_owner(candidate, win32security)
    try:
        descriptor = win32security.GetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.GROUP_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
        )
        if win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) not in {"S-1-5-18", "S-1-5-32-544"}:
            raise WindowsAclError("existing machine data owner is not trusted")
        dacl = descriptor.GetSecurityDescriptorDacl()
        if dacl is None or not descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED:
            raise WindowsAclError("existing machine data DACL is not protected")
        expected = {"S-1-5-18": ntsecuritycon.FILE_ALL_ACCESS,
                    "S-1-5-32-544": ntsecuritycon.FILE_ALL_ACCESS}
        modify = ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.DELETE
        write_delete = ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.DELETE
        for principal in (SERVICE_PRINCIPAL, UPDATER_PRINCIPAL):
            expected[_machine_data_service_sid(principal)] = modify
        observed = {}
        inheritance = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
        for index in range(dacl.GetAceCount()):
            ace = dacl.GetAce(index)
            if len(ace) != 3 or ace[0] != (win32security.ACCESS_ALLOWED_ACE_TYPE, inheritance):
                raise WindowsAclError("existing machine data ACE is not canonical")
            sid = win32security.ConvertSidToStringSid(ace[2])
            if sid in observed:
                raise WindowsAclError("existing machine data ACE is duplicated")
            observed[sid] = ace[1]
        installer_policy = dict(expected)
        installer_policy[_machine_data_service_sid(UPDATER_PRINCIPAL)] = write_delete
        if observed != expected and observed != installer_policy:
            raise WindowsAclError("existing machine data DACL is not an approved policy")
        return descriptor
    except WindowsAclError:
        raise
    except Exception as error:
        raise WindowsAclError("could not inspect existing machine data DACL") from error


def apply_machine_data_acl() -> None:
    """Initialize an absent fixed data root; validate existing enrollment read-only."""
    if os.name != "nt":
        raise WindowsAclError("machine data DACL setup requires Windows")
    win32security, ntsecuritycon = PyWin32AclAdapter._modules()
    try:
        MACHINE_DATA_ROOT.lstat()
    except FileNotFoundError:
        pass
    else:
        _validate_existing_machine_data_acl(MACHINE_DATA_ROOT, win32security, ntsecuritycon)
        return
    _assert_nonreparse_directory(MACHINE_DATA_ROOT.parent)
    _assert_trusted_owner(MACHINE_DATA_ROOT.parent, win32security)
    _assert_machine_data_parent_authority(MACHINE_DATA_ROOT, win32security)
    try:
        MACHINE_DATA_ROOT.mkdir()
    except FileExistsError as error:
        raise WindowsAclError("machine data root appeared before exclusive initialization") from error
    replace_machine_data_acl(
        MACHINE_DATA_ROOT,
        win32security=win32security,
        ntsecuritycon=ntsecuritycon,
        trusted_root=Path(r"C:\ProgramData"),
    )


def apply_tray_status_acl() -> None:
    """Prepare the fixed public status directory before LocalService writes it."""
    if os.name != "nt":
        raise WindowsAclError("tray status DACL setup requires Windows")
    win32security, ntsecuritycon = PyWin32AclAdapter._modules()
    trusted_chain = _prepare_trusted_directory_chain(
        TRAY_STATUS_ROOT, Path(r"C:\ProgramData"), win32security
    )
    acl = win32security.ACL()
    rights = {
        "full_control": ntsecuritycon.FILE_ALL_ACCESS,
        "modify": (
            ntsecuritycon.FILE_GENERIC_READ
            | ntsecuritycon.FILE_GENERIC_WRITE
            | ntsecuritycon.DELETE
        ),
        "read": ntsecuritycon.FILE_GENERIC_READ,
    }
    inheritance = (
        win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    )
    try:
        for candidate in trusted_chain:
            _assert_nonreparse_directory(candidate)
            _assert_trusted_owner(candidate, win32security)
        for rule in TRAY_STATUS_ACL:
            if rule.principal == SYSTEM_PRINCIPAL:
                sid = win32security.ConvertStringSidToSid("S-1-5-18")
            elif rule.principal == ADMINISTRATORS_PRINCIPAL:
                sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
            elif rule.principal == LOCAL_SERVICE_PRINCIPAL:
                sid = win32security.ConvertStringSidToSid("S-1-5-19")
            elif rule.principal == USERS_PRINCIPAL:
                sid = win32security.ConvertStringSidToSid("S-1-5-32-545")
            else:
                sid, _domain, _kind = win32security.LookupAccountName(
                    None, rule.principal
                )
            acl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION, inheritance, rights[rule.rights], sid
            )
        win32security.SetNamedSecurityInfo(
            str(TRAY_STATUS_ROOT),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            acl,
            None,
        )
    except Exception as error:
        raise WindowsAclError("could not replace tray status DACL") from error


def _allowed_sid_strings(dacl, win32security) -> set[str]:
    return {
        win32security.ConvertSidToStringSid(dacl.GetAce(index)[2])
        for index in range(dacl.GetAceCount())
        if dacl.GetAce(index)[0][0] == win32security.ACCESS_ALLOWED_ACE_TYPE
    }


def _expected_sid_strings(win32security) -> set[str]:
    """Use well-known SID values, never localized display account names."""
    virtual_accounts = (SERVICE_PRINCIPAL, UPDATER_PRINCIPAL)
    expected = {"S-1-5-18", "S-1-5-32-544"}
    for principal in virtual_accounts:
        sid, _domain, _kind = win32security.LookupAccountName(None, principal)
        expected.add(win32security.ConvertSidToStringSid(sid))
    return expected


__all__ = [
    "ADMINISTRATORS_PRINCIPAL",
    "AclAdapter",
    "CREDENTIAL_ACL",
    "DIRECTORY_ACL",
    "EXPECTED_PRINCIPALS",
    "LOCAL_SERVICE_PRINCIPAL",
    "PyWin32AclAdapter",
    "SERVICE_PRINCIPAL",
    "SYSTEM_PRINCIPAL",
    "TRAY_STATUS_ACL",
    "TRAY_STATUS_ROOT",
    "UPDATER_PRINCIPAL",
    "WindowsAclError",
    "apply_machine_data_acl",
    "apply_tray_status_acl",
    "replace_machine_data_acl",
]
