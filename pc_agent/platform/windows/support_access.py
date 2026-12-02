"""Independent support-access policy and lifecycle; no Agent/Core imports.

Only bounded HTTPS policy and native OpenSSH children are interpreted here.
No command endpoint, source execution, Core health gate or update receipt exists.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import uuid

COMPONENT_VERSION = '1.1.14'
RESTORED_ACTIVATION_CODES = frozenset({
    'support_activation_image_restored',
    'support_activation_start_restored',
    'support_activation_readiness_restored',
})
SERVICE_NAME = 'EndpointSupportAccess'
DEFERRED_MARKER = 'support-deferred.json'
_DEFERRED_FILES = {
    DEFERRED_MARKER: 16384, 'ca.pem': 65536, 'host_ed25519': 8192, 'host_ed25519.pub': 128,
    'tunnel_ed25519': 8192, 'tunnel_ed25519.pub': 128,
}
_EXISTING_SUPPORT_FILES = {
    'support.json': 16384, 'credential': 128, 'ca.pem': 65536,
    'host_ed25519': 8192, 'host_ed25519.pub': 128,
    'tunnel_ed25519': 8192, 'tunnel_ed25519.pub': 128,
}


@dataclass(frozen=True)
class AcceptedSupportUpgrade:
    installation_event_id: str
    assignment_id: str
    attempt_id: str

    def __post_init__(self):
        if any(str(uuid.UUID(value)) != value
               for value in (self.installation_event_id, self.assignment_id, self.attempt_id)):
            raise ValueError('invalid_support_identity')
MAX_LEASE_SECONDS = 86400
LOCAL_PORT = 22222


def public_key(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}', value):
        raise ValueError('invalid_support_key')
    try:
        blob = base64.b64decode(value.split()[1], validate=True)
    except ValueError as error:
        raise ValueError('invalid_support_key') from error
    if len(blob) != 51 or blob[:19] != b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20':
        raise ValueError('invalid_support_key')
    if base64.b64encode(blob).decode() != value.split()[1]:
        raise ValueError('invalid_support_key')
    return value


def _integer(value: object, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('invalid_support_policy')
    return value


def _name(value: object, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError('invalid_support_policy')
    return value


@dataclass(frozen=True)
class SupportPolicy:
    device_id: str
    enabled: bool
    revision: int
    expires_at: datetime | None = None
    gateway_host: str = ''
    gateway_port: int = 22
    gateway_host_public_key: str = ''
    tunnel_user: str = ''
    remote_port: int = 0
    local_port: int = LOCAL_PORT
    windows_admin_username: str = ''
    operator_public_keys: tuple[str, ...] = ()
    poll_after_seconds: int = 30

    @classmethod
    def parse(cls, raw: dict, *, device_id: str, now: datetime) -> 'SupportPolicy':
        if not isinstance(raw, dict) or raw.get('device_id') != device_id or str(uuid.UUID(device_id)) != device_id:
            raise ValueError('invalid_support_policy')
        if type(raw.get('enabled')) is not bool:
            raise ValueError('invalid_support_policy')
        revision = _integer(raw.get('revision'), 0, 2**63-1)
        if not raw['enabled']:
            return cls(device_id, False, revision)
        expiry = datetime.fromisoformat(raw['expires_at'].replace('Z', '+00:00'))
        if expiry.tzinfo is None or not 0 < (expiry-now).total_seconds() <= MAX_LEASE_SECONDS:
            raise ValueError('invalid_support_policy')
        host = _name(raw.get('gateway_host'), r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?')
        # Canonical hostname only; an IP or malformed DNS label must fail closed.
        if '.' not in host or any(not label or len(label)>63 or label.startswith('-') or label.endswith('-') for label in host.split('.')):
            raise ValueError('invalid_support_policy')
        try:
            import ipaddress
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError('invalid_support_policy')
        user = 'eps-' + uuid.UUID(device_id).hex[:24]
        if raw.get('tunnel_user') != user:
            raise ValueError('invalid_support_policy')
        keys = raw.get('operator_public_keys')
        if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
            raise ValueError('invalid_support_policy')
        login = _name(raw.get('windows_admin_username'), r'(?=.{1,64}$)(?:[A-Za-z0-9][A-Za-z0-9_-]{0,14}\\)?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')
        login = login.lower() if '\\' in login else login
        local_port = _integer(raw.get('local_port'), LOCAL_PORT, LOCAL_PORT)
        return cls(device_id, True, revision, expiry, host,
                   _integer(raw.get('gateway_port'), 1, 65535), public_key(raw.get('gateway_host_public_key')),
                   user, _integer(raw.get('remote_port'), 32000, 41999), local_port, login,
                   tuple(public_key(k) for k in keys), _integer(raw.get('poll_after_seconds',30), 5, 60))


def _ssh_path(path: Path) -> str:
    value = str(path).replace('\\', '/')
    if any(ch in value for ch in '\r\n"'):
        raise ValueError('invalid_support_path')
    return '"' + value + '"'


def windows_ssh_principal(value: str) -> str:
    """Windows OpenSSH matches lowercase short-domain SAM names, without globs."""
    return _name(value,r'(?=.{1,64}$)(?:[A-Za-z0-9][A-Za-z0-9_-]{0,14}\\)?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}').lower()


def sshd_config(root: Path, p: SupportPolicy) -> str:
    return '\n'.join([
        f'Port {p.local_port}', 'AddressFamily inet', 'ListenAddress 127.0.0.1',
        f'HostKey {_ssh_path(root / "host_ed25519")}',
        f'AuthorizedKeysFile {_ssh_path(root / "authorized_keys")}',
        f'PidFile {_ssh_path(root / "sshd.pid")}',
        f'AllowUsers {windows_ssh_principal(p.windows_admin_username)}', 'PubkeyAuthentication yes',
        'PasswordAuthentication no', 'KbdInteractiveAuthentication no',
        'AuthenticationMethods publickey', 'AllowAgentForwarding no', 'AllowTcpForwarding no',
        'GatewayPorts no', 'PermitTunnel no', 'PermitUserEnvironment no',
        'StrictModes yes', 'LogLevel INFO', 'MaxAuthTries 3', 'LoginGraceTime 30',
        'ClientAliveInterval 15', 'ClientAliveCountMax 2', '',
    ])


def tunnel_command(ssh: str, root: Path, p: SupportPolicy) -> list[str]:
    return [ssh, '-F', 'NUL', '-N', '-T', '-v', '-i', str(root/'tunnel_ed25519'),
            '-p', str(p.gateway_port), '-l', p.tunnel_user,
            '-R', f'127.0.0.1:{p.remote_port}:127.0.0.1:{p.local_port}',
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'HostKeyAlias=endpoint-support-gateway',
            '-o', f'UserKnownHostsFile={_ssh_path(root / "known_hosts")}', '-o', 'GlobalKnownHostsFile=NUL',
            '-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=15',
            '-o', 'ServerAliveCountMax=2', '-o', 'ConnectTimeout=10',
            '-o', 'ConnectionAttempts=1', '-o', 'ForwardAgent=no',
            '-o', 'ClearAllForwardings=no', p.gateway_host]


class SupportSupervisor:
    """Monotonic fail-closed lease independent of HTTP timeout or wall-clock rollback."""
    def __init__(self, device_id: str, children):
        self.device_id = device_id
        self.children = children
        self.policy = None
        self.deadline = 0.0
        self.retry_at = 0.0
        self.failures = 0
        self.state = 'disabled'

    def accept(self, raw: dict, *, now: datetime, monotonic_now: float) -> None:
        try:
            p = SupportPolicy.parse(raw, device_id=self.device_id, now=now)
            if self.policy and p.revision < self.policy.revision:
                raise ValueError('stale_support_policy')
        except (ValueError, KeyError, TypeError, AttributeError):
            self.stop('invalid_policy')
            raise ValueError('invalid_support_policy') from None
        if not p.enabled:
            self.policy = p
            self.stop('disabled')
            return
        changed = self.policy is None or p != self.policy
        if changed:
            self.children.stop()
        self.policy = p
        self.deadline = monotonic_now + min(60, (p.expires_at-now).total_seconds())
        if changed:
            self.retry_at = monotonic_now
        self.tick(monotonic_now=monotonic_now)

    def stop(self, state: str = 'stopped') -> None:
        self.children.stop()
        self.deadline = 0
        self.state = state

    def tick(self, *, monotonic_now: float) -> None:
        if not self.policy or not self.policy.enabled or not self.deadline:
            return
        if monotonic_now >= self.deadline:
            self.stop('expired')
            return
        if self.children.alive():
            self.state = 'tunnel_connected' if getattr(self.children,'connected',lambda:False)() else 'connecting'
            self.failures = 0
        elif monotonic_now >= self.retry_at:
            self.children.stop()
            try:
                self.children.start(self.policy)
            except Exception:
                self.children.stop()
                self.state = 'process_failed'
            else:
                self.state = 'connecting'
            self.failures += 1
            self.retry_at = monotonic_now + min(60, 2 ** min(self.failures, 6))



class SupportHTTPError(RuntimeError):
    def __init__(self, status: int, *, reset_device_id: str | None = None):
        self.status = status
        self.reset_device_id = reset_device_id
        super().__init__('support_http_error')


class SupportRegistrationConflict(SupportHTTPError):
    public_code = 'support_registration_conflict'

    def __init__(self, *, reset_device_id: str | None = None):
        super().__init__(409, reset_device_id=reset_device_id)


def validate_origin(origin: str):
    from urllib.parse import urlsplit
    import ipaddress
    parsed = urlsplit(origin)
    host = parsed.hostname or ''
    if (parsed.scheme != 'https' or parsed.username or parsed.password or
            parsed.path not in ('', '/') or parsed.query or parsed.fragment or
            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]', host) or '.' not in host):
        raise ValueError('invalid_support_origin')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host, parsed.port or 443
    raise ValueError('invalid_support_origin')


class SupportHTTPClient:
    """Pinned-CA HTTPS, no redirects/proxy discovery, bounded response and timeout."""
    def __init__(self, origin: str, ca_file: Path, token: str, *, bootstrap: bool = False):
        self.host, self.port = validate_origin(origin)
        self.ca_file = ca_file
        pattern = r'[A-Za-z0-9_-]{43}' if bootstrap else r'eps1\.[0-9a-f]{32}\.[0-9a-f]{64}'
        if not isinstance(token, str) or not re.fullmatch(pattern, token):
            raise ValueError('invalid_support_credential')
        self._token = token
        self._bootstrap = bootstrap
        self.observer_tls_supported = False
        self._last_observer_diagnostic = None

    def request(self, suffix: str, body=None):
        import http.client
        import json
        import ssl
        registration = suffix in {'register', 'register-accepted-upgrade'}
        if not registration and suffix not in {'policy', 'status', 'unregister', 'setup-observer-tls'}:
            raise ValueError('invalid_support_operation')
        if self._bootstrap != registration:
            raise ValueError('invalid_support_authority')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(self.ca_file))
        timeout = 2 if suffix == 'setup-observer-tls' else 8
        connection = http.client.HTTPSConnection(self.host, self.port, context=context, timeout=timeout)
        try:
            encoded = json.dumps(body).encode() if body is not None else None
            connection.request('POST' if encoded is not None else 'GET',
                '/agent/v1/support-access/'+suffix, body=encoded,
                headers={'Authorization': 'Bearer '+self._token, 'Content-Type':'application/json'})
            response = connection.getresponse()
            raw = response.read(65537)
            if suffix in {'unregister', 'setup-observer-tls'} and response.status == 204:
                return {}
            if response.status != 200:
                marker=None
                if self._bootstrap and suffix=='register' and response.status==409:
                    value=response.getheader('X-Support-Reset-Device')
                    try:
                        if str(uuid.UUID(value))==value:marker=value
                    except (ValueError,TypeError,AttributeError):
                        pass
                raise SupportHTTPError(response.status,reset_device_id=marker)
            if len(raw)>65536:
                raise ValueError('invalid_support_response')
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError('invalid_support_response')
            if suffix == 'policy':
                from endpoint_contracts.setup_updates import SETUP_OBSERVER_TLS_HEADER
                self.observer_tls_supported = response.getheader(SETUP_OBSERVER_TLS_HEADER) == '1'
            return value
        finally:
            connection.close()

    def register(self, body):
        return self.request('register', body)

    def register_accepted_upgrade(self, body, upgrade):
        return self.request('register-accepted-upgrade', dict(body,
            installation_event_id=upgrade.installation_event_id,
            assignment_id=upgrade.assignment_id, attempt_id=upgrade.attempt_id))

    def policy(self):
        return self.request('policy')

    def unregister(self):
        return self.request('unregister', {})

    def status(self, *, connected: bool, error: str | None):
        return self.request('status', dict(installed=True, tunnel_connected=connected,last_error_code=error,
            component_version=COMPONENT_VERSION))

    def report_observer_tls(self, diagnostic):
        from datetime import timedelta

        if not self.observer_tls_supported or diagnostic is None:
            return
        previous = self._last_observer_diagnostic
        if previous is not None:
            elapsed = diagnostic.observed_at - previous.observed_at
            unchanged = (diagnostic.safe_code, diagnostic.client_version) == (previous.safe_code, previous.client_version)
            if elapsed <= timedelta(0) or (unchanged and elapsed < timedelta(minutes=10)):
                return
        self.request('setup-observer-tls', diagnostic.model_dump(mode='json'))
        self._last_observer_diagnostic = diagnostic


def install_support_access(data_root: Path, install_root: Path, *, origin: str,
                           ca_pem: str, device_id: str, device_token: str,
                           service_executable: Path, _ops=None, _client=None) -> dict:
    """Installer-only hook after durable enrollment; never retain device_token.

    The caller authenticates the signed component as part of its native payload.
    Support roots are siblings of Agent so LocalService cannot replace them.
    Existing private keys are retained on retry/upgrade. Registration is idempotent.
    """
    import json
    from .support_access_native import WindowsSupportOps, atomic_write
    if str(uuid.UUID(device_id)) != device_id:
        raise ValueError('invalid_support_identity')
    validate_origin(origin)
    ops = _ops or WindowsSupportOps()
    root = Path(data_root).parent/'Support'
    program = Path(install_root).parent/'Support'
    ops.protect(root)
    ops.protect(program)
    target = program/'EndpointSupportAccess.exe'
    with ops.prepare_payload(service_executable,target) as activation:
        config_path = root/'support.json'
        current=None
        if config_path.exists():
            current = json.loads(config_path.read_text(encoding='utf-8'))
            if current.get('device_id') != device_id or current.get('origin') != origin:
                raise ValueError('support_identity_conflict')
        activation.snapshot_configuration(config_path)
        dependencies = ops.dependencies(previous=current.get('dependencies') if current else None,
            existing=activation.old is not None or activation.state is not None)
        tunnel_key = public_key(ops.key(root, 'tunnel_ed25519'))
        host_key = public_key(ops.key(root, 'host_ed25519'))
        if tunnel_key == host_key:
            raise ValueError('support_key_role_conflict')
        atomic_write(root/'ca.pem', ca_pem)
        ops.protect(root/'ca.pem')
        client = _client or SupportHTTPClient(origin, root/'ca.pem', device_token, bootstrap=True)
        def register():
            body = dict(tunnel_public_key=tunnel_key, host_public_key=host_key, component_version=COMPONENT_VERSION)
            try:
                return client.register(body)
            except SupportHTTPError as error:
                if error.status != 409:
                    raise
                raise SupportRegistrationConflict(reset_device_id=error.reset_device_id) from None
        try:
            result=register()
        except SupportHTTPError as error:
            if error.status!=409 or error.reset_device_id!=device_id:
                raise
            # Only an explicit authenticated central reset grant permits rotation.
            # Never restore revoked keys if the second registration reply is lost.
            activation.stop()
            activation.invalidate_configuration_compensation()
            ops.rotate_keys(root)
            tunnel_key=public_key(ops.key(root,'tunnel_ed25519'))
            host_key=public_key(ops.key(root,'host_ed25519'))
            if tunnel_key==host_key:raise ValueError('support_key_role_conflict')
            result=register() # Exactly one retry; new keys remain durable on failure.
        if result.get('device_id') != device_id or not re.fullmatch(r'eps1\.[0-9a-f]{32}\.[0-9a-f]{64}', result.get('support_token','')):
            raise ValueError('invalid_support_registration')
        credential_id = str(uuid.UUID(result['credential_id']))
        if str(uuid.UUID(result['support_token'].split('.')[1])) != credential_id:
            raise ValueError('invalid_support_registration')
        atomic_write(root/'credential', result['support_token'])
        ops.protect(root/'credential')
        # No active lease is cached: every service boot requires fresh HTTPS policy.
        atomic_write(config_path, json.dumps(dict(device_id=device_id,origin=origin,
            credential_id=credential_id,component_version=COMPONENT_VERSION,dependencies=dependencies)))
        ops.protect(config_path)
        activation.require_initialized_readiness()
        activation.apply(reload=True)
        return dict(installed=True,component_version=COMPONENT_VERSION,device_id=device_id)


def _deferred_enrollment(paths, intent):
    from pc_agent.device_credential import read_device_credential
    from pc_agent.enrollment_identity import read_enrollment_device_id
    from .support_access_service import _enrollment_origin
    from .support_bootstrap import assert_bootstrap_file

    agent = paths.pending_path.parents[1]
    for name in ('device-credential', 'endpoint-ca.crt', 'enrollment-identity.json'):
        assert_bootstrap_file(agent / name)
    if str(read_enrollment_device_id(agent / 'enrollment-identity.json')) != intent['device_id']:
        raise ValueError('support_identity_conflict')
    return agent, _enrollment_origin(agent), read_device_credential(agent / 'device-credential')


def _deferred_binding(intent):
    return AcceptedSupportUpgrade(intent['installation_event_id'], intent['assignment_id'], intent['attempt_id'])


def _deferred_roots(paths):
    return paths.pending_path.parents[1].parent / 'Support', paths.install_root.parent / 'Support'


def _private_digest(ops, path, limit):
    ops.private(path)
    with path.open('rb') as stream:
        if not 0 < path.stat().st_size <= limit:
            raise ValueError('support_preparation_changed')
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _deferred_snapshot(ops, root, target):
    ops.private(root)
    ops.private(target.parent)
    files = _deferred_file_digests(ops, root)
    files['image'] = _private_digest(ops, target, 128 * 1024 * 1024)
    return {'files': files, 'service': ops.deferred_service_identity(target)}


def _deferred_file_digests(ops, root):
    return {name: _private_digest(ops, root / name, limit) for name, limit in _DEFERRED_FILES.items()}


def _existing_support_snapshot(ops, root, target, service):
    ops.private(root)
    ops.private(target.parent)
    if not service or not service['running']:
        raise ValueError('support_preparation_changed')
    return {
        'files': {name: _private_digest(ops, root / name, limit)
                  for name, limit in _EXISTING_SUPPORT_FILES.items()},
        'image': _private_digest(ops, target, 128 * 1024 * 1024),
        'service': json.loads(json.dumps(service['config'])),
    }


def _existing_support_config(root, device_id, origin):
    config = json.loads((root / 'support.json').read_bytes())
    if (config['device_id'] != device_id or config['origin'] != origin
            or not isinstance(config['dependencies'], dict)):
        raise ValueError('support_preparation_changed')
    return config


def _capture_existing_support(paths, intent, origin, ops, root, target):
    if not ((root / 'support.json').is_file() and target.is_file()):
        return None
    with ops.activation_lock():
        service = ops.capture_service(target)
        if not service or not service['running']:
            return None
        snapshot = _existing_support_snapshot(ops, root, target, service)
        _existing_support_config(root, intent['device_id'], origin)
        candidate = ops.inspect_payload(paths.install_root / target.name)
        if candidate['version'] != (*map(int, COMPONENT_VERSION.split('.')), 0):
            raise ValueError('support_payload_version_conflict')
        return {'existing': snapshot, 'candidate_sha256': candidate['sha256']}


def complete_existing_support_upgrade(paths, intent, *, _ops=None):
    """Activate the exact staged helper without changing retained access authority."""
    from .support_access_native import WindowsSupportOps, atomic_write

    ops = _ops or WindowsSupportOps()
    _, origin, _ = _deferred_enrollment(paths, intent)
    root, program = _deferred_roots(paths)
    target = program / 'EndpointSupportAccess.exe'
    preparation = intent['support_preparation']
    with ops.prepare_payload(paths.install_root / target.name, target) as activation:
        captured = preparation['existing']
        current = _existing_support_snapshot(ops, root, target, activation.state)
        config = _existing_support_config(root, intent['device_id'], origin)
        candidate = activation.candidate
        if (activation.old is None or activation.old['version'] > candidate['version']
                or candidate['sha256'] != preparation['candidate_sha256']
                or candidate['version'] != (*map(int, COMPONENT_VERSION.split('.')), 0)):
            raise ValueError('support_preparation_changed')
        # A completed activation can outlive the retry task's final receipt.
        previous_files = captured['files'] | {'support.json': current['files']['support.json']}
        if (current['image'] == candidate['sha256'] and current['service'] == captured['service']
                and current['files'] == previous_files
                and config['component_version'] == COMPONENT_VERSION):
            ops.prove_service_ready(target)
            return True
        if current != captured:
            raise ValueError('support_preparation_changed')
        config_path = root / 'support.json'
        dependencies = ops.dependencies(previous=config['dependencies'], existing=True, allow_servicing=False)
        if _existing_support_snapshot(ops, root, target, ops.capture_service(target)) != captured:
            raise ValueError('support_preparation_changed')
        activation.snapshot_configuration(config_path)
        atomic_write(config_path, json.dumps(dict(config, component_version=COMPONENT_VERSION,
                                                  dependencies=dependencies)), protect=ops.protect)
        activation.require_initialized_readiness()
        activation.apply(reload=True)
    return True


def _empty_support_namespace(ops, root, program, *, staged=None):
    from .support_access_native import reject_links
    from .support_access_os import CLEANUP_AUTHORIZATION_NAME, read_cleanup_authorization

    for directory in (root, program):
        reject_links(directory)
    if program.exists() and any(entry != staged for entry in program.iterdir()):
        return False
    if root.exists():
        entries = set(root.iterdir())
        receipt = root / 'os-servicing.json'
        if receipt not in entries:
            return not entries
        ops.private(receipt)
        with receipt.open('rb') as stream:
            receipt_bytes = stream.read(16385)
        if not 0 < len(receipt_bytes) <= 16384:
            return False
        operation_id = json.loads(receipt_bytes).get('operation_id')
        entries.remove(receipt)
        cleanup = root / CLEANUP_AUTHORIZATION_NAME
        if cleanup in entries:
            reject_links(cleanup)
            try:
                authorization = read_cleanup_authorization(cleanup, ops.private)
            except (OSError, ValueError):
                return False
            if authorization['receipt_sha256'] != hashlib.sha256(receipt_bytes).hexdigest():
                return False
            entries.remove(cleanup)
        if entries:
            if not isinstance(operation_id, str) or not re.fullmatch('[0-9a-f]{32}', operation_id):
                return False
            operation = root / ('os-servicing-' + operation_id)
            if entries != {operation}:
                return False
            ops.private(operation)
            if not operation.is_dir() or any(operation.iterdir()):
                return False
    return True


def prepare_deferred_upgrade(paths, intent, *, _ops=None):
    """Prepare absent Support or bind the existing service without modifying it."""
    from .support_access_native import DeferredPreparationCompensated, WindowsSupportOps, atomic_write

    binding = _deferred_binding(intent)
    ops = _ops or WindowsSupportOps()
    agent, origin, _ = _deferred_enrollment(paths, intent)
    root, program = _deferred_roots(paths)
    target = program / 'EndpointSupportAccess.exe'
    if not _empty_support_namespace(ops, root, program):
        return _capture_existing_support(paths, intent, origin, ops, root, target)
    if ops.capture_service(target) is not None:
        return None
    ops.protect(root)
    ops.protect(program)
    with ops.prepare_payload(paths.install_root / target.name, target) as activation:
        if (activation.old is not None or activation.state is not None
                or not _empty_support_namespace(ops, root, program, staged=activation.pending)):
            return None
        if activation.candidate['version'] != (*map(int, COMPONENT_VERSION.split('.')), 0):
            raise ValueError('support_payload_version_conflict')
        dependencies = ops.dependencies(existing=False, allow_servicing=False)
        tunnel = public_key(ops.key(root, 'tunnel_ed25519'))
        host = public_key(ops.key(root, 'host_ed25519'))
        if tunnel == host:
            raise ValueError('support_key_role_conflict')
        atomic_write(root / 'ca.pem', (agent / 'endpoint-ca.crt').read_text(encoding='ascii'), protect=ops.protect)
        marker = dict(device_id=intent['device_id'], installation_event_id=binding.installation_event_id,
                      assignment_id=binding.assignment_id, attempt_id=binding.attempt_id, origin=origin,
                      dependencies=dependencies, version=COMPONENT_VERSION)
        atomic_write(root / DEFERRED_MARKER, json.dumps(marker, sort_keys=True), protect=ops.protect)
        prepared = _deferred_file_digests(ops, root)
        try:
            activation.apply_deferred()
        except DeferredPreparationCompensated as error:
            try:
                if _deferred_file_digests(ops, root) != prepared:
                    raise ValueError()
                for name in prepared:
                    (root / name).unlink()
            except Exception:
                raise RuntimeError('support_deferred_preparation_recovery_required') from error
            raise
        return _deferred_snapshot(ops, root, target)


def _verified_deferred_preparation(paths, intent, binding, ops):
    from .support_access_native import reject_links

    root, program = _deferred_roots(paths)
    reject_links(root / 'support.json')
    if _deferred_snapshot(ops, root, program / 'EndpointSupportAccess.exe') != intent['support_preparation']:
        raise ValueError('support_preparation_changed')
    marker = json.loads((root / DEFERRED_MARKER).read_bytes())
    expected = dict(device_id=intent['device_id'], installation_event_id=binding.installation_event_id,
                    assignment_id=binding.assignment_id, attempt_id=binding.attempt_id, version=COMPONENT_VERSION)
    if any(marker.get(name) != value for name, value in expected.items()) or not isinstance(marker.get('dependencies'), dict):
        raise ValueError('support_preparation_changed')
    origin = marker['origin']
    validate_origin(origin)
    tunnel = public_key((root / 'tunnel_ed25519.pub').read_text(encoding='ascii').strip())
    host = public_key((root / 'host_ed25519.pub').read_text(encoding='ascii').strip())
    if tunnel == host:
        raise ValueError('support_key_role_conflict')
    return root, origin, marker['dependencies'], tunnel, host


def _deferred_config(device_id, origin, dependencies, credential_id):
    return dict(device_id=device_id, origin=origin, credential_id=credential_id,
                component_version=COMPONENT_VERSION, dependencies=dependencies)


def _completed_deferred_config(ops, root, device_id, origin, dependencies):
    config = root / 'support.json'
    credential = root / 'credential'
    ops.private(config)
    ops.private(credential)
    if not 0 < config.stat().st_size <= 16384 or not 0 < credential.stat().st_size <= 128:
        return False
    token = credential.read_text(encoding='ascii')
    if not re.fullmatch(r'eps1\.[0-9a-f]{32}\.[0-9a-f]{64}', token):
        return False
    credential_id = str(uuid.UUID(token.split('.')[1]))
    return json.loads(config.read_bytes()) == _deferred_config(device_id, origin, dependencies, credential_id)


def complete_deferred_registration(paths, intent, binding, *, _ops=None, _client=None):
    """Exchange prepared public keys for disabled registration after the durable ACK."""
    from .support_access_native import WindowsSupportOps, atomic_write, reject_links

    ops = _ops or WindowsSupportOps()
    with ops.activation_lock():
        try:
            if binding != _deferred_binding(intent):
                return False
            root, origin, dependencies, tunnel, host = _verified_deferred_preparation(paths, intent, binding, ops)
            device_id = intent['device_id']
            _, current_origin, token = _deferred_enrollment(paths, intent)
            if origin != current_origin:
                return False
            config = root / 'support.json'
            if config.exists():
                return _completed_deferred_config(ops, root, device_id, origin, dependencies)
            client = _client or SupportHTTPClient(origin, root / 'ca.pem', token, bootstrap=True)
        except Exception:
            return False
        try:
            result = client.register_accepted_upgrade(dict(tunnel_public_key=tunnel, host_public_key=host,
                component_version=COMPONENT_VERSION), binding)
        except SupportHTTPError as error:
            if error.status == 409:
                # The accepted-upgrade endpoint reports several conflicts with 409.
                # Its response never authorizes the ordinary key-reset path.
                raise SupportRegistrationConflict() from None
            if error.status in {400, 401, 403, 404, 410, 422}:
                return False
            raise
        try:
            policy = result['policy']
            support_token = result['support_token']
            credential_id = str(uuid.UUID(result['credential_id']))
            if (result['device_id'] != device_id or policy['device_id'] != device_id or policy['enabled'] is not False
                    or policy['expires_at'] is not None or policy['operator_public_keys'] != []
                    or policy['windows_admin_username'] is not None
                    or not re.fullmatch(r'eps1\.[0-9a-f]{32}\.[0-9a-f]{64}', support_token)
                    or str(uuid.UUID(support_token.split('.')[1])) != credential_id):
                return False
            if _verified_deferred_preparation(paths, intent, binding, ops) != (root, origin, dependencies, tunnel, host):
                return False
            _, observed_origin, observed_token = _deferred_enrollment(paths, intent)
            if (observed_origin, observed_token) != (origin, token):
                return False
            if config.exists():
                return _completed_deferred_config(ops, root, device_id, origin, dependencies)
            credential = root / 'credential'
            reject_links(credential)
            has_credential = credential.exists()
            if has_credential:
                ops.private(credential)
                if credential.stat().st_size > 128 or credential.read_text(encoding='ascii') != support_token:
                    return False
        except Exception:
            return False
        if not has_credential:
            atomic_write(credential, support_token, protect=ops.protect)
        atomic_write(config, json.dumps(_deferred_config(device_id, origin, dependencies, credential_id)), protect=ops.protect)
        return True


def uninstall_support_access(*, _ops=None, _client=None) -> dict:
    """Revoke owned authority, stop the owned service and erase only owned data.

    The staged signed helper removes the independently owned active image.
    Transport failure is explicit; local shutdown/removal still fails closed.
    Historical authorization/access audit remains on the server.
    """
    import json
    from .support_access_native import WindowsSupportOps, assert_private, production_roots
    root,program = production_roots()
    ops = _ops or WindowsSupportOps()
    with ops.activation_lock():
        revoked = False
        preserve_servicing_receipt = False
        if root.exists():
            assert_private(root)
            from .support_access_os import WindowsFOD
            preserve_servicing_receipt = WindowsFOD(root).verify_uninstall()
            try:
                if _client is None:
                    for name in ('support.json','credential','ca.pem'):
                        assert_private(root/name)
                    config = json.loads((root/'support.json').read_text(encoding='utf-8'))
                    _client = SupportHTTPClient(config['origin'],root/'ca.pem',(root/'credential').read_text().strip())
                _client.unregister()
                revoked = True
            except SupportHTTPError as error:
                revoked = error.status in {401,403,404,410}
            except Exception:
                pass
        ops.remove_service()
        ops.remove_runtime()
        payload_removal_required = ops.remove_payload(program)
        for name in ('credential','ca.pem','host_ed25519','host_ed25519.pub',
                     'tunnel_ed25519','tunnel_ed25519.pub','authorized_keys','known_hosts','sshd_config','sshd.pid','tunnel.log',
                     'readiness-request.json','readiness.json','support.json',DEFERRED_MARKER,
                     'support.json.new','credential.new','ca.pem.new',DEFERRED_MARKER+'.new'):
            path = root/name
            if path.exists():
                assert_private(path)
                path.unlink()
        servicing_receipt = root/'os-servicing.json'
        if not preserve_servicing_receipt and servicing_receipt.exists():
            assert_private(servicing_receipt)
            servicing_receipt.unlink()
        if root.exists():
            try:
                root.rmdir()
            except OSError:
                pass
        return dict(installed=False,revoked=revoked,payload_removal_required=payload_removal_required)
