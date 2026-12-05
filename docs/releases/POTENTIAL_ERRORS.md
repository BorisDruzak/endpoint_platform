# Potential errors for a future release

Record an entry when release work or incident recovery exposes a suspected
defect. Include the observed behavior, affected release or upgrade path, and
the verification needed for a fix. Label hypotheses and keep evidence and
status current. Keep credentials, private keys and raw user telemetry out of
this file.

## Workstation diagnostics Core qualification on December 5, 2026

### ALT launcher version in Gateway telemetry

Open. Lab VM132 applied the signed ALT Core 3.2.302 OTA and reported a
post-restart handshake. Gateway stored both agent and launcher version as
3.2.302. The machine retained endpoint-agent and endpoint-agent-user-sensor
3.2.296-alt6. The installed launcher still matched the RPM file digest.
The Core runtime uses its own version when the launcher argument is absent.
This fallback is consistent with the observation. Verify the child arguments on
the installed ALT launcher before changing the version-reporting contract.
An acceptance test should compare the unchanged RPM launcher with the versions
reported after an OTA to a newer Core.

### Windows native servicing tests in the hosted CI runner

The 3.2.301 Windows job failed the same 12 native Support Access
servicing-recovery cases on its first and second hosted runs. The fixture
exercised the workstation fallback and inherited the operating system product
type from the Windows Server runner. Overriding the product type to Server
locally reproduced the same 12 failures. The test-only correction supplies
the workstation product type and all 14 cases pass under the same simulation.
The 3.2.301 signed Core passed its isolated OTA and post-restart handshake.
The corrected Windows job passed 3,769 tests with four skipped on revision
`82b939a640643e7c4bfb4302aa179eba3c349fc8`. That verification belongs to the
fixture correction. Core 3.2.301 retains the original frozen source identity.
[Windows 3.2.299 CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/47539934313/job/145735689278)
[Windows 3.2.301 CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/47542016808/job/145742175583)
[Corrected Windows CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/47546734060/job/145756926621)

### Provider and Linux runtime tests reach the hosted timeout

Open. Both the Windows Core 3.2.301 and ALT Core 3.2.302 workflows twice
reached the Linux suite's configured 20-minute limit and ended with exit 137.
A staged Linux reproduction identified
`test_default_runtime_wss_accepts_persisted_authoritative_device_id`. Gateway
closed the session with 1011 before hello because the branch capability catalog
referenced a missing `Settings.endpoint_diagnostic_extensions_enabled` field.
The agent retried, which made the test wait until the workflow limit. The
deployed provider 53c2cd6199 already defines the field. Porting the same
fail-closed configuration to the qualification branch made all five WSS
identity cases pass on Linux. Full CI on the corrected branch remains required.
Both signed builds completed the six workstation checks and reported the local
diagnostic preflight while their Lab links were down.
[Windows Core CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/47542016808)
[ALT Core CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/47542201975)

All 20 product acceptance criteria have passed in Lab or their previously
documented environments. The final check covered recovery after error 109.
VM535 reconnected on .205 with its original identity and single installation
event. Its isolated copy VM543 delivered genuine activity under a temporary
device-only policy. Four historical incidents still lack a complete original
outcome or cause (16 of 20 closed by that measure).
[VM535 recovery and VM543 activity evidence](../verification/2026-11-29-vm535-source-recovery.md)

The .287 release review maps each criterion to its owner and the frozen
files. The Windows payload passed the artifact checks. Production now has
the compatible provider and the hidden .290 candidate. Exact-source
qualification of the first production .277 to .290 upgrade remains open.
See [production preparation and canary evidence](#windows-32290-production-preparation-november-30-2026). [Windows .287 release readiness](../verification/2026-11-29-windows-3.2.287-release-readiness.md)

The [Windows 3.2.287 Lab receipt](../verification/2026-11-29-windows-3.2.287-lab.md)
records the direct .205 upgrade on a VM491 copy with its paired provider.
Setup now records the missing worker lock on the original logical card.
This meets the documented alternative of recording the exact remaining
prerequisite. This was the seventeenth product acceptance. The original
worker's outcome and SSH on that card remain unresolved.
A real SSH login on the separately enrolled clean Lab copy (VM539) is
recorded below.

The [Windows 3.2.286 incident receipt](../verification/2026-11-29-windows-3.2.286-lab.md) records
the matched 109 and 1601 failures, the signed 109 diagnostic correction,
a same-card Support maintenance attempt and installed Core recovery during
a real SQLite lock. At .286, 16 of 20 were closed under the historical
incident criteria. Both Pro guests accepted signed .286 with native 0 and exactly one new
installation event (ACK6 and ACK7). The four entries below identify the verified
mitigations and the evidence still missing for the historical incidents.

The [Windows 3.2.285 Lab receipt](../verification/2026-11-29-windows-3.2.285-lab.md)
records 63 checks on components extracted from the signed EXE and MSI,
including buffered owner exit diagnostics for 109, worker timing for 1601,
OpenSSH recovery handling and automatic Core reconnect on a busy command
journal. Ordinary signed Setup returned 0 on Windows 10 Pro 19045.6456
and Windows 11 Pro 26300.9974. q279 accepted one installation event on
each original card at ACK5 and ACK6 respectively. The four original
cause or recovery criteria remain open (16 of 20 closed).

One additional qualification observation concerns the Windows Foundation
`change_time` test. It timed out on workstation CPython 3.14.3 and passed
on release CPython 3.12.16. This remains a test for a future interpreter
upgrade, outside the original 20 incidents.

The [Windows 3.2.284 Lab receipt](../verification/2026-11-29-windows-3.2.284-lab.md)
records the signed first-installation journal fix, a real interrupted
installation on Windows 10 and a normal update on Windows 11. This closes
the interrupted-first-install criterion, bringing the original 20 items
to 16 closed (80%). The original owner exit for 109, service-termination
cause for 1601, VM491 worker outcome and field WSS causes remain open.

The [3.2.283 operator SSH receipt](../verification/2026-11-29-windows-3.2.283-support-login.md)
records successful remote administrator commands through Support Access on
Windows 10 Pro 19045.6456 and Windows 11 Pro 26300.9974. Both temporary
grants were disabled and both disconnections were verified.

The [Windows 3.2.283 Lab receipt](../verification/2026-11-29-windows-3.2.283-lab.md)
records the follow-up fixes and tests on the signed Windows artifacts.

The [Windows 3.2.282 Lab receipt](../verification/2026-11-28-windows-3.2.282-lab.md)
records the signed candidate, VM coverage and original incident evidence.

## Windows updater diagnostics on Foundation 3.2.297

On the isolated staging agent, the service status recipe for EndpointAgent
succeeded over WSS. The recipe for EndpointAgentUpdater returned
`service_query_failed` although SCM reported the updater as installed and
stopped. The running agent's service SID has `SERVICE_QUERY_STATUS`. The
`psutil.win_service_get` call first requires `SERVICE_QUERY_CONFIG`.

The Core diagnostic handler can read the allowed status through the existing
SCM helper and return an unknown startup type. Verify this with a qualified
Core candidate running under the installed service identity, then rerun the
updater recipe over WSS and check the recorded lab result.

## November 30 follow-up — Support diagnostics after an upgrade

**VM548 evidence.** During the stock .277 → .290 Lab trial, the provider
rejected ordinary registration on a card whose previous Support keys had been
revoked on uninstall. The guest recorded `support_install_failed`. The
approved manual recovery subsequently returned `ENDPT-LAB491` over SSH with
exit 0 and the temporary access was closed. The original receipts are
`vm548-stock277-to-frozen290-support-metadata.json` and
`vm548-support-one-time-recovery-closed-readback.json` in
`C:/endpoint-platform-wix-build/lab-delayed-native-ack-548-290-20261130/`.

**Windows Setup.** A separate regression reproduced the loss of a terminal
HTTP 409 from the accepted-upgrade registration endpoint after a late MSI
ACK. The sender now writes `support_registration_conflict` to
`support-install-result.json`, consumes that intent, and preserves the
receipt on replay. A 409 at this endpoint can also mean that the server
rejected the upgrade proof. The code does not identify a specific key
failure. HTTP 403 and 410 retain the generic terminal failure and HTTP 503
retains the transient retry. The conflict conveys no reset authority.

**Console.** The device card previously recommended installing Support whenever
the status endpoint returned 404 after device platform discovery. A service
can already be installed and awaiting registration. The card now shows that
the server has no registration and, on Windows, gives the path to the local
Setup report. A platform lookup failure, HTTP 403 or a network error still
appears as a load error.

| Local commit | Files and verification |
| --- | --- |
| `9caf8fb882f0eef86e3211668931d652403fd9b0` · fix(support): report deferred registration conflicts after native ACK | Windows `support_access.py`, `support_upgrade_ack.py`, `test_support_access.py` and `test_support_upgrade_ack.py`. Two new assertions reproduced the original loss. The wider Windows and server run passed 579 tests, with three skips and two warnings. Log: `C:/Temp/endpoint-late-ack-diag-9caf8fb8-windows.log`. |
| `cf3977c1a483440703a3ea48503d70e10f241d58` · fix(console): clarify missing Support registration on the device card | `webapp/src/SupportAccess.tsx` and `SupportAccess.test.tsx`. All 150 frontend tests passed, including the rendered Windows and Linux 404 cases. TypeScript passed. Two existing Linux Chromium checks passed. |

**Release status.** These are development changes. The signed .290 bytes on
VM548 predate them. The upgrade-specific 409 was reproduced locally. The
Lab SSH receipt above belongs to the ordinary registration case after manual
recovery. Automatic Support restoration on that reinstall history and formal
production qualification on C1-ARHIT-S7 remain open.

## Windows 3.2.290 production preparation, November 30, 2026

At 10:08:32 UTC production switched from provider `d2a01f9fba95` to
`1ce85b53b53d5f6bd42c030db11af2a4c4c8e666`. Schema
`0058_setup_windows_profile` applied successfully. Both the API and worker
ran the new provider. HTTPS health with the production CA reported a healthy
database. After the switch 43 fresh WSS connections and 16 new READY
UserSensor samples were observed. The pre-deployment PostgreSQL dump was
read through pg_restore and its SHA-256 recorded in the deployment receipt.

The canonical publisher registered the exact signed .290 EXE as hidden native
release `b082d5ae-1e0c-45e7-bb51-c8426403b321`. Its stored SHA-256 was
`2c88f4c86f432c3b24c9993c449ade88c748fa76573b288206cd73d8a2951e22`.
The embedded MSI digest matched the VM548 receipt below. The official
download required authentication (HTTP 401 without a session). The primary
download was .277, the AUTO campaign had zero .290 entries, the selected
device policy remained at revision 24, and there were zero active assignments.

The first authorized production canary is C1-ARHIT-S7, device
`cb3d5ed1-6d6f-4532-a6d2-8faf8072db90`. Its installed .277 receipt
(sequence 5) records MSI
`1a611f6b6435d5cc644490af59ba6fcc8e70342bb1a0000651da75c5ee7c3f82`.
Core and Foundation both reported .277. Observer 1.0.13 and the existing
inventory reported only the base build 19045. The Windows edition and full
build including UBR were unverified. Kerberos WinRM and WMI/DCOM could not
return the missing facts. The independent Support policy was disabled at
revision 6 after the previous temporary diagnostic access was closed.
The VM548 .287 source and its private qualification refer to a different
transition. There is no production .277 to .290 native result or qualification
on this card in these receipts. The requested availability of profile checks
covers all Windows cards. The first installation approval covers this UUID.

The UI-VPN workstation MCP matched inventory asset
`76665f65-51c3-46a2-8452-4556e4a1038e` to the same Endpoint device UUID.
Fresh reconciliation `7b110e3b-e032-43a4-9b85-879ceee42630` returned
`workstations_reconciliation_incomplete`. The directory and DNS observers
reported a Kerberos error. A read-only check of the asset's OS fields found
manual values `Windows` and `10`. The only stored OS observations came from
Endpoint and contained base build 19045 and version 10.0.19045.0. EditionID and UBR were absent for this PC.

Independent review identified a provider compatibility defect. The first
production backport omitted Observer 1.0.16 from the exact-profile allowlist.
A .290 hello carrying the actual MSI and Windows profile reproduced HTTP 422,
and the qualification check rejected the target. Commit
`e2a688828112c689adeb08d18c2391856ec49c66` accepts the frozen .290 Observer
contract. Both regression cases and the focused 431-test suite passed.
The hidden catalog registration alone does not exercise this route.

Sixteen obsolete staging files were restored from the operator archive and
checked by SHA-256 before removal, reclaiming 1,312,227,328 bytes. After
native registration the release volume had 10,821,283,840 bytes available.
Deployment and catalog evidence are in
`C:/endpoint-platform-wix-build/production-readiness-290/provider-release-report.md`
and `production-native-290-registration-receipt.txt`.

At 10:26:56 UTC the signed-in production Console served the hidden candidate.
The workstation verified all 194,800,712 downloaded bytes against the exact
Lab EXE SHA-256 above. Windows reported a valid Authenticode signature for
Endpoint Platform Code Signing and a timestamp. See
`C:/endpoint-platform-wix-build/production-readiness-290/authenticated-download-290.json`.

The four unused server builds `46cb60e1adcb`, `42de4d53f0d1`, `5762595f9e06`
and `19920af6af1a` were archived and test-restored before removal. The
measured free-space gain was 367,124,480 bytes (350.1 MiB). The active and
rollback releases were present afterwards and the API and database passed
health checks. Restoration instructions and file manifests are under
`%LOCALAPPDATA%/EndpointReleaseLab/provider-archive-20261130`.

The second production cutover deployed
`7c361399624e6172f8a6019159a1d611e0e159f8` on the same schema 0058.
It includes the 1.0.16 compatibility fix, timestamped per-card profile
preview and verified registration from the immutable native candidate.
The integrated checks passed 62 server, 148 Console and 19 browser tests.
The API and database passed health checks after cutover, 43 WSS sessions
reconnected and 23 user sensors reported READY. The rollback provider is
`1ce85b53b53d`. Deployment receipts are in `verified-catalog-deployment/`
under the production-readiness evidence directory above.

At 10:30:41 UTC the signed-in production Console registered Full Setup
`135c3fc4-fa33-4647-8ae6-9e8f417432b5`. Audit event
`e0bff88e-dbc0-4c6a-a31e-955142f21587` records the registration. The
per-card preview for C1-ARHIT-S7 displayed matching .277 Core/Foundation
and a ready Observer 1.0.13. It displayed the old .277 MSI receipt separately
and reported missing current MSI, edition and full build. The all-active
preview evaluated 50 then 8 cards (20 displayed as outside scope), with zero ready
and two available slots on both pages. The operator discarded the preview
draft. The saved policy still targeted .277, selected scope, revision 24.
The independent 10:31:42 UTC database read found zero .290 assignments and
zero .290 qualifications. Primary download was .277. The C1 .277 to .290
transition is open. Its outstanding prerequisite is a trustworthy current
source profile before assignment and again before the production native start.

The separate provider implementation for independently signed source
observations is local at commit
`31d481917bffb47d4546c4e15ebcdc121d83955d`. It binds the original
installation, device, source MSI and target EXE to separate expiring checks
at assignment and native start. The PostgreSQL suite passed 93 cases
including concurrent one-use consumption. Production runs schema 0058
without this facility or an inventory signing key. Its tests used synthetic
issuer keys. Activation still requires a real independent source and an
end-to-end trial with the stock .277 Observer.

UI-VPN's production workstation detail now separates the confirmed binding,
manual OS entry, network observation and Endpoint inventory values. Its
existing authenticated MCP returned `stale` for C1's Endpoint inventory
snapshot, collected 2026-11-05 at 06:06:06 UTC and checked 2026-11-30 at
10:42:22 UTC. It listed `os_edition` and `full_build` as missing. The fresh
Netctl link is network evidence only. The independent Windows source
returned `no_independent_windows_observation`. This card has no registered
controller machine UUID. The existing UI-VPN inventory channel cannot
supply the two source observations required to run this canary. The scoped
production change passed 24 local tests, and the authenticated and anonymous
detail reads returned the expected result and HTTP 401 respectively.

## Windows 3.2.290 — Support registration after a late MSI ACK on VM548

**Passed on November 30, 2026.** A single Console assignment updated the
original VM548 (Windows 10 Pro 19045.6456) from .287 to signed .290. The
operator added the MSI to the private VM549 native catalog only after Setup
exited. The existing installation-event sender then registered the passive
Support 1.1.14 service. The trial used the existing VM pair and a single
Setup launch. No recovery EXE, manual service start or event replay was used.

| UTC | Observation |
| --- | --- |
| 07:56:12.614 | The original Setup exited with native 0. The protected journal then showed the new installation fact pending, the provider still at ACK3 and the prepared service without a registration, grant or listener. |
| 07:56:49–07:56:53 | The canonical Lab publisher registered the hidden MSI after Setup had exited. |
| 07:56:57.036 | The provider accepted ACK4. The guest persisted the same ACK and kept its preparation while the original assignment was verifying. |
| 07:59:27.933 | Console accepted `applied` after six samples over 182.268 seconds. Core and companion services were stable, the user sensor was present and the connection and all four private identity checks passed. |
| 08:00:02.765 | The independent service reported `installed=true`, version 1.1.14 and no error. Its policy was disabled, the tunnel was disconnected and the provider exported zero leases. |
| 08:02:13.133 | After a separate temporary operator grant, a strict gateway-and-device-pinned SSH command returned exit 0 as `ENDPT-LAB491\laboperator`. It confirmed administrator membership, the exact Support image and guest hardware UUID `894f9f83-f5d5-48ce-a93c-fe7ed30dab71`. |

At 08:02:33 UTC the service reported again with policy revision 4
disabled and no active tunnel. The final provider readback showed zero
leases. The gateway listener and temporary operator route were removed.
Repeated reads from the guest and provider returned the same event and ACK4.
At 08:04:16 UTC the private Console issued qualification
`aef8dd77-0850-4a9b-9c8d-a5e5aca48279` for that assignment, with fresh WSS,
UserSensor and Setup Observer evidence. The qualification is stored on VM549.

The original device was `ac5431f8-aaf5-4d4f-8f0a-2574914f312b`,
Console assignment `2a82c854-c374-4086-b49d-f3d21becfa39`,
attempt `186ec334-77a5-4b07-966e-5742c6b85632`, native transaction
`0b9d9adc-8022-443c-87b6-906f7218d68f` and installation event
`5698ffca-0703-55ca-888c-d389ff3304a3`. These identifiers connect the
protected Setup exit, local and server ACK, registration audit and SSH
attestation to the same upgrade.

| Signed Lab artifact | SHA-256 |
| --- | --- |
| Full Setup 3.2.290 EXE | `2c88f4c86f432c3b24c9993c449ade88c748fa76573b288206cd73d8a2951e22` |
| MSI embedded in that EXE | `cc572d641f64b67b2aa320aa5eafca2bd2554c8b48a669809cf445ee72002400` |
| Support 1.1.14 EXE | `a006f100f74bd483e37510569be1f711f753ccb4858525e295a0d47f42ba7f8d` |

Build `c212bcb703b4656848299fd62cecf7d4deb16269` passed the complete
Windows release gate on Python 3.12.16 (3,609 passed, four skipped).
Three OpenSSH cases passed separately against the pinned Microsoft ZIP;
the remaining skip is POSIX-only. The publisher, timestamps and nested
payloads were verified. Build and test receipts are under
`C:/endpoint-platform-wix-build/qualify-windows-late-native-ack-retry-20261130`;
the guest, provider and SSH receipts are under
`C:/endpoint-platform-wix-build/lab-delayed-native-ack-548-290-20261130`.

The final receipt is `qualification-290-receipt.md`, SHA-256
`74b19b4505cb3b26f7d8e10c5e78b828ae9868bdcdd1c143dd832495f110534b`.
All 19 digests in `qualification-290-evidence.sha256` matched. The Lab desktop
session was closed and the existing test account's prior expiry restored.
The isolated .290 pair is retained with its matching verified VM549 database
dump for repeat testing; its SHA-256 is
`187ddb82943213e3959cd7304ef45aed3e26dd530786fb4e13958d73f50f0c69`.

**Status before the production cutovers recorded above.** The VM548 case passed. Production served .277
on provider `d2a01f9fba95`, schema 0056, in the last read-only check.
Its provider lacks the new registration route and the qualification support
for these source profiles. Deployment of the compatible provider with its
prerequisite migrations, target-environment registration and verification
of the same signed bytes, exact-source Console qualification and a reviewed,
authorized delivery scope are outstanding. The four original incidents
(109, 1601, the missing OpenSSH worker outcome and WSS disconnects) still
lack field root-cause or terminal evidence. Their recorded Lab acceptance
criteria passed. The earlier Windows 11 SSH check used .288 with the MSI registered before Setup.

## Windows 3.2.289 Lab qualification for late MSI registration

On VM548 the first .288 Console upgrade finished while its MSI catalog entry
was missing. The native sender later delivered the installation event, but
the optional Support component had missed its activation step. The successful
.288 SSH runs used a different ordering.

For the new trial the existing VM548 and private VM549 database were restored
to their paired .287 baseline. On November 30 the original device was at ACK3,
the Support API returned 404, and the preceding native transaction ID matched
the protected stage operation. The previous successful .288 pair is preserved.
The Lab provider now checks the native ACK against the device, credential,
Console assignment and attempt. Deferred registration keeps access disabled,
including after a repeated registration. The provider change requires no new
database migration. VM549 runs the two changes from commits
`2463168ebed1eb9075ad0b143ea38adcde645366` and
`0cec2bc21ed507cd7c36bc90763c5702d58d0e59`.

**Signed Lab build.** Full Setup 3.2.289 and Support 1.1.13 use build commit
`f40e14c4fdc9ab738a0ef1d0042e1b44ce6185e1`. Publisher and timestamp
verified for the EXE, its MSI and the Support service. The Setup SHA-256 is
`2ce03eb60bac5d4f133d9e76768b6ab9c5341e1a856201d2f1bc4b39125c1b2f`;
the embedded MSI is `cfc01909a4c37c5523db0fc2c80044e6560a61171bed75f2860328e736f925c1`.
The Support image is `195039365248df21447f66bebbdcc0d48a13442f1931e8e57d005b0c22a3611f`.

The client fix is `e2191b3628f30750e6f603e3799dc9977d1739b2`. The original
Setup prepares an absent service in a passive state. After a late ACK the
existing event sender completes its registration against the exact device,
attempt and MSI. A stopped or replaced service invalidates the preparation.
A separate operator grant controls SSH. The packaging contract test was
updated in `37c74b2ac3523e758f18d1711c3bbe96c30ab78e`.

**VM548 result for .289: failed after ACK.** Assignment
`c2fa26f9-1356-41b5-a4f3-0428138a57a3` and attempt
`ced05f57-26d7-4159-9ba3-7c2699d214e6` ran the signed Setup once. It
prepared the passive service at 07:20:35 UTC and exited with native 0.
The candidate-only MSI entry was registered at 07:27 UTC. The provider and
guest retained ACK4 for the same installation event
`91bbb99f-93c6-572e-b3ef-99c6c9b6a4ba` at 07:31:22.160417 UTC.
Support remained 404. The provider recorded no deferred registration request
and no SSH grant was opened. The protected intent had disappeared by 07:32:50.

The Console alternated between verification and recovery. Its next check
reported `setup_agent_not_running`. Windows also recorded memory exhaustion
during the run. Two timed-out Lab diagnostic processes were verified and
stopped. Windows Event 2004 named one of them and a third process whose
command line could no longer be verified. The exact branch that removed
the intent was not logged by .289. A regression test reproduced its loss when
the same native0 attempt was temporarily in `recovery_required`.
Commit `6e67fa2d78b5a1b46733595346ed424f6e8005dd` preserves the preparation
through this state and waits for an acknowledged Console `applied` result
before completing passive registration. The .289 guest and provider are
preserved in the paired checkpoint `ack289-native0-support-hold`. Its verified
database dump SHA-256 is
`56af1be82c40c59b9ce3292e9a9208d91e1a188b835fffb438620738f041798b`.
The original .289 evidence is under
`C:/endpoint-platform-wix-build/lab-delayed-native-ack-548-20261130`.

The complete Windows gate for .289 passed 3,605 cases with four skips on
its frozen revision. Three OpenSSH cases passed separately with the pinned
ZIP; one test is POSIX-only. The .290 trial above used the same VM548 and VM549 pair.

At 06:45 UTC the production provider still served the .277 primary, had no
accepted-upgrade registration route and had no .289 candidate. Production
deployment, exact-source Console qualification and review of delivery scope
remain release gates.

## 2026-11-27 Windows Setup 3.2.277 production wave

### Stale observer directory can retain native recovery ownership

- **Signed .281 Lab result** Ordinary quiet Setup returned 72 during its first
  inspection of a protected destination containing the genuine, different
  signed Observer from .205. The source installation and the directory were
  preserved. [Exact artifact and Windows 11 receipt](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Ordinary signed Setup, November 28** On a separate disconnected
  Windows 11 Pro 26300.9974 copy with .205 installed, the normal .280
  `--quiet` upgrade encountered foreign write access on the Observer
  destination containing different bytes. The native event identified
  the rejected directory ACL in the first `inspect`. The source product,
  three services and their PIDs, protected transaction state, and fixture
  contents and ACLs were preserved. No native transaction started.
  The outer receipt instead reported exit 21, stage `MSI`, and
  `MSI_EVIDENCE_FAILED`. Only the read-only admission command in the
  previous trial identified the specific conflict to its caller. The
  production inventory for C1-ARHIT-N reports Windows build 19045.
  The ordinary run covered the Windows 11 replica only.

- **Development correction** Ordinary Setup now reports exit 72 with
  `PREFLIGHT / OBSERVER_DESTINATION_CONFLICT` for the confirmed directory
  conflict in the initial inspection. The interactive message names
  EndpointSetupUpdater. A later failure after service shutdown or during
  recovery retains the existing recovery handling. An already-running
  assignment on the older Observer can require recovery on an unfamiliar
  exit code. The signed .280 receipt above predates this change.

- **Signed preflight, November 28** An offline full copy of the matched
  Windows 11 Pro .205 snapshot returned `READY_FOR_SETUP_UPGRADE` with
  the exact signed .280 Setup. With a different signed Observer and a
  foreign write ACE in the target-version directory, the same signed
  preflight returned `OBSERVER_DESTINATION_CONFLICT`. The fixture files,
  ACLs, protected transaction state, service registrations and installed
  products were preserved. The substituted file came from a different
  release. This first trial covered the read-only admission command.
  Application events 1033 and 11707 also appeared during the preflight
  windows. Neither a protected transaction nor a change in product state
  accompanied them. These events alone cannot attest an installation.

- **Status** The device recovered locally. Both the signed .280 preflight
  and ordinary upgrade refused the conflicting Observer directory before
  native installation. The ordinary signed result lost the refusal reason.
- **Observed** In the 3.2.205 to 3.2.277 upgrade on C1-ARHIT-N, the staged
  companion restore reached an existing observer `1.0.13` directory with an
  explicit foreign write ACE and a signed script whose SHA-256 differed from
  the reviewed 3.2.277 payload. The installer fence returned
  `UPDATE_STATE_INVALID` and the outer attempt exited 21. Recovery succeeded
  after removing the exact ACE, preserving the conflicting directory in
  quarantine, and running the signed continuation of the original transaction.
- **Verify a fix** Reproduce with an existing target-version directory, a
  mismatched payload, and a foreign explicit ACE. Check that Setup detects the
  conflict before the native write or provides a documented, auditable recovery
  path. Assert that owned and foreign files are preserved, no unreviewed code
  executes, and no MSI is replayed while its outcome is uncertain.

### Quiet Setup preflight can display Windows Installer progress

- **Verified on signed .281** On the same Windows 11 Pro .205 source, both
  window monitors detected two Windows Installer windows during .280 costing.
  The .281 costing events were present and neither monitor detected a window.
  Both probes returned ready. [Controlled comparison](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Observed** On the isolated Windows 11 Pro .205 clone, the signed
  `.280 --preflight --quiet` displayed Windows Installer progress.
  A separate Windows process reproduced the dialog while opening and
  costing a disposable MSI that had never been installed. The product
  stayed unregistered and its target file was absent afterward.
- **Cause** The disk-space calculation opened a restricted MSI session
  with the process's default Windows Installer UI level. Setup's quiet
  flag controls its own result dialog. Windows Installer has a separate
  UI setting. [Microsoft Windows Installer UI](https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msisetinternalui)
- **Event attribution** On the offline lab copy, the 20-second idle
  interval had no MsiInstaller events. During the next signed preflight
  all four 1033/11707 records identified the Setup child (PID 7956).
  The Windows Installer service had a different PID. Setup returned
  exit 0 with eligibility `OBSERVER_DESTINATION_CONFLICT`. Eligibility
  is carried in the preflight output even when the probe itself succeeds.
- **Development fix** The cost session temporarily selects
  `INSTALLUILEVEL_NONE` and restores the previous level after closing
  the MSI handle, including error paths. Overlapping costing sessions
  are serialized. The same native fixture then showed no window and
  restored its initial UI level. Signed .280 still has the original
  behavior.

### Recovery report from observer 1.0.13 can leave the slot occupied

- **Status** Corrected and verified in production at 11:19 local time.
- **Observed** C1-ARHIT-N returned to 3.2.277 with durable installation ACK 2,
  fresh WSS and activity, and 181.408 seconds of stable observation. The
  provider's recovery allowlist excluded the installed observer `1.0.13` and
  kept the original assignment in `recovery_required`. The corrected provider
  accepted the next authentic retry and freed the slot at 11:19:08.
- **Verify a fix** Replay the authentic matching report. The assignment must
  terminate as `native_failed_target_recovered` with original exit 21 and
  release its slot. Exercise stale or mismatched observer, package, session
  and activity proofs against the same gate.

### A single failed Setup can pause the entire fleet policy

- **Status** Scheduler corrected and verified in production.
- **Observed** The C1-ARHIT-N failure changed the fleet policy from enabled at
  revision 22 to paused at revision 23. C1-ARHIT-S7 remained unassigned.
  After C1-ARHIT-N settled, revision 24 assigned C1-ARHIT-S7 at 11:20:22.
  C1-ARHIT-S7 finished at 11:29:42 with native exit 0, installation ACK 5,
  preserved private identity, active-user telemetry and 183.066 seconds of
  stable operation. The A2-OOG-N recovery still occupied the other slot.
- **Verify a fix** A device hold retains its own slot and reason. With a
  second slot available, the scheduler can assign an eligible peer. At the
  concurrency limit it waits. An explicit operator pause still applies to
  the whole fleet. A failed device cannot be retried with the same artifact
  through a policy revision.

The two server corrections are in [PR #49](https://github.com/BorisDruzak/endpoint_platform/pull/49).
The production gate passed on the deployed commit. [Deployment CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/45949970349)

### Windows .280 release tests expect an outdated inventory version

- **Observed** The Windows baseline fixture still listed agent .205. Both
  the version check and the full collector comparison failed on .280.
  The first local Windows workflow run had 3,390 passes, two failures and
  one POSIX-only skip.
- **Development fix** The fixture now expects the packaged .280 version.
  All 13 tests in the Windows context profile module passed after the edit.
  The complete local Windows workflow selection then passed 3,392 tests
  with the same POSIX-only skip. Its JUnit SHA-256 is
  `527b5b597e8b984e688363fd8ae0036ee4f3414d9a774e790cfc63fa9fb822a7`.

### Older production base can fail before running Windows release tests

- **3.2.283 Lab** A separate build-report defect labeled the Support 1.1.9 file
  in .282 as version 1.0.0. The new binding manifest takes the version from
  the packaged executable.
  [Verification receipt](../verification/2026-11-29-windows-3.2.283-lab.md)

- **Status** Corrected in the production hotfix CI.
- **Observed** The Windows gate tried to create the repository's existing
  `artifacts` directory and exited before test execution. Main already has
  idempotent directory creation and disabled fixtures for the two native
  service identities used by the Windows tests.
- **Verify a fix** Dispatch the Windows gate from an older supported base
  with the reviewed CI backport. Source evidence and Windows test results
  must be retained. [Failed run](https://github.com/BorisDruzak/endpoint_platform/actions/runs/45948539298)

### Older Linux release tests depend on a host CA and the wall clock

- **Status** Corrected in the production hotfix CI.
- **Observed** APT expiry tests fell back to the host's Endpoint CA path
  despite using a local test server. The power-history route test used fixed
  historical events with a live query clock and returned zero rows once the
  events aged out of the default window.
- **Verify a fix** Run the APT tests with a local TLS fixture and verified
  test CA, including wrong-signer rejection. Run the power-history route
  test with the fixture clock pinned and check the authenticated response,
  pagination, and cache header. [Failed run](https://github.com/BorisDruzak/endpoint_platform/actions/runs/45948539298)

### Older Windows tests inherit services and Job restrictions from the runner

- **Status** Corrected in the production hotfix CI.
- **Observed** Six Setup tests reached the hosted service or user-session
  boundary and failed with unavailable companion or service state. The
  independent Support test also failed to start the isolated servicing
  child. An enclosing runner Job can prevent that child from breaking away.
- **Verify a fix** Stub host services and sessions only where they are outside
  the test's scope. For Support, verify either a detached child or observed
  breakaway refusal before any servicing call. [Failed run](https://github.com/BorisDruzak/endpoint_platform/actions/runs/45949078148)

### Lost launcher pipe can leave a Windows 11 upgrade without an MSI result

- **VM535 source restoration.** After a byte-verified backup and a
  normal resume, the signed inspector verified the retained .205 MSI
  and original protected operation. The bound Lab recovery tool passed
  its check and restored the source with exit 0. Core and Browser Policy
  resumed on .205. Both stage records reached sequence 4, all four
  private identity files matched, and no MSI package was replayed. The
  paired provider recorded 270 seconds on one WSS session and the single
  original .205 installation event at ACK1. No activity policy applied on
  the original provider. VM543, a separate full copy, delivered fresh
  active-session samples on the same logical card under a device-only
  policy with browser context and foreground application collection off.
  The original failed transaction's native result remains unconfirmed.
  [VM535 recovery receipt](../verification/2026-11-29-vm535-source-recovery.md)

- **Signed .287 regression.** A Windows peer closed its own pipe and
  exited with 37. InstallerHost retained Win32 109, exit 37 and the exact
  Windows exit time. The earlier matched VM535 Setup returned 21 and
  kept the native transaction under recovery ownership. Its final MSI
  result and the original workstation owner's exit remain unknown.
  [Signed candidate regressions](../verification/2026-11-29-windows-3.2.287-lab.md#109-1601-and-wss-regressions-on-the-signed-candidate)

- **Original workstation after recovery.** On NACH-ARH-SPEC-3, the same
  device and agent instance returned to .205 WSS at 10:56:27 UTC on
  November 27. User activity resumed 11 seconds later. The November 29
  readback confirmed live WSS, advancing activity, the original
  generation and its single .205 installation event (ACK1). The .277
  MSI result and source owner exit are still unknown.

- **Before the supported resume.** The suspended guest's Windows volume
  is BitLocker encrypted. The read-only offline check could not establish
  whether the protected installer journals advanced after the last sampled
  plan (prepared, sequence 0). For the original workstation, the remote
  Windows Event Log endpoint was unavailable on November 29.

- **Signed .286 diagnostic on VM495.** Two unprivileged test peers
  voluntarily closed their own pipe and exited 37. At the same Win32
  error 109, the .285 module reported alive. The .286 module recorded
  exited, code 37 and the Windows exit time verified against the retained
  process handle. VM530 repeated the same test on Windows 11 Pro
  26300.9974. The .286 module retained 109, exit 37 and the exact exit
  time on both operating systems. At that checkpoint VM535 still held
  recovery ownership. The subsequent signed restoration is recorded above.

- **Controlled 109 during source removal, November 29.** On offline VM535,
  signed .285 Setup ran against the original .205 MSI on Windows 11 Pro
  26300.9974. Windows Installer 1040 identified the source owner.
  Application record 329 identified the .285 launcher and Win32 error 109.
  Its instantaneous owner sample reported alive. An independent retained
  handle subsequently returned the owner's exit status and Windows exit
  time. Outer Setup preserved exit 21, both native fences, the single
  original installation event and all four private identity files.
  The source MSI's final API return remains unknown. Development commit
  `59406a3418b4696be4948fc67ebc88f7fd86c62d` gives the already-failed
  pipe a bounded 500 ms observation window on that same process handle.
  The signed .285 regression failed for read 109 and write 232. Both cases
  passed on the corrected source with a normally exiting test process.

- **November 29, original WER and owner diagnostics.** On NACH-ARH-SPEC-3
  all 53 retained WER archive reports had readable event timestamps. The
  queue was empty. The only two reports in 05:58:42–06:23:42 UTC on
  November 27 were crashes of `tvnserver.exe`, before the 06:08:42
  launcher error. The owner's last known event is still 461 ms before
  the error. Its exit and the final MSI API return remain unknown. Outer
  Setup recorded 21.
  In a separate real Windows pipe test a buffered read and the exact owner
  process were both signalled. Setup correctly refused the data but lost
  the owner exit details. The fix retains the observed exit code and
  Windows exit timestamp with the rejection. A successful buffered read
  contributes no broken-pipe error to that record.

- **Original 109, November 29** On NACH-ARH-SPEC-3 the owner process
  emitted a Restart Manager event 461 ms before error 109. Two other
  processes emitted the later MSI transaction-end and pipe-error records.
  The original owner exit and native result remain unknown.
  [Event timeline](../verification/2026-11-29-windows-3.2.283-support-login.md#follow-up-on-the-five-historical-issues)

- **3.2.283 Lab** Setup now records errors returned by cancellation of a
  pending owner-pipe read separately from the read result. The original
  NACH-ARH-SPEC-3 owner exit remains unknown.
  [Verification receipt](../verification/2026-11-29-windows-3.2.283-lab.md)

- **3.2.282 Lab** Signed .282 preserved error 109, code 37 and the exact Windows exit time in a controlled broken-pipe test. The historical owner exit on NACH-ARH-SPEC-3 remains unknown.
  [Candidate evidence](../verification/2026-11-28-windows-3.2.282-lab.md)

- **Signed .281 on the affected Windows 11 build** On an offline copy of
  the installed .205 source on Windows 11 Pro 26300.9974, preflight
  reported `LEGACY_BROWSER_ACTIVE` with a single installed Browser Bridge,
  then `READY_FOR_SETUP_UPGRADE` after its normal exit. Ordinary quiet
  Setup with the Bridge running recorded `PREFLIGHT_FAILED` with code 70.
  This verifies prevention for the observed file-in-use condition. The
  cause of the original pipe loss remains open.
  [Windows 11 Bridge trial](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#windows-11-browser-bridge-preflight)

- **Original .277 event format** The signed installer host could report
  the broken read as Win32 109. Its event 1001 did not contain the owner
  exit code or exit timestamp. The PID and time in the event header
  belong to the reporting helper and the event write.
  [Comparison of signed .277 and .281](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#win32-109-on-nach-arh-spec-3)

- **Launcher replies** In development a failed write on the launch
  pipe also records the state of its owner. Closing a real Windows pipe
  produced 232 on write and 109 on read. In both cases the diagnostic
  retained the original Windows error and the signalled owner's exit time.
  [Write and read tests](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)

- **Owner exit timing in development** When the retained owner handle
  signals, Setup can now record the Windows process exit timestamp alongside
  the observed exit code and broken read. This distinguishes the time of
  process exit from the time the launcher writes its event. A separate
  development probe on VM500 read the exact kernel timestamp, exit 37
  and Win32 109 from Windows Application event 1001. The original .277
  owner exit remains unknown. [Windows diagnostic checks](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)

- **Original workstation readback** The two retained recovery inspections
  began after launcher error 109. The rolled-back journal preserves PID
  11944. Its process exit and the final MSI API result remain unknown.
  [File timestamps and evidence limits](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)

- **Signed .281 diagnostic** The actual frozen installer-host code retained
  Win32 109 and owner exit 37 in one bounded event during a disposable pipe
  test. The historical workstation owner exit remains unknown.
  [Signed component verification](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Development launcher fix** On a real Windows pipe, the retained owner
  handle signalled before the launcher collected an outstanding read. When
  that read returned 109 during cancellation, the old path discarded it.
  The failure event now retains the owner failure, its available exit code
  and the actual broken-read result. A cancelled read (995), a failed
  cancellation and a timeout do not manufacture a broken-pipe observation.

- **November 28 workstation logs** Once NACH-ARH-SPEC-3 reconnected,
  its Application and System logs were available over the existing
  administrative share. Restart Manager identified the installed
  `EndpointBrowserBridge.exe` (PID 3352) during source removal. At
  06:08:41.653 UTC on November 27, MSI recorded removal status 0 for
  .205 and requested a deferred reboot for files in use. The transaction
  ended at 06:08:42.069, 100 ms before the launcher logged Win32 109.
  Earlier Application Error and WER records identified `tvnserver.exe`.
  No owner exit code or protected native result was recovered. This
  links the incident to the browser file-in-use case.

- **Follow-up evidence** The server retained no event-log capture of the
  owner's exit. A Windows pipe test produced 109 both with the owner alive
  and after it exited. The development code records the exit code when
  Windows can read it from the retained owner handle. The historical MSI
  outcome remains unconfirmed.
  [Incident evidence](../verification/2026-11-28-windows-owner-msi-and-support.md)

- **Status** Recovery after a matched interruption passed in Lab.
  The historical workstation owner's exit and final MSI result remain open.
- **Observed** At 11:08:42 local time on NACH-ARH-SPEC-3, Windows 11 Pro 26H2
  build 26300.9974, the 3.2.205 to 3.2.277 upgrade returned
  `MSI_EVIDENCE_FAILED` / exit 21. Application event 1536 reports Win32
  error 109 in the launcher's owner transport read. The old-package uninstall
  journal remains `msi-executing`, with both staged records at `switching`.
  The journal records the published 3.2.277 MSI hash. The last Console report
  is 3.2.205 with installation ACK 1. Subsequent Windows service checks show
  that EndpointAgent and Windows Installer are stopped.
- **Verify a fix** Reproduce on the same Windows edition and build with an
  exact 3.2.205 source. Interrupt the owner pipe during the old-package
  uninstall in an isolated Lab. Correlate the owner exit with Windows
  Installer events and the protected journal. Require deterministic ownership
  and verified recovery without replaying MSI while its outcome is unknown.
  Preserve private identity and compare genuine WSS, user activity and
  installation acknowledgements before and after recovery.

### Recovered Setup can leave the independent Support service unavailable

- **Historical .205 recovery evidence.** The first enrolled VM491
  snapshot already has the unfinished operation. None of the three
  configured Proxmox backup stores contains a backup for that VM.
  The exact packaged helper loaded its launch dependencies and reached
  the Windows process-creation boundary in a local test. The worker
  script parsed on Windows PowerShell 5.1. The historical Windows return
  and same-card SSH remain unresolved.
  [Snapshot and package checks](../verification/2026-11-29-windows-3.2.287-lab.md#vm491-checkpoint-coverage)

- **Direct .205 to signed .287 on the VM491 card.** On VM542, an
  independent copy of the enrolled .205 snapshot, ordinary Setup
  returned 0. The private provider received exactly one .287 installation
  event at ACK2. A fresh Support result kept the original error and
  identified `worker_lock_missing`. The original servicing record and
  the four private identity files were preserved. On VM540, the same
  diagnosis followed a .285 to .287 upgrade. Neither database copy had a Support row
  for the original logical card. The protected record does not establish
  whether the previous worker completed. Same-card SSH remains open.
  [Direct and chained trials](../verification/2026-11-29-windows-3.2.287-lab.md#historical-openssh-operation-on-the-original-logical-card)

- **Native OpenSSH logs for the original operation.** The archived DISM
  and CBS logs on two VM491 copies show the pre-install OpenSSH queries
  at 13:05:35-37 UTC on November 27. They contain no Add operation or
  matching worker identifier. Additional CBS/WER copies cover later
  times. The original worker outcome remains unknown.

- **Verified fresh-enrollment option.** On VM539, a clean copy of the
  VM491 predecessor, Windows installed the official OpenSSH Server feature.
  Signed .285 Setup returned 0, acknowledged installation on a new card
  and registered Support 1.1.10. An administrator command through the
  strict-pinned Support tunnel returned 0 and identified VM539 by its DMI
  UUID. The original card still has no Support report.

- **Same-card upgrade and maintenance.** On VM540, an earlier enrolled
  VM491 copy with its paired database, ordinary .285 Setup returned 0
  and the paired provider accepted ACK2 on the original card. Subsequent
  same-version maintenance returned 10 without a new MSI event.
  The original .205 servicing receipt still lacked a worker completion.
  Support remained absent. The four private identity files matched before
  and after. The preceding saved clean baseline predates enrollment.

- **Stock .285 maintenance on the VM491 copy, November 29.** VM536
  used the restored .205 state and VM537 its paired private provider. The
  original card remained at ACK1 with fresh Core WSS. The .285 Support
  installer hook returned 1 / `support_dependency_recovery_required`.
  Windows reported OpenSSH Client installed, Server absent and no pending
  package or reboot. The protected .205 servicing receipt and its empty
  operation directory survived. The provider had no Support registration.
  This trial confirms the original prerequisite is still unresolved.

- **November 29, original .205 worker boundary.** On the stopped VM526
  copy of VM491, the protected receipt requested only OpenSSH Server.
  NTFS recorded creation of its operation directory at 13:05:40.012750 UTC.
  At 13:05:40.809690 UTC Setup recorded `support_dependency_recovery_required`.
  Of 265,277 validated change-journal records, 2,065 covered the incident
  window. No retained record named the operation directory as its parent,
  including creation or deletion of `worker.lock`. The .205 worker opens
  that file before recording a baseline or calling `Add-WindowsCapability`.
  Prefetch showed two earlier DISM host runs and no attributable worker
  invocation. The surviving evidence cannot distinguish rejected process
  creation from an early child exit. The original operation remains on hold.

- **Clean Windows 10, .284** The interrupted-first-install trial on
  VM531 recovered Core and delivered its event, but optional Support
  reported `support_dependency_install_failed`. This does not establish
  the original VM491 worker outcome. [VM531 terminal receipt](../verification/2026-11-29-windows-3.2.284-lab.md#interrupted-first-installation-on-windows-10-pro)

- **3.2.283 operator SSH, November 29** On Windows 10 VM495 and Windows 11
  VM530 the operator ran a real administrator command through the product
  tunnel with the gateway and device host keys pinned. Each command exited 0.
  Both installed Support 1.1.10 executables matched the signed .283 payload.
  Each card subsequently reported disconnected and the gateway exported zero
  leases. In the separate original VM491 incident, retained PowerShell logs
  on the preserved copy contained no worker marker. The worker outcome is
  still unknown. [Operator results and worker evidence](../verification/2026-11-29-windows-3.2.283-support-login.md)

- **3.2.283 Lab** Support 1.1.10 recognizes a completed worker operation across
  a verified reboot and keeps a partially completed operation pending. The
  original VM491 servicing journal contains no matching completion. VM520
  retained its separate unresolved servicing hold. On Windows 10 VM495, the
  running 1.1.9 service updated to 1.1.10 and sent two independent reports.
  On Windows 11 VM528, adding the applicable Microsoft OpenSSH feature,
  aligning its signed files and running .283 maintenance restored a fresh
  independent 1.1.10 report on the same card.
  [Verification receipt](../verification/2026-11-29-windows-3.2.283-lab.md)

- **3.2.282 Lab** The retained VM491 .205 operation still lacks a worker lock, completion or confirmed process-launch outcome. Its missing Support service remains unresolved on the original card.
  [Candidate evidence](../verification/2026-11-28-windows-3.2.282-lab.md)

- **Signed .281 dependency checks** Eleven tests on the actual packaged
  Support bytecode verified reboot handling and the receipt for a confirmed
  worker-creation refusal. The two enrolled Lab upgrades started from
  healthy .280 installations. Both retained their cards, reached ACK 3
  and passed actual administrator login through independent Support after
  the upgrade. VM491's original .205 receipt still lacks the worker outcome.
  [Bound code and exact profiles](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Reboot prerequisite on repeat maintenance** A regression with a
  `reboot_required` Support receipt reproduced a misleading
  `support_dependency_recovery_required` result on the same boot.
  Development preserves `support_dependency_reboot_required` when Windows
  reports a pending reboot or still has the boot recorded in the receipt.
  A confirmed later boot with no pending reboot and both capabilities
  installed proceeds to the existing signature verification. Ambiguous
  boot evidence retains the recovery requirement. No branch retries FoD.

- **Original workstation prerequisite** On November 28 a read of
  C1-ARHIT-N's original records found a v2 `servicing` entry from
  November 16 for the OpenSSH Server capability. Its operation directory
  existed and contained zero entries. The Support install result from
  the same second recorded `support_dependency_recovery_required`.
  This matches the retained VM491 symptom. Neither receipt records
  whether Windows rejected process creation.

- **Development fix for a confirmed worker launch failure** Setup wrote
  `servicing` before starting the Windows capability worker. When Windows
  rejected `CreateProcess`, subsequent maintenance kept waiting for a
  worker that had never existed. A Windows Job restriction reproduced
  error 5. Setup now persists the specific launch error on a new operation.
  A subsequent install or uninstall can act on that receipt after validating
  its binding and the empty protected operation directory. A failure after
  process creation, or a failure to persist the result, retains the hold.
  VM491's existing receipt contains no launch outcome and remains unresolved.

- **Status** The precise-prerequisite acceptance passed on the VM491
  source. Restoring SSH on that card still requires authoritative evidence
  for the unfinished .205 servicing operation.
- **Lab evidence** On Windows 10 Pro 19045.6456, VM491's retained .205
  servicing operation had no worker lock, baseline or completion record.
  On Windows 11 Pro 26300.9974, VM492's .280 maintenance run returned
  `support_dependency_changed` after the Microsoft Server FoD was added.
  The installed OpenSSH client and server then had different file versions.
  After the signed same-build cumulative update was reapplied and .280
  ran again, Support 1.1.9 first registered on VM492. An administrator command succeeded
  there and on the separately enrolled Windows 10 control, VM495.
  Recovery of the original VM491 card remains open.
  [Support recovery evidence](../verification/2026-11-28-windows-owner-msi-and-support.md)
- **Observed** C1-ARHIT-N has acknowledged 3.2.277 and reports fresh WSS and
  active-user telemetry. Windows service lookup for `EndpointSupportAccess`
  returned 1060. Console has no current Support report. The existing
  Support installation receipt predates the upgrade and already reported
  `unavailable` with `support_dependency_recovery_required` on the source.
  NACH-ARH-SPEC-3 has a separate source receipt with
  `support_dependency_reboot_required`. Its current prerequisite state
  and any relationship to the MSI incident are unverified.
- **Verify a fix** Qualify an upgrade from a 3.2.205 source with an
  unavailable Support component. Verify that the target either restores the
  expected service and publishes a fresh independent report or records the
  exact remaining prerequisite. Preserve explicit Support access policies.

### Installation-event retry can use the wrong calendar in signed .281

- **3.2.282 Lab** Verified on Windows 10 Pro 19045.6456. Both Thai and Saudi
  .282 minute timers fired without a reboot and delivered one event after a
  real 503. Ordinary same-MSI repair corrected the incumbent Thai timer and
  delivered the original event and the distinct repair event once each.
  [Candidate evidence](../verification/2026-11-28-windows-3.2.282-lab.md)

- **Observed** The signed installer formatted the
  first retry time using the Windows culture of the Setup process. With
  Thai dates the scheduler accepted the year 2569, delaying the minute
  trigger by 543 years. With the Saudi Um Al Qura calendar Windows
  rejected the task definition. In-memory Task Scheduler checks confirmed
  both outcomes and the corrected date on Windows 10 Pro 19045.6456
  and Windows 11 Pro 26300.9974.
- **Status** Development commit `d0b222e2dc` writes the Gregorian
  date with its UTC offset. Same-MSI repair or staged handover can also
  correct an existing verified product task with the Thai year offset.
  The signed .281 predates the fix. The original .205 had no such timer.
- **Qualification** On the next signed candidate, verify a new retry task
  and same-MSI repair of a previously stored Thai boundary. Check the
  timestamp and observe automatic acknowledgement of a pending event.
  [Windows Task Scheduler verification](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#installation-notification-retry-on-non-gregorian-calendars)

### Resumed native ownership can leave an accepted 3.2.205 upgrade on hold

- **Verified on one Lab attempt, VM516/517** After one reboot, the signed
  Lab recovery tool persisted the original Setup exit 21 and its Windows
  exit timestamp in the Observer job. The same .205 operation reached
  accepted sequence 7. The provider committed its installed event once as
  ACK 2, closed the original assignment as `failed / native_failed_target_recovered`
  and released the slot. Readback found zero active Setup, preparation and
  Core slots. The historical provider report remains available alongside
  the operator audit. This result applies to the separate Lab recovery tool.
  [Same-attempt evidence](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#one-interrupted-192-to-205-attempt-on-vm516)

- **Separate Lab recovery tool** A timestamped, attempt-bound script now
  verifies the original exit and adoption, delivers an existing exact
  .205 installation event, and requires its ACK before attempting slot
  release. On VM497 the signed check refused the original job with
  `LAB_OUTER_21_UNVERIFIED`. On VM498 an independent read-only query
  confirmed exactly one committed .205 event and its ACK while the slot
  remained occupied. On the new independent VM508 attempt an ordinary
  restart at `switching` left .192 installed. Setup wrote its diagnostic
  21 before shutdown, but the Observer retained no outer process exit.
  VM509 retained the slot and only the source .192 installation ACK.
  Neither of those two attempts met all three acceptance conditions.
  [Fresh attempt](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#one-fresh-192-to-205-attempt-on-vm508)
  [Build and verification](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#standalone-lab-recovery-for-the-205-target)

- **Interrupted .192 to .205 on VM497** After durable MSI exit 0, Windows
  restarted. The stock recovery task adopted the same operation and
  reached `accepted` sequence 7. The original native completion grant
  retained the MSI owner. The outer Setup exit was unknown, and the
  original assignment remained in `recovery_required / setup_outcome_unknown`.
  More than 180 seconds after the stage was accepted, the provider still
  had ACK 1. One invocation of the signed notification-only mode delivered
  the existing event as ACK 2 on the same card. A separate device-scoped
  observation confirmed advancing UserSensor and activity timestamps
  over 185.726 seconds on the same .205 WSS session.
  [Assignment, ownership and ACK timeline](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)

- **Matched source and terminal snapshots** A read-only comparison verified
  the original Setup launch marker, recovery owner record and exact grant,
  completion, capability, capture and selectors. A subsequent NTFS read
  confirmed the original protected permissions on the stage and the
  operation-root completion. The .205 job last recorded
  `trial` with no outer exit or end time. Its MSI completion retained the
  original owner. A terminal report requiring outer exit 21 remains
  inapplicable to this attempt.
  [Offline snapshot receipt](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#read-only-verification-of-the-source-and-terminal-snapshots)

- **Signed .281 automatic delivery after reboot** The .280 to .281 run on
  VM502/503 began with ACK 1. After reboot the recovery owner finished
  the same operation. The provider automatically acknowledged the existing
  .281 installed event as ACK 2 on the original card. The unknown outer
  Setup exit kept the original assignment on hold.
  [Post-reboot delivery timeline](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#automatic-delivery-after-an-interrupted-280-to-281-upgrade)

- **Earlier Lab evidence checked for .281** VM126 supplied the original direct
  .192-to-.205 qualification and has no retained snapshot. VM143 retains
  a .192 source, VM226 an accepted .205 installation, and VM490 a held
  .205-to-.277 operation. None of these snapshots supplies the exact
  .192-to-.205 adopted operation. The .281 pilots started from .280.
  Seven checks on the frozen .281 lifecycle code verified redelivery and
  acknowledgement against a temporary journal and simulated sender.
  [Installation-event evidence and limits](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Windows device selection** A PostgreSQL regression reproduced a Windows
  Setup picker error when inventory and the latest authenticated agent
  reported different platforms. The development picker now uses the latest
  instance for both platform and Core version, with inventory fallback for
  legacy instances lacking a platform. Direct assignment rejects a known
  non-Windows instance even when a previous Windows Observer is still fresh.
  The same check applies before legacy preparation. If the platform
  changes by the ordinary handoff, the affected preparation is blocked
  individually and other devices continue. Existing recovery retains ownership.
  A November 28 production read found seven Windows and two Linux instances
  on Core .192. Their inventory platform agreed in all nine cases. Only
  the Windows devices reported Setup Foundation .192.

- **Production inventory, November 28 at 06:02 Yekaterinburg** Seven
  nonretired Windows cards had last reported both Core and Foundation
  3.2.192. Only A1-OHTRUD-S1W had an open, unexpired WSS session seen in
  the previous three minutes. Independently, the production database
  retained seven historical .192 to .205 assignments. Six were applied,
  each with one installed event matching the target MSI hash. The seventh
  was A2-OOG-N, described below. The inventory check issued no assignments.

- **Terminal reports, November 28** The signed .205 release records a direct
  .192 qualification on VM126 with `native0_sensor_source_verified`.
  An offline replay used the seven original production terminal reports and
  the current provider handler. Two exact deliveries of each report retained
  its attempt, disposition and timestamps. All 14 deliveries with a changed
  attempt or changed observation count were refused. No audit row was added.
  These checks cover redelivery after the provider has committed the outcome.
  [Signed .205 qualification](windows-3.2.205-production.json)

- **November 28 provider readback** The original A2-OOG-N assignment
  ended with `native_failed_target_recovered`, Core/Foundation .205,
  exit 21 and 182.387 seconds of connected observation. The card has
  two installed-event acknowledgements, sequence 1 for .192 and
  sequence 2 for .277. There is no .205 installed event. The exact
  signed .192 and .205 Setup artifacts contain Observers 1.0.8 and
  1.0.11 respectively. The historical auxiliary's result cannot serve as
  acceptance of the later generic recovery code or its event outbox.

- **Original field record** A read-only check of the exact A2-OOG-N
  attempt confirmed the accepted .205 MSI, outer exit 21, six observations
  and one sensor. The timestamped, signed case-specific helper pins the
  canonical stage and grant digests. The workstation's previous-stage
  archive could not be read on November 28 at 06:05 UTC.
  [Assignment, signed digests and archive location](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#original-field-attempt-with-outer-exit-21)

- **Signed generic Observer** Both .281 packages contain the same signed
  1.0.15 Observer. Its 38 fixture-based recovery checks passed on the
  extracted script, including acceptance of an adopted owner and refusal
  of a mismatched attempt. The signed .205 installer host recorded an
  installation at ordinary finish but omitted that write in its staged
  native continuation. Three checks of the .281 installer host exercised
  creating a missing fact, reusing an existing fact and retaining it on
  refusal. A locally acknowledged event was not sent again.
  The historical .205 event remains absent on A2.
  [Frozen component checks](../verification/2026-11-28-windows-3.2.281-lab.md#installation-event-redelivery)

- **Status** A2-OOG-N recovered through a signed, assignment-scoped auxiliary.
  General handling of adopted ownership remains open.
- **Observed** Over ordinary SSH, the original 3.2.192 to 3.2.205 assignment
  retained exit 21 and its original attempt ID. Native transaction
  `e575a4c7-2d54-4588-aec0-9dfd6ebf4087` started during that attempt on
  November 16. The accepted stage preserved the original owner. The same
  transaction's completed grant identifies the recovery owner on November 17.
  The canonical completion confirms the published MSI, restored startup,
  and the installed product. EndpointAgent is running with fresh WSS and
  active-user telemetry. The original fence and continuation hold are absent.
- **Observed** The signed Observer 1.0.11 requires the completed grant owner
  to equal the original staged owner. Before the scoped auxiliary ran, it
  reported `native_exit_requires_recovery` for this assignment. The protected
  installation-event journal has only the 3.2.192 fact, so there is no
  existing 3.2.205 event to redeliver.
- **Recovery** The signed auxiliary checked the existing Observer's
  registered SID, approved service-reader ACLs, exact accepted stage and
  grant, signed Setup, selectors and all four private identity roles. It
  reused the signed Observer's active-user observation and authenticated
  report. Console accepted the original attempt as
  `native_failed_target_recovered` with exit 21 at 12:00:34 local time.
  Six fresh samples covered 182.387 seconds. The active chain count reached
  zero and the temporary scheduled task was removed. Console then assigned
  3.2.277 to A2-OOG-N at 12:01:34.
- **Verify a fix** On the exact 3.2.192 to 3.2.205 path, interrupt Setup and
  finish the same native operation with a legitimately adopted owner. Verify
  the protected adoption and completion chain and reject a different
  operation, attempt, package or unauthorized owner. Require fresh runtime
  and activity, 180 seconds of observation, and a terminal failed attempt
  that retains exit 21 and frees its slot. Verify that the accepted native
  event is recorded and delivered once without replaying MSI.

### A running Browser Bridge can hold the 3.2.277 upgrade during MSI uninstall

- **Interactive signed .280** On an offline copy of a verified .205 on
  Windows 11 Pro 26300.9974, a single installed Browser Bridge triggered
  the normal Setup dialog asking the user to close Chrome and Yandex
  Browser in all sessions and rerun Setup. Clicking OK returned exit 70.
  The Bridge stayed alive and Windows Installer logged no new event
  during that ordinary invocation.
  [Window and process evidence](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#interactive-browser-warning-from-the-signed-280-setup)

- **Status** The original A2-OOG-N assignment closed after verified source
  restoration. A separate assignment of the same published 3.2.277 applied
  at 14:36:52 local with native exit 0.
- **Observed** On November 27, the 3.2.205 to 3.2.277 assignment
  `b41650b7-2ad2-496b-ae9c-f853bd3b5200` returned exit 21 at 12:05 local
  time. The protected stage remained `switching` for operation
  `9a2cb5b2-e851-4193-a58b-3a4c3a62a605`. The source uninstall fence stayed
  `msi-executing`. Windows Installer logged source removal with status 0,
  followed immediately by event 1038 (deferred reboot, reason 1, files in
  use). Event 1042 closed the same MSI transaction before target installation.
  The source ProductCode was still installed. The target was absent and the
  protected compound history had only the barrier receipt.
- **Cause** Restart Manager identified the installed `EndpointBrowserBridge.exe`
  in session 3 with PID 12252. It had been running since 08:52 local time,
  before the failed upgrade, and still held its MSI-owned executable. The
  staged pre-MSI shutdown covered Tray and UserSensor but omitted Browser
  Bridge. The old MSI API return itself was never written to the protected
  native attempt.
- **Development fix** The staged native attempt now stops the installed
  Browser Bridge before publishing its attempt receipt. The Windows process
  check used two copies of the packaged 3.2.205 Browser Bridge and stopped
  only the copy under the selected Agent directory. The focused suites passed
  432 tests. Qualification of an installer containing this change with an
  active browser remains open.
- **Retained source verified** A signed, read-only probe on A2-OOG-N
  verified 3.2.205 Foundation and Core, the two Core selectors and the
  protected original data capture. It found 3.2.277 absent, Core stopped and
  the historical native outcome unconfirmed. Six live journal hashes agreed
  before and after the probe. The predecessor record for 3.2.205 matches
  its archived Complete marker byte for byte. Its Ready file also matches
  the digest recorded by that marker.
- **Production retry** A signed helper stopped the exact old Browser Bridge
  before and during the switch. It exited when MSI replaced the source
  executable and a target Browser Bridge started. Assignment
  `d819bc62-e207-49e6-8e42-2c3cda6fc261` recorded installation ACK 2,
  182.178 seconds of stable Core, companions and WSS, fresh active-user
  telemetry and preservation of all four private identity roles. Observer
  1.0.13 reported ready with Core and Foundation 3.2.277. Console reported
  zero occupied slots after acceptance. Both assignments used the same
  published artifact. The five temporary tasks were disabled and their
  signed files archived after acceptance.
- **Recovery** The existing SYSTEM recovery task was checked against its
  protected XML digest and signed cached inputs. It ran at 12:08 with the
  MSI execution mutex free and returned 21 after `inspect-compound`.
  The protected stage and fence remained in place. Core and Updater were
  stopped at the last host inspection. An authorized recovery must verify
  and restore the exact source or finish the exact target while retaining
  the original journal and attempt.
- **Source evidence** Signed Setup verified native Foundation and Core
  3.2.205 on Windows 10 Pro 22H2, build 19045.6456. On November 27 at 12:47
  and 12:52, the original Observer fingerprint for all four private roles
  and both pre-upgrade selectors matched. The data capture and compound
  plan were `prepared`. The old uninstall fence was `msi-executing`, the
  target child was `msi-starting`, and the protected original native exit
  was empty. A separate restoration can validate the source using these
  records. Previous MSI End still requires its own authenticated evidence.
- **Verify a fix** On the exact 3.2.205 MSI and Windows 10 Pro 19045.6456,
  keep an ordinary browser connected through Native Messaging while starting
  the update. Check that staged Setup stops the installed Browser Bridge and
  that browser reconnects cannot leave its file busy when MSI removes it.
  Confirm that browsers and unrelated same-name processes remain running.
  On interruption, require a supported source restoration or target
  completion with preserved identity, fresh WSS and user telemetry, and slot
  release. Retain the hold whenever protected evidence remains incomplete.

### Offline Windows 10 lab can fail before the source uninstall callback

- **Product acceptance passed.** On VM490 the original Begin record and
  source MSI log identify the compound transaction and client PID 3936.
  The MSI client returned 1601 some 16 ms after the server logged entry
  into InstallInitialize. Restart Manager, SCM 7031, subsequent client
  activity and End error 5 correlate to the same attempt. The failed End event omits the PID and compound ID.
  The scoped repair restored .205 on that attempt and preserved six
  original journals and the unknown native outcome. VM533 independently
  reproduced the failure. The healthy control on VM538 recorded matching
  Begin and End IDs and the same owner PID in both events.
  [Original restoration](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#verified-source-restoration-on-vm490)

- **Signed .287 regression.** Twelve fixture checks verified the .205
  Browser Bridge image path and ordinary and preflight Setup admission.
  On the same VM533 baseline, .277 produced native 1601 and the .285
  guard returned 70 before MSI. VM490 has verified source
  restoration. The retained audit records do not identify what terminated
  Windows Installer.
  [Signed candidate regressions](../verification/2026-11-29-windows-3.2.287-lab.md#109-1601-and-wss-regressions-on-the-signed-candidate)

- **Service termination attribution.** On both preserved VM490 and VM533
  disks the last Defender Operational and Code Integrity records predate
  the failure. The snapshots contain neither AppLocker execution log.
  No initiating process is identified by these sources.

- **Recovery evidence for 1601.** On VM541, a separate copy of VM533's
  genuine .277 failure, ordinary boot retained 21, all eight sampled
  protected files and the MSI event count. The signed probe verified
  retained .205 with the MSI outcome unconfirmed. Original VM490 has
  separate verified source-restoration evidence. Neither event set
  identifies the process that terminated Windows Installer.

- **Matched native comparison, November 29.** On VM533, an offline clone
  of the .205 Windows 10 Enterprise Evaluation 19045.2006 source,
  ordinary signed .277 Setup reached Windows Installer with the installed
  Browser Bridge open. The service-side Restart Manager logged 351.
  The real MSI client returned 1601 at 12:05:06.265 UTC, followed by
  SCM 7031 at 12:05:06.281122. Outer Setup returned 21. The source product
  and private identity remained, and the unresolved transaction retained
  its recovery task. From the same initial snapshot, signed .285 with
  the same Bridge open returned 70 / `LEGACY_BROWSER_ACTIVE` before MSI,
  and preflight returned ready after the Bridge closed.

- **November 29, original 1601 and worker timing.** The source MSI was
  executing by the 07:53:35.267 UTC `InstallerOwnerPreflight` dispatch,
  about 33.891 seconds before the source-removal MSI client returned 1601.
  Event 1040 at 07:53:35.017 records the outer transaction. The VM shutdown at 07:58:10
  followed the service failure at 07:54:09.158. These times do not reveal
  which process stopped Windows Installer. The wrapper now records the
  source MSI worker's entry UTC, return UTC and monotonic elapsed time
  in the existing pre-abort and final diagnostics. A backward wall-clock
  step and a delayed reader preserve the observed code 1601 and duration.
  Incomplete and faulted calls supply no completed interval.

- **Original 1601, November 29** Eight additional Windows event channels
  on the preserved VM490 snapshot contained zero events in the failure
  window. Sixteen of 20 ETL traces could be decoded. No MSI or Browser
  Bridge process emitted the records found in the two seconds around the
  failure. The service termination is confirmed. Its initiator remains
  unknown. [Snapshot evidence](../verification/2026-11-29-windows-3.2.283-support-login.md#follow-up-on-the-five-historical-issues)

- **3.2.283 Lab** Three substitute-driver checks passed. In the ordinary
  and prepared cases the wrapper persisted MSI 1601 before abort. When the
  metrics directory was unavailable, the original failure was still reported.
  Attribution of the original VM490 service termination remains open.
  [Verification receipt](../verification/2026-11-29-windows-3.2.283-lab.md)

- **3.2.282 Lab** Three checks passed on the wrapper shipped in .282 for a source MSI 1601. They cover retained worker timing and failure handling. The cause of the original Windows Installer service termination is still open.
  [Candidate evidence](../verification/2026-11-28-windows-3.2.282-lab.md)

- **Restart Manager affected applications** Both emitting processes on
  VM490 named only the installed Browser Bridge. The client emitted a
  matching start and end. The service-side emitter had no end record in
  the incident window. The records do not identify Windows Installer as
  a Restart Manager shutdown target or establish who stopped the service.
  [Complete Restart Manager event window](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#source-removal-and-restart-manager)

- **Source MSI diagnostics** The development wrapper records the UTC time
  its worker observed the source MSI return. This allows comparison with
  SCM 7031 even if the owner writes the failure receipt later. The change
  postdates signed .281. The original VM490 result and service event
  remain independently timestamped in their own logs.
  [Source MSI return timing](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#timing-of-the-source-msi-return)

- **Signed prevention on the VM490 source profile** On a fresh offline
  .205 clone of the same Windows build, both .280 and .281 preflights
  returned `LEGACY_BROWSER_ACTIVE` with only the installed Bridge running.
  Both returned `READY_FOR_SETUP_UPGRADE` after it exited normally.
  [Four signed preflight observations](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#signed-preflight-with-a-single-installed-browser-bridge)

- **Matched .277 Lab repeat** On VM499 the retained handle to the Windows
  Installer service process recorded exit `0xC000013A` about 5 ms before
  SCM event 7031. Setup returned 21 and the protected native exit remained
  unknown. VM490 separately recorded the MSI client return 1601. Neither
  receipt identifies who initiated the service termination. The three
  explicit process-termination calls in the .277 wrapper target its
  InstallerHost peer or broker. The MSI transaction abort follows the
  client failure.
  [Service process and event timeline](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)

- **VM490 test harness** The MSI client returned 1601 about 158 seconds
  after the runner started, before its 480-second wait could expire.
  The Browser Bridge survived Setup exit 21 and
  Proxmox began shutdown four minutes after the service stopped. The
  original runner and watchdog evidence excludes a harness timeout or
  VM shutdown. The cause of the service termination remains open.
  [Runner and watchdog evidence](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)

- **Signed .281 wrapper** The shipped wrapper matched the tested Git blob
  byte for byte. Three substitute-driver cases verified its handling of an
  old MSI return of 1601. The cause of the VM490 service termination remains
  open. [Wrapper digest and receipt](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Windows CI coverage** The Linux job skipped the compound wrapper tests
  and the Windows release job omitted their module. Development now selects
  it on Windows. All 20 wrapper scenarios passed locally, including an old
  MSI result of 1601 recorded before abort, a prepared continuation and an
  unavailable diagnostics directory. The tests run the real PowerShell
  wrapper with a substitute native driver. They do not call MSI.

- **Client lifetime** The PowerShell process that called MSI (PID 3936)
  was still writing Windows events more than 30 seconds after SCM 7031.
  The Proxmox task history contains no VM lifecycle operation during that
  interval. The historical collection script omitted error 1601 and
  event 1043. The maintained native wrapper already preserves the MSI
  return value before aborting the compound transaction. What terminated
  the Windows Installer service remains unknown.

- **Follow-up evidence** VM490 System event 7031 records Windows Installer
  terminating unexpectedly at 07:54:09.158152 UTC, in the same millisecond
  that the .205 removal call returned 1601. The original MSI log and
  Application 1040 bind that call to PowerShell PID 3936. Application 1043
  followed about 30 seconds later. What terminated the service remains open.
  [Incident evidence](../verification/2026-11-28-windows-owner-msi-and-support.md)

- **Status** Controlled restoration of .205 on VM490 is verified.
  The signed restoration receipt and the stopped disk agree on the
  original operation, all six archived journal hashes and the
  `rolled-back` stage. Offline registry readback found .205 registered,
  .277 absent and the three product services' startup settings restored.
  Their SID types remained unrestricted in both disk views.
  The earlier `switching` hold remains intact
  in the pre-restoration snapshot. The final outcome of the interrupted
  MSI transaction and what terminated Windows Installer remain unknown.
  [Restoration receipt and disk comparison](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#verified-source-restoration-on-vm490)
- **Observed** An offline full clone of VM226 `primary205-accepted-offline`
  ran the exact published 3.2.277 EXE with its installed 3.2.205 Browser Bridge
  alive. On VM490 the verbose log recorded 1601 at `InstallInitialize` and
  Application event 1043 recorded error 5 while ending the transaction.
  Setup and the watchdog recovery returned 21. The original fence remained
  `msi-starting`. MSI still reported source 3.2.205 installed and target
  3.2.277 absent. VM490 also encountered a file in use. During
  `InstallValidate` Restart Manager identified the installed Browser Bridge
  (PID 3404). Its service-side shutdown request returned 351 after 30.266
  seconds. The MSI client returned 1601 another 16 ms later, before the
  source MSI dispatched `InstallerOwnerEnter`. A2-OOG-N reached source
  removal status 0 and a deferred-reboot event. VM490 Application
  records 666 and 679 report Bridge PID 3404 running with a stop error.
  The cause of the Windows Installer service termination remains open.
  [Original MSI sequence](../verification/2026-11-28-windows-109-1601-and-192-to-205.md)
  [Windows Installer initialization errors](https://learn.microsoft.com/en-us/windows/win32/msi/initialization-errors)
- **Evidence** The VM was shut down with its journals intact. The signed
  Setup output, sanitized MSI log observations and recovery task receipt are
  retained under `/ZFS-main/endpoint-a2-msi-lab-20261127` on `pve1`. The source
  VM226 remained stopped. The signed read-only probe on VM490 verified
  retained 3.2.205 and an unconfirmed native outcome. It preserved all six
  sampled journal hashes and left Core stopped on the detached guest.
- **Verify a fix** Test the 1601 path on a matched source and Windows build.
  Correlate the calling process, Windows Installer service and transaction
  ownership across `InstallInitialize` and End. Confirm controlled source
  restoration using authentic evidence and keep unresolved outcomes held.

### Clean .205 Setup can leave a native continuation before first enrollment

- **Signed .284, Windows 10 Pro** VM531 lost power after successful MSI
  installation and before its first journal or enrollment existed. The
  original protected grant survived. Cached .284 Setup recovered the
  same native transaction offline. Following manual enrollment the
  provider accepted its installed event as ACK 1. Windows 11 VM530
  completed the ordinary .283 to .284 upgrade with ACK 5.
  [Power-cut and update receipts](../verification/2026-11-29-windows-3.2.284-lab.md)

- **Reproduced on .283, fixed in DEVELOP** A process exit immediately
  before the initial installation journal write left the signed .283
  implementation unable to retry. The corrected continuation can finish
  the original transaction's empty journal and retain one event for
  enrollment. The separate-process regression passed on NTFS. The signed
  clean-VM interruption, actual enrollment and single provider ACK were
  subsequently verified on .284. [Reproduction and fix](../verification/2026-11-29-windows-3.2.283-support-login.md#first-installation-journal-initialization-in-develop)

- **3.2.283 Lab** Provisioning now recovers from a transient NTFS sharing
  violation while flushing the directory after binding the original
  installation event. A lost-ACK regression verifies a single provider row. A
  real interrupted first installation before event creation still needs
  acceptance.
  [Verification receipt](../verification/2026-11-29-windows-3.2.283-lab.md)

- **3.2.282 Lab** Six checks on the signed candidate passed. VM518 installed
  .282 and retained one native0 fact for the original transaction. Its normal
  reboot came after fact creation and a denied enrollment request. The
  interruption before the fact and the subsequent provider ACK remain
  unverified on this VM.
  [Candidate evidence](../verification/2026-11-28-windows-3.2.282-lab.md)

- **Development fix** First-install continuation now retains the original
  installed event before releasing its fence. A crash and retry reproduced
  the same unbound event exactly once. Normal Setup then resumed the
  original enrollment after claim approval without another MSI run.
  Verification covers local fixtures. The historical .205 on VM514 predates
  this change.
  [Recovery and enrollment regression](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#first-enrollment-after-a-clean-native-continuation)

- **Observed on VM511** Windows 11 Pro 26300.9974 in Audit Mode ran the
  original signed .205 on a new private Lab provider. Windows Installer
  recorded package success and the product was registered. Setup returned
  21 with `MSI_EVIDENCE_FAILED`, three product services were stopped and
  the provider had zero devices and zero installation acknowledgements.
  Windows reported a pending reboot. Its causal role remains unverified.
- **Recovery on VM514** The stock .205 continuation from the signed
  cache validated the original operation and returned 0. The native
  hold cleared and Core .205 was selected. Windows recorded only the
  MSI transaction settlement check. The provider still had zero devices,
  requests and installation events. The stock .205 continuation exits
  before ordinary Setup acquires the first enrollment claim.
  [Clean install receipt](../verification/2026-11-28-windows-109-1601-and-192-to-205.md#clean-205-installation-before-first-enrollment-on-vm511)

### Ordinary Windows enrollment can submit an incomplete hardware fingerprint

- **Observed on .284** Two requests from the same VM had different
  request-domain fingerprint digests. On the shipped Setup and Provisioner
  modules a timed-out Windows Management Instrumentation query produced a
  partial fingerprint. The original denials have no captured HTTP response.
- **Fixed in DEVELOP** Each Windows enrollment component now independently
  retries transient WMI failures and defers enrollment if it cannot complete
  the query. Successful empty hardware values keep their existing encoding.
  A regression supplies a fresh authorized claim after a failed probe and
  confirms one acknowledgement for the original installation event.
  [Reproduction and verification](../verification/2026-11-29-windows-3.2.284-lab.md)

### Interrupted MSI can leave the source service registered without its service SID

- **3.2.282 Lab** On VM526, an isolated full copy of the genuine failed
  .205 to .279 attempt, a separately signed recovery tool bound to that
  copy and attempt reinstated all three captured SID types. Independent
  SCM readback found
  EndpointAgent and Browser Policy running, with the updater in its
  original Manual/Stopped state. The native exit remained unknown. The
  recovered .205 Core reconnected to its original card. After an ordinary
  local sign-in, the provider received three advancing UserSensor samples.
  At 199.647 seconds after Sensor startup the Observer was ready and the
  sole ACK remained the original ACK 1. The three retained protected
  files had byte-identical security descriptors before and after recovery.
  [Candidate evidence](../verification/2026-11-28-windows-3.2.282-lab.md)

- **November 28 regression** A simulated SID change during the last SCM
  startup configuration write allowed the source restorer to release the
  native barriers. Development now rereads all three service SID types
  after that write. The regression retains both barriers on mismatch
  and verifies that a retry with the original protected SID record can
  finish. The original MSI exit remains unknown. The change follows .280.

- **Status** The source recovered on A2-OOG-N. Console closed the original
  3.2.277 assignment as failed at 14:27:10 local and released its slot.
- **Observed** The signed source restorer verified the installer serialization
  barrier, retained the original journals and restored the committed 3.2.205
  startup record. Browser Policy started, but application record 402838
  showed EndpointAgent failing with WinError 5 while reading
  `installer-state/upgrade.json`. That file's owner, group and DACL matched
  the earlier committed barrier. Its protected DACL granted read access to
  the EndpointAgent service SID. SCM still registered EndpointAgent under
  LocalService, but its `ServiceSidType` value was absent.
- **Recovery** Restored the source package's SCM configuration for
  EndpointAgent, `ServiceSidType=1`, and started the service. The protected
  DACL remained unchanged. Console received a new 3.2.205 Core/Foundation
  WebSocket session on the same device. Browser Policy and Agent Updater
  were also missing their service SID type. Browser Policy initially ran
  without its expected pipe identity and policy returned
  `BROWSER_POLICY_HELPER_UNAVAILABLE`. Restoring both registrations and
  restarting Browser Policy returned policy to `APPLIED`. The updater
  retained its captured Manual/Stopped state. Activity and UserSensor
  reports advanced again. The original native-attempt result remained
  unconfirmed.
- **Verify a fix** Include service SID configuration in the source snapshot
  and readback, alongside service account, executable and start mode. In an
  isolated interrupted-MSI case, exercise service startup with its SID
  missing, repair the exact registration and verify Core and active-user
  telemetry using the existing protected file permissions.

### Console needed a receipt for restoring the source after MSI entered

- **Status** Production accepted this receipt from A2-OOG-N Observer
  1.0.11. The source 3.2.205 completed 182.254 seconds of connected
  observation with stable services, stable companions, an active sensor
  and the four private identity roles preserved.
- **Observed** The existing source-recovery route was for preparation
  cancellation with a known exit 21. It could not represent the protected
  MSI journal whose exit was absent after the original Setup wrapper
  returned 21. A previous selector can also point to an MSI-retained tree
  whose manifest is available through native provenance and absent at the
  ordinary OTA manifest path.
- **Production fix** A separate authenticated receipt keeps the native
  outcome unconfirmed. Console validates the original attempt, exact source
  catalog and target bytes, matching Observer, current WSS and active-user
  telemetry before releasing ownership. The signed A2 auxiliary verified
  both selector trees through native provenance. [Exact production CI](https://github.com/BorisDruzak/endpoint_platform/actions/runs/45971771103)

### 3.2.277 Console qualification does not retain the verified Windows edition

- **.287 Console qualification from stock .205 and .277, November 29.**
  Both source snapshots exist on VM484 with distinct matching VM485
  database checkpoints. VM522 also retains a Windows 11 Pro .205 source
  with an independently rehashed paired database. The frozen .205 and
  .277 Observers (1.0.11 and 1.0.13) send no source MSI digest, Windows
  edition or full OS build. Two isolated checks through the provider's
  ordinary assignment service confirmed that all three fields remain
  empty for these exact source version pairs. These checks used an
  in-memory fixture. Neither transition has a .287 Console qualification
  ID. The earlier native0 on VM542 covers the direct .205 Setup run.
  On VM521 the compatible provider accepted an authenticated hello with
  HTTP 200 from VM520's installed Observer 1.0.16, byte-identical to
  the signed .287 component. It recorded the full Windows profile and
  MSI digest of the actual .283 source on November 29 at 17:13:06 UTC.
  [Release readiness and profile requirements](../verification/2026-11-29-windows-3.2.287-release-readiness.md#production-release-gates)

- **Isolated Console qualification of stock .205 and .277** Both paired
  Lab providers accepted the same signed .287 EXE through the normal
  Console and migrated to `0059_setup_lab_source`. On VM546 the separately
  signed read-only collector verified stock .205, Observer 1.0.11, ACK1
  and Windows EnterpriseSEval 26100.9457. VM547 accepted that signed
  profile over authenticated Console with HTTP 200 and recorded audit
  `270e1d85-53b0-4852-a71e-0de4139eb828`. On VM548 it refused to attest
  .277 because protected upgrade and trial-request files remain alongside
  two accepted staged records. A second signed collector verified the
  completed .277 transaction and then stopped at the service check.
  The .277 Core was stopped. Both clients booted to the login screen.
  Neither transition has a Console qualification UUID at this checkpoint.
  [Source rows and remaining gates](../verification/2026-11-29-windows-3.2.287-release-readiness.md#isolated-legacy-source-trials)

- **Stock .277 closes WSS on an unowned pending command result in Lab.**
  On VM548 the original Core connected and stopped twice. VM549 recorded
  `state_rejected` and `result ownership is unavailable`. Its paired
  database lacked the command, delivery and result rows for the one
  completed local command awaiting acknowledgement. A single normal SCM
  start reproduced the close in 180 ms. The source card retained ACK2.
  Both retained VM485 database dumps were checked for that exact command
  ID; neither contains it. Qualification requires fresh WSS with matching
  command ownership.
  The original field WSS incidents still lack this specific evidence.
  [VM548 evidence](../verification/2026-11-29-windows-3.2.287-release-readiness.md#isolated-legacy-source-trials)

- **Second stock .277 source, same VM548/549 slots.** After archiving
  the failed trial, the paired Windows 10 Pro 19045.6456 source opened
  fresh WSS with its original card and ACK2. Observer 1.0.13 reported
  ready. The signed optical collector verified the source Core, Foundation
  and MSI. The source Windows 10 snapshot was copied while VM491 and VM493
  kept running. The disk-only copy started at the login screen.
  The native .287 candidate is registered. Its separate Console Setup
  release and source challenge still require a valid operator login in
  the restored VM549 realm. Its existing administrator is enabled.
  The .205 and .277 transitions both remain unqualified.

- **Local workstation check, November 29 at 18:14 UTC.** On ADMIN-2
  (Windows IoT Enterprise LTSC 26100.9974, EditionID `IoTEnterpriseS`),
  the exact signed .287 Setup ran `--preflight --quiet` and exited 0 with
  `READY_FOR_SETUP_UPGRADE`. Native verification identified installed
  Core/Foundation .188, with no pending update. One interactive desktop
  and one UserSensor process were present. The EXE and MSI hashes matched
  the frozen release; both Authenticode signatures and timestamps verified.
  Readback after preflight confirmed .188 and a running EndpointAgent.
  This covers local .188 preflight only. At 18:14 UTC the two Lab sources
  still had zero .287 assignments and qualifications. The public local
  receipt `local-admin2-287-preflight.json` has SHA-256
  `8a6be5a151b4f5723b4f446631a888ae6859ee0cebe3ca29f31f835c10ff12ff`.

- **Positive .281 Windows 10 Pro qualification** On VM500, the original
  signed .280 source and signed .281 target ran with an active desktop.
  Console persisted `Professional / 19045.6456` with the exact source
  Core, Foundation and MSI digest after native exit 0, installation ACK 2,
  and six connected samples with one sensor over 182.084 seconds.
  VM495's earlier zero-sensor rejection remains the negative case.
  [Exact qualification and Lab checkpoints](../verification/2026-11-28-windows-3.2.281-lab.md)

- **Signed .281 Lab comparison** Both .280 source cards reached native
  exit 0 and ACK 3. Console qualified the Windows 11 Pro 26300.9974
  profile with one active sensor. Windows 10 Pro 19045.6456 had zero user
  sensors and its qualification request returned HTTP 409.
  [Assignments and qualification](../verification/2026-11-28-windows-3.2.281-lab.md)

- **November 28 qualification check** VM495's .280 assignment completed
  with six samples and zero user sensors. Tests on a disposable PostgreSQL
  database exercised an otherwise complete qualification with fresh health
  and a matching Windows source profile. A zero sensor count in the
  assignment proof caused an authenticated qualification request to return
  HTTP 409. The assignment stayed applied and no qualification or success
  audit was written.

- **Status** Coverage gap observed. Its relationship to the MSI exit is
  unverified.
- **Observed** A2-OOG-N is Windows 10 Pro 22H2, build 19045.6456. Console
  showed a qualified 3.2.277 release and accepted a manual pilot from
  Foundation 3.2.205. The published evidence records Windows 10 Enterprise
  Evaluation for that build. The current qualification table keys the
  proof by release, EXE digest and source Foundation. The live row's
  current proof is linked to an assignment, with no edition or detailed
  build field. [Publication evidence](windows-3.2.277-production.json)
- **Verify a fix** Verify the edition and build of the active proof and the
  devices eligible for ordinary rollout. Compare two devices on the same
  source Foundation and base build with different Windows editions. The
  Console should display the profile actually verified when distinguishing
  qualified delivery from a new pilot.

### Cards with identical inventory names look the same in the Full Setup picker

- **Observed** A read-only query found multiple nonretired Windows cards
  with both the same inventory hostname and the same enrollment display
  name. Full Setup rendered identical option labels. The UUID below the
  list became visible only after choosing a card.
- **Development fix** The options for colliding labels now include their
  full UUID. Regression coverage includes different letter case, repeated
  spaces, missing hostnames and selecting the second card. The assignment
  request carries the UUID of that card.

### Core can lose WSS while Support and Setup Observer keep reporting

- **Product acceptance passed for the reproduced read locks.** On the
  signed .287 Core, an independent SQLite transaction blocked each of
  the two outbox reads. Both cases kept their original TLS 1.3 WSS
  connection and delivered the original result once. Each matching ACK
  was persisted and neither command was re-executed. The missing-table
  control remained terminal. Existing same-card observations on test120
  and VM126 confirm WSS, user activity and the separate Support and
  Observer reports. Their original logs still lack the cause of each
  Core stop.
  [Read-lock and field evidence](../verification/2026-11-29-windows-3.2.287-lab.md#same-session-wss-delivery-under-a-read-lock)

- **Signed .287 regression.** Four TLS 1.3 loopback checks reproduced
  SQLite contention during command start and result commit. Automatic
  reconnection and redelivery produced one acknowledged result per
  scenario. No command ran twice. The field logs on VM126 and test120 do
  not identify the SQL operation or prove that contention caused either
  outage.
  [Signed candidate regressions](../verification/2026-11-29-windows-3.2.287-lab.md#109-1601-and-wss-regressions-on-the-signed-candidate)

- **Ordinary WSS return on signed .286, Windows 11.** On VM530 the
  Console accepted one health collection while the network link was down.
  After the link returned, the same .286 installation completed one
  delivery with one local completion marker and one matching provider
  result. The recovered session continued reporting 199 seconds after
  completion, and the card remained at ACK7. The original System logs
  on VM126 and test120 contained SCM 7024 at all three recorded losses
  and no disk, storage-controller or boot event in those four-minute
  windows. The causes of the original Core exits remain open.

- **Service recovery after the field stops.** Both original machines
  reported SCM 7024 with status 0x20000001. Both historical versions
  used pywin32 311, whose service host reports that exact status after
  its Python entry point raises. On November 29 their SCM settings had three
  one-minute restart actions and disabled recovery for a service that
  reports its own failed stop. This explains how a child exit can leave
  Core offline until another start. The configuration at the time of each
  original failure and the exact SQLite operation are unrecorded.
  [Windows service recovery rules](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag)

- **Installed .285 under real SQLite contention, November 29.** A
  separate read-only transaction on VM495 held a consistent view of the
  live command journal for 32 seconds during a private q279 connection.
  The provider delivered the same inventory command across four short
  WSS sessions and one recovered session. Core and Support kept the same
  process instances. Inventory and network each produced one local
  completion marker and one server result. The recovered session
  maintained heartbeats for over four minutes before orderly shutdown.
  In separate loopback trials the exact .245 and .277 Core modules from
  their signed MSIs exited 1 on both controlled commit failures.
- **Original command IDs.** VM126's own journal retained completed rows
  for the last network and health commands. It had no row for the session
  command the provider delivered before Core exited. On test120 all five
  commands selected from the two incident windows had completed inbox rows.
  Neither device retained those dates in its bounded 128-entry completion
  log. Current inbox state cannot establish the failing SQL statement
  or numeric result at the time of either original shutdown.

- **November 29, original Core stops.** On test120 (.245), two original
  WSS closures were followed by a Core child exit 1 and SCM 7024 within
  1.068 s and 0.544 s. Both Application events point to the launcher's
  generic child-exit check. On VM126 (.277), Application 93833 recorded
  a SQLite `OperationalError` in the connected session 357 ms before
  the provider recorded disconnection. Core exited 1 and SCM recorded
  7024 a further 111 ms later. During the gap Support wrote 792 events.
  The recorded aiosqlite frame is its generic worker dispatch. Neither
  the SQL operation nor the SQLite result code is available.
- **Reproduced journal-write failure.** Six writes on the connected
  command path could propagate `SQLITE_BUSY` as an unhandled Core error.
  They now use the existing reconnect path. Twelve tests held independent
  SQLite locks at transaction entry and commit. Two TLS loopback scenarios
  compared the .284 Core modules against the corrected code. A blocked
  start commit led to zero executions. A blocked result commit after one
  execution produced the durable unknown-outcome result. On reconnection
  the fixture received one result and its matching ACK cleared the outbox.
  Two further checks ran the signed .285 lifecycle through its own
  reconnect loop and confirmed one automatic reconnect in each case.
  This mechanism is reproduced independently of the two historical stops.

- **3.2.283 loopback WSS, November 29** Three real TLS/SQLite cases on
  the shipped Core modules each produced one acknowledged result.
  Both outbox read collisions kept the session. Handshake recovery
  succeeded when the test reopened the connection after contention.
  The original incidents still lack a recorded operation and SQLite result
  sufficient to establish this cause. [Transport evidence](../verification/2026-11-29-windows-3.2.283-support-login.md#follow-up-on-the-five-historical-issues)

- **3.2.283 Lab** On test120 and VM126 the Core service stopped while the
  independent components kept reporting. VM126 recorded a SQLite error.
  Neither field record identifies the operation that failed. In the separate
  reproduced case, a busy SQLite journal interrupted command recovery during
  the handshake. The signed .283 Core reconnects and delivers the durable
  result after the lock clears, without running the command again. Attribution
  of the two field incidents remains open.
  [Verification receipt](../verification/2026-11-29-windows-3.2.283-lab.md)

### 2026-12-03 — повтор обновления Core после Win32 2 через штатный SCM

- Проверены существующая VM484 `endpoint-win11-9457-lab`, SMBIOS `2b6f7508-66e5-4d29-96b1-ba83afc00850`, Windows 11 Enterprise LTSC Evaluation x64 26100.9457 и изолированный vmbr484 без маршрута по умолчанию. SCM запустил пары временных служб Launcher/Updater под LocalSystem. Использованы штатные диспетчеры SCM, защищённое состояние, WindowsUpdater и локальный писатель подтверждения. Тестовые Core 0.1.1 и 0.1.2 находились в отдельном защищённом каталоге. Службы продукта и удалённый доступ не менялись.
- Исходные модули в неподписанных тестовых сборках Python 3.12.16 и PyInstaller 6.22.3 сверены с Git. До `1ffaacea4162201540a414bb3138db7c63fc84ee`, после `55c4944dbe985da31eea2a2549ec063fbd6240bc`. В обеих ветках перед штатным CreateProcess на одну попытку перемещён только образ тестового целевого Core, после вызова возвращены те же байты. Ошибка Win32 2 получена из Windows. Механизмы проверки Core, ACL, остановки SCM и селектора использовали исходную логику.
- До правки при остановленной целевой службе запись той же попытки оставалась `running`. Обновлятор вернул `CORE_STOP_UNVERIFIED`, сохранил pending и transition и оставил выбранную 0.1.2. С правкой запись той же попытки была `stopped`. Обновлятор вернул `rolled_back`, восстановил 0.1.1 и запустил исходный Core через SCM. Штатный обработчик отчёта, получив от локальной оснастки подтверждение, завершил старую операцию.
- Повтор через SCM с новым ID и тем же архивом SHA-256 `49a438793c45951587681d3f34cdc1aa8cf8b73fa0d2e25d6dcfe8475a25d17b` вернул `applied`. Текущая 0.1.2, предыдущая 0.1.1, активные pending и transition отсутствуют. Независимый CIM-запрос подтвердил Running, PID службы 3456 и дочерний Core PID 5480. Защищённое локальное подтверждение совпало с ID операции и попытки. Подтверждение после запуска было частью локальной оснастки. Настоящий Gateway/WSS и подписанный Full Setup в этом испытании не участвовали.
- Подготовительная оснастка сначала создала файлы с владельцем Administrators и остановилась на штатной проверке. После возврата снимка только тестовый процесс создал новые объекты с владельцем SYSTEM. После перезапуска гостя BootIdentifier сохранился, штатная проверка приняла счётчик холодной загрузки 23 → 24 и новую запись журнала. Коррекция ожидания выполнена в контроллере теста, байты обеих проверяемых служб сохранились.
- VM484 возвращена к `develop-cbs-20261202-start` и выключена. Временные ISO и копии на Proxmox удалены, исходный носитель восстановлен, мост пуст, VM485 не запускалась. Proxmox повторил прежнее предупреждение thin pool. Доказательства `r3/verified-build.json`, `r4/trials-status.json`, `r4/verified-scm-retry.json`, `r4/hypervisor-cleanup.log` сохранены в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/scm-core-55c4944`. Журнал прежнего архивированного checkout сохранён в снимке Git `7e0696f9323b6de97f9669009ef5b2bade3d6fd5` и локальной копии `r4/POTENTIAL_ERRORS.archived.md`.
- Проверки точного .196, фактического запуска Support и SSH после задержанного ACK и активного Kaspersky остаются отдельными. В активном каталоге ISO Proxmox для 1607 по-прежнему только уже проверенная Evaluation.

### 2026-12-03 — реальный запуск Support и SSH после отложенного ACK

- В DEVELOP на существующей закрытой паре VM536/537 (Windows 10 Professional 19045.6456 и Gateway/PostgreSQL 0058) использован уже подписанный Full Setup 3.2.295 SHA-256 `5e38801aba74d394acc98189b7c7dfc612d3a73fd9d1243ecd2f0e866f286151`. Изолированный мост vmbr9536 содержал только два интерфейса ВМ. Первая предпроверка HTTPS остановилась из-за выключенного моста после предыдущего возврата. После проверки состава поднят только vmbr9536, TLS проверен штатным CA, маршрутов по умолчанию нет.
- Переход с точной 3.2.205 завершился с native0 за 305,288 с. Для исходного события `7d3d9820-a9cc-5e70-bbaf-b2e2fec59cfa` без точного MSI в лабораторном каталоге зафиксированы три HTTP 409, локальное ожидание ACK, серверный ACK1 и отсутствие Support. После добавления точной скрытой записи в клон каталога штатная задача сама передала событие. Gateway принял один HTTP 200 и ACK2 через 67,741 с после выхода первого Setup. Generation и четыре приватных файла совпали, WSS вернулся. Задача удалилась, Support после ACK ещё отсутствовал.
- После подтверждения `ALREADY_CURRENT` тот же подписанный Setup с `--quiet` вернул 10 `ALREADY_INSTALLED` и установил Support 1.1.14. PID Core, Foundation, селектор, native-журнал ACK2, приватные файлы и исходная квитанция обслуживания v2 сохранились. Событий начала и окончания MSI 1040/1042 в этом интервале ноль. Служба Support подтверждена как Running/Auto/LocalSystem с подписанным `bundled-openssh-v1`. Штатная служба Windows sshd, глобальный порт 22 и правило входящего OpenSSH отсутствовали.
- Реальная команда SSH через изолированный Support-туннель с обязательной проверкой ключа карточки UUID вернула ENDPT-LAB491 и административный токен `laboperator`. Два промежуточных запроса аттестации дождались свежего отчёта туннеля, третий записал `operator_attestation` в 10:23:47 UTC+05. Временная политика закрыта, listener 32000 исчез, свежий отчёт Support показал `connected=false` и отсутствие ошибки, WSS сохранился.
- Проверен ручной штатный повтор уже выпущенного Setup после реального отложенного ACK. Автоматический первый запуск Support в новом подписанном Full Setup остаётся отдельной проверкой. Версии не резервировались, новые подписи и рабочий выкат не выполнялись.
- Исходный ACK1 в парной базе сохранён. Лабораторный клон БД, временные службы, ключи и учётная запись шлюза удалены. VM536 возвращена к `develop-v2-20261202-start`, исходные носители VM536/537 возвращены. Обе ВМ выключены, временный ISO удалён и изолированный мост выключен. Проверяемый итог `verified-delayed-ack-support-ssh.json`, сырые квитанции `native-pending.json`, `same-version-result.json`, `strict-ssh-result.json`, `provider-cleanup-result.json` и `hypervisor-cleanup-result.txt` в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/delayed-ack-support-ssh-536`.

### 2026-12-03 — автозапуск Support после задержанного ACK на выпущенном Setup

- На существующей изолированной паре VM536/537 в режиме DEVELOP испытан опубликованный Windows Full Setup 3.2.295 из `1e026680809a49872f49726b02049a23656ae1d1`, SHA-256 `5e38801aba74d394acc98189b7c7dfc612d3a73fd9d1243ecd2f0e866f286151`. Гость Windows 10 Professional 19045.6456 с исходной 3.2.205. Предпроверка подтвердила подписанный MSI и работающий исходный Core. Мост vmbr9536 содержал только два интерфейса лабораторных ВМ.
- Выполнен один установочный запуск Setup `--quiet`. За 304,219 с получен native0. Для события `b38f71f7-44d6-5319-9952-18f336fad0fd` сначала зафиксированы три HTTP 409, локальное ожидание ACK и ACK1 на сервере. Точная запись MSI добавлена только в скрытый лабораторный каталог. Штатная задача сама передала событие, сервер принял один HTTP 200 и ACK2 через 69,109 с после выхода Setup. Задача доставки завершилась и исчезла. Повторного запуска Setup, ручного запуска задачи или Support не было.
- За 189,961 с после первого локального подтверждения ACK снято 13 наблюдений. Во всех Core работал с тем же PID, приватные файлы и подтверждённый native-журнал сохранились. Служба, процесс, рабочий EXE, конфигурация и отдельная задача запуска Support отсутствовали, хотя подготовленный MSI-файл Support сохранился. Квитанция `support_install_failed` не обновилась. В системном журнале ноль установок службы, в MSI-журнале ноль новых начал и окончаний транзакций, на сервере нет отчёта Support. WSS сохранился.
- На выпущенном 3.2.295 первый запуск Support после позднего ACK для обычного ручного обновления не произошёл. Сверка исходников подтвердила, что доставка ACK на этой версии завершает защищённую очередь. Возобновление Support привязано к подготовленному заданию Console, отдельная задача офлайн-переустановки требует пару removed → installed. Сценарий первого запуска после ручного обновления добавлен в DEVELOP в `f1e379b16d0cc419561f7c49055bdbf3eb1cb7fe`. Испытание точного артефакта с этой правкой остаётся открытым, его задача требует тот же доверенный подписанный Setup. Новых подписей, версии и выката не было.
- Исходный ACK1 в парной базе сохранён. Лабораторный клон БД и службы удалены. VM536 возвращена к `develop-v2-20261202-start`, обе ВМ выключены, временный ISO удалён и мост выключен. Проверяемый итог `verified-auto-support-after-ack.json`, сырые квитанции `watch-result.json`, `provider-after-watch.json`, `provider-cleanup-result.json` и `hypervisor-cleanup-result.txt` в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/auto-support-after-ack-536`.

### 2026-12-03 — комплектация кандидата для автоматического запуска Support

- Канонический `release_plan` сверил точный Windows baseline `1e026680809a49872f49726b02049a23656ae1d1` и чистый DEVELOP-коммит `d3eddd25122437bcbcc9a4ebf360bed1c69b0dd5`. Требуется Full Setup с обновлёнными Core, Foundation, Observer и Support, а для связанных изменений также выделен Gateway/Console без миграций БД. Нераспознанных входов нет. Подписанные байты Observer 1.0.17 для исходных установок сохраняются.
- Центральный реестр обновился до `3d2b1c301f2aa5e3977753e05ee32b33195861bf`. 3.2.296 занята кандидатом ALT. Номер Windows-кандидата определяет штатная резервация после сверки свежих каталогов и инвентаря. Сверены окружение Python 3.12.16 и PyInstaller 6.22.3, действующий локальный сертификат издателя и закреплённый OpenSSH SHA-256 `b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957`.
- Исходная проверенная пара VM536/537 выключена, мост пуст. Приёмка автоматического пути требует точных подписанных байтов кандидата, одного ручного запуска Setup, подлинного позднего ACK, первого запуска Support только через зарегистрированную задачу, фактического SSH и снятия задачи без нового MSI. До согласования QUALIFY сохранён режим DEVELOP. Снятые результаты `windows-build-scope.json` и `stock-and-ledger.json` в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/auto-support-qualification-inputs`.

### 2026-12-03 — подписанный Windows Full Setup 3.2.297 в QUALIFY

- 3.2.297 зарезервирована для Windows x64, запрос `a8624b38-1429-41c8-a821-d5c0f649772e`. Подписанная сборка привязана к `2230f3d1ce832b4c303e09bb845e9b3d0b53695c` на `codex/qualify-windows-3.2.297`. Версии Observer и Support `1.0.18` и `1.1.15`. EXE SHA-256 `fa0d61fac8869ebb0f4db540dd455586783d1d1eedd7e8223f75b78a06102946`, MSI SHA-256 `d6cd9c78bc843bef4063cb2e0d3fc23744461b94b85846dc1268e003fbf42842`. Проверены издатель, доверенная метка времени, полный набор артефактов и MSI ProductCode `{B0F27531-1732-4AD2-8DF4-8C7364CF7EFE}`. Исходные байты кандидата и `qualification-build.json` находятся в `C:/endpoint-platform-wix-build/w297q`.
- В регрессиях исходного SHA прошли 603 теста по Setup, Support, Core, журналу и профилям Windows. Ещё 541 тест проверил дополнительные профили, префлайт, служебные компоненты и контракты. Второй прогон под Python 3.14 вывел предупреждения об устаревших API. Подписанная сборка использовала закреплённые Python 3.12.16 и PyInstaller 6.22.3. Отчёты JUnit `candidate-source-regressions.xml` и `candidate-complementary-regressions.xml` сохранены в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/auto-support-qualify`. GitHub Actions для этого SHA не запускался.
- На существующей VM536 с Windows 10 Professional 19045.6456 и Gateway/PostgreSQL 0058 на VM537 один установочный запуск `--quiet` с точной 3.2.205 вернул native0 за 311,328 с. У события `71fa71c6-c1bf-5e16-bc68-561edea6708c` зафиксированы четыре HTTP 409 и один HTTP 200. Поздний ACK2 принят через 60,611 с после выхода Setup. В базе ровно одно событие с sequence 2, исходные устройство и generation сохранены. Точный MSI появился только в скрытом каталоге лабораторной копии. Назначений Setup и активной политики флота в копии не было.
- До ACK служба отсутствовала. Штатный Setup зарегистрировал `EndpointSupportManualUpgrade-<event UUID>` под LocalSystem с действием на защищённую копию того же подписанного EXE. В двух замерах виден только связанный с событием процесс `--resume-manual-support`. Через 47,663 с после первого замера с локальным ACK служба Support 1.1.15 уже работала в режиме Auto/LocalSystem. В 19 замерах зафиксированы одна установка службы SCM, ноль новых событий начала/окончания MSI, неизменный PID Core, сохранённые приватные файлы и подтверждённый native-журнал. Support проработал с тем же PID ещё 190,310 с, отчёт Gateway здоровый, задачи повтора завершены. Повторного ручного запуска Setup не было. Для сравнения, на 3.2.295 в этом профиле Support отсутствовал и через 189,961 с после ACK.
- SSH проверен отдельной реальной командой через временный Gateway с привязкой публичного ключа к UUID. Попытка с окном ожидания 36 с увидела сброс первого TCP-подключения до аутентификации. При проверке с окном на несколько опросов первый транспорт снова сбросился, следующий автоматически поднял обратный туннель. `ENDPT-LAB491\laboperator` выполнил команду с подтверждёнными правами администратора. Gateway записал подтверждение оператора в 06:21:14 UTC. После проверки закрыты временный доступ и loopback-порт. Свежий отчёт Support подтвердил `tunnel_connected=false`. Обе SSH-проверки использовали один образ и параметры службы Support.
- Пока ACK ожидался и задача повтора была активна, локальная квитанция показывала общий `support_install_failed`. После автоматической установки она перешла в `installed`. Нужна проверка отдельного понятного статуса ожидания ACK. Во время запуска туннеля один промежуточный отчёт содержал `policy_unavailable` при HTTP 200 от маршрута политики. Возможная причина в истечении пятисекундного лимита свежести второй записи GET/POST в очереди при медленном запуске процессов. Это гипотеза. Воспроизведение должно измерить возраст обеих записей и сохранить немедленное закрытие доступа при отзыве. Ошибка преобразования времени в контроллере стенда принимала 3 декабря за 12 марта при проверке свежести отчёта. Контроллер исправлен, свежесть проверена по фактической отметке UTC.
- Для приёмки перед выкатом остаются доказательства штатного назначения Console с активной пользовательской сессией, точная матрица .196 на EnterpriseS 14393.9612 с занятым Browser Bridge и изолированный профиль активного лицензированного Kaspersky. На VM536 работали Core, Browser Policy и Support. Интерактивной сессии не было. Свежий WSS не заменяет образец UserSensor. A2-OOG-S2 пропущен.
- Проверяемый итог `verified-signed297-auto-support.json`, исходные результаты `native-pending.json`, `watch-result.json`, `strict-ssh-first-short-window.json`, `strict-ssh-result.json` и `provider-lease-closed-fresh.json` сохранены в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/auto-support-qualify/lab536`.
- Исходный ACK1 в парной базе сохранён. Лабораторный клон базы, временные службы, учётная запись шлюза и ключи удалены. VM536 возвращена к `develop-v2-20261202-start`, исходные носители восстановлены. Обе ВМ выключены, временный ISO удалён и изолированный мост выключен. Квитанции `provider-cleanup-result.json` и `hypervisor-cleanup-result.txt` сохранены рядом с результатами.

### 2026-12-03 — Console и одиночный рабочий пилот Windows 3.2.297

- Снимок production показал 23 Windows с живым WSS. OOG-S2 обнаружен по точному имени из `inventory_v1` и исключён. `display_name` у части устройств является названием кампании, поэтому отбор по нему был исправлен до любого назначения. Среди оставшихся найден C1-ARHIT-S7 с Windows 10 Professional 19045.6456 и точным исходным MSI 3.2.290 SHA-256 `cc572d641f64b67b2aa320aa5eafca2bd2554c8b48a669809cf445ee72002400`.
- Подписанный Observer 1.0.18 обнаружил пробел в Gateway `43c1a87a286ef4047190ddf3b7c1d2d0470613f1`. В регрессии `hello` с точным профилем вернул HTTP 422, прерванное восстановление с 1.0.18 остановилось с `matching qualified source observer required`. Правка `808695857245185477162801904d25381efc435b` включает 1.0.18 в профиль и допустимое наблюдение при восстановлении, сохраняет 1.0.17 и все проверки доказательств. Исходная сборка Windows `2230f3d1ce832b4c303e09bb845e9b3d0b53695c` и её байты остались прежними. Изменения касаются двух runtime-файлов Gateway и трёх файлов регрессий, миграций нет.
- На правке прошли 232 теста по API, контроллеру, восстановлению, квалификации и контракту, а также 151 тест Console и 19 браузерных E2E. В широком локальном прогоне 4668 прошло, 506 пропущено, четыре падения и 19 ошибок настройки. Два теста сборки прошли при повторе под требуемым Python 3.12. Оставшиеся два падения и 19 ошибок повторены на исходном `43c1a87a286e`. Они связаны с историческим ожиданием списка CUPS-возможностей и недоступными артефактами тестов task13. GitHub Actions для точной сборки Setup 3.2.297 отдельно не выполнялся.
- На существующей изолированной паре VM548/549 восстановлен парный `accepted290-before-reinstall` с точным Windows 10 Professional 19045.6456, Core/Foundation 3.2.290, исходным MSI `cc572d641f64…` и ACK4. Вошёл обычный лабораторный пользователь, работал подлинный UserSensor. Одна штатная Console-задача `37212437-7952-4e62-adc1-104066bad710` для точного EXE завершилась `applied` и native0. Получены ACK5, Observer 1.0.18, Support 1.1.15 и 182,74 с наблюдения с одним UserSensor. Console сохранила квалификацию `5265f2fc-b7f1-4bd5-b90b-705adf7c1184` в лабораторной базе. У стенда схема `0059_setup_lab_source`, у production `0058_setup_windows_profile`. Обе ВМ возвращены к `revised290r5clockverified-20261201` и выключены, временный ISO и подготовительные файлы удалены. Восстановление сверено независимой проверкой Proxmox.
- После отдельного согласия оператора Gateway перешёл на `808695857245185477162801904d25381efc435b`. Архив SHA-256 `85c872404b4da9e7d3e39aa5d9e4ac47b779d73d133f0532e973b24f68c66fa7`. Проверены все 382 члена архива и физический каталог. Сравнение с работающим до перезапуска payload после нормализации окончаний строк показало два ожидаемых изменения runtime. Зависимости по строкам совпали, использовано окружение предыдущего выпуска. Освобождены только копии 3.2.295 из временной выкладки и два файла кеша APT, для каждого сверены байты с сохранёнными оригиналами или владельцем каталога. Сделан и прочитан резервный дамп в `/var/backups/endpoint-platform`, SHA-256 `9743ebcd799d62ca9582f2b082fc4695971ef6fc1ef0d6370252323610afd3b7`. При перезапуске три запроса готовности вернули HTTP 502, затем HTTPS, API и worker подтвердили готовность и новый каталог. Версия схемы 0058 сохранилась.
- Точный Setup зарегистрирован скрытой нативной строкой `bd32cabf-aeb4-4012-a638-677f2f67bfc2` и Console-строкой `c06f57ed-03c0-4496-9dcd-15edded1ea32`. Основной Windows download и параметры default AUTO не менялись. Политика Windows Full Setup revision 26 на паузе. Console подтвердила исходные WSS, hello 1.0.16, MSI `cc572d641f64…`, UserSensor и пользовательскую сессию в состоянии IDLE на C1-ARHIT-S7. Создано одно явное пилотное назначение `f4217f3f-91c5-44cd-ba41-44237ff5b210`.
- C1-ARHIT-S7 принял 3.2.297 с native0, ACK7 и `applied / setup_post_restart_confirmed`. Событие `d1b175e6-7f38-5024-a40a-4fea474ba8da` продолжает ACK6 в том же поколении. Все четыре приватных файла совпали, WSS и UserSensor свежие. Стабильность проверена в шести замерах за 182,549 с с одним UserSensor. Подтверждены готовый Observer 1.0.18 и свежий здоровый Support 1.1.15. Console записала квалификацию `e9f361da-7065-4613-b7b3-6078f714876b` для точного EXE и исходного профиля Professional 19045.6456 / MSI `cc572d641f64…`. Независимое чтение каталога подтвердило её, основной Setup 3.2.290-setup.6, выключенную политику и отсутствие активных заданий. Для 3.2.297 подтверждено ровно одно назначение, у OOG-S2 — ноль.
- Протоколы сохранены в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/user-pilot-3.2.297`. В том числе `lab-console-qualified.json`, `lab-restored-independent-check.txt`, `production-prepare-finish.txt`, `production-cutover-result.txt`, `production-pilot-accepted.json`, `production-pilot-qualification.jsonl` и `production-catalog-after-pilot.json`.

### 2026-12-03 — допуск массовой установки 3.2.297

- Снимок production в 14:33 по Екатеринбургу показал 23 устройства Windows со свежим WSS, включая исключённый OOG-S2. Console оценила 58 карточек всех платформ, без усечения. Готовых назначений было ноль, C1-ARHIT-S7 уже на цели. Единственная действующая квалификация для EXE `fa0d61fac886…` покрывала Windows 10 Professional 19045.6456 с исходным MSI `cc572d641f64…`. Четыре подключённые машины с теми же версией 3.2.290 и сборкой Windows использовали MSI `e92148232583…` из Setup 3.2.290-setup.6. Console вернула `source_not_qualified`. До получения отдельного доказательства назначения не создавались.
- Локально выполнен полный набор тестовых команд Windows release gate под Python 3.12 на исходниках `2230f3d1ce832b4c303e09bb845e9b3d0b53695c`. Отличались только записи журнала. Результат 3 768 passed, 5 skipped, 1 warning. Для этого коммита GitHub Actions не зарегистрирован, API публичного origin возвращает 404 для объекта коммита. Локальный прогон и отчёт JUnit сохранены отдельно от проверки на ВМ.
- На существующей паре VM548/549 восстановлен общий снимок `accepted288-before-acklab`. Проверены Windows 10 Professional 19045.6456, состав изолированного моста vmbr9548, отсутствие маршрутов по умолчанию и доверенный TLS. Подписанный Setup 3.2.290-setup.6 SHA-256 `ea1e34b435e6ec6bae54fffd9f8a9d2b74daa76faf9a9c7f1585da197e75e51b` установил точный исходный MSI `e92148232583…` с native0 за 355,297 с. Получены ACK5, работающий Core и Support 1.1.14, свежие WSS и готовый Observer 1.0.16. После входа обычного лабораторного пользователя появился подлинный UserSensor. Для перехода на 3.2.297 создано одно стендовое назначение `b32787a9-29ab-4b21-9b6b-41df9c0c6908`.
- На стенде в 14:59 получено `applied / setup_post_restart_confirmed` для того же подписанного EXE. Native0, ACK6 в том же поколении, четыре приватных файла совпали, WSS и один UserSensor стабильны в шести замерах за 182,332 с. Подтверждены готовый Observer 1.0.18 и свежий здоровый Support 1.1.15. Console записала квалификацию `25d2b266-9c81-408e-80c2-04cdb70cf457` в отдельную лабораторную базу.
- В 15:00 Console подтвердила профиль A1-OHTRUD-S1W, включая свежие WSS, hello 1.0.16, MSI `e92148232583…`, native ACK3, UserSensor, пользовательскую сессию и здоровый Support 1.1.14. Создано одно рабочее назначение `16f208f7-665b-4eac-8cf4-1c5297fb5cb5` для квалификации этого профиля. До его приёмки действующая политика оставалась на паузе.
- После приёмки стенда VM548 и VM549 возвращены к парному снимку `revised290r5clockverified-20261201` и выключены. Независимое чтение Proxmox подтвердило UUID обеих ВМ, пустой выключенный vmbr9548 и удаление временного носителя и оснастки. Пара сохранена для повторов перехода с точного исходного MSI и воспроизведения позднего ACK на согласованных снимках клиента и базы.
- В 15:11 A1-OHTRUD-S1W дал `applied / setup_post_restart_confirmed`. Подтверждены native0, ACK4 в прежнем поколении, четыре неизменных приватных файла, один подлинный UserSensor и 182,155 с стабильной работы. Свежие WSS, hello Observer 1.0.18 и отчёт Support 1.1.15 подтверждены после завершения. В 15:12 операторская Console сохранила production-квалификацию `a7443e1e-0ec4-4057-af27-627103fb97bf`, действующую до 02.01.2027 15:12 по Екатеринбургу.
- Предпросмотр точного EXE `fa0d61fac886…` в 15:12 показал три готовых устройства, два свободных слота и совпадающие WSS, Setup hello, Windows Professional 19045.6456 и MSI `e92148232583…` для каждой карточки. В Console включена политика 27 для выбранной группы A2-MUNSLU-S1, A2-PRIEMN-S1 и A2-INFAN-N с лимитом две цепочки. OOG-S2 исключён из сохранённого охвата.
- Worker выделил первые два слота A2-MUNSLU-S1 (`a1fc80ee-0042-4166-8982-aed6164b1cd6`) и A2-PRIEMN-S1 (`0c947b45-91ae-4f85-9c37-a7a325e6e707`). A2-INFAN-N ожидал с `capacity_full`. Первичное чтение рабочего каталога показало два пилота `applied`, два новых назначения и ноль назначений на OOG-S2.
- A2-PRIEMN-S1 завершил установку в 15:20:21, A2-MUNSLU-S1 в 15:21:48. На обеих машинах независимо сверены `applied`, native0, точный MSI 3.2.297, ACK4 в прежнем поколении, четыре неизменных приватных файла, свежие WSS, Observer 1.0.18 и Support 1.1.15. На каждой машине подтверждён один UserSensor. Стабильность проверена за 181,595 с и 181,487 с соответственно.
- A2-INFAN-N получил единственное назначение `52281e06-f3db-4fb7-b164-a6839f7bcb54` после освобождения слота. Локальная квитанция попытки `89dc385b-2f40-4913-a7b6-a9ceac8c8325` показала native exit 21, `MSI_EVIDENCE_FAILED`, стадия `switching`. В 15:23:10 старый MSI 3.2.290 вернул 3010 в вызове удаления. Диагностика составной транзакции зафиксировала `abort_msi_result=0` и отсутствие результата End(Commit). Задача и защищённые журналы остались в `recovery_required`, native-попытка целевого MSI остаётся без итогового результата. Код 3010 у старого MSI означает необходимость перезагрузки. Причина запроса перезагрузки и завершённый возврат исходного агента пока не подтверждены. [Коды Windows Installer](https://learn.microsoft.com/en-us/windows/win32/msi/error-codes)
- На A2-INFAN-N через SCM подтверждены остановленные EndpointAgent и EndpointAgentUpdater с типом запуска Disabled и работающий EndpointSupportAccess 1.1.14. Gateway продолжал получать отчёты Support, последнее WSS исходного агента закрылось в 15:22:42. В каталоге остаётся исходное native-событие ACK6. Через SMB прочитаны только рабочие квитанции и задача `EndpointStagedRecovery-be9e8d4d-6d2f-4d9d-b92c-d975d9aa0a0d`, которая включена под LocalSystem на запуске Windows. SHA-256 исполняемого файла задачи в защищённом кеше совпал с точным подписанным EXE. WinRM и RPC журнала событий недоступны, чтение реестра отложенных переименований не состоялось. Причину 3010 нужно установить при разборе нативного журнала. После согласованного перезапуска сверить результат штатной задачи, точный исходный или целевой MSI, сохранность приватной идентичности и стабильные WSS, UserSensor и Support до урегулирования назначения.
- В 15:23:41 новые назначения остановлены через Console, политика 28 на паузе. Удержание A2-INFAN-N и его слот сохранены, Setup и MSI повторно не запускались, ПК не перезагружался, политика Support не менялась. В рабочем каталоге четыре подтверждённых назначения 3.2.297 с учётом двух пилотов и одно удержание. У OOG-S2 назначений нет. Основной опубликованный Windows Setup по-прежнему 3.2.290-setup.6. Остальные сочетания исходных MSI, Core/Foundation, редакции и сборки Windows в эту волну не входили.
- Протоколы сохранены в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/fleet-3.2.297`. Итоги записаны в `production-wave-accepted.json`, `production-fleet-after-pause.json`, `production-infann-client-status.json`, `production-infann-compound-api.json`, `production-infann-hold-latest.json` и `production-infann-recovery-task.json`.

#### A2-INFAN-N после штатного перезапуска 03.12.2026

- По согласованию выполнена одна плановая перезагрузка A2-INFAN-N в 15:33 по Екатеринбургу. Windows Kernel-General 12 (запись 303528) подтвердил загрузку в 15:33:51. Планировщик автоматически запустил сохранённый подписанный Setup с `--recover-staged-update` в 15:33:57 (события 118 и 200). Задача завершилась в 15:34:21 с `0x80070015`, кодом 21 от действия Setup (событие 201, запись 3037975). В нативной диагностике успешно выполнены `inspect-staged-recovery` и `inspect-compound`. Повторных действий MSI после запуска Windows в проверенном окне нет.
- В журнале Windows Installer за исходную попытку событие 1029 (запись 215460) независимо подтвердило запрос перезагрузки при удалении 3.2.290. События 1040 и 1042 связывают начало и конец транзакции с тем же родительским процессом. Они не подтверждают её commit. Диагностика владельца показывает старый MSI 3010, abort0 и отсутствие End(Commit). Код 3010 остался в диагностике владельца. Защищённая запись нативной попытки сохранила `native_exit=null`, поэтому при загрузке `RecoverInterruptedInstall` остановился после проверки составной транзакции. Это соответствует защитной ветви `msi_outcome_unconfirmed` в обёртке Setup. Конкретный файл или условие, вызвавшие запрос перезагрузки, неизвестны.
- Восстановление агента не завершилось. К 15:38 обе записи стадии оставались в `switching` с sequence 2, исходный uninstall-фенс в `msi-executing`, целевой install-фенс в `msi-starting`. Барьер сохранён, нового владельца и успешной квитанции восстановления нет. Четыре приватных файла совпали до и после перезапуска. SCM подтвердил остановку EndpointAgent и EndpointAgentUpdater и запуск EndpointSupportAccess 1.1.14 с новым PID. У Gateway нет нового WSS агента, native ACK6 прежний, назначение 3.2.297 остаётся в `recovery_required`. Последняя явно закрытая временная политика Support сохранена. Запуск Setup/MSI вручную, повторная перезагрузка и снятие удержания не выполнялись.
- Для возврата этого ПК обычное восстановление 3.2.297 исчерпано. Отдельная процедура восстановления требует сначала подтвердить исходную установку штатной проверкой `--inspect-interrupted-source`, затем квалифицировать подписанный инструмент, привязанный к этому ПК и сохранённой операции. Исторический инструмент VM535 привязан к своей машине и попытке. [Стендовый разбор восстановления VM535](../verification/2026-11-29-vm535-source-recovery.md)
- **Исправление для следующего Windows Full Setup.** В составной операции различать `3010` при удалении старого MSI, результат пакета назначения и результат закрытия всей транзакции. Аутентифицированный владелец должен надёжно записывать старый MSI 3010, факт начала или отсутствия вызова целевого MSI, результат abort и требование перезагрузки в один защищённый протокол, привязанный к исходному назначению, двум MSI и попытке. После загрузки по этому протоколу проверять фактическое состояние MSI, завершение транзакции, неизменность селекторов и приватных файлов. При доказанном сохранении источника возвращать исходный Core и настройки запуска служб с квитанцией восстановления. При неполных или противоречивых данных сохранять блокировку и показывать точную причину в Console. Этапы, уже выполненные нативным владельцем, повторно не запускать. Отчёт Windows о перезагрузке и расходящийся код старого MSI не должны давать ложный `native0`, новый ACK или подтверждение установки 3.2.297.
- **Проверка исправления.** Расширить существующий тест `old-reboot` в `tests/packaging/test_compound_wrapper_orchestration.py`, который сейчас проверяет фиксацию 3010 и abort. Добавить проверку устойчивой записи, повторного старта задачи, нулевого числа повторных вызовов пакета, fail-closed при неуспешном abort или повреждённой записи. На изолированной Windows воспроизвести 3010 при удалении исходного MSI, выполнить один перезапуск и проверить восстановление исходного агента либо обоснованное удержание с точным статусом. Для приёмки восстановления нужны точный исходный MSI и неизменная идентичность, свежие WSS, UserSensor и Support, минимум 180 секунд стабильной работы и закрытие назначения с доказательством возврата. Требования зафиксированы для разработки и проверки подписанного Full Setup.
- Доказательства в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/fleet-3.2.297`, включая `production-infann-system-boot-events.json`, `production-infann-startup-task-events.json`, `production-infann-post-reboot-owner-phases.jsonl`, `production-infann-native-msi-events.json` и снимки до и после перезапуска.

### 2026-12-03 — проверка следующего профиля для 3.2.297

- На свежем предпросмотре Console проверены обе страницы, всего 58 карточек всех платформ. Ноль готовы, четыре уже актуальны, пять ожидают, 29 заблокированы и 20 вне охвата. Политика 28 на паузе, один из двух слотов удерживает A2-INFAN-N. У A2-OOG-S2 новых назначений нет. Две действующие квалификации 3.2.297 относятся к Windows 10 Professional 19045.6456 с исходными MSI 3.2.290 `cc572d641f64…` и `e92148232583…`.
- Следующий профиль для проверки — Windows 10 Professional 19045.6456 с Core/Foundation 3.2.295, Observer 1.0.17 и MSI `57d92ae423f3d139f425495bc984070f6b395701e7ee523ce0bee80ead852d74`. В рабочей сети его подтвердили KDN-2 и C1-ARHIT-N. У KDN-2 был свежий здоровый Support 1.1.14. У C1-ARHIT-N отдельная регистрация Support отсутствовала. Точная локальная квитанция от 02.12.2026 подтвердила `support_dependency_recovery_required / worker_lock_missing` для OpenSSH. Нативный итог прежнего servicing из этой квитанции неизвестен. C1-ARHIT-N оставлен вне пилота до проверки штатного восстановления зависимости. Для первого рабочего пилота после стендовой приёмки выбран KDN-2 при условии свежего подтверждения его состояния.
- На существующей изолированной паре VM548/549 восстановлен общий снимок `accepted288-before-acklab`. Проверены UUID, два виртуальных порта частного моста vmbr9548 и SHA-256 исходных подписанных пакетов 3.2.295 и целевых 3.2.297. Гостевой агент кратковременно был недоступен сразу после включения пары, затем оба ответили. Для проверки использованы тот же EXE 3.2.297 и одобренный payload Gateway `808695857245…`.
- Подписанный Setup 3.2.295 SHA-256 `5e38801aba74d394acc98189b7c7dfc612d3a73fd9d1243ecd2f0e866f286151` прошёл preflight и установил точный исходный MSI за 357,425 с. Во время обратного чтения штатный QEMU API отдал терминальную квитанцию один раз, поэтому второй опрос вернул отсутствие PID. Независимые локальная квитанция и канонический ACK подтвердили native0, ACK5 и рабочие Core, Support и Observer 1.0.17. После входа обычного пользователя свежий UserSensor принят лабораторным Gateway. Для 3.2.297 создано одно задание `8ecb82e0-356b-4065-8299-27ccbf2818fe`.
- Лабораторный переход принят как `applied / setup_post_restart_confirmed`. Native0, ACK6 в том же поколении, четыре неизменных приватных файла, Observer 1.0.18 и Support 1.1.15 подтверждены. Один UserSensor и стабильные службы наблюдались 182,247 с. Console записала квалификацию `89168753-08c2-48dc-9f57-30a886340143` в отдельную лабораторную базу.
- Перед рабочим назначением KDN-2 подтвердил WSS, hello 1.0.17, точный исходный MSI, ACK4, активную сессию и здоровый Support 1.1.14. После перезагрузки вкладки Console исчезло сообщение «Сервер временно недоступен», а проверка HTTPS и базы прошла. В 16:07 создано единственное рабочее задание `e1191b80-ca09-4d79-8c21-14773bc7c2d6`. Политика 28 осталась на паузе, удержание A2-INFAN-N сохранилось.
- После приёмки обе ВМ возвращены к `revised290r5clockverified-20261201` и выключены. Независимая сверка Proxmox подтвердила парный снимок, отсутствие временного ISO и пустой выключенный vmbr9548. Пара сохранена для проверок точных переходов и воспроизведения позднего ACK на согласованных снимках клиента и базы.
- KDN-2 завершил переход с 3.2.295 на 3.2.297 03.12.2026 в 16:24:21 (+05:00). Console и рабочая база подтвердили `applied / setup_post_restart_confirmed`, native0, ожидаемый MSI `d6cd9c78bc843bef4063cb2e0d3fc23744461b94b85846dc1268e003fbf42842`, ACK5 в том же поколении и сохранение четырёх приватных файлов. За 182,820 с наблюдения были стабильны службы и компоненты. После установки подтверждены WSS, hello Observer 1.0.18, свежие данные активного UserSensor и отчёт Support 1.1.15 без ошибки. Квалификация рабочего профиля `dd2f1aa5-5cdb-44e5-bc1f-3eefbc4aefe4` действует до 02.01.2027 16:26:45 (+05:00).
- Повторный предпросмотр всех активных устройств проверил 58 карточек. Пять уже на 3.2.297, пять ожидают, 27 заблокированы и 20 вне охвата. Console допустила по профилю только C1-ARHIT-N. Назначение удержано из-за ранее зафиксированного `worker_lock_missing` и отсутствия независимого отчёта Support. Этот случай добавляет рабочее подтверждение раздела [о незавершённом обслуживании Support](#recovered-setup-can-leave-the-independent-support-service-unavailable). В новой версии проверить сценарий с защищённой квитанцией servicing и отсутствующим lock. При доказанном завершении возобновлять проверку штатным способом и подтверждать Support и фактическую SSH-команду на той же карточке. При неизвестном результате удерживать операцию и показывать точную причину в Console, сохраняя исходные данные для восстановления. Повторный запуск обслуживания при неизвестном результате исключён.
- Рабочая сверка в 16:27 показала пять `applied` и одно `recovery_required` по 3.2.297. Удержание A2-INFAN-N занимает один из двух слотов. По A2-OOG-S2 новых назначений нет. Политика 28 на паузе, в основном каталоге Windows указан `3.2.290-setup.6`.
- Доказательства в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/fleet-3.2.297-from295`, включая `production-canary-accepted.json`, `production-295-qualification.json`, `production-fleet-after-pilot.json`, `production-catalog-after-pilot.json`, `c1-arhit-n-source-support.json`, `lab-console-accepted.json` и `lab-restored-independent-check.txt`.

### 2026-12-03 — восстановление OpenSSH на C1-ARHIT-N перед 3.2.297

- 3.2.295 принят 02.12 с native0 и ACK4. Core и Observer 1.0.17 остаются на связи на той же карточке `26265897-26ac-44e8-8542-b0bb427b3ff2`. SCM подтвердил отсутствие `EndpointSupportAccess` и `sshd`, а Gateway не имеет регистрации Support для этой карточки. Системный OpenSSH Client присутствует, файл `sshd.exe` отсутствует. Подготовленный установщиком компонент Support имеет действительную подпись Endpoint Platform и доверенную отметку времени.
- Защищённая запись `os-servicing.json` от 16.11 принадлежит SYSTEM, имеет v2 `servicing` и относится только к OpenSSH Server FoD. Каталог операции `87416e43c4f94ccaaa2908fca8bb7b73` пуст. В нём нет `worker.lock`, исходной записи работника или подтверждения завершения. Принятый 02.12 Setup 3.2.295 отдельно записал `support_dependency_recovery_required / worker_lock_missing`. Как именно завершился запуск старого работника, по доступным данным неизвестно.
- Журнал Windows Kernel-General и `bootstat.dat` подтвердили ту же загрузку от 06.11.2026, которая указана в записи обслуживания. Для такого случая подписанный 3.2.295 допускает изолированный OpenSSH из своего пакета только после новой загрузки и проверки отсутствия активного Windows servicing, ожидающей перезагрузки, глобального SSH и входящего правила. Поэтому предыдущая установка сохранила исходную квитанцию и оставила Support недоступным. Известного незавершённого MSI на этой карточке нет. Локальный этап 3.2.295 имеет состояние `accepted`, а задание на Gateway — `applied`.
- Оператор согласовал перезагрузку на 21:00 (+05:00). На операторском ПК подтверждена готовность одноразовой задачи `Endpoint-C1-ARHIT-N-reboot-20261203-2100`. Она проверяет UUID, точный исходный MSI, состояние Setup и неизменность квитанции OpenSSH, а после запроса сверяет событие новой загрузки Windows. Проверка раннего запуска штатным Windows PowerShell вернула `outside_approved_window` до вызова перезагрузки. Задаче требуется активная сессия оператора. При пропуске окна она не запускается. Скрипт и сырые события Windows находятся в защищённом `%LOCALAPPDATA%/EndpointOperatorMaintenance-C1-ARHIT-N-20261203`. Выполнение перезагрузки, восстановление Support и установка 3.2.297 пока не подтверждены. До перезагрузки доступен SMB, а штатные удалённые WinRM, WMI и Task Scheduler не ответили на проверки. Подписанный Setup 3.2.295 для штатного повторного запуска после новой загрузки проверен по опубликованному SHA-256 и Authenticode.
- Код подписанного 3.2.297 уже различает `servicing_reboot_not_observed` и `worker_lock_missing`. Для приёмки на этом ПК проверить сохранение исходной квитанции, отсутствие повтора FoD, первый отчёт Support и реальную команду SSH на исходной карточке. Доказательства расследования находятся в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/c1-arhit-n-openssh`.

### 2026-12-03 — продолжение 3.2.297 на точных профилях Windows

- Сверены рабочая база и политика 28. К началу этой проверки пять назначений 3.2.297 имели `applied`, одно (`A2-INFAN-N`) — `recovery_required`. Политика на паузе, один из двух слотов свободен. A2-OOG-S2 исключён. C1-ARHIT-N ждёт согласованного окна перезагрузки.
- Первым выбран постоянный тестовый ENDPT-W10-192, VM126 на pve1, UUID SMBIOS `d8834c9a-5f03-4ae0-abb9-6efaa6b4a44e`, карточка `7ef51b73-670c-433b-a8e8-a299533c4193`. Windows 10 Enterprise Evaluation `19045.6456`, исходные Core/Foundation 3.2.295, MSI `57d92ae423f3d139f425495bc984070f6b395701e7ee523ce0bee80ead852d74`, ACK15. WSS, hello 1.0.17, рабочие Agent и Support 1.1.14, свежий отчёт UserSensor и процесс в интерактивной сессии проверены. В 17:15 Console назначила тот же подписанный Setup 3.2.297, задание `3f4190bb-a115-40e9-9e8a-1b81ef8eacab`.
- Для Windows 11 IoTEnterpriseS 26100.9974 с тем же точным MSI 3.2.295 подтверждена прежняя тестовая карточка DESKTOP-9ST5HO2 `c87eaa22-4fd1-4830-bc11-88142afda87e` по локальному UUID, MSI, свежим WSS, hello, UserSensor и Support. По следующему поручению она сохранена на 3.2.295 для отдельного подписанного выпуска. A2-IAO и A2-MUNSLU-N подтверждают тот же точный исходный профиль и ждут его квалификации для 3.2.297. Отдельная карточка ADMIN-2 относится к операторскому ПК, на котором запланирована задача перезагрузки C1-ARHIT-N.
- Карточка Windows 11 EnterpriseS `26100.9974` DESKTOP-2EVR855 имеет готовый исходный Setup 3.2.290 и действующую квалификацию до 3.2.295. Свежего UserSensor на ней пока нет, гостевой QEMU API недоступен. MUNSLU-S2 имеет отдельную редакцию EnterpriseS с 3.2.295, для которой пока нет принятого результата 3.2.297. Лицензированная изолированная матрица старого A2-TERBEZZAM (3.2.196, EnterpriseS 14393.9612) отсутствует. Рабочие серверы со старыми версиями Observer требуют отдельной проверки источника и назначения.
- В 17:25:22 (+05:00) VM126 достигла `applied / setup_post_restart_confirmed`. Подтверждены native0, MSI 3.2.297 `d6cd9c78bc843bef4063cb2e0d3fc23744461b94b85846dc1268e003fbf42842`, ACK16 в том же поколении, четыре неизменных приватных файла, один UserSensor и 182,865 с стабильной работы. В 17:26:24 локальная квитанция подтвердила активацию Support 1.1.15. Продолжавший отвечать Support 1.1.14 сменился новым отчётом 1.1.15 в 17:26:25. SCM подтвердил Auto/Running и совпадающий SHA-256 подготовленного и активного образа. Свежие WSS, Observer 1.0.18 и UserSensor подтверждены. Квалификация `c72d05c5-6ff5-4d89-a8f2-18dad8276c94` действует до 02.01.2027 17:26:58 (+05:00).
- Последний предпросмотр Console проверил 58 карточек. Единственная формально готовая — C1-ARHIT-N, которая ждёт восстановления Support. Две карточки помечены актуальными в снимке предпросмотра, 12 ожидают готовности, 23 заблокированы и 20 вне охвата. В базе подтверждены шесть `applied` и одно `recovery_required` по 3.2.297, политика 28 на паузе, ноль назначений для A2-OOG-S2 и DESKTOP-9ST5HO2. Доказательства в `C:/endpoint-platform-wix-build/windows-next-journal-fixes/fleet-3.2.297-other-devices`.

### 2026-12-03 — подписанный Windows Full Setup 3.2.298 и диагностика на DESKTOP-9ST5HO2

- Команды `https.head` и `peripheral.summary` с контрактами перенесены из `36f1b4325f843548e29ba38f7a2f9a20462f8276` на исходник Windows Setup 3.2.297 `2230f3d1ce832b4c303e09bb845e9b3d0b53695c`. Планировщик выбрал Full Setup x64. Зарезервированная версия 3.2.298 привязана к чистому коммиту `2b7b23618cf9e9eb1b29a4a9e8883bdd6d899348`, запись `856a545f-fe4e-4629-a4b5-3545e09a8d11`. Исходник установщика и развёрнутые серверные компоненты не менялись.
- Подписи EXE и MSI действительны, с отметкой времени. SHA-256 `EndpointAgentSetup-3.2.298-x64.exe` — `b98ce83275cc66231c5cd060a5df13fd4a4a21f60c87a663352c4f882a5cc061`. SHA-256 `EndpointAgent-3.2.298-x64.msi` — `2845dc9f5e51833b4c7d3034ddb0ebe26a1aaabefcfdd59a574cf7782b26aa38`. Каталог содержит закрытый кандидат `c9ffc061-3f76-4118-a046-9edc350f6232` и запись доставки `4211d9b4-1df3-4abd-b627-1e949c6e9565`. Регистрация кандидата сохранила состояние AUTO и оставила политику 28 на паузе.
- Единственная цель — тестовая pve1/VM100 `DESKTOP-9ST5HO2`, `192.168.101.120`, карточка `c87eaa22-4fd1-4830-bc11-88142afda87e`, UUID SMBIOS `e9aa6f83-bece-40f6-aefe-53d61da5a675`. Исходный профиль Windows IoTEnterpriseS 26100.9974, Core/Foundation 3.2.295, MSI `57d92ae423f3d139f425495bc984070f6b395701e7ee523ce0bee80ead852d74`, ACK16, Observer 1.0.17, Support 1.1.14. До назначения проверены административный SSH по закреплённому ключу хоста, действительная подпись кэшированного исходного MSI, свежие WSS, hello и UserSensor. Подписанный EXE кандидата вернул `READY_FOR_SETUP_UPGRADE`, выход 0. Console создала назначение `898957e3-243c-4441-b803-b50af37eeaa8` на тот же UUID.
- В 18:14:33 (+05:00) назначение получило `applied / setup_post_restart_confirmed`. Нативный результат 0, Core/Foundation 3.2.298, ACK17 связан с прежним ACK16 того же поколения, сохранены регистрация и четыре приватных файла. Наблюдение длилось 187,166 с, подтверждены свежий Gateway WSS, один UserSensor с пользовательской телеметрией, Observer 1.0.18 и новый отчёт Support 1.1.15. SCM подтвердил `EndpointAgent` и `EndpointSupportAccess` в Auto/Running и штатный режим `EndpointAgentUpdater` в Manual/Stopped. Переход между версиями MSI занял 68,401 с, от назначения до `applied` — 786,278 с по квитанциям Windows и провайдера.
- Команды выполнены процессом установленного Core. SHA-256 `pc_agent.exe` совпал со сборкой: `4e383868fa1b270e73eddc473d960f185c7b520865c3fa47b77c7514ee3a76c9`. На `helpdesk.sosnadmin.local` команда `https.head` получила HTTP 308 с проверкой TLS. `peripheral.summary` с `kind=display` вернула один дисплей и ноль проблем PnP. DNS вернул `192.168.100.19`, TCP/443 доступен, исходный IP `192.168.101.120`, прямой маршрут `192.168.100.0/23` через Ethernet. Команды `dns.resolve`, `tcp.connect`, `route.get` и независимая проверка средствами Windows дали согласованные результаты.
- Console сохранила квалификацию `92a367d2-e8f4-47d2-9847-affdecf8cc30` до 02.01.2027 18:16:41 (+05:00) для точного EXE и исходного профиля 3.2.295 на IoTEnterpriseS 26100.9974. Итоговая проверка базы подтвердила одно назначение 3.2.298 на указанную VM, ноль назначений на другие устройства, закрытую загрузку кандидата и политику 28 на паузе.
- Доступность из карточки Helpdesk проверена отдельно от установки. На рабочем Gateway ревизии `1cc841539357` есть оба контракта, но переменные `ENDPOINT_NETWORK_PRIMITIVES_ENABLED` и `ENDPOINT_PERIPHERAL_PRIMITIVES_ENABLED` отсутствуют в окружении службы, а их значения по умолчанию — `false`. Путь самостоятельных операций исключает обе команды, а путь модулей проверяет эти флаги. Команды через рабочую карточку не запускались. Состояние конкретного рецепта Helpdesk осталось непроверенным. Для будущей сквозной приёмки нужен согласованный модульный рецепт и разрешение соответствующих возможностей на провайдере с контрольным запуском на отдельном тестовом обращении.
- Штатные тесты Windows и контрактов дали 4038 успешных проверок и 4 пропуска. По финальным изменениям дополнительно прошли 32 целевые проверки. SonarQube не получил отчёт покрытия, поэтому Quality Gate по новому покрытию не пройден. Локальное покрытие трёх модулей — 82%. Semgrep сообщил 11 существующих срабатываний и 4 ошибки разбора в файлах вне изменения. Подпись, приёмка и сырые квитанции сохраняются в `C:/endpoint-platform-wix-build/windows-diagnostic-release-20261203`.
