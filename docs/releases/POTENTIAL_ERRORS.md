# Potential errors for a future release

Record an entry when release work or incident recovery exposes a suspected
defect. Include the observed behavior, affected release or upgrade path, and
the verification needed for a fix. Label hypotheses and keep evidence and
status current. Keep credentials, private keys and raw user telemetry out of
this file.

## 2026-11-27 Windows Setup 3.2.277 production wave

### Stale observer directory can retain native recovery ownership

- **Status** Device recovered locally. Product handling remains open.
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

### Older production base can fail before running Windows release tests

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

- **Status** Open. The point where the owner process exited or lost the pipe
  is unverified.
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

- **Status** Open. The affected upgrade and original install prerequisites
  need comparison.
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

### Resumed native ownership can leave an accepted 3.2.205 upgrade on hold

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
  to equal the original staged owner. It continues to report
  `native_exit_requires_recovery` for this assignment. The protected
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

- **Status** Open on the isolated Windows 10 Enterprise Evaluation 19045.2006
  fixture. Scope of the underlying Windows Installer error is unverified.
- **Observed** An offline full clone of VM226 `primary205-accepted-offline`
  ran the exact published 3.2.277 EXE with its installed 3.2.205 Browser Bridge
  alive. On VM490 the verbose log recorded 1601 at `InstallInitialize` and
  Application event 1043 recorded error 5 while ending the transaction.
  Setup and the watchdog recovery returned 21. The original fence remained
  `msi-starting`. MSI still reported source 3.2.205 installed and target
  3.2.277 absent. The lab trial stopped before the A2-OOG-N file-in-use event.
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

### Interrupted MSI can leave the source service registered without its service SID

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
