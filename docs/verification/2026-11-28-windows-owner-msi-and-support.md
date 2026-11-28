# Windows Setup 109, MSI 1601 and independent Support recovery

## Lost launcher pipe on NACH-ARH-SPEC-3

The .205 to .277 attempt on Windows 11 Pro 26300.9974 left a source-removal
fence at `msi-executing`. Event record 1536 recorded Win32 109 during a
launcher read. The protected operation had no native exit. The retained
source and user companions were subsequently restored. The operator
confirmed that the physical PC was powered off during this follow-up.
The production device card had no retained `eventlog.*` operation or
evidence row, and only the original .205 installation acknowledgement.
No paired owner-process exit or crash record was available to correlate.

A local Windows test used a disposable named pipe and a real child
process. A closed server handle produced 109 while its process was still
alive. Closing the handle and then exiting also produced 109. The .280
launcher distinguished both cases through the retained process handle.
The development diagnostic now also records the unsigned owner exit code
when the handle has signalled and the code can be queried. Regression
tests observe the Windows-generated 109 after the peer exits with 0 and
37. The owner-signalled cancellation path retains its original outer
failure and records the signalled process's exit code in its cause. If
Windows refuses the query, the code is omitted. The broker, diagnostic
and native continuation suites passed 202 tests. Neither owner exit value
establishes what Windows Installer returned. The
historical reason for the loss of the pipe remains unknown.
[Windows system error 109](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-)

An additional Windows pipe test exercised the race in which the owner
handle signals first and the pending read completes with 109 before
cancellation. The launcher previously discarded the read result. Its
development event now retains the observed 109 in the exception chain
alongside the signalled owner and available exit code. The same test with
an ordinary cancelled read retained only the owner evidence. No action on
a transaction depends on these diagnostics.

### Original workstation event logs after reconnection

The production device reconnected on November 28. The existing domain
administrator account could read Application and System through the
administrative share. Temporary local copies allowed Event Log to query
the open files and were removed after the checks. All times below are
November 27 UTC.

| Time | Event and correlation |
| --- | --- |
| 06:08:03.891 | Application 1518, MsiInstaller 1040, opened transaction `EndpointFoundation-513208fe-c855-4c16-9070-bb3b073c6375` with client PID 11944. |
| 06:08:07.455 – 06:08:37.907 | Restart Manager records 1523 and 1527 identify the installed Agent directory's `EndpointBrowserBridge.exe`, PID 3352. |
| 06:08:41.653 | MsiInstaller records 1529 and 1530 report source .205 removal status 0 and a deferred reboot for files in use. |
| 06:08:42.002 – 06:08:42.005 | System 7045 records register Endpoint Browser Policy, Endpoint Agent Updater and Endpoint Agent. |
| 06:08:42.069 | Application 1535, MsiInstaller 1042, closes the same named transaction for client 11944. |
| 06:08:42.169 | Application 1536, Endpoint Platform Installer 1001, records Win32 109 in launcher PID 8004 during the transport read. |

Application Error and WER at 06:05 identified `tvnserver.exe`. The
Security log query returned no 4688 or 4689 in the two-minute incident
window. No monitored event established the pipe owner's exit or the
return value delivered by the old-package MSI API. The ordering and the
identified Browser Bridge tie this workstation to the .205 file-in-use
case already exercised with the signed .280 browser guard.

## MSI 1601 on VM490

The original MSI log and the Application and System event logs were read
from the stopped VM's read-only `interrupted-277-verified-hold` snapshot.
The 222,852-byte `MSI2fe7a.LOG` has SHA-256
`c37fa4ac89083e9ec534b4a94ed4c5274465359b3e8f33e85bdfe44c672ef54e`.
The PowerShell client, transaction name, source ProductCode, `REMOVE=ALL`
and upgrade ProductCode match deletion of .205 during the .277 upgrade.

| Time on November 27, UTC | Evidence |
| --- | --- |
| 07:53:35.018 | Application 1040 names the compound transaction and client PID 3936. |
| 07:54:09.142 | The server enters InstallInitialize. The log also records a missing .ipi file and System Restore error 1058. |
| 07:54:09.158 | The MSI client returns 1601. System event 7031, record 316, records Windows Installer terminating unexpectedly at 07:54:09.158152. |
| 07:54:39.205 | Application 1043 records error 5 while ending the transaction. |
| 07:54:39.408 | Setup reports exit 21. The protected native result remains unconfirmed. |

The service termination accounts for loss of the installer service during
source removal. The original Application log has no matching msiexec crash
or WER event in the seven-minute window examined. Neither the .ipi note
nor the later error 5 identifies what stopped the service. The earlier
collector omitted 1601 and 1043 from its filters. For a recurrence, preserve
the complete original log and correlate its transaction name with System
7031 and Application 1040/1043 before drawing conclusions from summaries.
The WER queue and archive had no matching msiexec report. The retained
Security log spans the incident interval without a 4689 process-exit
event. No crash dump was opened. VM490 and its source VM226 stayed powered off.
The archived PowerShell Operational records 1499–1504 still identified
the MSI client PID 3936 at 07:54:39.241–.296 UTC, after SCM 7031 and
MsiInstaller 1043. Proxmox recorded no lifecycle task in that interval.
The source wrapper requests abort only after the earlier API failure.
[Windows Installer initialization errors](https://learn.microsoft.com/en-us/windows/win32/msi/initialization-errors)

## Support on the retained Windows 10 installation

VM491 still runs the signed .280 on its original device card. OpenSSH
Client is installed, Server is absent, SCM has no EndpointSupportAccess
service and port 22 has no listener. The private v2 servicing record was
created during the .205 installation on the previous boot. Its protected
operation directory was created 16 ms later and remains empty. The
signed worker creates a persistent `worker.lock` before recording the
baseline or invoking Windows servicing. The original .205 worker and
the .280 worker match byte for byte and include the same Win32 modules.
Windows PowerShell 5.1 parsed the actual script and accepted its Server-only
input. The command line is below the CreateProcessW limit. The exact point
before durable worker entry at which the original launch stopped is unknown.

The supported continuation requires the original operation's completion
record. Both the native installation and its separate Support journal
remain intact. With permission, the clean Windows 10 control uses a full
clone of VM491's pre-enrollment snapshot on VM495 with its own card. A
successful control measures the clean profile separately from recovery
of VM491's existing installation.

On VM495, DISM installed the Microsoft Windows 10 Server FoD with
`LimitAccess`. All 12 OpenSSH files reported 9.5.4.1. The first two
.205 enrollment requests received approval but the provisioner reported
`PROVISIONER_ENROLLMENTREJECTED`. Their HTTP responses were not retained.
During a third ordinary request, the scoped access log recorded HTTP 201
from the provider at 23:33:17 UTC. Setup returned 0. Console confirmed a
new device, installation sequence 1, a fresh .205 session and a healthy
independent Support 1.1.7 report. The different outcomes do not establish
the cause of the first two denials.

Console assigned the same signed .280 installer used on VM492. The Support
service stayed running while the native transition stopped Core. Setup
finished with native exit 0 and Console received installation sequence 2
on the same card. All four private identity checks passed. The upgraded
Support 1.1.9 reported independently. Through the standard Support helper,
the remote command returned `ENDPT-LAB495\laboperator` and confirmed
administrator membership. Console recorded this attestation at 23:41:55
UTC. The account was already present on the clean guest. There was no
interactive desktop during the recorded guest checks. Console marked the
assignment `applied` at 23:43:52 UTC. Its six samples covered 181.422
seconds with stable services, stable companions, a connection and zero
user sensors. This control supplies Support login evidence. Active-user
release qualification remains outside that evidence.

## Support on Windows 11 Pro 26300.9974

After the .280 native assignment finished, VM492 rebooted normally. The
OpenSSH Server feature was absent. DISM verified applicability and added
the Microsoft Server FoD offline with `LimitAccess`. The OS service
`sshd` stayed Manual/Stopped and the inbound stock rule was disabled.
One signed same-version Setup completed its native check with exit 10 and
wrote a fresh Support result of `support_dependency_changed`. The Windows
component store held the updated client and common components as well as
the base server component. The client executables were 9.5.6.4 and the
server executables were 9.5.0.1. Both groups had valid Microsoft signatures.
The file inventory for the installed KB5132061 lists every one of the
12 x64 OpenSSH executables at 9.5.6.4, including sshd. The unchanged
agent check rejected this observed mixed set before service activation.
[Microsoft KB5132061 file inventory](https://download.microsoft.com/download/d2b8ce92-7b1b-413d-83e3-f6c5cef48d05/5132061.csv)

DISM reapplied the signed checkpoint and same-build cumulative update
with normal applicability checks. It returned 0 at 23:33:45 UTC. The
three server binaries then matched the Microsoft file inventory by SHA-256
and reported 9.5.6.4. Windows reported no pending reboot.

After one same-version .280 maintenance run, Setup returned 10, the
`EndpointSupportAccess` service was Automatic/Running, and Console
received a fresh independent 1.1.9 report. The system `sshd` remained
Manual/Stopped. A temporary policy on the enrolled card authorized the
existing administrator `EndpointLab492`. The standard Support helper
verified both host keys. The remote Windows command returned
`DESKTOP-RCETHU6\EndpointLab492` and confirmed administrator membership.
Console recorded the operator attestation at 23:39:29 UTC and accepted
the subsequent policy disable.

Both test policies were disabled after the respective command. Later
independent reports showed both tunnels disconnected. The gateway
export contained zero leases and neither assigned loopback port was
listening. The temporary operator listener, workstation alias and
isolated management interface were removed.

VM492 and VM495 were shut down after their native work finished. Both
retain a stopped snapshot named `support280-admin-verified`. Their paired
q279 PostgreSQL checkpoint on VM493 is under
`/var/lib/endpoint-lab493-q279/paired-support-20261128`. Its archive
list and checksum were verified. VM491 stayed on with its existing
browser session and protected operation evidence.

## Worker creation failure in development Setup

A restricted Windows Job reproduced a rejected worker launch. Windows
returned error 5 from `CreateProcess` before returning a worker handle.
The prior implementation left a fresh `servicing` receipt outstanding.
The development change persists this specific refusal as a terminal failure.
Later maintenance checks the operation binding, directory protection and
absence of worker evidence before proceeding. An ambiguous launch or
unrecorded outcome still requires recovery. VM491's historical receipt
has no evidence of the cause of its missing worker.

The eight Windows `test_support*.py` modules passed 300 tests and
skipped three. The run includes the legacy v1 uninstall contract, a
rejected new worker, an uncertain launch and a conflicting worker record.

Repeated maintenance also used to obscure a known reboot prerequisite
as a generic recovery requirement. The regression covered an unchanged
boot with OpenSSH Server still absent, Windows reporting a pending reboot
even after a new boot, and the legacy receipt with no boot identifier.
A missing or invalid identifier cannot attest a completed reboot. A valid
later boot with both capabilities installed goes through the original
signature verifier. No test initiated Windows servicing or a reboot.

## Development commits and verification

These local commits follow the signed .280 source on
`codex/windows-setup-legacy-browser-guard`.

| Commit | Subject | Files |
| --- | --- | --- |
| `1e63cb0e7ad6a9c6754e03196ea1e60a3e2d3871` | fix(setup): suppress Windows Installer UI during disk costing | `pc_agent/platform/windows/msi_disk_costing.py`<br>`pc_agent/tests/windows/test_msi_disk_costing.py` |
| `33acc096072d2e19f9490e76a076544d105520ef` | fix(setup): recheck service SIDs before releasing recovery holds | `pc_agent/platform/windows/signed_interrupted_source.py`<br>`pc_agent/tests/windows/test_signed_interrupted_source.py` |
| `b8388bee24601f13dbdb883a73b32798dbdf81a3` | fix(setup): bind Windows fleet admission to the latest agent platform | `endpoint_server/console/fleet.py`<br>`endpoint_server/setup_updates/preparation.py`<br>`endpoint_server/setup_updates/service.py`<br>`tests/server/test_setup_fleet_postgresql.py`<br>`tests/server/test_setup_preparation.py`<br>`webapp/src/FullSetupPage.test.tsx`<br>`webapp/src/SetupFleetPolicy.tsx` |
| `e5f8ebf289cda109f1e7c751a2254dfd507e9952` | fix(console): distinguish duplicate Windows device labels by UUID | `webapp/src/FullSetupPage.test.tsx`<br>`webapp/src/FullSetupPage.tsx` |
| `cc052c411e354a514da483f55c967d9cdd9bf140` | test(setup): verify qualification rejects absent user sensor evidence | `tests/server/test_setup_fleet_policy.py`<br>`tests/server/test_setup_fleet_qualification_api.py` |
| `dbf4a180a77edea4d422678151220b217c721d76` | fix(support): record a rejected capability worker launch | `pc_agent/platform/windows/support_access.py`<br>`pc_agent/platform/windows/support_access_os.py`<br>`pc_agent/tests/windows/test_support_access_os.py`<br>`pc_agent/tests/windows/test_support_os_runtime.py` |
| `4fe510adbecfaafc7224a7e72f860f441f06b4a8` | fix(setup): retain observed pipe and owner exit diagnostics | `pc_agent/platform/windows/installer_launch_broker.py`<br>`pc_agent/platform/windows/installer_phase_diagnostics.py`<br>`pc_agent/tests/windows/test_installer_launch_broker.py` |
| `f06fe7bbc33f7a754dae4e34cedfed93cb2e2820` | fix(support): preserve the reboot prerequisite during maintenance | `pc_agent/platform/windows/support_access_os.py`<br>`pc_agent/tests/windows/test_support_access_os.py` |
| `1bdc296328cb512e8abcdce9983957a8b4e91a09` | docs(setup): record Windows installer and Support recovery evidence | `docs/releases/POTENTIAL_ERRORS.md`<br>`docs/verification/2026-11-28-windows-owner-msi-and-support.md` |

Disk costing and readiness passed 37 tests. Source restoration and the
transaction bridge passed 86. The broker and compound wrapper passed 60
including cancellation, old-package failure and abort. The platform and
qualification checks passed 140 server tests using a disposable local
PostgreSQL instance where required. The Console passed type checking and
145 frontend tests on the repeat run with two workers. An earlier run
timed out in an unrelated module test.

For the final Support run the manifest's exact Microsoft OpenSSH ZIP
was supplied to all eight Windows Support test modules. Its size and
SHA-256 matched the manifest before use. All 311 tests passed, including
the three optional checks for official signatures, packaging and OpenSSH
configuration. The temporary download was removed after verification.

## Ordinary Setup with a conflicting Observer directory

On November 28, a disposable full copy of the stopped VM492 snapshot
`source205-ack1-win11pro` ran the signed .280 installer with `--quiet`.
The guest was Windows 11 Pro 26300.9974 with .205 installed and no network
adapter. The existing target-version directory contained a synthetic
foreign file and explicitly granted write access to a foreign SID.

The first authenticated inspection failed. At 01:37:21.4278433 UTC the
native event recorded `UPDATE_STATE_INVALID` while validating the ACL of
the Observer directory. At 01:37:21.892838 UTC the outer receipt recorded
`INSTALL_FAILED / MSI / MSI_EVIDENCE_FAILED`, exit 21. The harness marked
the run failed because it expected a more specific outer result.

The .205 product was still installed and .280 was absent. EndpointAgent
and EndpointBrowserPolicy retained their running PIDs. EndpointAgentUpdater
remained stopped. The three service SID types, directory ACL, fixture
bytes, timestamps and native journals were unchanged. Four 1033/11707
events preceded the inspection, during costing. No 1040/1042 transaction
event or native installation phase followed. The complete exported
receipt has SHA-256
`f5eaee02163ea07ef55ad951dc754c67bae0cdb1faa098bae7eb2cc6863c8b1d`.
It is retained on pve1 under
`/ZFS-main/endpoint-observer-conflict-preflight-vm496/ordinary-setup-proof`.
The disposal receipt there records orderly shutdown and removal of the
temporary VM496 and its disks. VM492 remained stopped with its original
snapshot available.

In development, the authenticated helper can now distinguish this
specific refusal during the initial inspection. The wrapper passes exit
72, and ordinary Setup records the preflight stage and the Observer
destination reason. Existing recovery or a conflict appearing only in a
later inspection retains its existing failure handling. The code-72
path was verified from source and tests. The focused Windows suites
passed 462 tests, including native phases, recovery, the shared Observer
data directory ACL check, transient read failures and Observer cleanup.
The signed run above used .280.

The follow-up commit changes `packaging/windows/Install-EndpointAgentCanary.ps1`,
`pc_agent/platform/windows/installer_transaction_bridge.py`,
`pc_agent/platform/windows/native_setup_observer.py` and
`pc_agent/platform/windows/setup_entry.py`. Regression coverage is in
`pc_agent/tests/windows/test_native_setup_continuation.py` and
`pc_agent/tests/windows/test_setup_entry.py`. This evidence file and
`docs/releases/POTENTIAL_ERRORS.md` contain the lab result.
