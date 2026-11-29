# VM535 recovery after launcher error 109

VM535 is the offline Windows 11 Pro 26300.9974 Lab guest from the
`source205-ack1-win11pro` snapshot. During its .205 to .285 trial, Setup
reported Win32 109, returned 21 and retained recovery ownership. In this
controlled trial the owner was interrupted at 12:10:10.1167261 UTC.
The retained process handle gave an exit time of 12:10:10.1322771.
Application record 329 logged Win32 109 with an `ALIVE` sample at
12:10:10.1738077. The historical workstation owner's exit is unknown.
The earlier projection showed a prepared plan, a source uninstall fence
at sequence 2 and a target install fence at sequence 1.
[Original trial](2026-11-29-windows-3.2.286-lab.md#109-on-windows-11-pro-263009974)

## Host storage and preservation

The approved temporary ISO `proxmox-ve-mirror.iso` (1,571,895,296 bytes)
was copied from `/var/tmp/endpoint-proxmox8-lab.YBQygW/` to
`/ZFS-main/endpoint-lab-media-archive/endpoint-proxmox8-lab.YBQygW/`.
The original, the destination and a read through the symlink at the
original path had SHA-256
`d237d70ca48a9f6eb47f95fd4fd337722c3f69f8106393844d027d28c26523d8`.
The system filesystem had 1,570,762,752 bytes available after the move.

Before starting the guest, a private archive on ZFS retained its original
configuration and all four volumes (EFI, Windows disk, vTPM and saved VM
state). The copies were compared byte for byte while VM535 was stopped
with its suspend lock. The archive is
`/ZFS-main/endpoint-lab-archive/vm535-before-supported-resume-20261129`.
An ordinary Proxmox start resumed that saved state, preserving the original
virtual hardware. The guest had no network adapter during inspection.

## Official source inspection

The .285 Setup from the mounted signed artifact completed its standard
inspection with exit 0. The current protected state identified the exact
.205 source as `verified-retained` and the original native outcome as
`unconfirmed`. The source selector was .205. Core, Updater and Browser
Policy were stopped at inspection time.

| Identifier | Value |
| --- | --- |
| Operation | `c753c902-e3db-4740-83d2-4e93bcf2f0a3` |
| Native attempt | `de2e84b5-c294-4b6b-873a-d0f7bf63b593` |
| Compound transaction | `32ce4526-da4e-406c-9037-f4cd2c26fedf` |
| Protected prepared plan, sequence 0 | `e58563272b3e2a2ee301cf5cd7a029a3e87f45c699c82042c8f17b035ad44780` |
| Retained .205 MSI | `689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f` |

## Recovery tool binding

The retained source passed the official inspection before a tool was
signed for this machine and this attempt. Its embedded scope binds the
DMI, operation, native attempt, compound, source SID record, prepared
plan, fences, active barrier and both matching stage records. Scope
SHA-256 was
`812ee8d80988e5a9c6a3acc9e23af0b6c09574e5b3f7a619dbc4ae030adc02f0`.

The existing recovery implementation was built from
`f2b0e165651e74aabbb8d8d38db74a60df362ae1`. All 102 frozen project
modules matched that revision. Its 45 tests passed. The 19,655,912-byte
Lab EXE had SHA-256
`80f40de78d7b19b038fd8d6b81993773b84c92ed098ad41993a5904da899ff7e`,
a valid publisher signature and a timestamp. The read-only ISO had
SHA-256 `778a14c0833afa0696b460434729703805526ad12d7d9baea5099b08ac5ca415`.

The pre-restore read showed the same owner in the stage, attempt and
plan. The selector still referenced the original .205 build. Core,
Updater and Browser Policy were disabled and stopped. The local journal
contained one delivered event, .205 native0 at ACK1. The protected source
SID record was included in the scope.

The signed tool's `check` returned 0 and reported
`verified-retained / unconfirmed`. Protected scope and attempt hashes
were unchanged through the check. One `restore` with the same signed
bytes then returned 0 and reported `launchable / unconfirmed`. Core and
Browser Policy were running. The updater retained its demand-start setting.
The signed tool requested startup of the interactive companions. These
steps ran before VM535 was connected to the private provider. The
canonical JSON digest in the tool's result was
`a2dbf791c7c53367d1da320e2c86161647ca84a6a5d74bba707234d53faf7453`.
The separate file digest above includes the original JSON encoding.

## Independent readback after restore

Both stage records read `rolled-back`, sequence 4, reason
`interrupted_source_restored`. The active parent fence, child fence and
barrier were absent. Six archived records matched the hashes captured
before restore. The durable restoration receipt agreed with the verified
inputs. The four private identity files matched before and after recovery.
The selected Core was still the original .205 revision
`f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649`.

| Service | Before restore | After restore |
| --- | --- | --- |
| EndpointAgent | Disabled, stopped, SID type value absent | Automatic, running, unrestricted SID |
| EndpointBrowserPolicy | Disabled, stopped, SID type value absent | Automatic, running, unrestricted SID |
| EndpointAgentUpdater | Disabled, stopped, SID type value absent | Demand start, stopped, unrestricted SID |

UserSensor and Tray were present in the active session. The only local
installation event remained the original delivered .205 native0 event
`f2bb53f8-961a-529c-9f4b-a672b0152573` at ACK1. The recovery tool
made no MSI package call. Its settlement check used an empty transaction.

### Windows Installer records from the resumed guest

The Application log associates client PID 1440 with the compound transaction
`EndpointFoundation-f0eed133-d665-47d4-8213-03036ecec304`. On the guest's
UTC clock, record 327 (event 1040) opened it at 12:09:56.6494746.
Record 331 (1034) reported status 0 for removal of the .205 product at
12:10:11.3468149. Record 333 (1042) closed the compound at 12:10:15.6069951.
The removal status only covers the source package. The protected journal
still records the original native API outcome as unconfirmed. During the
subsequent recovery, records 348–351 show the two empty settlement checks
and no package actions.

## Reconnection to the historical provider

The private provider used the matching .205 database checkpoint. The
recovered Core reconnected with its original card
`33ba9eaa-6b8f-4b38-a7b6-1a59397db0a6` and generation
`bae3706a-6b4e-5369-a8ac-f44806fc7f12`. The provider opened one WSS
session at 15:13:28.540245 UTC and last saw it at 15:17:58.608647,
270.068 seconds later. The client was detached at 15:18:04.064469.
The provider closed the session at 15:18:28.549779. Observer
1.0.11 reported ready on .205. The provider retained the single original
.205 installation event at ACK1. It recorded no .285 installation.

UserSensor ran in the interactive Windows session. This provider checkpoint
had no effective activity collection policy. It recorded no accepted
activity sample during the original trial, including after normal desktop
interaction.

## Activity policy on the isolated copy

The original provider's terminal database archive had SHA-256
`ea366c7a2e3bae7df98bebfe26f329fffdedbdd729e4a3d6c738fe69dd480656`.
The matching stopped VM535 archive included the Windows, EFI and vTPM
disks and passed complete VMA verification. Its SHA-256 was
`6da07646fc4818e39e53eee0e7da2eecab9f0a5d0f288e906dc30e75a6d07e9c`.
The two archive hashes are recorded together in
`/ZFS-main/endpoint-lab535-paired-205-20261129/pair-binding.json`.
Proxmox restored the archive as VM543 with separate Windows, EFI and
vTPM storage and the original virtual hardware identity. VM535 stayed
stopped without a network adapter. Windows on VM543 booted to ordinary
sign-in. Its read-only BitLocker status showed 100% encrypted with
protection off at the time of this test.

A separate provider database received a temporary Lab operator through
the standard bootstrap before importing the historical rows. Original
administrator, device credential and installation records matched after
import. Both databases started with zero device policy assignments.

At 15:23:32 UTC the operator used the authenticated Console API to
assign Activity policy version 1 to the copied device. It permits
active/idle collection, with foreground application and browser context
disabled. All DLP event categories were disabled. The original provider
kept its previous settings.

The provider acknowledged the device's application of version 1 at
15:33:53 UTC. Stock UserSensor ran in
session 1. After ordinary desktop interaction in Notepad, the provider
recorded the first completed activity observation at 15:34:06.313044.
On the same logical card the active-session projection advanced to
15:34:50.071313 and then 15:37:35.173353, over 208 seconds after the
first observation. The provider received the latter at 15:37:36.399263.
Both projections were `ACTIVE` with browser and foreground fields absent.
One completed collection was counted. These later timestamps come from
the live activity projection. The independent health report showed
a ready listener and UserSensor last seen at 15:36:50.131240.

The copied provider saw .205 on the single WSS session
`59140fab-4dc7-481b-b910-90bc0ecdcb0f` for at least 210.130 seconds
by the final enabled-policy reading. The original generation and single
.205 installation event at ACK1 were preserved. There were no active
update assignments.

Version 2 disabled Activity. The device applied it at 15:37:52.661871 UTC
and the provider acknowledged it at 15:37:53.722087. By 15:39:14 UTC
the same WSS session was still open and the last activity sample,
provider receipt time and completed collection count were unchanged.
The client adapter was detached at 15:39:35 UTC. The provider closed the
session at 15:40:13 and reported zero live sessions. Both temporary
PostgreSQL clusters were stopped. VM523 returned to its stopped
`lab535-provider-start` checkpoint with the original network adapter
on `vmbr9522`. The empty test bridge was removed. The separately
archived VM535 and its matched database retain the original policy state.
The guest's temporary hosts entry was removed and the original bytes and
ACL verified. After checking disk independence and absence of recovery
holds, the disposable VM543 was removed. At 15:42:44 UTC Proxmox had no
VM543, disks or tap for it. The original VM535 configuration was intact.

## Evidence files

The build workstation retains the following receipts under
`C:/endpoint-platform-wix-build`.

| File | SHA-256 |
| --- | --- |
| `four-open-native-20261129/pve1-iso-relocation-receipt.json` | `29d43764d48210c017e1d528fa88f29d1d6b353fea5287168846631d03771178` |
| `four-open-native-20261129/vm535-pre-resume-preservation.json` | `dbd5850aad5de3c3b4a5e8d9cdf7f7e95c696fcf78493407ba8dea666b2d715a` |
| `four-open-native-20261129/vm535-109-cut.json` | `e077390b0565e09caed9d62beb8af34a4e58f5f61a4b49a36090cc1094c5c0bd` |
| `four-open-native-20261129/vm535-resume-official-probe.json` | `47cf935ac28f98bee3c19b9ee6e18276625d27324dc7b63495c6feb31b08105d` |
| `four-open-native-20261129/vm535-offline-source-restoration-verified.json` | `a54a2619f08ba77a8cf4bcbc041da00e57e4799528094a44ba5d6469e1a16686` |
| `four-open-native-20261129/vm535-restore-post-wire.json` | `6475ed39731e5455185e270e1525122172d8f56b19594f8d5ac11ac81b8f91ac` |
| `qualify-vm535-signed-interrupted-source-20261129/signed-file.json` | `f83e3b8e208f54beffa5efa2555af87b6681a3a6a47a0d75ae86a3ed3adfbee7` |
| `qualify-vm535-signed-interrupted-source-20261129/verified-freeze.json` | `3f15986c2b73812d9e210d3d20e0434cfe7ee2b5fa9c7dfb34d9aeb2acd613d5` |
| `four-open-native-20261129/vm535-restoration-windows-msi-events.json` | `8086a3dde9dbbefe303434fa10c9a201cefff3709e95363e139ec950dbbd5e74` |
| `four-open-followup-20261129/vm535-paired-provider/vm535-provider-closed-terminal.json` | `225917973d982fca0ed2fa15466e46b9b13811760311ad10763d19f2e277db36` |
| `four-open-followup-20261129/vm535-paired-provider/vm535-terminal-pair-binding.txt` | `fd55dfbab03422b5b5b3169c90983b8c5d70892a6991dc5d61e0b7198cda9738` |
| `four-open-native-20261129/vm543-canonical-restore.txt` | `d9daf67cd9c4bc76894641e67f8a8934e93c6ea3cdbe00aaeb2b37aa7f5bd362` |
| `four-open-followup-20261129/vm535-paired-provider/lab543-isolated-activity-db-prep.json` | `db4a651b3c40dd1d3d40f3d8b3d1e5a577b6ea0c03ff2451a27746f60031c131` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-canonical-policy-enable.json` | `d7019ef150337b937a107e40c06de60bc4a6dd5031df1b931e23ab6b5f54bdfe` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-provider-before-client-sensor-shape.json` | `443d90cc54f407e88e365e9c4db79a2e3d34d4e3ec3c3f3afc74a11b3083fd86` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-provider-after-desktop1.json` | `444e9a6a3e32472f1a9fee4e8df31006f7ef3c086dabda84ffd3ba7ac6b62888` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-provider-enabled-final-180s.json` | `fab9098ade24cc78a58682b1bf066a99904915dd3deafcdc95373e9798393aab` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-provider-disabled-60s-live-terminal.json` | `8c49ee5af5e4fb81441f2d0ff01cf8f3f1cf2506c24c9e3ef7ec0ac2944e8d49` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-provider-closed-final.json` | `ba5705408e705efcef818d2a2e0de389c6ed7fd423777e69a891bfdab49f28a0` |
| `four-open-followup-20261129/vm535-paired-provider/vm543-activity-verified-summary.json` | `6004f734441ac2ae750b55c083acb7061ef548ea13199bc40f46ff2b5efd4b8e` |
| `four-open-followup-20261129/vm535-paired-provider/vm523-restored-original-state.txt` | `3c31d1945799890ae5ec57a5886d8489884542fc37db32e2f06d688ba0454003` |
| `four-open-native-20261129/vm543-safe-terminal-disposal.txt` | `2fd0dc5b8229d99f34dd0e5a4817b8ca1e93d0f638e40dbe5ea19a7cdee60e9c` |
| `four-open-native-20261129/vm535-109-recovery-and-vm543-activity-acceptance.json` | `c716c37be0f24def729a663ac60ff83100e63766267bce2606e0fa1f02b4b6ea` |
