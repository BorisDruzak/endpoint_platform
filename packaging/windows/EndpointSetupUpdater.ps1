[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Install','Run')][string]$Mode)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:ClientVersion='1.0.17'
$script:Publisher='4D4C23389F5FF77BC4EB32044761019EAE8FB776'
$script:Origin='https://endpoint.sosnadmin.local'
$script:ProgramFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$script:ProgramData=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$script:AgentRoot=Join-Path $script:ProgramFiles 'Endpoint Platform\Agent'
$script:AgentData=Join-Path $script:ProgramData 'Endpoint Platform\Agent'
$script:InstallerState=Join-Path $script:ProgramFiles 'Endpoint Platform\installer-state'
$script:ClientRoot=Join-Path $script:ProgramFiles 'EndpointPlatformSetupUpdater'
$script:StateRoot=Join-Path $script:ProgramData 'EndpointPlatformSetupUpdates'
$script:TaskName='EndpointSetupUpdater'

function Assert-System {
 if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18'){throw 'system_required'}
}
function New-ClientMutexSecurity {
 $security=[Security.AccessControl.MutexSecurity]::new();$security.SetAccessRuleProtection($true,$false)
 foreach($sid in @('S-1-5-18','S-1-5-32-544')){
  $security.AddAccessRule([Security.AccessControl.MutexAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
 }
 return $security
}
function Assert-NoReparse([string]$path){
 $full=[IO.Path]::GetFullPath($path);$part=$full
 while($part){if(Test-Path -LiteralPath $part){if((Get-Item -LiteralPath $part -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'unsafe_reparse_path'}};$parent=[IO.Path]::GetDirectoryName($part);if($parent -eq $part){break};$part=$parent}
}
function Assert-AdministrativePath([string]$path){
 Assert-NoReparse $path
 $acl=Get-Acl -LiteralPath $path
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'unsafe_owner'}
 foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($ace.AccessControlType -ne 'Allow' -or $ace.IdentityReference.Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'unsafe_administrative_acl'}
 }
}
function New-AdministrativeDirectory([string]$path){
 Assert-NoReparse $path
 if(!(Test-Path -LiteralPath $path)){
  $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
  foreach($sid in @('S-1-5-18','S-1-5-32-544')){
   $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
  }
  [IO.Directory]::CreateDirectory($path,$acl)|Out-Null
 }
 Assert-AdministrativePath $path
 if(!(Get-Acl -LiteralPath $path).AreAccessRulesProtected){throw 'unprotected_administrative_root'}
}
function Initialize-FileEvidence {
 if('EndpointSetupFileEvidence' -as [type]){return}
 Add-Type -TypeDefinition @"
using System;using System.IO;using System.Runtime.InteropServices;using System.Security.Cryptography;using Microsoft.Win32.SafeHandles;
public static class EndpointSetupFileEvidence {
 [StructLayout(LayoutKind.Sequential)] public struct Info { public uint Attributes;public System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string p,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file,out Info info);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetKernelObjectSecurity(SafeFileHandle handle,uint requested,byte[] descriptor,uint length,out uint needed);
 public static string Read(string path){
  if(!path.StartsWith(@"\\?\"))path=@"\\?\"+path;
  using(var file=CreateFile(path,0x80000000,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)){
   Info before,after;if(file.IsInvalid||!GetFileInformationByHandle(file,out before))throw new IOException("private_open_failed");
   if((before.Attributes&0x410)!=0||before.Links!=1||before.SizeHigh!=0||before.SizeLow>65536)throw new IOException("private_file_unsafe");
   uint required;GetKernelObjectSecurity(file,7,null,0,out required);if(required<20||required>65536)throw new IOException("private_security_unavailable");
   byte[] sd=new byte[required];if(!GetKernelObjectSecurity(file,7,sd,required,out required))throw new IOException("private_security_unavailable");
   using(var stream=new FileStream(file,FileAccess.Read))using(var hash=SHA256.Create()){
    string digest=BitConverter.ToString(hash.ComputeHash(stream)).Replace("-","").ToLowerInvariant();
    if(!GetFileInformationByHandle(file,out after)||before.Volume!=after.Volume||before.IndexLow!=after.IndexLow||before.IndexHigh!=after.IndexHigh||before.Links!=after.Links||before.Attributes!=after.Attributes||before.SizeLow!=after.SizeLow||before.Write.dwLowDateTime!=after.Write.dwLowDateTime||before.Write.dwHighDateTime!=after.Write.dwHighDateTime)throw new IOException("private_file_changed");
    return before.Volume.ToString("X8")+":"+before.IndexHigh.ToString("X8")+before.IndexLow.ToString("X8")+"|"+before.SizeLow.ToString()+"|"+digest+"|"+Convert.ToBase64String(sd);
   }
  }
 }
}
"@
}
function Initialize-SessionIdentity {
 if('EndpointSetupSessionIdentity' -as [type]){return}
 Add-Type -TypeDefinition @"
using System;using System.IO;using System.Runtime.InteropServices;using System.Security.Principal;
public static class EndpointSetupSessionIdentity {
 [StructLayout(LayoutKind.Sequential)] struct Session { public int Id;public IntPtr Station;public int State; }
 [DllImport("wtsapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool WTSQuerySessionInformation(IntPtr server,int session,int kind,out IntPtr buffer,out int bytes);
 [DllImport("wtsapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool WTSEnumerateSessions(IntPtr server,int reserved,int version,out IntPtr buffer,out int count);
 [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr value);
 public static string RequireQuery(bool success,string value){if(!success)throw new IOException("session_identity_lookup_failed");return value;}
 static bool Exists(int id){IntPtr p;int count;if(!WTSEnumerateSessions(IntPtr.Zero,0,1,out p,out count))throw new IOException("session_enumeration_failed");try{int size=Marshal.SizeOf(typeof(Session));for(int i=0;i<count;i++){var item=(Session)Marshal.PtrToStructure(IntPtr.Add(p,i*size),typeof(Session));if(item.Id==id)return true;}return false;}finally{WTSFreeMemory(p);}}
 public static int[] Sessions(){IntPtr p;int count;if(!WTSEnumerateSessions(IntPtr.Zero,0,1,out p,out count))throw new IOException("session_enumeration_failed");try{if(count<0||count>1024)throw new IOException("session_enumeration_invalid");var ids=new System.Collections.Generic.List<int>();int size=Marshal.SizeOf(typeof(Session));for(int i=0;i<count;i++){var item=(Session)Marshal.PtrToStructure(IntPtr.Add(p,i*size),typeof(Session));if(item.Id>0)ids.Add(item.Id);}return ids.ToArray();}finally{WTSFreeMemory(p);}}
 static string Text(int session,int kind){IntPtr p;int bytes;bool ok=WTSQuerySessionInformation(IntPtr.Zero,session,kind,out p,out bytes);if(!ok)return RequireQuery(false,null);try{return RequireQuery(true,bytes<2?String.Empty:Marshal.PtrToStringUni(p));}finally{WTSFreeMemory(p);}}
 public static string Sid(int session){if(!Exists(session))return null;string user=Text(session,5),domain=Text(session,7);if(String.IsNullOrEmpty(user))return null;return ((SecurityIdentifier)new NTAccount(domain,user).Translate(typeof(SecurityIdentifier))).Value;}
}
"@
}
function Assert-PrivateLeaf([string]$path){
 Assert-NoReparse $path
 $a=Get-Acl -LiteralPath $path
 if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'private_owner_unsafe'}
 $agent='S-1-5-80-1102781572-1373263041-1070489469-7526906-1468061691';$updater='S-1-5-80-327494974-20047353-929432329-1920152597-707704661'
 $name=[IO.Path]::GetFileName($path);$readonly=$name -cin @('device-credential','endpoint-ca.crt')
 $originProtected=($name -ceq 'endpoint-origin' -and $a.AreAccessRulesProtected -and !@($a.Access|Where-Object IsInherited).Count)
 $expected=@{'S-1-5-18'=0x1f01ff;'S-1-5-32-544'=0x1f01ff};$expected[$agent]=$(if($readonly -or $originProtected){0x120089}else{0x13019f});$expected[$updater]=$(if($readonly -or $originProtected){0x120116}else{0x13019f})
 $seen=@{};foreach($ace in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  $sid=$ace.IdentityReference.Value;$rights=[int]$ace.FileSystemRights
  if($seen.ContainsKey($sid) -or !$expected.ContainsKey($sid) -or $ace.AccessControlType -ne 'Allow' -or ($rights -ne $expected[$sid] -and !(!$readonly -and !$originProtected -and $sid -ceq $updater -and $rights -eq 0x130116))){throw 'private_acl_unsafe'}
  $seen[$sid]=$true
 }
 if($seen.Count -ne 4){throw 'private_acl_unsafe'}
 if($readonly -and (!$a.AreAccessRulesProtected -or @($a.Access|Where-Object IsInherited).Count)){throw 'private_readonly_acl_unsafe'}
}
function Get-PrivateSnapshot {
 Initialize-FileEvidence
 $rows=[ordered]@{}
 foreach($name in @('device-credential','enrollment-identity.json','endpoint-origin','endpoint-ca.crt')){
  $path=Join-Path $script:AgentData $name
  if($name -ceq 'endpoint-origin' -and !(Test-Path -LiteralPath $path)){$rows[$name]=$null;continue}
  Assert-PrivateLeaf $path;$rows[$name]=[EndpointSetupFileEvidence]::Read($path)
 }
 return $rows
}
function Compare-PrivateSnapshot($before,$after){
 return [ordered]@{credential=($before.'device-credential' -ceq $after.'device-credential');identity=($before.'enrollment-identity.json' -ceq $after.'enrollment-identity.json');origin=($before.'endpoint-origin' -ceq $after.'endpoint-origin');ca=($before.'endpoint-ca.crt' -ceq $after.'endpoint-ca.crt')}
}
function Read-BoundedJson([string]$path,[int]$maximum=262144){
 Assert-NoReparse $path
 if(!(Test-Path -LiteralPath $path)){return $null}
 if((Get-Item -LiteralPath $path).Length -gt $maximum){throw 'local_json_too_large'}
 return Get-Content -Raw -LiteralPath $path|ConvertFrom-Json
}
function Write-PrivateJson([string]$path,$value){
 Assert-NoReparse $path;Assert-AdministrativePath ([IO.Path]::GetDirectoryName($path))
 $temporary=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp';$bytes=[Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Depth 24))
 $f=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 if(Test-Path -LiteralPath $path){Assert-AdministrativePath $path;[IO.File]::Replace($temporary,$path,[NullString]::Value)}else{[IO.File]::Move($temporary,$path)}
}
function Initialize-AuthenticodeTimestamp {
 if('EndpointSetupAuthenticodeTimestamp' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

public static class EndpointSetupAuthenticodeTimestamp {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
 struct FileInfo { public uint Size; public string Path; public IntPtr Handle, Subject; }
 [StructLayout(LayoutKind.Sequential)]
 struct TrustData {
  public uint Size; public IntPtr Policy, Sip; public uint Ui, Revocation, Choice;
  public IntPtr File; public uint Action; public IntPtr State, Url;
  public uint Flags, Context; public IntPtr SignatureSettings;
 }
 [StructLayout(LayoutKind.Sequential)]
 struct Signer {
  public uint Size; public System.Runtime.InteropServices.ComTypes.FILETIME VerifiedAsOf; public uint CertificateCount;
  public IntPtr Certificates; public uint Kind; public IntPtr SignerInfo;
  public uint Error, CounterCount; public IntPtr Counters, Chain;
 }
 [StructLayout(LayoutKind.Sequential)]
 struct Certificate { public uint Size; public IntPtr Context; }

 [DllImport("wintrust.dll", ExactSpelling=true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 static extern int WinVerifyTrust(IntPtr window,ref Guid policy,ref TrustData data);
 [DllImport("wintrust.dll", ExactSpelling=true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
 [DllImport("wintrust.dll", ExactSpelling=true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data,uint index,[MarshalAs(UnmanagedType.Bool)]bool counter,uint counterIndex);
 [DllImport("wintrust.dll", ExactSpelling=true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
 static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);

 static IntPtr Leaf(IntPtr signer) {
  IntPtr certificate=WTHelperGetProvCertFromChain(signer,0);
  return certificate==IntPtr.Zero ? IntPtr.Zero : ((Certificate)Marshal.PtrToStructure(certificate,typeof(Certificate))).Context;
 }
 public static bool Verify(string path,string publisher) {
  var file=new FileInfo { Size=(uint)Marshal.SizeOf(typeof(FileInfo)),Path=path };
  IntPtr buffer=Marshal.AllocHGlobal((int)file.Size);
  Marshal.StructureToPtr(file,buffer,false);
  var policy=new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
  var data=new TrustData { Size=(uint)Marshal.SizeOf(typeof(TrustData)),Ui=2,Choice=1,File=buffer,Action=1 };
  try {
   if(WinVerifyTrust(new IntPtr(-1),ref policy,ref data)!=0 || data.State==IntPtr.Zero)return false;
   IntPtr provider=WTHelperProvDataFromStateData(data.State);
   if(provider==IntPtr.Zero)return false;
   IntPtr primary=WTHelperGetProvSignerFromChain(provider,0,false,0);
   if(primary==IntPtr.Zero)return false;
   var signer=(Signer)Marshal.PtrToStructure(primary,typeof(Signer));
   if(signer.Error!=0 || signer.CounterCount!=1)return false;
   IntPtr leaf=Leaf(primary);
   if(leaf==IntPtr.Zero)return false;
   // X509Certificate2 implements IDisposable starting with .NET Framework 4.6.
   var certificate=new X509Certificate2(leaf);
   try {
    if(!String.Equals(certificate.Thumbprint,publisher,StringComparison.Ordinal))return false;
   } finally {
    certificate.Reset();
   }
   IntPtr counter=WTHelperGetProvSignerFromChain(provider,0,true,0);
   if(counter==IntPtr.Zero)return false;
   var stamp=(Signer)Marshal.PtrToStructure(counter,typeof(Signer));
   return stamp.Error==0 && stamp.Chain!=IntPtr.Zero && Leaf(counter)!=IntPtr.Zero;
  } finally {
   data.Action=2;
   if(data.State!=IntPtr.Zero)WinVerifyTrust(new IntPtr(-1),ref policy,ref data);
   Marshal.DestroyStructure(buffer,typeof(FileInfo));
   Marshal.FreeHGlobal(buffer);
  }
 }
}
'@
}
function Test-NativeAuthenticodeTimestamp([string]$path){
 Initialize-AuthenticodeTimestamp
 return [EndpointSetupAuthenticodeTimestamp]::Verify($path,$script:Publisher)
}
function Assert-SignedFile([string]$path,[string]$sha){
 Assert-NoReparse $path
 $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($sha -and (Get-FileHash -LiteralPath $path).Hash -ine $sha){throw 'artifact_hash_mismatch'}
  $signature=Get-AuthenticodeSignature -LiteralPath $path
  if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne $script:Publisher){throw 'artifact_signature_invalid'}
  if(!$signature.TimeStamperCertificate -and !(Test-NativeAuthenticodeTimestamp $path)){throw 'artifact_signature_invalid'}
 }finally{$pin.Dispose()}
}
function Register-SetupClientTask([string]$target){
 $scheduler=New-Object -ComObject Schedule.Service;$scheduler.Connect()
 $definition=$scheduler.NewTask(0)
 $definition.Principal.UserId='SYSTEM';$definition.Principal.LogonType=5;$definition.Principal.RunLevel=1
 $definition.RegistrationInfo.Description='Endpoint Platform authenticated full Setup updates and user-session continuity'
 $settings=$definition.Settings
 $settings.Enabled=$true;$settings.ExecutionTimeLimit='PT0S';$settings.MultipleInstances=2;$settings.StartWhenAvailable=$true
 $settings.DisallowStartIfOnBatteries=$false;$settings.StopIfGoingOnBatteries=$false
 $trigger=$definition.Triggers.Create(1)
 $trigger.StartBoundary=[DateTimeOffset]::Now.AddSeconds(15).ToString('yyyy-MM-ddTHH:mm:sszzz',[Globalization.CultureInfo]::InvariantCulture)
 $trigger.Repetition.Interval='PT1M'
 $null=$definition.Triggers.Create(9)
 $action=$definition.Actions.Create(0)
 $action.Path=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
 $action.Arguments='-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy AllSigned -File "'+$target+'" -Mode Run'
 $null=$scheduler.GetFolder('\').RegisterTaskDefinition($script:TaskName,$definition,6,'SYSTEM',$null,5,'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
}
function Install-SetupClient {
 Assert-System;Assert-SignedFile $PSCommandPath $null
 $null=New-ClientMutexSecurity
 $pending=Read-BoundedJson (Join-Path $script:AgentData 'updates\pending_update.json') 16384
 if(!$pending -or $pending.version -cnotmatch '^3\.2\.[0-9]+$' -or [version]$pending.version -lt [version]'3.2.159' -or $pending.archive_type -cne 'zip'){throw 'bootstrap_assignment_required'}
 New-AdministrativeDirectory $script:ClientRoot;New-AdministrativeDirectory $script:StateRoot
 $versionRoot=Join-Path $script:ClientRoot $script:ClientVersion;New-AdministrativeDirectory $versionRoot
 $target=Join-Path $versionRoot 'EndpointSetupUpdater.ps1'
 $pin=[IO.File]::Open($PSCommandPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $sha=(Get-FileHash -LiteralPath $PSCommandPath).Hash;Assert-SignedFile $PSCommandPath $sha
  if(Test-Path -LiteralPath $target){Assert-AdministrativePath $target;Assert-SignedFile $target $sha}else{
   $output=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$pin.CopyTo($output);$output.Flush($true)}finally{$output.Dispose()}
   Assert-SignedFile $target $sha
  }
 }finally{$pin.Dispose()}
 Register-SetupClientTask $target
 Write-PrivateJson (Join-Path $script:StateRoot 'client.json') @{client_version=$script:ClientVersion;script_sha256=$sha;installed_at=[DateTime]::UtcNow.ToString('o')}
}
function Assert-FullSetupSource($p,$release){
 if($p.schema_version -cne 'endpoint_windows_fleet_preflight_v1' -or $p.target_version -cne $release.version){throw 'setup_source_not_supported'}
 if($p.eligibility -ceq 'OBSERVER_DESTINATION_CONFLICT'){throw 'setup_observer_destination_conflict'}
 if($p.eligibility -ceq 'OBSERVER_ARCHIVE_INVALID'){throw 'setup_observer_archive_invalid'}
 if($p.eligibility -ceq 'LEGACY_BROWSER_ACTIVE'){throw 'setup_legacy_browser_active'}
 if($p.eligibility -ceq 'LEGACY_BROWSER_STATE_UNKNOWN'){throw 'setup_legacy_browser_state_unknown'}
 if($p.eligibility -cnotin @('READY_FOR_SETUP_UPGRADE','ALREADY_CURRENT')){throw 'setup_source_not_supported'}
 foreach($value in @($p.foundation.native_verified,$p.core.verified,$p.provenance.verified,$p.services.EndpointAgent.identity_valid,$p.services.EndpointAgentUpdater.identity_valid)){if($value -isnot [bool] -or !$value){throw 'setup_source_unverified'}}
 foreach($value in @($p.pending.active_or_degraded,$p.provenance.conflict)){if($value -isnot [bool] -or $value){throw 'setup_source_recovery_active'}}
 foreach($part in @($p.foundation,$p.core)){
  if($part.version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or [version]$part.version -gt [version]$release.version){throw 'setup_source_newer_than_target'}
 }
 if($p.services.EndpointAgent.state -cne 'running'){throw 'setup_agent_not_running'}
 if($p.eligibility -ceq 'READY_FOR_SETUP_UPGRADE' -and ($p.disk.sufficient -isnot [bool] -or !$p.disk.sufficient)){throw 'setup_disk_not_ready'}
 if($p.eligibility -ceq 'ALREADY_CURRENT'){
  foreach($part in @($p.foundation,$p.core)){if($part.version -cne $release.version -or $part.source_revision -cne $release.source_revision -or $part.package_sha256 -cne $release.msi_sha256){throw 'setup_current_binding_differs'}}
  if($p.core.origin -cne 'msi'){throw 'setup_current_binding_differs'}
 }
 return $p.eligibility
}

function Initialize-ObserverTls {
 if($null -ne [Net.ServicePointManager]::ServerCertificateValidationCallback){throw 'default_os_tls_required'}
 $protocolName='SystemDefault'
 $windows='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
 if((Get-ItemPropertyValue -LiteralPath $windows -Name CurrentBuild -ErrorAction SilentlyContinue) -ceq '14393' -and
    (Get-ItemPropertyValue -LiteralPath $windows -Name EditionID -ErrorAction SilentlyContinue) -ceq 'EnterpriseS'){
  $framework='HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
  if((Get-ItemPropertyValue -LiteralPath $framework -Name Release -ErrorAction SilentlyContinue) -eq 394802){
   # On this 1607/.NET 4.6.2 profile a SystemDefault HTTPS request fails with
   # E_INVALIDARG. TLS 1.2 uses Schannel policy and standard certificate validation.
   $protocolName='Tls12'
  }
 }
 if(![Enum]::IsDefined([Net.SecurityProtocolType],$protocolName)){throw 'default_os_tls_required'}
 $protocol=[Enum]::Parse([Net.SecurityProtocolType],$protocolName)
 try{
  if([Net.ServicePointManager]::SecurityProtocol -ne $protocol){
   [Net.ServicePointManager]::SecurityProtocol=$protocol
  }
 }catch{throw 'default_os_tls_required'}
}
function Initialize-EndpointClient {
 foreach($name in @('device-credential','enrollment-identity.json','endpoint-ca.crt')){Assert-PrivateLeaf (Join-Path $script:AgentData $name)}
 $identity=Read-BoundedJson (Join-Path $script:AgentData 'enrollment-identity.json') 65536
 $script:DeviceId=[guid]::ParseExact([string]$identity.device_id,'D').ToString()
 if($script:DeviceId -cne [string]$identity.device_id -or $script:DeviceId -ceq [guid]::Empty.ToString()){throw 'device_identity_invalid'}
 $originPath=Join-Path $script:AgentData 'endpoint-origin'
 if(Test-Path -LiteralPath $originPath){
  Assert-PrivateLeaf $originPath
  $origin=[IO.File]::ReadAllText($originPath).Trim()
  if($origin -cnotin @('https://endpoint.sosnadmin.local','https://endpoint-staging.sosnadmin.local')){throw 'endpoint_origin_differs'}
  $script:Origin=$origin
 }
 Initialize-ObserverTls
 $raw=[IO.File]::ReadAllBytes((Join-Path $script:AgentData 'device-credential'))
 try{$script:Credential=[Text.Encoding]::ASCII.GetString($raw).TrimEnd([char[]]"`r`n");if($script:Credential -cnotmatch '^[A-Za-z0-9_-]{43}$'){throw 'device_credential_invalid'}}finally{[Array]::Clear($raw,0,$raw.Length)}
 Add-Type -AssemblyName System.Net.Http
 $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false;$handler.UseProxy=$false;$handler.UseCookies=$false;$handler.UseDefaultCredentials=$false
 $script:Http=[Net.Http.HttpClient]::new($handler);$script:Http.Timeout=[TimeSpan]::FromSeconds(30);$script:Http.MaxResponseContentBufferSize=65536
}
function New-EndpointRequest([string]$method,[string]$path,$body){
 if($path -cnotmatch '^/agent/v1/setup-updates/(hello|recommendation|support-install-result|assignments/[0-9a-f-]{36}/(artifact|progress|status))$'){throw 'api_path_invalid'}
 $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($method),[uri]($script:Origin+$path))
 $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:Credential)
 if($null -ne $body){$request.Content=[Net.Http.StringContent]::new(($body|ConvertTo-Json -Depth 18 -Compress),[Text.Encoding]::UTF8,'application/json')}
 return $request
}
function Read-BoundedResponse($response,[int]$maximum=65536){
 if($response.Content.Headers.ContentLength -gt $maximum){throw 'api_response_too_large'}
 $stream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult();$buffer=New-Object byte[] 4096;$output=[IO.MemoryStream]::new()
 try{
  while($true){$read=$stream.ReadAsync($buffer,0,$buffer.Length);if(!$read.Wait(15000)){throw 'api_read_timeout'};$count=$read.Result;if(!$count){break};if($output.Length+$count -gt $maximum){throw 'api_response_too_large'};$output.Write($buffer,0,$count)}
  if(!$output.Length){return $null};return [Text.Encoding]::UTF8.GetString($output.ToArray())|ConvertFrom-Json
 }finally{$output.Dispose();$stream.Dispose()}
}
function Invoke-EndpointJson([string]$method,[string]$path,$body=$null){
 $request=New-EndpointRequest $method $path $body;$response=$null
 try{
  $response=$script:Http.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
  if([int]$response.StatusCode -eq 204){return $null}
  if(!$response.IsSuccessStatusCode){throw ('api_status_'+[int]$response.StatusCode)}
  return Read-BoundedResponse $response
 }finally{if($response){$response.Dispose()};$request.Headers.Authorization=$null;$request.Dispose()}
}
function Assert-SetupRecommendation($value){
 if($value.schema_version -cne 'windows_setup_recommendation_v1' -or $value.device_id -cne $script:DeviceId){throw 'assignment_identity_invalid'}
 $id=[guid]::ParseExact([string]$value.assignment_id,'D').ToString();if($id -cne $value.assignment_id -or $id -ceq [guid]::Empty.ToString()){throw 'assignment_identity_invalid'}
 $r=$value.release
 if($r.schema_version -cne 'windows_setup_release_v1' -or $r.version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or $r.artifact_name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,251}\.exe$' -or $r.size -is [bool] -or $r.size -le 0 -or $r.size -gt 536870912){throw 'setup_release_invalid'}
 foreach($key in @('sha256','msi_sha256','tray_sha256','sensor_sha256')){if($r.$key -cnotmatch '^[0-9a-f]{64}$'){throw 'setup_release_invalid'}}
 if($r.source_revision -cnotmatch '^[0-9a-f]{40}$'){throw 'setup_release_invalid'}
 return $id
}
function Get-JobRoot([string]$assignment){
 if($assignment -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'){throw 'job_identity_invalid'}
 return Join-Path (Join-Path $script:StateRoot 'jobs') $assignment
}
function Save-Job($job){Write-PrivateJson (Join-Path (Get-JobRoot $job.assignment_id) 'job.json') $job}
function Send-Progress($job,[string]$phase,$proof=$null,[string]$safeCode=$null){
 $payload=[ordered]@{attempt_id=$job.attempt_id;phase=$phase;safe_code=$safeCode;proof=$proof}
 $job.report=$payload;Save-Job $job
 $response=Invoke-EndpointJson 'POST' ('/agent/v1/setup-updates/assignments/'+$job.assignment_id+'/progress') $payload
 if($response.assignment_id -cne $job.assignment_id -or $response.attempt_id -cne $job.attempt_id){throw 'progress_ack_differs'}
 $blockedBeforeNative=($phase -ceq 'installing' -and $job.phase -ceq 'verified' -and $job.native_started -ceq $false -and
  $response.phase -ceq 'blocked' -and $response.safe_code -ceq 'windows_profile_qualification_changed')
 if($response.phase -cne $phase -and !$blockedBeforeNative){throw 'progress_ack_differs'}
 $job.phase=$response.phase;$job.report=$null;Save-Job $job
}
function Invoke-SetupArtifactFileOperation([scriptblock]$operation){
 # Retry only Win32 ERROR_SHARING_VIOLATION, and only before native admission.
 # File.Open preserves the numeric cause that Get-FileHash -LiteralPath can hide.
 foreach($delay in @(250,750,1500,0)){
  try{return (& $operation)}catch{
   $cause=$_.Exception
   while($cause -and $cause.HResult -ne -2147024864){$cause=$cause.InnerException}
   if(!$cause){throw}
   if(!$delay){throw 'artifact_file_busy'}
   Start-Sleep -Milliseconds $delay
  }
 }
}
function Get-SetupArtifactHash([string]$path){
 return (Invoke-SetupArtifactFileOperation {
  $inputStream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{(Get-FileHash -InputStream $inputStream).Hash}finally{$inputStream.Dispose()}
 })
}
function Get-SetupArtifact($job,[string]$destination){
 if(Test-Path -LiteralPath $destination){Assert-AdministrativePath $destination;if((Get-Item -LiteralPath $destination).Length -eq $job.release.size -and (Get-SetupArtifactHash $destination) -ieq $job.release.sha256){return};throw 'cached_artifact_differs'}
 $partial=$destination+'.partial';Assert-NoReparse $partial
 if(Test-Path -LiteralPath $partial){Assert-AdministrativePath $partial;Invoke-SetupArtifactFileOperation {[IO.File]::Delete($partial)}}
 $request=New-EndpointRequest 'GET' ('/agent/v1/setup-updates/assignments/'+$job.assignment_id+'/artifact') $null;$response=$null;$stream=$null;$output=$null
 try{
  $response=$script:Http.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
  if(!$response.IsSuccessStatusCode){throw ('api_status_'+[int]$response.StatusCode)}
  if($response.Content.Headers.ContentLength -ne $job.release.size){throw 'artifact_size_differs'}
  $stream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
  $output=Invoke-SetupArtifactFileOperation {[IO.File]::Open($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)}
  $buffer=New-Object byte[] 65536;$received=[long]0
  while($true){$read=$stream.ReadAsync($buffer,0,$buffer.Length);if(!$read.Wait(30000)){throw 'artifact_read_timeout'};$count=$read.Result;if(!$count){break};$received+=$count;if($received -gt $job.release.size){throw 'artifact_size_differs'};$output.Write($buffer,0,$count)}
  $output.Flush($true);$output.Dispose();$output=$null
  if($received -ne $job.release.size -or (Get-SetupArtifactHash $partial) -ine $job.release.sha256){throw 'artifact_integrity_failed'}
  Invoke-SetupArtifactFileOperation {[IO.File]::Move($partial,$destination)}
 }finally{if($output){$output.Dispose()};if($stream){$stream.Dispose()};if($response){$response.Dispose()};$request.Headers.Authorization=$null;$request.Dispose()}
}
function Initialize-SetupPreflightProcess {
 if('EndpointSetupPreflightProcess' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class EndpointSetupPreflightProcess {
 [StructLayout(LayoutKind.Sequential)]
 struct StartupInfo {
  public int Size;
  public IntPtr Reserved, Desktop, Title;
  public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
  public short ShowWindow, ReservedSize;
  public IntPtr ReservedBytes, Input, Output, Error, Attributes;
 }
 [StructLayout(LayoutKind.Sequential)]
 struct ProcessInfo { public IntPtr Process, Thread; public int Pid, Tid; }
 [StructLayout(LayoutKind.Sequential)]
 struct JobAccounting {
  public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
  public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
 }
 [StructLayout(LayoutKind.Sequential)]
 struct JobLimits {
  public long ProcessTime, JobTime;
  public uint Flags;
  public UIntPtr MinWorkingSet, MaxWorkingSet;
  public uint ActiveProcessLimit;
  public UIntPtr Affinity;
  public uint PriorityClass, SchedulingClass;
  public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
  public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
 }
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern IntPtr CreateJobObject(IntPtr security, IntPtr name);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool SetInformationJobObject(IntPtr job,int kind,ref JobLimits value,int size);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool TerminateJobObject(IntPtr job,uint code);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool QueryInformationJobObject(IntPtr job,int kind,out JobAccounting value,int size,IntPtr returned);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool UpdateProcThreadAttribute(IntPtr list,int flags,IntPtr key,IntPtr value,IntPtr size,IntPtr previous,IntPtr returned);
 [DllImport("kernel32.dll")]
 static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
 static extern bool CreateProcessW(string application,StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,
  bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfo startup,out ProcessInfo process);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern uint WaitForSingleObject(IntPtr handle,uint timeout);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern bool PeekNamedPipe(IntPtr pipe,IntPtr buffer,uint size,IntPtr read,out uint available,IntPtr left);
 [DllImport("kernel32.dll")]
 static extern bool CloseHandle(IntPtr value);

 static uint ActiveProcessCount(IntPtr job) {
  JobAccounting accounting;
  if(!QueryInformationJobObject(job,1,out accounting,Marshal.SizeOf(typeof(JobAccounting)),IntPtr.Zero))
   throw new Win32Exception();
  return accounting.ActiveProcesses;
 }
 static int BytesAvailable(AnonymousPipeServerStream pipe) {
  uint available;
  if(PeekNamedPipe(pipe.SafePipeHandle.DangerousGetHandle(),IntPtr.Zero,0,IntPtr.Zero,out available,IntPtr.Zero))
   return (int)available;
  int error=Marshal.GetLastWin32Error();
  if(error==109 || error==232)return 0;
  throw new Win32Exception(error);
 }
 static IntPtr AllocateHandles(params IntPtr[] handles) {
  IntPtr memory=Marshal.AllocHGlobal(handles.Length*IntPtr.Size);
  Marshal.Copy(handles,0,memory,handles.Length);
  return memory;
 }
 static void SetAttribute(IntPtr list,int key,IntPtr value,int count) {
  if(!UpdateProcThreadAttribute(list,0,new IntPtr(key),value,new IntPtr(count*IntPtr.Size),IntPtr.Zero,IntPtr.Zero))
   throw new Win32Exception();
 }
 static bool ReadOutput(AnonymousPipeServerStream output,AnonymousPipeServerStream error,
  MemoryStream captured,byte[] buffer) {
  if(BytesAvailable(error)!=0)throw new InvalidOperationException("preflight_unavailable");
  int available=BytesAvailable(output);
  if(captured.Length+available>32768)throw new InvalidOperationException("preflight_unavailable");
  if(available==0)return false;
  int read=output.Read(buffer,0,Math.Min(available,buffer.Length));
  if(read==0)throw new InvalidOperationException("preflight_unavailable");
  captured.Write(buffer,0,read);
  return true;
 }

 public static string Run(string image,int timeoutMilliseconds) {
  var clock=Stopwatch.StartNew();
  using(var input=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable))
  using(var output=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable))
  using(var error=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable))
  using(var captured=new MemoryStream()) {
   IntPtr job=CreateJobObject(IntPtr.Zero,IntPtr.Zero);
   if(job==IntPtr.Zero)throw new Win32Exception();
   ProcessInfo process=new ProcessInfo();
   IntPtr list=IntPtr.Zero, inherited=IntPtr.Zero, jobs=IntPtr.Zero;
   bool initialized=false;
   try {
    var limits=new JobLimits { Flags=0x2000 }; // KILL_ON_JOB_CLOSE
    if(!SetInformationJobObject(job,9,ref limits,Marshal.SizeOf(typeof(JobLimits))))throw new Win32Exception();
    IntPtr size=IntPtr.Zero;
    InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size);
    if(size==IntPtr.Zero)throw new Win32Exception();
    list=Marshal.AllocHGlobal(size);
    if(!InitializeProcThreadAttributeList(list,2,0,ref size))throw new Win32Exception();
    initialized=true;
    var startup=new StartupInfo {
     Size=Marshal.SizeOf(typeof(StartupInfo)), Attributes=list, Flags=0x100,
     Input=input.ClientSafePipeHandle.DangerousGetHandle(),
     Output=output.ClientSafePipeHandle.DangerousGetHandle(),
     Error=error.ClientSafePipeHandle.DangerousGetHandle()
    };
    inherited=AllocateHandles(startup.Input,startup.Output,startup.Error);
    jobs=AllocateHandles(job);
    // CreateProcess assigns the job before the image runs and inherits only its pipes.
    SetAttribute(list,0x20002,inherited,3); // HANDLE_LIST
    SetAttribute(list,0x2000D,jobs,1); // JOB_LIST
    var command=new StringBuilder("\""+image+"\" --preflight --quiet");
    if(!CreateProcessW(image,command,IntPtr.Zero,IntPtr.Zero,true,0x08080000,
     IntPtr.Zero,null,ref startup,out process))throw new Win32Exception();
    input.Dispose();
    output.DisposeLocalCopyOfClientHandle();
    error.DisposeLocalCopyOfClientHandle();
    byte[] buffer=new byte[4096];
    while(true) {
     if(clock.ElapsedMilliseconds>=timeoutMilliseconds)
      throw new InvalidOperationException("preflight_observation_expired");
     if(ReadOutput(output,error,captured,buffer))continue;
     if(ActiveProcessCount(job)==0)break;
     Thread.Sleep(10);
    }
    // Drain bytes written between the last pipe snapshot and the job becoming empty.
    while(ReadOutput(output,error,captured,buffer)){}
    uint code;
    if(!GetExitCodeProcess(process.Process,out code) || code!=0)
     throw new InvalidOperationException("preflight_unavailable");
    return new UTF8Encoding(false,true).GetString(captured.ToArray()).TrimStart('\uFEFF');
   } finally {
    try {
     if(process.Process!=IntPtr.Zero && ActiveProcessCount(job)!=0) {
      if(!TerminateJobObject(job,1))throw new Win32Exception();
      var cleanup=Stopwatch.StartNew();
      while((ActiveProcessCount(job)!=0 || WaitForSingleObject(process.Process,0)!=0)
        && cleanup.ElapsedMilliseconds<5000)Thread.Sleep(10);
      if(ActiveProcessCount(job)!=0 || WaitForSingleObject(process.Process,0)!=0)
       throw new InvalidOperationException("preflight_cleanup_failed");
     }
    } finally {
     if(process.Thread!=IntPtr.Zero)CloseHandle(process.Thread);
     if(process.Process!=IntPtr.Zero)CloseHandle(process.Process);
     if(initialized)DeleteProcThreadAttributeList(list);
     Marshal.FreeHGlobal(list);
     Marshal.FreeHGlobal(inherited);
     Marshal.FreeHGlobal(jobs);
     CloseHandle(job);
    }
   }
  }
 }
}
'@
}
function Read-SetupPreflight([string]$setup){
 Initialize-SetupPreflightProcess
 try{
  $out=[EndpointSetupPreflightProcess]::Run($setup,180000)
 }catch{
  $cause=$_.Exception.GetBaseException()
  if($cause.Message -in @('preflight_observation_expired','preflight_cleanup_failed')){throw $cause.Message}
  throw 'preflight_unavailable'
 }
 return $out|ConvertFrom-Json
}
function Get-LoggedOnUserSessions {
 Initialize-SessionIdentity
 $rows=@()
 foreach($id in [EndpointSetupSessionIdentity]::Sessions()){
  $sid=Get-LiveSessionSid ([int]$id)
  if($sid -and $sid -cmatch '^S-1-5-21-[0-9-]+$'){$rows+=@{session=[int]$id;sid=$sid}}
 }
 return $rows
}
function Get-CompanionSessions {
 $rows=@();$seen=@{}
 foreach($process in @(Get-CimInstance Win32_Process -Filter "Name='EndpointAgentTray.exe' OR Name='EndpointUserSensor.exe'")){
  if($process.SessionId -le 0 -or $process.ExecutablePath -ine (Join-Path $script:AgentRoot $process.Name)){continue}
  $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
  if($owner.ReturnValue -ne 0 -or $owner.Sid -cnotmatch '^S-1-5-21-[0-9-]+$'){throw 'companion_identity_unavailable'}
  $key=[string]$process.SessionId+'|'+$owner.Sid+'|'+$process.Name
  if(!$seen.ContainsKey($key)){$rows+=@{session=[int]$process.SessionId;sid=$owner.Sid;name=$process.Name;sha256=(Get-FileHash -LiteralPath $process.ExecutablePath).Hash.ToLowerInvariant()};$seen[$key]=$true}
 }
 # A SYSTEM installation has no user token and may leave both companions absent
 # in an existing ordinary session. Plan the installed pair even in that case.
 foreach($session in @(Get-LoggedOnUserSessions)){
  if($session.session -le 0 -or $session.sid -cnotmatch '^S-1-5-21-[0-9-]+$'){continue}
  if((Get-LiveSessionSid ([int]$session.session)) -cne $session.sid){continue}
  foreach($name in @('EndpointAgentTray.exe','EndpointUserSensor.exe')){
   $key=[string]$session.session+'|'+$session.sid+'|'+$name
   if(!$seen.ContainsKey($key)){
    $file=Join-Path $script:AgentRoot $name;Assert-NoReparse $file
    $rows+=@{session=[int]$session.session;sid=$session.sid;name=$name;sha256=(Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant()};$seen[$key]=$true
   }
  }
 }
 return $rows
}
function Get-LiveSessionSid([int]$session){Initialize-SessionIdentity;return [EndpointSetupSessionIdentity]::Sid($session)}
function Get-CompanionExpectedHash($job,$session){
 if($session.name -cnotin @('EndpointAgentTray.exe','EndpointUserSensor.exe')){throw 'companion_record_invalid'}
 $hash=if($null -ne $job.native_exit -and $job.native_exit -ne 0){$session.sha256}elseif($session.name -ceq 'EndpointAgentTray.exe'){$job.release.tray_sha256}else{$job.release.sensor_sha256}
 if($hash -cnotmatch '^[0-9a-f]{64}$'){throw 'companion_binding_unavailable'}
 return $hash
}
function Get-CompanionEvidence($job){
 $evidence=@()
 foreach($session in @($job.companions)){
  if((Get-LiveSessionSid ([int]$session.session)) -cne $session.sid){continue}
  $file=Join-Path $script:AgentRoot $session.name
  $processes=@(Get-CimInstance Win32_Process -Filter ("Name='"+$session.name+"'")|Where-Object {$_.SessionId -eq $session.session -and $_.ExecutablePath -ieq $file})
  if($processes.Count -lt 1 -or $processes.Count -gt 2 -or ($session.name -ceq 'EndpointUserSensor.exe' -and $processes.Count -ne 1)){throw 'companion_liveness_failed'}
  if($processes.Count -eq 2 -and @($processes|Where-Object {$processes.ProcessId -contains $_.ParentProcessId}).Count -ne 1){throw 'companion_process_tree_invalid'}
  foreach($process in $processes){
   $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
   if($owner.ReturnValue -ne 0 -or $owner.Sid -cne $session.sid -or $process.ExecutablePath -ine $file){throw 'companion_user_differs'}
   $evidence+=@{name=$session.name;session=[int]$session.session;sid=$session.sid;pid=$process.ProcessId;created=$process.CreationDate.ToUniversalTime().ToString('o')}
  }
 }
 return @($evidence|Sort-Object session,name,pid)
}
function Get-CompanionTaskAccount([string]$sid){
 # ScheduledTasks' interactive UserId rejects a literal SID on supported
 # Windows builds. Resolve only the captured identity and verify the round trip;
 # RunEx and subsequent process ownership remain bound to the original SID.
 try{
  $identity=[Security.Principal.SecurityIdentifier]::new($sid)
  $account=$identity.Translate([Security.Principal.NTAccount])
  if(!$account.Value -or $account.Translate([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'identity differs'}
  return $account.Value
 }catch{throw 'companion_principal_unavailable'}
}
function Restore-Companions($job,[int]$BudgetSeconds=0){
 Initialize-SessionIdentity
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $scheduler=$null;$owned=@()
 try{
  foreach($session in @($job.companions)){
   if($BudgetSeconds -gt 0 -and $clock.Elapsed.TotalSeconds -ge $BudgetSeconds){return $false}
   if($session.name -cnotin @('EndpointAgentTray.exe','EndpointUserSensor.exe') -or $session.session -le 0 -or $session.sid -cnotmatch '^S-1-5-21-[0-9-]+$'){throw 'companion_record_invalid'}
   $liveSid=Get-LiveSessionSid ([int]$session.session)
   if(!$liveSid -or $liveSid -cne $session.sid){continue}
   $file=Join-Path $script:AgentRoot $session.name;Assert-NoReparse $file
   $expected=Get-CompanionExpectedHash $job $session
   if((Get-FileHash -LiteralPath $file).Hash -ine $expected){throw 'companion_payload_differs'}
   $processes=@(Get-CimInstance Win32_Process -Filter ("Name='"+$session.name+"'")|Where-Object {$_.SessionId -eq $session.session -and $_.ExecutablePath -ieq $file})
   if(!$processes.Count){
    $name='EndpointSetupCompanion-'+$job.assignment_id.Replace('-','')+'-'+$session.session+'-'+$session.name.Replace('.exe','')
    $existing=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if($existing){throw 'companion_prior_launch_unsettled'}
    $action=New-ScheduledTaskAction -Execute $file -WorkingDirectory $script:AgentRoot
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $account=Get-CompanionTaskAccount ([string]$session.sid)
    $principal=New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -Principal $principal -Description 'Endpoint full Setup user-session continuation'|Out-Null;$owned+=$name
    if(!$scheduler){$scheduler=New-Object -ComObject Schedule.Service;$scheduler.Connect()}
    $task=$scheduler.GetFolder('\').GetTask($name);$task.SetSecurityDescriptor('D:P(A;;FA;;;SY)(A;;FA;;;BA)',0)
    $null=$task.RunEx($null,12,[int]$session.session,[string]$session.sid)
    Start-Sleep -Seconds 8
    $processes=@(Get-CimInstance Win32_Process -Filter ("Name='"+$session.name+"'")|Where-Object {$_.SessionId -eq $session.session -and $_.ExecutablePath -ieq $file})
   }
   if($processes.Count -lt 1 -or $processes.Count -gt 2 -or ($session.name -ceq 'EndpointUserSensor.exe' -and $processes.Count -ne 1)){throw 'companion_launch_not_verified'}
   if($processes.Count -eq 2 -and @($processes|Where-Object {$processes.ProcessId -contains $_.ParentProcessId}).Count -ne 1){throw 'companion_process_tree_invalid'}
   foreach($process in $processes){
    $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
    if($process.ExecutablePath -ine $file -or $owner.ReturnValue -ne 0 -or $owner.Sid -cne $session.sid){throw 'companion_user_differs'}
   }
  }
  return $true
 }finally{
  foreach($name in $owned){Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue}
 }
}
function Enter-CompanionExclusion {
 # Same kernel object, protected ACL and service rights as update_transaction.py.
 # This maintenance path never starts MSI and never clears an abandoned fence.
 $expected=@{'S-1-5-18'=0x1f0001;'S-1-5-32-544'=0x1f0001;'S-1-5-80-1102781572-1373263041-1070489469-7526906-1468061691'=0x120001;'S-1-5-80-327494974-20047353-929432329-1920152597-707704661'=0x120001;'S-1-3-4'=0x20000}
 $security=[Security.AccessControl.MutexSecurity]::new();$security.SetAccessRuleProtection($true,$false)
 foreach($sid in $expected.Keys){$security.AddAccessRule([Security.AccessControl.MutexAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.MutexRights]$expected[$sid],'Allow'))}
 [bool]$created=$false;$mutex=[Threading.Mutex]::new($false,'Global\EndpointPlatform.Agent.UpdateTransaction',[ref]$created,$security)
 try{
  $acl=$mutex.GetAccessControl()
  if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544','S-1-5-19','S-1-5-80-1102781572-1373263041-1070489469-7526906-1468061691','S-1-5-80-327494974-20047353-929432329-1920152597-707704661')){throw 'companion_exclusion_unsafe'}
  $seen=@{};foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
   $sid=$ace.IdentityReference.Value
   if($seen.ContainsKey($sid) -or !$expected.ContainsKey($sid) -or $ace.AccessControlType -ne 'Allow' -or [int]$ace.MutexRights -ne $expected[$sid]){throw 'companion_exclusion_unsafe'};$seen[$sid]=$true
  }
  if($seen.Count -ne $expected.Count){throw 'companion_exclusion_unsafe'}
  $held=$false;try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
  if(!$held){$mutex.Dispose();return $null}
  return $mutex
 }catch{$mutex.Dispose();throw}
}
function Exit-CompanionExclusion($lease){if($lease){try{$lease.ReleaseMutex()}finally{$lease.Dispose()}}}
function Invoke-CompanionMaintenance($job){
 try{Maintain-UserCompanions $job;return $true}catch{
  # User-session maintenance must not starve authenticated hello/assignments.
  try{Save-ClientStatus 'user_companion_unavailable' $job}catch{}
  return $false
 }
}
function Maintain-UserCompanions($job){
 if(!$job -or $job.phase -cne 'applied' -or $job.native_exit -ne 0 -or !$job.soak -or
  $job.soak.duration_seconds -lt 180 -or $job.soak.samples -lt 6 -or
  !$job.soak.services_stable -or !$job.soak.companions_stable -or !$job.soak.connected){return}
 if(Test-CoreOrNativeBusy){return}
 $lease=Enter-CompanionExclusion
 if(!$lease){return}
 try{
 if(Test-CoreOrNativeBusy){return}
 $service=Get-Service -Name EndpointAgent -ErrorAction SilentlyContinue
 if(!$service -or $service.Status -ne 'Running'){return}
 $selector=Read-BoundedJson (Join-Path $script:AgentRoot 'current.json') 4096
 $native=Read-BoundedJson (Join-Path $script:InstallerState 'foundation.json') 16384
 if(!$selector -or !$native -or $native.schema_version -ne 1){return}
 foreach($part in @($selector,$native.release)){
  if($part.version -cne $job.release.version -or $part.source_revision -cne $job.release.source_revision){return}
 }
 if($native.release.package_sha256 -cne $job.release.msi_sha256){return}
 # Persist/revalidate logged-on identities before launching, including a new
 # logon after native acceptance. Do not reopen or replay the native operation.
 $job.companions=@(Get-CompanionSessions);Save-Job $job
 if(Test-CoreOrNativeBusy){return}
 $restored=Restore-Companions $job -BudgetSeconds 10
 if(!$restored){throw 'user_companion_waiting'}
 }finally{Exit-CompanionExclusion $lease}
}
function Test-CoreOrNativeBusy {
 if(Test-Path -LiteralPath (Join-Path $script:AgentData 'updates\pending_update.json')){return $true}
 if(Test-Path -LiteralPath (Join-Path $script:InstallerState 'transaction.json')){return $true}
 $journal=Read-BoundedJson (Join-Path $script:InstallerState 'staged-update.json')
 if($journal -and $journal.phase -cnotin @('accepted','rolled-back')){return $true}
 return $false
}
function Get-ClientHello {
 $service=Get-Service -Name EndpointAgent -ErrorAction SilentlyContinue
 $selector=Read-BoundedJson (Join-Path $script:AgentRoot 'current.json') 4096
 $core=$null;if($selector.version -cmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'){$core=[string]$selector.version}
 $foundationPath=Join-Path $script:InstallerState 'foundation.json'
 $digest=$null
 try{
  $native=Read-AdministrativeRecord $foundationPath -PublicState
  $digest=$native.release.package_sha256
 }catch{
  $native=Read-BoundedJson $foundationPath 16384
 }
 $foundation=$null;if($native.schema_version -eq 1 -and $native.release.version -cmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'){$foundation=[string]$native.release.version}
 $ready=($null -ne $service -and $service.Status -eq 'Running' -and $null -ne $core -and !(Test-CoreOrNativeBusy))
 $hello=[ordered]@{client_version=$script:ClientVersion;core_version=$core;foundation_version=$foundation;ready=$ready;safe_code=$(if($ready){$null}else{'client_waiting_for_agent'})}
 if($foundation -and $digest -is [string] -and $digest -cmatch '^[0-9a-f]{64}$'){$hello.foundation_msi_sha256=$digest}
 if(!$ready){
  $advisory=Get-RetainedNativeRecoveryAdvisory
  if($advisory){$hello.safe_code=$advisory}
 }
 $windows=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
 if($windows -and $null -ne $windows.UBR){
  $build="$($windows.CurrentBuild).$($windows.UBR)"
  if($windows.EditionID -cmatch '^[A-Za-z0-9]{1,64}$' -and $build -cmatch '^[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})$'){
   $hello.windows_edition=[string]$windows.EditionID
   $hello.windows_build=$build
  }
 }
 return $hello
}
function New-NativeProof($job,$preflight,[string]$outcome,$exitCode,[bool]$companions){
 $private=Compare-PrivateSnapshot $job.private_before (Get-PrivateSnapshot)
 $services=$true
 foreach($v in @($preflight.services.EndpointAgent.identity_valid,$preflight.services.EndpointAgentUpdater.identity_valid)){if($v -isnot [bool] -or !$v){$services=$false}}
 if($preflight.services.EndpointAgent.state -cne 'running' -or $preflight.services.EndpointAgent.start_mode -cne 'automatic' -or $preflight.services.EndpointAgentUpdater.start_mode -cne 'manual'){$services=$false}
 $browser=Get-CimInstance Win32_Service -Filter "Name='EndpointBrowserPolicy'"
 if(!$browser -or $browser.State -cne 'Running' -or $browser.StartName -cne 'LocalSystem'){$services=$false}
 return [ordered]@{foundation_version=$preflight.foundation.version;core_version=$preflight.core.version;source_revision=$preflight.foundation.source_revision;msi_sha256=$preflight.foundation.package_sha256;native_phase=$outcome;exit_code=$exitCode;native_verified=[bool]$preflight.foundation.native_verified;core_verified=[bool]$preflight.core.verified;provenance_verified=([bool]$preflight.provenance.verified -and !$preflight.provenance.conflict);pending=[bool]$preflight.pending.active_or_degraded;services_verified=$services;companions_restored=$companions;private=$private}
}
function Test-NativeProofHealthy($proof){
 foreach($value in @($proof.native_verified,$proof.core_verified,$proof.provenance_verified,$proof.services_verified,$proof.companions_restored,$proof.private.credential,$proof.private.identity,$proof.private.origin,$proof.private.ca)){
  if($value -isnot [bool] -or !$value){return $false}
 }
 return ($proof.pending -is [bool] -and !$proof.pending)
}
function ConvertTo-SetupCanonicalJson($value){
 if($null -eq $value){return 'null'}
 if($value -is [string]){
  $text=[Text.StringBuilder]::new();[void]$text.Append('"')
  foreach($character in $value.ToCharArray()){$n=[int]$character;if($n -eq 34){[void]$text.Append('\"')}elseif($n -eq 92){[void]$text.Append('\\')}elseif($n -in @(8,9,10,12,13)){$escaped=switch($n){8{'\b'}9{'\t'}10{'\n'}12{'\f'}13{'\r'}};[void]$text.Append($escaped)}elseif($n -lt 32 -or $n -gt 126){[void]$text.Append(('\u{0:x4}' -f $n))}else{[void]$text.Append($character)}}
  [void]$text.Append('"');return $text.ToString()
 }
 if($value -is [bool]){return $(if($value){'true'}else{'false'})}
 if($value -is [byte] -or $value -is [int] -or $value -is [long] -or $value -is [uint64]){return $value.ToString([Globalization.CultureInfo]::InvariantCulture)}
 if($value -is [decimal]){if([decimal]::Truncate($value) -ne $value){throw 'nonintegral_native_record'};return $value.ToString('0',[Globalization.CultureInfo]::InvariantCulture)}
 if($value -is [Collections.IDictionary] -or $value -is [pscustomobject]){
  $names=[string[]]@(if($value -is [Collections.IDictionary]){$value.Keys}else{foreach($property in $value.psobject.Properties){$property.Name}});[Array]::Sort($names,[StringComparer]::Ordinal)
  $parts=@(foreach($name in $names){if($value -is [Collections.IDictionary]){$part=$value[$name]}else{$part=$value.$name};(ConvertTo-SetupCanonicalJson $name)+':'+(ConvertTo-SetupCanonicalJson $part)})
  return '{'+($parts -join ',')+'}'
 }
 if($value -is [Collections.IEnumerable]){return '['+(@(foreach($part in $value){ConvertTo-SetupCanonicalJson $part}) -join ',')+']'}
 throw 'unsupported_native_record'
}
function Get-SetupCanonicalHash($value){
 $hash=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes((ConvertTo-SetupCanonicalJson $value))))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
}
function Get-SetupTextHash([string]$text){
 $hash=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
}
function Read-AdministrativeRecord([string]$path,[switch]$PublicState,[switch]$OperatorResult){
 if($OperatorResult){
  Assert-NoReparse $path
  $parent=[IO.Path]::GetDirectoryName($path)
  foreach($item in @($parent,$path)){
   $acl=Get-Acl -LiteralPath $item
   if(($item -ceq $parent -and !$acl.AreAccessRulesProtected) -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'unsafe_state_acl'}
   foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    $sid=$ace.IdentityReference.Value
    if($ace.AccessControlType -ne 'Allow' -or ($sid -cnotin @('S-1-5-18','S-1-5-32-544') -and ($sid -cne 'S-1-5-32-545' -or ([int]$ace.FileSystemRights -band (-bnot 0x1200a9))))){throw 'unsafe_state_acl'}
   }
  }
 }elseif($PublicState){
  Assert-NoReparse $path;$acl=Get-Acl -LiteralPath $path
  if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'unsafe_state_acl'}
  $readers=@('S-1-5-80-327494974-20047353-929432329-1920152597-707704661','S-1-5-80-1102781572-1373263041-1070489469-7526906-1468061691')
  foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
   $sid=$ace.IdentityReference.Value
   if($ace.AccessControlType -ne 'Allow' -or ($sid -cnotin @('S-1-5-18','S-1-5-32-544') -and ($sid -cnotin $readers -or ([int]$ace.FileSystemRights -band (-bnot 0x1200a9))))){throw 'unsafe_state_acl'}
  }
 }else{Assert-AdministrativePath $path}
 Initialize-FileEvidence
 $before=[EndpointSetupFileEvidence]::Read($path)
 $value=Read-BoundedJson $path 65536
 if(!$value -or [EndpointSetupFileEvidence]::Read($path) -cne $before){throw 'recovery_record_changed'}
 return $value
}
function Send-SupportInstallResult([bool]$SupportsErrorCode=$false) {
 $path=Join-Path $script:ProgramData 'Endpoint Platform\Installer\support-install-result.json'
 if(!(Test-Path -LiteralPath $path)){return}
 $result=Read-AdministrativeRecord $path -OperatorResult
 if($result.schema_version -cne 'endpoint_support_install_result_v1' -or $result.installed -isnot [bool] -or
    $result.updated_at -cnotmatch '(Z|[+-][0-9]{2}:[0-9]{2})$'){return}
 $observed=[DateTimeOffset]::Parse($result.updated_at)
 $age=[DateTimeOffset]::UtcNow-$observed
 if($age.TotalDays -gt 30 -or $age.TotalMinutes -lt -5){return}
 $observedAt=$observed.UtcDateTime.ToString('o')
 $cursorPath=Join-Path $script:StateRoot 'support-install-result-sent.json'
 $cursor=Read-BoundedJson $cursorPath 4096
 if($cursor -and $cursor.device_id -ceq $script:DeviceId -and $cursor.observed_at -ceq $observedAt){return}
 $payload=@{installed=$result.installed;reason=$null;observed_at=$observedAt}
 if($result.installed){
  if($result.status -cne 'installed' -or $null -ne $result.error_code){return}
 }else{
  if($result.status -cne 'unavailable'){return}
  $code=$result.error_code
  if($code -isnot [string]){return}
  if($code -ceq 'support_dependency_recovery_required' -and $result.PSObject.Properties['prerequisite_reason']){
   if($result.prerequisite_reason -cnotin @('worker_lock_missing','worker_lock_held','worker_completion_missing','servicing_host_not_settled','servicing_boot_unverified','servicing_reboot_not_observed','servicing_capabilities_unexpected')){return}
   $payload.reason=$result.prerequisite_reason
  }
  if($code -cne 'support_dependency_recovery_required'){
   if(!$SupportsErrorCode){return}
   if($code -cnotin @(
    'support_not_installed','support_install_failed','support_dependency_install_failed',
    'support_dependency_reboot_required','support_process_identity_unavailable',
    'support_process_exit_timeout','support_dependency_firewall_conflict',
    'support_dependency_signature_invalid','support_dependency_changed',
    'support_identity_conflict','support_key_role_conflict','support_key_generation_failed',
    'support_key_read_failed','support_enrollment_unavailable','unsafe_support_acl',
    'unsafe_support_path','invalid_support_origin','support_signature_invalid',
    'support_payload_recovery_required','support_service_not_ready','support_install_busy',
    'support_bundle_invalid','support_bundle_signature_invalid','support_dependency_migration_unsupported',
    'support_registration_conflict',
    'support_activation_image_restored','support_activation_start_restored','support_activation_readiness_restored')){return}
   $payload.error_code=$code
  }
 }
 $null=Invoke-EndpointJson 'POST' '/agent/v1/setup-updates/support-install-result' $payload
 Write-PrivateJson $cursorPath @{device_id=$script:DeviceId;observed_at=$observedAt}
}
function Assert-StagedOwnerDead($owner){
 if(!$owner -or $owner.pid -isnot [int] -or $owner.pid -lt 1 -or $owner.created -le 0 -or $owner.sid -cne 'S-1-5-18' -or $owner.elevated -cne $true -or $owner.hash -cnotmatch '^[0-9a-f]{64}$'){throw 'recovery_owner_invalid'}
 if(!('EndpointSetupOwnerEvidence' -as [type])){
 Add-Type -TypeDefinition @"
using System;using System.IO;using System.Runtime.InteropServices;
public static class EndpointSetupOwnerEvidence {
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr p,out long created,out long exited,out long kernel,out long user);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr p,uint milliseconds);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr p);
 public static void RequireDead(int pid,long created){
  IntPtr p=OpenProcess(0x00101000,false,pid);
  if(p==IntPtr.Zero){if(Marshal.GetLastWin32Error()==87)return;throw new IOException("owner_death_unverified");}
  try{long c,e,k,u;if(!GetProcessTimes(p,out c,out e,out k,out u))throw new IOException("owner_times_unavailable");
   if(c==created&&WaitForSingleObject(p,0)!=0)throw new IOException("owner_alive");
  }finally{CloseHandle(p);}
 }
}
"@
 }
 [EndpointSetupOwnerEvidence]::RequireDead($owner.pid,[long]$owner.created)
}
function Get-RetainedNativeRecoveryAdvisory {
 # This is a local observation for Hello only. Recovery ownership and Setup
 # assignment progress continue to use the authenticated installer evidence.
 try{
  $stagePath=Join-Path $script:InstallerState 'staged-update.json'
  if((Read-BoundedJson $stagePath 65536).phase -cne 'switching'){return}
  $stage=Read-AdministrativeRecord $stagePath -PublicState
  $uuid='[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
  $operation=$stage.binding.operation_id
  if($stage.schema_version -cne 'endpoint_windows_staged_update_v1' -or $stage.phase -cne 'switching' -or
     $null -ne $stage.attempt_id -or !$stage.switched_at -or $operation -cnotmatch ('^'+$uuid+'$') -or
     (Get-SetupCanonicalHash $stage.binding) -cne $stage.binding_sha256){return}
  $root=Join-Path $script:InstallerState ('staged-recovery/'+$operation)
  $attemptPath=Join-Path $root 'reboot.json'
  $attempt=Read-AdministrativeRecord $attemptPath
  $ownerHash=Get-SetupCanonicalHash $stage.owner
  if($attempt.schema_version -ne 2 -or $null -eq $attempt.PSObject.Properties['native_exit'] -or
     $null -ne $attempt.native_exit -or $attempt.attempt_id -cnotmatch ('^'+$uuid+'$') -or
     $attempt.boot -cnotmatch ('^registry-boot-v1:'+$uuid+'$') -or $attempt.binding_sha256 -cne $stage.binding_sha256 -or
     (Get-SetupCanonicalHash $attempt.owner) -cne $ownerHash){return}
  Assert-StagedOwnerDead $stage.owner
  $adoptionPath=Join-Path $root 'owner.json'
  if(Test-Path -LiteralPath $adoptionPath){
   $adoption=Read-AdministrativeRecord $adoptionPath
   if($adoption.schema_version -ne 1 -or $adoption.operation_id -cne $operation -or
      $adoption.binding_sha256 -cne $stage.binding_sha256 -or (Get-SetupCanonicalHash $adoption.original_owner) -cne $ownerHash){return}
   Assert-StagedOwnerDead $adoption.owner
  }
  if(Test-Path -LiteralPath (Join-Path $script:InstallerState 'native-continuation.json')){return}

  $barrier=Read-AdministrativeRecord (Join-Path $script:InstallerState 'upgrade.json') -PublicState
  if($barrier.schema_version -ne 1 -or $barrier.upgrade_id -cnotmatch ('^'+$uuid+'$') -or $barrier.new_transaction_id -cne $operation -or
     $barrier.old_package_sha256 -cne $stage.binding.old_release.package_sha256 -or
     $barrier.new_package_sha256 -cne $stage.binding.new_release.package_sha256){return}
  $plan=Read-AdministrativeRecord (Join-Path $script:InstallerState ('upgrades/'+$barrier.upgrade_id+'/plan.json'))
  if($plan.schema_version -ne 1 -or $plan.phase -cne 'prepared' -or $plan.sequence -cne 0 -or
     $plan.upgrade_id -cne $barrier.upgrade_id -or $plan.new.transaction_id -cne $operation -or
     $plan.old.transaction_id -cnotmatch ('^'+$uuid+'$') -or (Get-SetupCanonicalHash $plan.owner) -cne $ownerHash -or
     (Get-SetupCanonicalHash $plan.old.package) -cne (Get-SetupCanonicalHash $stage.binding.old_release) -or
     (Get-SetupCanonicalHash $plan.new.package) -cne (Get-SetupCanonicalHash $stage.binding.new_release)){return}

  # Report the interrupted uninstall leg only when native entry is recorded.
  foreach($entry in @(
   @{path='transaction.json';intent='uninstall';binding=$plan.old;phase='msi-executing'},
   @{path=('children/'+$operation+'/transaction.json');intent='install';binding=$plan.new;phase='msi-starting'}
  )){
   $nativeFence=Read-AdministrativeRecord (Join-Path $script:InstallerState $entry.path) -PublicState
   $package=$entry.binding.package
   if($nativeFence.schema_version -ne 1 -or $nativeFence.operation -cne $entry.intent -or
      $nativeFence.transaction_id -cne $entry.binding.transaction_id -or $nativeFence.phase -cne $entry.phase -or
      $nativeFence.startup_restored -isnot [bool] -or $nativeFence.startup_restored -or
      $nativeFence.selected -cne $plan.selected -or $nativeFence.previous -cne $plan.previous -or
      $nativeFence.package.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $nativeFence.package.sha256 -cne $package.package_sha256 -or
      $nativeFence.package.product_code -cne $package.product_code -or $nativeFence.package.version -cne $package.version -or
      $nativeFence.package.source_revision -cne $package.source_revision){return}
  }
  if((Get-SetupCanonicalHash (Read-AdministrativeRecord $stagePath -PublicState)) -cne (Get-SetupCanonicalHash $stage) -or
     (Get-SetupCanonicalHash (Read-AdministrativeRecord $attemptPath)) -cne (Get-SetupCanonicalHash $attempt)){return}
  return 'local_native_outcome_unconfirmed'
 }catch{return}
}
function Test-RecoveryTask($operation,$inputsRecord,[string]$cache){
 try{
  $scheduler=New-Object -ComObject Schedule.Service;$scheduler.Connect()
  try{$task=$scheduler.GetFolder('\').GetTask('EndpointStagedRecovery-'+$operation)}catch{
   # Canonical cleanup removes the exact task after terminal recovery. Only
   # actual not-found is absence; denied/unavailable must keep native ownership.
   $cause=$_.Exception.GetBaseException()
   if($cause.HResult -eq -2147024894 -and ($cause -is [Runtime.InteropServices.COMException] -or $cause -is [IO.FileNotFoundException])){return $true}
   return $false
  }
  if((Get-SetupTextHash ([string]$task.Xml)) -cne $inputsRecord.task_sha256){return $false}
  $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(7))
  if($descriptor.Owner.Value -cnotin @('S-1-5-18','S-1-5-32-544') -or !$descriptor.DiscretionaryAcl){return $false}
  foreach($ace in $descriptor.DiscretionaryAcl){if($ace.AceQualifier -ne 'AccessAllowed' -or $ace.SecurityIdentifier.Value -cnotin @('S-1-5-18','S-1-5-32-544')){return $false}}
  $principal=[string]$task.Definition.Principal.UserId
  $sid=if($principal.StartsWith('S-1-')){[Security.Principal.SecurityIdentifier]::new($principal)}else{([Security.Principal.NTAccount]::new($principal)).Translate([Security.Principal.SecurityIdentifier])}
  if($task.Definition.Actions.Count -ne 1 -or $task.Definition.Actions.Item(1).Path -cne (Join-Path $cache 'EndpointAgentSetup.exe') -or $task.Definition.Actions.Item(1).Arguments -cne ('--recover-staged-update '+$operation) -or $sid.Value -cne 'S-1-5-18' -or $task.Definition.Principal.LogonType -ne 5 -or $task.Definition.Principal.RunLevel -ne 1){return $false}
  return $true
 }catch{return $false}
}
function Get-SelectorTreeHash([string]$selectorHex,[string]$selectorPath){
 Assert-NoReparse $selectorPath
 $raw=[IO.File]::ReadAllBytes($selectorPath)
 if(([BitConverter]::ToString($raw)).Replace('-','').ToLowerInvariant() -cne $selectorHex){throw 'source_selector_changed'}
 $selector=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json
 if($selector.version -cnotmatch '^3\.2\.[0-9]+$'){throw 'source_selector_invalid'}
 $manifest=Read-BoundedJson (Join-Path $script:AgentRoot ('versions\'+$selector.version+'\endpoint-update-manifest.json')) 4194304
 if(!$manifest -or !@($manifest.files).Count){throw 'source_manifest_missing'}
 $lines=[Text.StringBuilder]::new()
 $files=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 # Native manifests need not arrive sorted; match manifest_files' canonical
 # path order and its legitimate empty package metadata files.
 foreach($item in $manifest.files){
  if(!$item.path -or $item.sha256 -cnotmatch '^[0-9a-f]{64}$' -or ($item.size -isnot [int] -and $item.size -isnot [long]) -or $item.size -lt 0 -or !$seen.Add($item.path)){throw 'source_manifest_invalid'}
  $files.Add($item.path,$item)
 }
 $names=[string[]]@($files.Keys);[Array]::Sort($names,[StringComparer]::Ordinal)
 foreach($name in $names){$item=$files[$name];[void]$lines.Append($item.path+[char]0+[string]$item.size+[char]0+$item.sha256+"`n")}
 return Get-SetupTextHash $lines.ToString()
}
function Get-InterruptedSourceRecoveryDescriptor($job,$stage,$operation){
 $state=$script:InstallerState
 $archive=Join-Path $state ('signed-interrupted-source/'+$operation)
 $stagedMirror=Read-AdministrativeRecord (Join-Path $state 'staged-update-recovery.json') -PublicState
 $original=Read-AdministrativeRecord (Join-Path $archive 'staged-update.json') -PublicState
 $originalMirror=Read-AdministrativeRecord (Join-Path $archive 'staged-update-recovery.json') -PublicState
 if((Get-SetupCanonicalHash $stagedMirror) -cne (Get-SetupCanonicalHash $stage) -or
    (Get-SetupCanonicalHash $originalMirror) -cne (Get-SetupCanonicalHash $original) -or
    $original.schema_version -cne $stage.schema_version -or $original.phase -cne 'switching' -or
    $null -ne $original.safe_code -or !$original.switched_at -or $original.switched_at -cne $stage.switched_at -or
    $original.attempt_id -or $stage.attempt_id -or $stage.sequence -ne ($original.sequence+2) -or
    $original.binding_sha256 -cne $stage.binding_sha256 -or
    (Get-SetupCanonicalHash $original.binding) -cne $stage.binding_sha256 -or
    (Get-SetupCanonicalHash $original.owner) -cne (Get-SetupCanonicalHash $stage.owner)){return $null}
 Assert-StagedOwnerDead $stage.owner

 $started=[DateTimeOffset]::Parse([string]$job.native_created)
 $marker=Read-AdministrativeRecord (Join-Path (Get-JobRoot $job.assignment_id) 'native-started.json')
 if($marker.assignment_id -cne $job.assignment_id -or $marker.attempt_id -cne $job.attempt_id -or
    $marker.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $marker.sha256 -cne $job.release.sha256){return $null}
 $launch=[DateTimeOffset]::Parse([string]$marker.utc)
 $switched=[DateTimeOffset]::Parse([string]$original.switched_at)
 $ended=[DateTimeOffset]::Parse([string]$job.native_ended)
 if($launch -gt $started -or ($started-$launch).TotalSeconds -gt 60 -or
    $switched -lt $started -or $switched -gt $ended){return $null}
 $attempt=Read-AdministrativeRecord (Join-Path $state ('staged-recovery/'+$operation+'/reboot.json'))
 if($attempt.schema_version -ne 2 -or $attempt.binding_sha256 -cne $stage.binding_sha256 -or
    $attempt.PSObject.Properties.Name -cnotcontains 'native_exit' -or $null -ne $attempt.native_exit -or
    (Get-SetupCanonicalHash $attempt.owner) -cne (Get-SetupCanonicalHash $stage.owner)){return $null}

 $receiptPath=Join-Path $archive 'source-restored.json'
 Assert-NoReparse $receiptPath
 $receiptPin=[IO.File]::Open($receiptPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $receipt=Read-AdministrativeRecord $receiptPath -PublicState
  $receiptHash=(Get-FileHash -InputStream $receiptPin -Algorithm SHA256).Hash.ToLowerInvariant()
 }finally{$receiptPin.Dispose()}
 $checkpoint=Read-AdministrativeRecord (Join-Path $archive 'verified-before.json') -PublicState
 if(!$receipt -or (Get-SetupCanonicalHash $receipt) -cne (Get-SetupCanonicalHash $checkpoint) -or
    $receipt.schema_version -ne 1 -or $receipt.operation_id -cne $operation -or
    $receipt.native_attempt_id -cne $attempt.attempt_id -or $receipt.native_outcome -cne 'unconfirmed' -or
    $receipt.source_version -cne $job.before.foundation.version -or $receipt.source_msi_sha256 -cne $job.before.foundation.package_sha256 -or
    $receipt.scope_sha256 -cnotmatch '^[0-9a-f]{64}$'){return $null}
 $uuid='^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
 if($receipt.native_attempt_id -cnotmatch $uuid -or $receipt.compound_id -cnotmatch $uuid){return $null}

 $barrier=Read-AdministrativeRecord (Join-Path $archive 'upgrade.json') -PublicState
 if($barrier.schema_version -ne 1 -or $barrier.upgrade_id -cne $receipt.compound_id -or
    $barrier.new_transaction_id -cne $operation -or $barrier.old_package_sha256 -cne $receipt.source_msi_sha256 -or
    $barrier.new_package_sha256 -cne $job.release.msi_sha256){return $null}
 if(Test-Path -LiteralPath (Join-Path $state ('children/'+$operation+'/transaction.json'))){return $null}
 foreach($leg in @(
  @{name='transaction.json';operation='uninstall';phases=@('msi-starting','msi-executing');package=$stage.binding.old_release},
  @{name='child-transaction.json';operation='install';phases=@('msi-starting');package=$stage.binding.new_release}
 )){
  $fence=Read-AdministrativeRecord (Join-Path $archive $leg.name) -PublicState
  if($fence.schema_version -ne 1 -or $fence.operation -cne $leg.operation -or $fence.phase -cnotin $leg.phases -or
     $fence.transaction_id -cnotmatch $uuid -or ($leg.operation -ceq 'install') -ne ($fence.transaction_id -ceq $operation) -or
     $fence.startup_restored -isnot [bool] -or $fence.startup_restored -or $fence.package.sha256 -cne $leg.package.package_sha256){return $null}
  foreach($field in @('version','source_revision','product_code')){if(!$leg.package.$field -or $fence.package.$field -cne $leg.package.$field){return $null}}
 }
 # Full Setup preflight verified both installed trees through native provenance.
 # A retained MSI can have an original selector without a ZIP-style manifest.
 foreach($selector in @(
  @{path='current.json';original=$stage.binding.selected_before},
  @{path='previous.json';original=$stage.binding.previous_before}
 )){
  $path=Join-Path $script:AgentRoot $selector.path
  if($null -eq $selector.original){
   if($selector.path -ceq 'current.json' -or (Test-Path -LiteralPath $path)){return $null}
  }else{
   $null=Read-AdministrativeRecord $path -PublicState
   $raw=([BitConverter]::ToString([IO.File]::ReadAllBytes($path))).Replace('-','').ToLowerInvariant()
   if($raw -cne $selector.original){return $null}
  }
 }
 return [ordered]@{schema_version='windows_setup_interrupted_source_v1';operation_id=$operation;native_attempt_id=$receipt.native_attempt_id;scope_sha256=$receipt.scope_sha256;restore_receipt_sha256=$receiptHash;native_outcome='unconfirmed';target_version=$job.release.version;target_source_revision=$job.release.source_revision;target_msi_sha256=$job.release.msi_sha256;target_setup_sha256=$job.release.sha256;source_product_code=$job.before.foundation.product_code}
}
function Get-SourceRecoveryDescriptor($job,$after){
 try{
  if($job.native_exit -ne 21 -or $job.native_started -cne $true -or (Test-CoreOrNativeBusy) -or [version]$job.before.core.version -lt [version]'3.2.177'){return $null}
  foreach($part in @('foundation','core')){foreach($field in @('version','source_revision','package_sha256')){if(!$job.before.$part.$field -or $after.$part.$field -cne $job.before.$part.$field){return $null}}}
  if($after.core.origin -cne 'msi' -or $after.core.version -cne $after.foundation.version -or $after.core.package_sha256 -cne $after.foundation.package_sha256 -or $after.core.source_revision -cne $after.foundation.source_revision -or $after.foundation.product_code -cne $job.before.foundation.product_code){return $null}
  foreach($value in @($after.foundation.native_verified,$after.core.verified,$after.provenance.verified)){if($value -isnot [bool] -or !$value){return $null}}
  if($after.pending.active_or_degraded -isnot [bool] -or $after.pending.active_or_degraded -or $after.provenance.conflict -isnot [bool] -or $after.provenance.conflict){return $null}
  foreach($name in @('native-continuation.json','transaction.json')){if(Test-Path -LiteralPath (Join-Path $script:InstallerState $name)){return $null}}
  $stage=Read-AdministrativeRecord (Join-Path $script:InstallerState 'staged-update.json') -PublicState;$operation=[string]$stage.binding.operation_id
  if($stage.schema_version -cne 'endpoint_windows_staged_update_v1' -or $stage.phase -cne 'rolled-back' -or $operation -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or $operation -ceq $job.previous_native_id -or (Get-SetupCanonicalHash $stage.binding) -cne $stage.binding_sha256){return $null}
  foreach($field in @('version','source_revision','package_sha256','product_code')){if($stage.binding.old_release.$field -cne $job.before.foundation.$field){return $null}}
  if($stage.binding.new_release.version -cne $job.release.version -or $stage.binding.new_release.source_revision -cne $job.release.source_revision -or $stage.binding.new_release.package_sha256 -cne $job.release.msi_sha256 -or $stage.binding.candidate_version -cne $job.release.version -or $stage.binding.candidate_source_revision -cne $job.release.source_revision){return $null}
  $start=[DateTimeOffset]::Parse($job.native_created).UtcDateTime;$end=[DateTimeOffset]::Parse($job.native_ended).UtcDateTime;$created=[DateTime]::FromFileTimeUtc([long]$stage.owner.created)
  if($end -lt $start -or $created -lt $start -or $created -gt $end){return $null}
  if($stage.safe_code -ceq 'interrupted_source_restored'){return Get-InterruptedSourceRecoveryDescriptor $job $stage $operation}
  if($stage.safe_code -cne 'preparation_cancelled' -or $stage.switched_at -or $stage.attempt_id){return $null}
  $root=Join-Path $script:InstallerState ('staged-recovery\'+$operation)
  if(Test-Path -LiteralPath (Join-Path $root 'reboot.json')){return $null}
  $inputsRecord=Read-AdministrativeRecord (Join-Path $root 'inputs.json');$owner=Read-AdministrativeRecord (Join-Path $root 'owner.json')
  $inputNames=@('schema_version','operation_id','owner','package_sha256','files','service_states','task_sha256','boot')
  $ownerNames=@('schema_version','operation_id','binding_sha256','original_owner','owner')
  if(@($inputsRecord.psobject.Properties).Count -ne $inputNames.Count -or @($owner.psobject.Properties).Count -ne $ownerNames.Count){return $null}
  foreach($name in $inputNames){if($inputsRecord.psobject.Properties.Name -cnotcontains $name){return $null}}
  foreach($name in $ownerNames){if($owner.psobject.Properties.Name -cnotcontains $name){return $null}}
  if($inputsRecord.boot -isnot [string] -or !$inputsRecord.boot.Length -or $inputsRecord.boot.Length -gt 128 -or $inputsRecord.task_sha256 -cnotmatch '^[0-9a-f]{64}$' -or @($inputsRecord.service_states.psobject.Properties).Count -ne 3){return $null}
  foreach($name in @('EndpointAgent','EndpointAgentUpdater','EndpointBrowserPolicy')){if($inputsRecord.service_states.$name -cnotin @('Running','Stopped','Absent')){return $null}}
  if($inputsRecord.schema_version -ne 1 -or $inputsRecord.operation_id -cne $operation -or $inputsRecord.package_sha256 -cne $job.release.msi_sha256 -or (Get-SetupCanonicalHash $inputsRecord.owner) -cne (Get-SetupCanonicalHash $stage.owner) -or $owner.schema_version -ne 1 -or $owner.operation_id -cne $operation -or $owner.binding_sha256 -cne $stage.binding_sha256 -or (Get-SetupCanonicalHash $owner.original_owner) -cne (Get-SetupCanonicalHash $stage.owner)){return $null}
  Assert-StagedOwnerDead $stage.owner;Assert-StagedOwnerDead $owner.owner
  $cache=Join-Path ([IO.Path]::GetDirectoryName($script:AgentRoot)) ('installer-cache\msi-'+$job.release.msi_sha256)
  Assert-AdministrativePath $cache
  $names=@('EndpointAgentSetup.exe','EndpointAgent.msi','EndpointAgent.release.json','Install-EndpointAgentCanary.ps1')
  if(@($inputsRecord.files.psobject.Properties).Count -ne 4){return $null}
  foreach($name in $names){$leaf=Join-Path $cache $name;Assert-AdministrativePath $leaf;if($inputsRecord.files.$name -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $leaf).Hash.ToLowerInvariant() -cne $inputsRecord.files.$name){return $null}}
  if($inputsRecord.files.'EndpointAgentSetup.exe' -cne $job.release.sha256 -or $inputsRecord.files.'EndpointAgent.msi' -cne $job.release.msi_sha256 -or !(Test-RecoveryTask $operation $inputsRecord $cache)){return $null}
  if((Get-SelectorTreeHash $stage.binding.selected_before (Join-Path $script:AgentRoot 'current.json')) -cne $stage.binding.selected_tree_sha256_before){return $null}
  $previous=Join-Path $script:AgentRoot 'previous.json'
  if($null -ne $stage.binding.previous_before){if((Get-SelectorTreeHash $stage.binding.previous_before $previous) -cne $stage.binding.previous_tree_sha256_before){return $null}}elseif(Test-Path -LiteralPath $previous){return $null}
  return [ordered]@{schema_version='windows_setup_source_recovery_v1';operation_id=$operation;binding_sha256=$stage.binding_sha256;inputs_sha256=(Get-SetupCanonicalHash $inputsRecord);owner_sha256=(Get-SetupCanonicalHash $owner);target_version=$job.release.version;target_source_revision=$job.release.source_revision;target_msi_sha256=$job.release.msi_sha256;target_setup_sha256=$job.release.sha256;source_product_code=$after.foundation.product_code}
 }catch{return $null}
}
function Test-AdoptedRecoveredTarget($job,$stage,$grant,[DateTime]$start,[DateTime]$end,[switch]$OriginalGrant){
 $operation=$stage.binding.operation_id
 if($job.native_stage -cnotin @('switching','native-settled','trial','accepted') -or $grant.owner.hash -cne $stage.owner.hash){return $false}
 Assert-StagedOwnerDead $stage.owner
 $jobRoot=Get-JobRoot $job.assignment_id
 $marker=Read-AdministrativeRecord (Join-Path $jobRoot 'native-started.json')
 if($marker.assignment_id -cne $job.assignment_id -or $marker.attempt_id -cne $job.attempt_id -or
    $marker.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $marker.sha256 -cne $job.release.sha256){return $false}
 $started=[DateTimeOffset]::Parse($marker.utc).UtcDateTime
 if($started -gt $start -or ($start-$started).TotalSeconds -gt 60){return $false}

 $stagedPath=Join-Path $script:InstallerState 'staged-update.json'
 if((Get-SetupCanonicalHash (Read-AdministrativeRecord $stagedPath -PublicState)) -cne (Get-SetupCanonicalHash $stage)){return $false}
 $root=Join-Path $script:InstallerState ('staged-recovery/'+$operation)
 $ownerPath=Join-Path $root 'owner.json'
 $current=Read-AdministrativeRecord $ownerPath
 $adoptingOwner=if($OriginalGrant){$current.owner}else{$grant.owner}
 if((Get-SetupCanonicalHash $adoptingOwner) -ceq (Get-SetupCanonicalHash $stage.owner) -or $adoptingOwner.hash -cne $stage.owner.hash){return $false}
 Assert-StagedOwnerDead $adoptingOwner
 $adopted=[DateTime]::FromFileTimeUtc([long]$adoptingOwner.created)
 if($adopted -le $end -or $adopted -gt [DateTime]::UtcNow){return $false}
 $ownerRecord=[ordered]@{schema_version=1;operation_id=$operation;binding_sha256=$stage.binding_sha256;original_owner=$stage.owner;owner=$adoptingOwner}
 $receiptHash=Get-SetupCanonicalHash $ownerRecord
 if((Get-SetupCanonicalHash $current) -cne $receiptHash){
  if($OriginalGrant){return $false}
  $archive=Read-AdministrativeRecord (Join-Path $root ('owners/'+$receiptHash+'.json'))
  if((Get-SetupCanonicalHash $archive) -cne $receiptHash){return $false}
 }

 $uuid='[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
 if($OriginalGrant){
  if($stage.attempt_id -cnotmatch ('^'+$uuid+'$') -or
     $grant.before_fence_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
     $grant.completion_relative -cne ('transactions/'+$operation+'/completed.json') -or
     $grant.native_fence_relative -cnotin @('transaction.json',('children/'+$operation+'/transaction.json')) -or
     (Test-Path -LiteralPath (Join-Path $script:InstallerState 'transaction.json'))){return $false}
  $taskName='EndpointStagedRecovery-'+$operation
  if(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -ceq $taskName }){return $false}
  # A restart can adopt an already-accepted stage solely to clean it up.
  # Bind the actual trial request to the earlier durable owner receipt.
  $requestPath=Join-Path $script:InstallerState 'staged-trial-request.json'
  $ownerWritten=(Get-Item -LiteralPath $ownerPath).LastWriteTimeUtc
  $requestWritten=(Get-Item -LiteralPath $requestPath).LastWriteTimeUtc
  $stageWritten=(Get-Item -LiteralPath $stagedPath).LastWriteTimeUtc
  $trial=Read-AdministrativeRecord $requestPath -PublicState
  if($trial.operation_id -cne $operation -or $trial.binding_sha256 -cne $stage.binding_sha256 -or
     $trial.attempt_id -cne $stage.attempt_id -or ($trial.created_ns -isnot [long] -and $trial.created_ns -isnot [int]) -or
     $trial.created_ns -le 0 -or $ownerWritten -lt $adopted -or $requestWritten -lt $ownerWritten -or $stageWritten -lt $requestWritten -or
     $stageWritten -gt [DateTime]::UtcNow -or
     (Get-Item -LiteralPath $ownerPath).LastWriteTimeUtc -ne $ownerWritten -or
     (Get-SetupCanonicalHash (Read-AdministrativeRecord $ownerPath)) -cne $receiptHash -or
     (Get-Item -LiteralPath $requestPath).LastWriteTimeUtc -ne $requestWritten -or
     (Get-Item -LiteralPath $stagedPath).LastWriteTimeUtc -ne $stageWritten -or
     (Get-SetupCanonicalHash (Read-AdministrativeRecord $stagedPath -PublicState)) -cne (Get-SetupCanonicalHash $stage)){return $false}
  $setup=Join-Path $jobRoot 'Setup.exe'
  Assert-AdministrativePath $setup
  Assert-SignedFile $setup $job.release.sha256
 }else{
  if($grant.compound_plan_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
     $grant.completion_relative -cnotmatch ('^transactions/'+$operation+'/attempts/('+$uuid+')/completed\.json$')){return $false}
  if($grant.native_fence_relative -cne ('children/'+$operation+'/'+$Matches[1]+'/transaction.json')){return $false}
 }
 if((Test-Path -LiteralPath (Join-Path $script:InstallerState $grant.native_fence_relative)) -or
    $grant.native_session_id -cnotmatch ('^'+$uuid+'$') -or
    $grant.capture.session_id -cnotmatch ('^'+$uuid+'$') -or
    $grant.helper_sha256 -cnotmatch '^[0-9a-f]{64}$'){return $false}
 $cap=Read-AdministrativeRecord (Join-Path $script:InstallerState ('capabilities/'+$grant.native_session_id+'.json'))
 if($cap.schema_version -ne 1 -or $cap.session_id -cne $grant.native_session_id -or
    $cap.transaction_id -cne $operation -or $cap.operation -cne 'install' -or $cap.uninstall_finalization -cne $false -or
    $cap.helper_sha256 -cne $grant.helper_sha256 -or
    (Get-SetupCanonicalHash $cap.owner) -cne (Get-SetupCanonicalHash $grant.owner) -or
    (Get-SetupCanonicalHash $cap.package) -cne (Get-SetupCanonicalHash $grant.package) -or
    (Get-SetupCanonicalHash $cap) -cne $grant.native_capability_sha256){return $false}
 if($OriginalGrant){
  if($cap.recovery -isnot [bool] -or $cap.recovery -or $cap.staged_rollback -or $cap.recovery_parent -or
     (Get-SetupCanonicalHash $grant.package) -cne (Get-SetupCanonicalHash $stage.binding.new_release)){return $false}
  if($cap.compound){
   $upgrade=$cap.compound.upgrade_id
   if($cap.compound.recovery -or $upgrade -cnotmatch ('^'+$uuid+'$') -or
      $grant.compound_plan_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
      $grant.native_fence_relative -cne ('children/'+$operation+'/transaction.json') -or
      (Get-SetupCanonicalHash $cap.compound.old.package) -cne (Get-SetupCanonicalHash $stage.binding.old_release)){return $false}
   $plan=Read-AdministrativeRecord (Join-Path $script:InstallerState ('upgrades/'+$upgrade+'/plan.json'))
   $nativeChild=[ordered]@{transaction_id=$operation;session_id=$cap.session_id;package=$cap.package;helper_sha256=$cap.helper_sha256}
   if($plan.schema_version -ne 1 -or $plan.upgrade_id -cne $upgrade -or $plan.phase -cne 'ready' -or $plan.sequence -ne 6 -or
      (Get-SetupCanonicalHash $plan.owner) -cne (Get-SetupCanonicalHash $grant.owner) -or
      (Get-SetupCanonicalHash $plan.old) -cne (Get-SetupCanonicalHash $cap.compound.old) -or
      (Get-SetupCanonicalHash $plan.new) -cne (Get-SetupCanonicalHash $nativeChild)){return $false}
   # The grant binds the same plan immediately before terminal ready publication.
   $reserved=[ordered]@{}
   foreach($field in $plan.psobject.Properties){$reserved[$field.Name]=$field.Value}
   $reserved.phase='reconciled';$reserved.sequence=5
   if((Get-SetupCanonicalHash $reserved) -cne $grant.compound_plan_sha256){return $false}
   $history=Join-Path $script:InstallerState ('upgrade-history/'+$upgrade)
   $barrier=[ordered]@{schema_version=1;upgrade_id=$upgrade;new_transaction_id=$operation;
     old_package_sha256=$stage.binding.old_release.package_sha256;new_package_sha256=$job.release.msi_sha256}
   $barrierHash=Get-SetupCanonicalHash $barrier
   if((Get-SetupCanonicalHash (Read-AdministrativeRecord (Join-Path $script:InstallerState 'upgrade.json') -PublicState)) -cne $barrierHash -or
      (Get-SetupCanonicalHash (Read-AdministrativeRecord (Join-Path $history 'barrier.json') -PublicState)) -cne $barrierHash){return $false}
   $readyPath=Join-Path $history 'ready.json'
   $terminal=Read-AdministrativeRecord (Join-Path $history 'complete.json') -PublicState
   $barrier.successor_product_code=$grant.package.product_code;$barrier.source_revision=$job.release.source_revision
   $barrier.phase='ready'
   $ready=Read-AdministrativeRecord $readyPath -PublicState
   if((Get-SetupCanonicalHash $ready) -cne (Get-SetupCanonicalHash $barrier)){return $false}
   $barrier.Remove('phase')
   $barrier.ready_sha256=(Get-FileHash -LiteralPath $readyPath).Hash.ToLowerInvariant()
   if((Get-SetupCanonicalHash $terminal) -cne (Get-SetupCanonicalHash $barrier)){return $false}
  }elseif($null -ne $grant.compound_plan_sha256 -or $grant.native_fence_relative -cne 'transaction.json'){return $false}
 }
 $capture=Read-AdministrativeRecord (Join-Path $script:InstallerState ('transactions/'+$operation+'/data-root-before.json'))
 if($OriginalGrant -and $grant.capture.session_id -cne $grant.native_session_id){
  $captureCap=Read-AdministrativeRecord (Join-Path $script:InstallerState ('capabilities/'+$grant.capture.session_id+'.json'))
  if($captureCap.schema_version -ne 1 -or $captureCap.session_id -cne $grant.capture.session_id -or
     $captureCap.transaction_id -cne $operation -or $captureCap.operation -cne 'install' -or
     $captureCap.helper_sha256 -cne $grant.helper_sha256 -or
     (Get-SetupCanonicalHash $captureCap.package) -cne (Get-SetupCanonicalHash $grant.package) -or
     (Get-SetupCanonicalHash $captureCap.owner) -cne (Get-SetupCanonicalHash $grant.owner)){return $false}
 }
 return ($capture.schema_version -eq 1 -and $capture.phase -ceq 'configured' -and
         $capture.binding.transaction_id -ceq $operation -and $capture.binding.package_sha256 -ceq $job.release.msi_sha256 -and
         $capture.binding.session_id -ceq $grant.capture.session_id -and
         (Get-SetupCanonicalHash ([pscustomobject]@{binding=$capture.binding;snapshot=$capture.snapshot})) -ceq $grant.capture.capture_sha256)
}
function Test-RecoveredTargetBinding($job,$after,[switch]$RequireAdoption){
 try{
  if(($job.native_exit -isnot [int] -and $job.native_exit -isnot [long]) -or $job.native_exit -ne 21 -or
     $job.native_started -cne $true -or !$job.release -or (Test-CoreOrNativeBusy)){return $false}
  foreach($part in @($after.foundation,$after.core)){
   if($part.version -cne $job.release.version -or $part.source_revision -cne $job.release.source_revision -or $part.package_sha256 -cne $job.release.msi_sha256){return $false}
  }
  foreach($value in @($after.foundation.native_verified,$after.core.verified,$after.provenance.verified)){if($value -isnot [bool] -or !$value){return $false}}
  if($after.core.origin -cne 'msi' -or $after.eligibility -cne 'ALREADY_CURRENT' -or $after.provenance.conflict -isnot [bool] -or $after.provenance.conflict -or $after.pending.active_or_degraded -isnot [bool] -or $after.pending.active_or_degraded){return $false}
  if(Test-Path -LiteralPath (Join-Path $script:InstallerState 'native-continuation.json')){return $false}
  $stage=Read-BoundedJson (Join-Path $script:InstallerState 'staged-update.json') 262144
  $operation=[string]$stage.binding.operation_id
  if($stage.schema_version -cne 'endpoint_windows_staged_update_v1' -or $stage.phase -cne 'accepted' -or $operation -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or $operation -ceq $job.previous_native_id -or (Get-SetupCanonicalHash $stage.binding) -cne $stage.binding_sha256){return $false}
  foreach($key in @('version','source_revision','package_sha256')){if(!$job.before.foundation.$key -or $stage.binding.old_release.$key -cne $job.before.foundation.$key){return $false}}
  $start=[DateTimeOffset]::Parse($job.native_created).UtcDateTime;$end=[DateTimeOffset]::Parse($job.native_ended).UtcDateTime
  $owner=[DateTime]::FromFileTimeUtc([long]$stage.owner.created)
  if($end -lt $start -or $owner -lt $start -or $owner -gt $end){return $false}
  $transaction=Join-Path $script:InstallerState ('transactions\'+$operation)
  $grantPath=Join-Path $transaction 'native-continuation-grant.json';$finishPath=Join-Path $transaction 'native-continuation-finished.json'
  Assert-AdministrativePath $grantPath;Assert-AdministrativePath $finishPath
  $grant=Read-BoundedJson $grantPath 32768;$finished=Read-BoundedJson $finishPath 4096
  if($grant.schema_version -ne 1 -or $grant.transaction_id -cne $operation -or $finished.schema_version -ne 1 -or $finished.grant_sha256 -cne (Get-SetupCanonicalHash $grant)){return $false}
  $trialAdopted=$false
  if((Get-SetupCanonicalHash $grant.owner) -ceq (Get-SetupCanonicalHash $stage.owner)){
   $ownerPath=Join-Path $script:InstallerState ('staged-recovery/'+$operation+'/owner.json')
   if($RequireAdoption -or $job.native_stage -cne 'accepted' -or (Test-Path -LiteralPath $ownerPath)){
    if(!(Test-AdoptedRecoveredTarget $job $stage $grant $start $end -OriginalGrant)){return $false}
    $trialAdopted=$true
   }
  }elseif(!(Test-AdoptedRecoveredTarget $job $stage $grant $start $end)){return $false}
  foreach($package in @($grant.package,$stage.binding.new_release)){
   if($package.version -cne $job.release.version -or $package.source_revision -cne $job.release.source_revision -or $package.package_sha256 -cne $job.release.msi_sha256){return $false}
  }
  if($stage.binding.candidate_version -cne $job.release.version -or $stage.binding.candidate_source_revision -cne $job.release.source_revision -or $grant.selection.tree_sha256 -cne $stage.binding.candidate_tree_sha256){return $false}
  $selected=Join-Path $script:AgentRoot 'current.json';$previous=Join-Path $script:AgentRoot 'previous.json'
  Assert-NoReparse $selected;Assert-NoReparse $previous
  if((Get-FileHash -LiteralPath $selected).Hash.ToLowerInvariant() -cne $grant.selection.selected_sha256){return $false}
  if(Test-Path -LiteralPath $previous){if((Get-FileHash -LiteralPath $previous).Hash.ToLowerInvariant() -cne $grant.selection.previous_sha256){return $false}}elseif($null -ne $grant.selection.previous_sha256){return $false}
  if($grant.completion_relative -cnotmatch ('^transactions/'+$operation+'/(attempts/[0-9a-f-]{36}/)?completed\.json$')){return $false}
  $completionPath=Join-Path $script:InstallerState $grant.completion_relative
  if($trialAdopted){
   if((Get-SetupCanonicalHash (Read-AdministrativeRecord $grantPath)) -cne (Get-SetupCanonicalHash $grant) -or
      (Get-SetupCanonicalHash (Read-AdministrativeRecord $finishPath)) -cne (Get-SetupCanonicalHash $finished)){return $false}
   $completion=Read-AdministrativeRecord $completionPath -PublicState
  }else{$completion=Read-BoundedJson $completionPath 16384}
  if((Get-SetupCanonicalHash $completion) -cne (Get-SetupCanonicalHash $grant.completion) -or $completion.transaction_id -cne $operation -or $completion.operation -cne 'install' -or $completion.phase -cne 'complete' -or $completion.startup_restored -cne $true){return $false}
  if($completion.package.version -cne $job.release.version -or $completion.package.source_revision -cne $job.release.source_revision -or $completion.package.sha256 -cne $job.release.msi_sha256){return $false}
  return $true
 }catch{return $false}
}
function Test-RecoveredTargetSoak($soak){
 try{
  if(!$soak){return $false}
  foreach($name in @('duration_seconds','samples','sensor_count','sensor_cpu_percent_max')){if($null -eq $soak.$name -or $soak.$name -is [bool] -or [double]::IsNaN([double]$soak.$name) -or [double]::IsInfinity([double]$soak.$name)){return $false}}
  if($soak.duration_seconds -lt 180 -or $soak.samples -lt 6 -or $soak.sensor_count -lt 1 -or $soak.sensor_cpu_percent_max -lt 0 -or $soak.sensor_cpu_percent_max -gt 100){return $false}
  foreach($name in @('services_stable','companions_stable','connected')){if($soak.$name -isnot [bool] -or !$soak.$name){return $false}}
  return $true
 }catch{return $false}
}
function Complete-RecoveredTarget($job,$setup,$after){
 $context=[pscustomobject]@{assignment_id=$job.assignment_id;native_exit=$job.native_exit;release=$job.release;companions=@(Get-CompanionSessions)}
 $private=Compare-PrivateSnapshot $job.private_before (Get-PrivateSnapshot)
 $valid=($context.companions.Count -gt 0)
 foreach($part in @($private.credential,$private.identity,$private.origin,$private.ca)){if($part -isnot [bool] -or !$part){$valid=$false}}
 foreach($session in $context.companions){
  $expected=if($session.name -ceq 'EndpointAgentTray.exe'){$job.release.tray_sha256}elseif($session.name -ceq 'EndpointUserSensor.exe'){$job.release.sensor_sha256}else{$null}
  if($expected -cnotmatch '^[0-9a-f]{64}$' -or $session.sha256 -cne $expected){$valid=$false}
 }
 if(!$valid){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
 $restored=Restore-Companions $context
 # Force a new epoch and use current target companions without replacing the
 # original source companion history in the persisted job.
 $soak=Observe-InstalledRuntime $job $job.release.version $context
 $fresh=Read-SetupPreflight $setup
 $proof=New-NativeProof $job $fresh 'accepted' 21 $restored;$proof.soak=$soak
 if(!(Test-RecoveredTargetBinding $job $fresh) -or !(Test-NativeProofHealthy $proof) -or !(Test-RecoveredTargetSoak $soak)){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
 # The initial hello predates the180second soak; refresh authenticated presence
 # without weakening the server's90second qualified-observer freshness gate.
 $hello=Get-ClientHello
 if(!$hello.ready -or $hello.core_version -cne $job.release.version -or $hello.foundation_version -cne $job.release.version){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
 $accepted=Invoke-EndpointJson 'POST' '/agent/v1/setup-updates/hello' $hello
 if($accepted.device_id -cne $script:DeviceId -or $accepted.device_id -cne $job.device_id){throw 'setup_hello_device_differs'}
 Send-Progress $job 'failed' $proof 'native_failed_target_recovered'
}
function ConvertFrom-SetupAuditEvent($event){
 $xml=[xml]$event.ToXml();$fields=@{}
 foreach($field in $xml.Event.EventData.Data){
  $name=[string]$field.Name
  if($name -cin @('NewProcessId','NewProcessName','ParentProcessName','ProcessId','ProcessName','Status','SubjectUserSid','SubjectLogonId')){
   if($fields.ContainsKey($name)){throw 'ambiguous_audit_event'}
   $fields[$name]=[string]$field.'#text'
  }
 }
 $result=@{id=$event.Id;record=$event.RecordId;time=[DateTimeOffset]$event.TimeCreated;source=$event.ProviderName}
 if($event.Id -in @(4688,4689)){
  $id=if($event.Id -eq 4688){$fields.NewProcessId}else{$fields.ProcessId}
  if($id -cnotmatch '^0x[0-9a-f]{1,8}$'){throw 'ambiguous_audit_event'}
  $result.process_id=[Convert]::ToUInt32($id.Substring(2),16)
  $result.path=if($event.Id -eq 4688){$fields.NewProcessName}else{$fields.ProcessName}
  $result.parent=$fields.ParentProcessName;$result.status=$fields.Status
  $result.sid=$fields.SubjectUserSid;$result.logon=$fields.SubjectLogonId
 }
 return $result
}
function Get-SetupAuditTimeline([int]$processId,[DateTimeOffset]$created){
 $currentBoot=[DateTimeOffset](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
 $nextBoot=$null
 if($currentBoot -gt $created){
  # Security 4608 can reach the log after the kernel started the next boot.
  $event=Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';
   Id=12;StartTime=$created.UtcDateTime} -Oldest -MaxEvents 1 -ErrorAction Stop
  $xml=[xml]$event.ToXml()
  $start=@($xml.Event.EventData.Data | Where-Object Name -ceq 'StartTime')
  if($start.Count -ne 1){throw 'ambiguous_audit_event'}
  $nextBoot=[DateTimeOffset]::Parse([string]$start[0].'#text',[Globalization.CultureInfo]::InvariantCulture)
  if($nextBoot -le $created -or $nextBoot -gt $currentBoot.AddSeconds(1)){throw 'ambiguous_audit_event'}
 }
 $boot=Get-WinEvent -FilterHashtable @{LogName='Security';ProviderName='Microsoft-Windows-Security-Auditing';
  Id=4608;StartTime=$created.AddDays(-30).UtcDateTime;EndTime=$created.AddSeconds(-1).UtcDateTime} -MaxEvents 1 -ErrorAction Stop
 $first=$created.AddSeconds(-1).UtcDateTime.ToString('o',[Globalization.CultureInfo]::InvariantCulture)
 $last=$created.AddHours(4).UtcDateTime.ToString('o',[Globalization.CultureInfo]::InvariantCulture)
 $window="TimeCreated[@SystemTime >= '$first' and @SystemTime <= '$last']"
 $hex='0x'+$processId.ToString('x',[Globalization.CultureInfo]::InvariantCulture)
 $query="*[System[(EventID=4608 or EventID=1100 or EventID=1101 or EventID=1102 or EventID=1104 or EventID=1108) and $window]] or *[System[(EventID=4688 or EventID=4689) and $window] and EventData[Data[@Name='NewProcessId']='$hex' or Data[@Name='ProcessId']='$hex']]"
 $records=@(Get-WinEvent -LogName Security -FilterXPath $query -Oldest -MaxEvents 65 -ErrorAction Stop)
 if($records.Count -gt 64){throw 'ambiguous_audit_event'}
 return @{boot=(ConvertFrom-SetupAuditEvent $boot);records=@($records|ForEach-Object {ConvertFrom-SetupAuditEvent $_});next_boot=$nextBoot}
}
function Find-SetupAuditExit([int]$processId,[DateTimeOffset]$created,[string]$setup,[string]$parent,$boot,$records,$nextBoot=$null){
 $source='Microsoft-Windows-Security-Auditing'
 if($boot.id -ne 4608 -or $boot.source -cne $source -or $boot.record -lt 1 -or $boot.time -ge $created.AddSeconds(-1)){return}
 $last=$boot.record;$start=$null;$exitRecord=$null
 foreach($row in $records){
  if($row.record -le $last){return}
  $last=$row.record
  if($null -ne $nextBoot -and $row.time -ge $nextBoot){break}
  if($row.id -eq 1102){return}
  if($row.id -in @(4608,1100,1101,1104,1108)){break}
  if($row.source -cne $source){return}
  if($row.process_id -ne $processId){continue}
  if($row.id -eq 4688){
   if($exitRecord){break}
   if($start -or $row.path -ine $setup -or $row.parent -ine $parent -or $row.sid -cne 'S-1-5-18' -or
      $row.logon -cne '0x3e7' -or [Math]::Abs(($row.time-$created).TotalSeconds) -gt 1){return}
   $start=$row
  }elseif($row.id -eq 4689){
   if(!$start -or $exitRecord -or $row.path -ine $setup -or $row.sid -cne $start.sid -or $row.logon -cne $start.logon -or
      $row.time -lt $created -or $row.time -lt $start.time -or $row.time -gt $created.AddHours(4) -or
      $row.time -gt [DateTimeOffset]::UtcNow -or $row.status -cnotmatch '^0x[0-9a-f]{1,8}$'){return}
   $exitRecord=$row
  }
 }
 if(!$exitRecord){return}
 $code=[Convert]::ToUInt32($exitRecord.status.Substring(2),16)
 return @{code=[BitConverter]::ToInt32([BitConverter]::GetBytes($code),0);ended=$exitRecord.time.UtcDateTime.ToString('o')}
}
function Initialize-SetupExitRecorder {
 if('EndpointSetupExitRecorder' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class EndpointSetupExitRecorder {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool MoveFileEx(string existing, string destination, uint flags);
    public static void Watch(int pid, long createdUtcTicks, string launchJson, string path) {
        Process child = null;
        try {
            child = Process.GetProcessById(pid);
            // Pin a separate handle before returning to the main reporting loop.
            if (child.Handle == IntPtr.Zero || child.StartTime.ToUniversalTime().Ticks != createdUtcTicks) return;
            Process retained = child;
            if (ThreadPool.QueueUserWorkItem(delegate { Record(retained, launchJson, path); })) child = null;
        } catch (ArgumentException) {
        } catch (InvalidOperationException) {
        } catch (Win32Exception) {
            // The original waiter still owns its handle if a second open fails.
        } finally { if (child != null) child.Dispose(); }
    }

    private static void Record(Process child, string launch, string path) {
        string pending = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try {
            using (child) {
                if (!child.WaitForExit(Int32.MaxValue)) return;
                string record = "{\"launch\":" + launch + ",\"code\":" +
                    child.ExitCode.ToString(CultureInfo.InvariantCulture) + ",\"ended\":\"" +
                    child.ExitTime.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture) + "\"}";
                byte[] data = Encoding.UTF8.GetBytes(record);
                using (FileStream file = new FileStream(pending, FileMode.CreateNew, FileAccess.Write,
                        FileShare.None, 4096, FileOptions.WriteThrough)) {
                    file.Write(data, 0, data.Length);
                    file.Flush(true);
                }
                const uint MOVEFILE_WRITE_THROUGH = 0x8;
                if (!MoveFileEx(pending, path, MOVEFILE_WRITE_THROUGH)) throw new Win32Exception();
            }
        } catch (IOException) {
        } catch (UnauthorizedAccessException) {
        } catch (InvalidOperationException) {
        } catch (Win32Exception) {
            // Partial receipts are never published. The main waiter and OS audit remain independent.
        } finally {
            try { File.Delete(pending); } catch (IOException) {} catch (UnauthorizedAccessException) {}
        }
    }
}
'@
}
function Read-SetupHandleExit([string]$path,$job) {
 $receipt=Read-AdministrativeRecord $path
 $launch=$receipt.launch
 if(!$launch -or $launch.assignment_id -cne $job.assignment_id -or $launch.attempt_id -cne $job.attempt_id -or
    $launch.sha256 -cne $job.release.sha256 -or $launch.pid -isnot [int] -or $launch.pid -ne $job.native_pid -or
    $launch.created -cne $job.native_created -or $receipt.code -isnot [int]){return $null}
 $culture=[Globalization.CultureInfo]::InvariantCulture
 $end=[DateTimeOffset]::ParseExact([string]$receipt.ended,'o',$culture)
 $start=[DateTimeOffset]::ParseExact([string]$launch.created,'o',$culture)
 if($end.Offset -ne [TimeSpan]::Zero -or $end -lt $start -or $end -gt [DateTimeOffset]::UtcNow){return $null}
 return @{code=$receipt.code;ended=$end.UtcDateTime.ToString('o')}
}
function Restore-RecordedNativeExit($job,[string]$setup){
 if(!$job -or $job.native_started -isnot [bool] -or !$job.native_started -or $null -ne $job.native_exit -or $job.native_ended -or
    ($job.native_pid -isnot [int] -and $job.native_pid -isnot [long]) -or $job.native_pid -lt 1 -or $job.native_pid -gt [int]::MaxValue -or
    $job.attempt_id -cnotmatch '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or
    $job.release.sha256 -cnotmatch '^[0-9a-f]{64}$'){return $false}
 $pin=$null
 try{
  $root=Get-JobRoot $job.assignment_id;Assert-AdministrativePath $root
  if($setup -ine (Join-Path $root 'Setup.exe')){return $false}
  $marker=Read-AdministrativeRecord (Join-Path $root 'native-started.json')
  if($marker.assignment_id -cne $job.assignment_id -or $marker.attempt_id -cne $job.attempt_id -or $marker.sha256 -cne $job.release.sha256){return $false}
  $created=[DateTimeOffset]::ParseExact([string]$job.native_created,'o',[Globalization.CultureInfo]::InvariantCulture)
  $started=[DateTimeOffset]::Parse([string]$marker.utc,[Globalization.CultureInfo]::InvariantCulture)
  if($created.Offset -ne [TimeSpan]::Zero -or $started -gt $created -or ($created-$started).TotalSeconds -gt 60){return $false}
  Assert-AdministrativePath $setup
  $pin=[IO.File]::Open($setup,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  Assert-SignedFile $setup $job.release.sha256
  $handleReceipt=Join-Path $root 'native-exit.json'
  if (Test-Path -LiteralPath $handleReceipt) {
   $verified=Read-SetupHandleExit $handleReceipt $job
  } else {
   $timeline=Get-SetupAuditTimeline ([int]$job.native_pid) $created
   $parent=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
   $verified=Find-SetupAuditExit ([int]$job.native_pid) $created $setup $parent $timeline.boot $timeline.records $timeline.next_boot
  }
  if(!$verified){return $false}
  $held=$job.phase -ceq 'recovery_required'
  if($held){$job|Add-Member -NotePropertyName native_exit_hold_preserved -NotePropertyValue $true}
  $job.native_exit=$verified.code;$job.native_ended=$verified.ended
  try{Save-Job $job}catch{
   $job.native_exit=$null;$job.native_ended=$null
   if($held){$job.PSObject.Properties.Remove('native_exit_hold_preserved')}
   return $false
  }
  return $true
 }catch{return $false}finally{if($pin){$pin.Dispose()}}
}
function Invoke-NativeSetup($job,[string]$setup){
 $canRecord=$false
 try {Initialize-SetupExitRecorder;$canRecord=$true} catch {Write-Verbose 'Background process-exit recording unavailable'}
 $marker=Join-Path (Get-JobRoot $job.assignment_id) 'native-started.json'
 $bytes=[Text.Encoding]::UTF8.GetBytes((@{assignment_id=$job.assignment_id;attempt_id=$job.attempt_id;sha256=$job.release.sha256;utc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress))
 $f=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 $job.native_started=$true;$job.started_at=[DateTime]::UtcNow.ToString('o');Save-Job $job
 $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$setup;$info.Arguments='--quiet';$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 $process=[Diagnostics.Process]::Start($info);$handle=$process.Handle;$stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
 $created=$process.StartTime.ToUniversalTime()
 $job.native_pid=$process.Id;$job.native_created=$created.ToString('o');Save-Job $job
 $launch=@{assignment_id=$job.assignment_id;attempt_id=$job.attempt_id;sha256=$job.release.sha256;pid=$job.native_pid;created=$job.native_created}
 if($canRecord){[EndpointSetupExitRecorder]::Watch($process.Id,$created.Ticks,($launch|ConvertTo-Json -Compress),(Join-Path (Get-JobRoot $job.assignment_id) 'native-exit.json'))}
 $clock=[Diagnostics.Stopwatch]::StartNew()
 while(!$process.WaitForExit(1000)){
  if($clock.Elapsed.TotalMinutes -gt 40 -and !$job.observation_expired){
   $job.observation_expired=$true;Save-Job $job
   if($process.HasExited){break}
   try{Send-Progress $job 'recovery_required' $null 'native_still_running_after_observation_bound'}catch{}
  }
  if($process.HasExited){break}
  $journal=Read-BoundedJson (Join-Path $script:InstallerState 'staged-update.json')
  if($journal -and $journal.binding.operation_id -cne $job.previous_native_id -and $journal.binding.new_release.package_sha256 -ceq $job.release.msi_sha256 -and $journal.phase -cne $job.native_stage){
   $job.native_stage=$journal.phase;Save-Job $job
   if($process.HasExited){break}
   $phase=if($job.observation_expired -or $job.phase -ceq 'recovery_required'){'recovery_required'}else{'installing'}
   try{Send-Progress $job $phase $null ('native_'+$journal.phase.Replace('-','_'))}catch{}
  }
 }
 try{
  $job.native_exit=[int]$process.ExitCode
  try{$job.native_ended=$process.ExitTime.ToUniversalTime().ToString('o')}catch{$job.native_ended=[DateTime]::UtcNow.ToString('o')}
  Save-Job $job
 }finally{$process.Dispose()}
}
function Complete-RestoredSource($job,[string]$setup,$after,$descriptor){
 # The canonical native owner already restored the source. This observer only
 # verifies it, including its original companion scope, and preserves exit21.
 $soak=Observe-InstalledRuntime $job $job.before.core.version $job
 $fresh=Read-SetupPreflight $setup
 $checked=Get-SourceRecoveryDescriptor $job $fresh
 $interrupted=$descriptor.schema_version -ceq 'windows_setup_interrupted_source_v1'
 # The wrapper retains exit 21 in the job. The interrupted MSI outcome is unknown.
 $exit=if(!$interrupted){21}
 $proof=New-NativeProof $job $fresh 'unchanged' $exit ([bool]$soak.companions_stable)
 $proof.soak=$soak;$proof.source_recovery=$checked
 if((Test-CoreOrNativeBusy) -or !$checked -or (Get-SetupCanonicalHash $checked) -cne (Get-SetupCanonicalHash $descriptor) -or !(Test-NativeProofHealthy $proof) -or !(Test-RecoveredTargetSoak $soak)){
  Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return
 }
 $hello=Get-ClientHello
 $acceptedVersions=if($interrupted){@($script:ClientVersion)}else{@('1.0.8',$script:ClientVersion)}
 if(!$hello.ready -or $hello.client_version -cnotin $acceptedVersions -or $hello.core_version -cne $job.before.core.version -or $hello.foundation_version -cne $job.before.foundation.version){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
 $accepted=Invoke-EndpointJson 'POST' '/agent/v1/setup-updates/hello' $hello
 if($accepted.device_id -cne $script:DeviceId -or $accepted.device_id -cne $job.device_id){throw 'setup_hello_device_differs'}
 $reason=if($interrupted){'native_interrupted_source_restored'}else{'native_failed_source_restored'}
 Send-Progress $job 'failed' $proof $reason
}
function Complete-NativeJob($job,[string]$setup){
 if($job.native_exit -ne 0 -and $job.native_exit -ne 67){
  # A verified terminal recovery can settle a known wrapper failure.
  # An unresolved native journal retains the original assignment.
  if($job.native_exit -ne 21 -or (Test-CoreOrNativeBusy)){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
  if($job.phase -cne 'recovery_required'){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery'}
  $after=Read-SetupPreflight $setup
  if(Test-RecoveredTargetBinding $job $after){Complete-RecoveredTarget $job $setup $after;return}
  $sourceRecovery=Get-SourceRecoveryDescriptor $job $after
  if($sourceRecovery){Complete-RestoredSource $job $setup $after $sourceRecovery;return}
  foreach($part in @('foundation','core')){
   foreach($field in @('version','source_revision')){
    if(!$job.before.$part.$field -or $after.$part.$field -cne $job.before.$part.$field){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
   }
  }
  if($job.before.core.package_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $after.core.package_sha256 -cne $job.before.core.package_sha256 -or $after.foundation.package_sha256 -cne $job.before.foundation.package_sha256 -or $after.core.origin -cne $job.before.core.origin -or $after.pending.active_or_degraded){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
  $journal=Read-BoundedJson (Join-Path $script:InstallerState 'staged-update.json')
  $observed=$(if($journal){$journal.binding.operation_id}else{$null})
  if($observed -cne $job.previous_native_id){Send-Progress $job 'recovery_required' $null 'native_exit_requires_recovery';return}
  $restored=Restore-Companions $job
  $proof=New-NativeProof $job $after 'unchanged' 21 $restored
  $proof.soak=Observe-InstalledRuntime $job $job.before.core.version
  if(!(Test-NativeProofHealthy $proof) -or !$proof.soak.services_stable -or !$proof.soak.connected -or !$proof.soak.companions_stable){Send-Progress $job 'recovery_required' $proof 'native_exit_requires_recovery';return}
  Send-Progress $job 'failed' $proof 'native_failed_source_verified';return
 }
 if($job.native_exit -eq 0 -and $job.phase -cin @('installing','recovery_required')){Send-Progress $job 'verifying'}
 $script:Stage='native_verification'
 $after=Read-SetupPreflight $setup
 for($n=0;$after.pending.active_or_degraded -and $n -lt 12;$n++){Start-Sleep -Seconds 5;$after=Read-SetupPreflight $setup}
 if($job.native_exit -eq 67){
  if($after.foundation.version -cne $job.before.foundation.version -or $after.core.version -cne $job.before.core.version -or $after.foundation.package_sha256 -cne $job.before.foundation.package_sha256){throw 'rollback_source_differs'}
  $script:Stage='user_session_restore';$restored=Restore-Companions $job
  $proof=New-NativeProof $job $after 'rolled-back' 67 $restored
  if(!(Test-NativeProofHealthy $proof)){Send-Progress $job 'recovery_required' $proof 'rollback_verification_failed';return}
  Send-Progress $job 'rolled_back' $proof 'setup_automatically_rolled_back'
 }else{
  foreach($part in @($after.foundation,$after.core)){if($part.version -cne $job.release.version -or $part.source_revision -cne $job.release.source_revision -or $part.package_sha256 -cne $job.release.msi_sha256){throw 'target_native_binding_differs'}}
  if($after.core.origin -cne 'msi' -or $after.eligibility -cne 'ALREADY_CURRENT'){throw 'target_native_not_current'}
  $null=Assert-FullSetupSource $after $job.release
  $job.companions=@(Get-CompanionSessions);Save-Job $job
  $script:Stage='user_session_restore';$restored=Restore-Companions $job
  $proof=New-NativeProof $job $after 'accepted' 0 $restored
  $proof.soak=Observe-InstalledRuntime $job
  if(!(Test-NativeProofHealthy $proof) -or !$proof.soak.services_stable -or !$proof.soak.connected -or !$proof.soak.companions_stable){Send-Progress $job 'recovery_required' $proof 'post_install_verification_failed';return}
  $script:Stage='server_acceptance';Send-Progress $job 'applied' $proof 'setup_post_restart_confirmed'
 }
}
function Observe-InstalledRuntime($job,[string]$expectedVersion,$companionContext=$null,[switch]$ObservationOnly){
 # Source recovery always starts a new observation epoch. A target-version
 # cache from a previous observation cannot stand in for the surviving source.
 if(!$ObservationOnly -and !$expectedVersion -and $job.soak -and $job.soak.duration_seconds -ge 180 -and $job.soak.samples -ge 6 -and $job.soak.services_stable -and $job.soak.companions_stable -and $job.soak.connected){return $job.soak}
 if(!$expectedVersion){$expectedVersion=$job.release.version}
 $strictCompanions=($null -ne $companionContext)
 if($null -eq $companionContext){$companionContext=$job}
 $script:Stage='post_install_observation'
 $processors=[Math]::Max(1,[int](Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors)
 $services=@(Get-CimInstance Win32_Service -Filter "Name='EndpointAgent' OR Name='EndpointBrowserPolicy'"|Sort-Object Name|Select-Object Name,ProcessId)
 $baseline=$services|ConvertTo-Json -Compress;$stable=$true;$connected=$true;$companionsStable=$true;$maximum=0.0;$count=0;$previous=@{}
 $companionBaseline=@(Get-CompanionEvidence $companionContext)
 if($strictCompanions){
  foreach($captured in $companionContext.companions){
   if(!@($companionBaseline|Where-Object {$_.name -ceq $captured.name -and $_.session -eq $captured.session -and $_.sid -ceq $captured.sid}).Count){$companionsStable=$false}
  }
 }
 foreach($process in @(Get-Process -Name EndpointUserSensor -ErrorAction SilentlyContinue)){$previous[[string]$process.Id]=@{cpu=$process.CPU;created=$process.StartTime.ToUniversalTime().ToString('o')}}
 $clock=[Diagnostics.Stopwatch]::StartNew();$last=0.0;$samples=@()
 for($index=0;$index -lt 6;$index++){
  Start-Sleep -Seconds 30;$elapsed=$clock.Elapsed.TotalSeconds;$delta=0.0;$next=@{}
  $sensors=@(Get-Process -Name EndpointUserSensor -ErrorAction SilentlyContinue);$count=$sensors.Count
  if($strictCompanions -and $count -lt 1){$companionsStable=$false}
  foreach($process in $sensors){$id=[string]$process.Id;$created=$process.StartTime.ToUniversalTime().ToString('o');if($previous.ContainsKey($id) -and $previous[$id].created -ceq $created){$delta+=[Math]::Max(0.0,$process.CPU-$previous[$id].cpu)};$next[$id]=@{cpu=$process.CPU;created=$created}}
  $percent=[Math]::Min(100.0,[Math]::Max(0.0,$delta/($elapsed-$last)/$processors*100.0));$maximum=[Math]::Max($maximum,$percent)
  $current=@(Get-CimInstance Win32_Service -Filter "Name='EndpointAgent' OR Name='EndpointBrowserPolicy'"|Sort-Object Name|Select-Object Name,ProcessId)
  if(($current|ConvertTo-Json -Compress) -cne $baseline -or @($current|Where-Object ProcessId -eq 0).Count){$stable=$false}
  try{
   $surviving=@($companionBaseline|Where-Object {(Get-LiveSessionSid ([int]$_.session)) -ceq $_.sid})
   if($strictCompanions -and $surviving.Count -ne $companionBaseline.Count){$companionsStable=$false}
   $companionNow=@(Get-CompanionEvidence $companionContext)
   if(($surviving|ConvertTo-Json -Depth 5 -Compress) -cne ($companionNow|ConvertTo-Json -Depth 5 -Compress)){$companionsStable=$false}
   $companionBaseline=$surviving
  }catch{$companionsStable=$false}
  $status=Read-BoundedJson (Join-Path $script:ProgramData 'Endpoint Platform\Tray\agent-status.json') 65536
  if(!$status -or $status.version -cne $expectedVersion -or $status.agent_state -cne 'running' -or $status.endpoint_state -cne 'connected' -or ([DateTimeOffset]::UtcNow-[DateTimeOffset]::Parse($status.observed_at)).TotalSeconds -gt 90){$connected=$false}
  if(!$ObservationOnly){
   $samples+=@{elapsed_seconds=[Math]::Round($elapsed,3);sensor_count=$count;sensor_cpu_percent=[Math]::Round($percent,4);utc=[DateTime]::UtcNow.ToString('o')}
   Write-PrivateJson (Join-Path (Get-JobRoot $job.assignment_id) 'observation.json') $samples
  }
  $previous=$next;$last=$elapsed
 }
 $soak=[ordered]@{duration_seconds=[Math]::Round($clock.Elapsed.TotalSeconds,3);samples=6;sensor_count=$count;sensor_cpu_percent_max=[Math]::Round($maximum,4);services_stable=$stable;companions_stable=$companionsStable;connected=$connected}
 if(!$ObservationOnly){$job.soak=$soak;Save-Job $job}
 return $soak
}
function Save-ClientStatus([string]$code,$job=$null,[int]$line=0){
 if(!(Test-Path -LiteralPath $script:StateRoot)){return}
 Write-PrivateJson (Join-Path $script:StateRoot 'status.json') @{client_version=$script:ClientVersion;utc=[DateTime]::UtcNow.ToString('o');safe_code=$code;stage=$script:Stage;line=$line;assignment_id=$(if($job){$job.assignment_id}else{$null})}
}
function Get-ActiveJob {
 $active=Read-BoundedJson (Join-Path $script:StateRoot 'active.json') 4096
 if(!$active -or !$active.assignment_id){return $null}
 $root=Get-JobRoot $active.assignment_id;Assert-AdministrativePath $root
 $job=Read-BoundedJson (Join-Path $root 'job.json')
 if(!$job -or $job.assignment_id -cne $active.assignment_id -or $job.device_id -cne $script:DeviceId){throw 'client_journal_invalid'}
 return $job
}
function Test-TerminalPhase([string]$phase){return $phase -cin @('applied','already_current','failed','rolled_back','blocked','cancelled')}
function Remove-SettledSetupDownload($job){
 if(!$job -or $job.report -or !(Test-TerminalPhase $job.phase)){return}
 $root=Get-JobRoot $job.assignment_id
 Assert-AdministrativePath $root
 $started=Join-Path $root 'native-started.json'
 Assert-NoReparse $started
 # Preserve evidence if the journal and native-start marker disagree, or if
 # native work started and its local exit remains unknown.
 if([bool]$job.native_started -ne (Test-Path -LiteralPath $started)){return}
 if($job.native_started -and $null -eq $job.native_exit){return}
 $setup=Join-Path $root 'Setup.exe'
 Assert-NoReparse $setup
 if(!(Test-Path -LiteralPath $setup -PathType Leaf)){return}
 Assert-AdministrativePath $setup
 if($job.release.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
  $job.release.size -is [bool] -or $job.release.size -le 0 -or $job.release.size -gt 536870912 -or
  (Get-Item -LiteralPath $setup).Length -ne $job.release.size -or
  (Get-FileHash -LiteralPath $setup).Hash -ine $job.release.sha256){return}
 [IO.File]::Delete($setup)
}
function Remove-HistoricalSetupDownloads([string]$activeAssignment){
 if($activeAssignment -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'){return}
 $jobs=Join-Path $script:StateRoot 'jobs'
 Assert-AdministrativePath $jobs
 $entries=[IO.Directory]::EnumerateDirectories($jobs).GetEnumerator()
 $scanned=0;$inspected=0
 try{
  while($scanned -lt 1024 -and $inspected -lt 8 -and $entries.MoveNext()){
   $scanned++
   $root=$entries.Current
   $id=[IO.Path]::GetFileName($root)
   if($id -ceq $activeAssignment -or $id -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'){continue}
   try{
    Assert-AdministrativePath $root
    $setup=Join-Path $root 'Setup.exe'
    Assert-NoReparse $setup
    if(!(Test-Path -LiteralPath $setup -PathType Leaf)){continue}
    $journal=Join-Path $root 'job.json'
    Assert-AdministrativePath $journal
    $job=Read-BoundedJson $journal
    if($job.assignment_id -cne $id -or $job.device_id -cne $script:DeviceId -or $job.report -or
     !(Test-TerminalPhase $job.phase) -or $job.native_started -isnot [bool]){continue}
    if($job.native_started){
     if($null -eq $job.native_exit){continue}
     $markerPath=Join-Path $root 'native-started.json'
     Assert-AdministrativePath $markerPath
     $marker=Read-BoundedJson $markerPath 4096
     if(!$job.attempt_id -or $marker.assignment_id -cne $id -or
      $marker.attempt_id -cne $job.attempt_id -or $marker.sha256 -cne $job.release.sha256){continue}
    }
    $inspected++
    Remove-SettledSetupDownload $job
   }catch{}
  }
 }finally{$entries.Dispose()}
}
function Sync-ServerJob($job){
 $status=Invoke-EndpointJson 'GET' ('/agent/v1/setup-updates/assignments/'+$job.assignment_id+'/status')
 if($status.phase -ceq 'cancelled' -and !$job.native_started){$job.phase='cancelled';$job.report=$null;Save-Job $job}
 if($job.phase -ceq 'recovery_required' -and !$job.native_started -and !$job.report -and
    $status.phase -cin @('failed','rolled_back','applied') -and $job.attempt_id -and
    $status.assignment_id -ceq $job.assignment_id -and $status.attempt_id -ceq $job.attempt_id){
  $job.phase=$status.phase;Save-Job $job
 }
}
function Get-PermanentFailureCode([string]$message){
 if($message -cin @('setup_legacy_browser_active','setup_legacy_browser_state_unknown','setup_observer_destination_conflict','setup_observer_archive_invalid','setup_source_not_supported','setup_source_unverified','setup_source_recovery_active','setup_source_newer_than_target','setup_agent_not_running','setup_disk_not_ready','setup_current_binding_differs','cached_artifact_differs','artifact_file_busy','artifact_size_differs','artifact_hash_differs','artifact_hash_mismatch','artifact_signature_invalid','target_native_binding_differs','target_native_not_current','rollback_source_differs','private_material_changed','native_observation_expired')){return $message}
 return $null
}
function Get-LocalFailureCode([Exception]$error,[string]$stage){
 for($cause=$error;$null -ne $cause;$cause=$cause.InnerException){
  if($cause.Message -cin @('default_os_tls_required','artifact_file_busy')){return $cause.Message}
  # ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED in Win32 or HRESULT form.
  if($stage -ceq 'download' -and ($cause.HResult -in @(-2147024671,-2147024670) -or
     ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -in @(225,226)))){
   return 'artifact_security_blocked'
  }
  if($cause -is [Net.WebException]){
   if($cause.Status -eq [Net.WebExceptionStatus]::TrustFailure){return 'endpoint_tls_trust_failed'}
   if($cause.Status -eq [Net.WebExceptionStatus]::SecureChannelFailure){return 'endpoint_tls_handshake_failed'}
  }
 }
 return 'client_run_failed'
}
function Report-ClientFailure($job,[string]$failure){
 if(!$job -or $job.report -or (Test-TerminalPhase $job.phase)){return}
 if($job.native_started){
  $code=if($failure -and $failure -cnotin @('setup_legacy_browser_active','setup_legacy_browser_state_unknown','artifact_file_busy','artifact_security_blocked')){$failure}else{'native_observation_unavailable'}
  Send-Progress $job 'recovery_required' $null $code
 }elseif($failure -and $job.phase -cin @('installing','verifying')){
  Send-Progress $job 'recovery_required' $null 'setup_outcome_unknown'
 }elseif($failure -and $job.phase -cin @('assigned','downloading','verified')){
  Send-Progress $job 'blocked' $null $failure
 }
}
function Invoke-SetupClient {
 Assert-System;Assert-AdministrativePath $PSCommandPath;Assert-SignedFile $PSCommandPath $null
 Assert-AdministrativePath $script:ClientRoot;Assert-AdministrativePath $script:StateRoot
 $script:Stage='authentication';Initialize-EndpointClient
 $job=Get-ActiveJob;$script:CurrentJob=$job
 $maintenanceReady=Invoke-CompanionMaintenance $job
 $hello=Get-ClientHello
 if(!$maintenanceReady -and $hello.safe_code -cne 'local_native_outcome_unconfirmed'){$hello.safe_code='user_companion_unavailable'}
 $accepted=Invoke-EndpointJson 'POST' '/agent/v1/setup-updates/hello' $hello
 if($accepted.device_id -cne $script:DeviceId){throw 'authenticated_device_differs'}
 if((!$job -or (Test-TerminalPhase $job.phase)) -and $accepted.PSObject.Properties['support_install_result_v1'] -and
    $accepted.support_install_result_v1 -ceq $true){
  $supportsErrorCode=$accepted.PSObject.Properties['support_install_error_code_v1'] -and $accepted.support_install_error_code_v1 -ceq $true
  try{Send-SupportInstallResult $supportsErrorCode}catch{}
 }
 if($job -and !(Test-TerminalPhase $job.phase)){Sync-ServerJob $job}
 if($job -and $job.report){
  $pending=$job.report;Send-Progress $job $pending.phase $pending.proof $pending.safe_code
  if($pending.phase -ceq 'installing' -and $job.phase -ceq 'blocked'){
   try{Remove-SettledSetupDownload $job}catch{}
   Save-ClientStatus 'operation_reported' $job;return
  }
 }
 if($job -and (Test-TerminalPhase $job.phase)){
  try{Remove-SettledSetupDownload $job}catch{}
 }
 if($job -and $job.native_started -and !(Test-TerminalPhase $job.phase)){
  $setup=Join-Path (Get-JobRoot $job.assignment_id) 'Setup.exe'
  if($null -eq $job.native_exit){
   $process=Get-Process -Id ([int]$job.native_pid) -ErrorAction SilentlyContinue
   try {
    if($process -and !$process.HasExited -and $process.StartTime.ToUniversalTime().ToString('o') -ceq $job.native_created){
     Save-ClientStatus 'native_still_running' $job;return
    }
   } finally {if($process){$process.Dispose()}}
   if(!(Restore-RecordedNativeExit $job $setup)){
    Send-Progress $job 'recovery_required' $null 'setup_outcome_unknown';return
   }
  }
  if($job.native_exit_hold_preserved -ceq $true){Save-ClientStatus 'native_exit_hold_preserved' $job;return}
  Assert-AdministrativePath $setup
  $pin=[IO.File]::Open($setup,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{Assert-SignedFile $setup $job.release.sha256;Complete-NativeJob $job $setup}finally{$pin.Dispose()}
  return
 }
 if($job -and !$job.native_started -and $job.phase -ceq 'verifying'){
  Send-Progress $job 'recovery_required' $null 'setup_outcome_unknown';return
 }
 if($job -and !$job.native_started -and $job.phase -ceq 'recovery_required'){
  Save-ClientStatus 'waiting_for_recovery' $job;return
 }
 if(!$hello.ready){Save-ClientStatus 'waiting_for_agent' $job;return}
 $recommendation=Invoke-EndpointJson 'GET' '/agent/v1/setup-updates/recommendation'
 if(!$recommendation){Save-ClientStatus $(if($maintenanceReady){'idle'}else{'user_companion_unavailable'}) $job;return}
 $assignment=Assert-SetupRecommendation $recommendation
 if($job -and $job.assignment_id -ceq $assignment -and (Test-TerminalPhase $job.phase)){
  Save-ClientStatus 'operation_reported' $job;return
 }
 if(!$job -or $job.assignment_id -cne $assignment){
  if($job -and !(Test-TerminalPhase $job.phase)){throw 'active_assignment_differs'}
  $jobs=Join-Path $script:StateRoot 'jobs';New-AdministrativeDirectory $jobs;$root=Get-JobRoot $assignment;New-AdministrativeDirectory $root
  if(Test-Path -LiteralPath (Join-Path $root 'job.json')){throw 'prior_assignment_must_not_reinstall'}
  if($job){try{Remove-HistoricalSetupDownloads $job.assignment_id}catch{}}
  $job=[pscustomobject][ordered]@{assignment_id=$assignment;device_id=$script:DeviceId;attempt_id=[guid]::NewGuid().ToString();release=$recommendation.release;phase='assigned';report=$null;native_started=$false;observation_expired=$false;native_pid=0;native_created=$null;native_exit=$null;native_ended=$null;started_at=$null;native_stage=$null;previous_native_id=$null;before=$null;private_before=$null;companions=@();soak=$null}
  Save-Job $job;Write-PrivateJson (Join-Path $script:StateRoot 'active.json') @{assignment_id=$assignment}
  $script:CurrentJob=$job
 }
 $root=Get-JobRoot $assignment;$setup=Join-Path $root 'Setup.exe';$pin=$null
 try{
  if($job.phase -ceq 'assigned'){Send-Progress $job 'downloading'}
  $script:Stage='download'
  $free=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($root)).AvailableFreeSpace
  if($free -lt ([long]$job.release.size*3+536870912)){
   Save-ClientStatus 'client_disk_insufficient' $job;return
  }
  Get-SetupArtifact $job $setup;Assert-AdministrativePath $setup
  $pin=Invoke-SetupArtifactFileOperation {[IO.File]::Open($setup,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}
  Assert-SignedFile $setup $job.release.sha256
  $script:Stage='preflight';$before=Read-SetupPreflight $setup;$decision=Assert-FullSetupSource $before $job.release
  $job.before=$before;$job.private_before=Get-PrivateSnapshot;$job.companions=@(Get-CompanionSessions)
  $native=Read-BoundedJson (Join-Path $script:InstallerState 'staged-update.json');$job.previous_native_id=$(if($native){$native.binding.operation_id}else{$null});Save-Job $job
  if($job.phase -ceq 'downloading'){Send-Progress $job 'verified'}
  if($decision -ceq 'ALREADY_CURRENT'){
   if($job.phase -ceq 'installing'){Send-Progress $job 'recovery_required' $null 'setup_outcome_unknown';return}
   $proof=New-NativeProof $job $before 'unchanged' $null $true
   if(!(Test-NativeProofHealthy $proof)){Send-Progress $job 'blocked' $proof 'current_state_verification_failed';return}
   Send-Progress $job 'already_current' $proof 'native_already_current';return
  }
  if(Test-CoreOrNativeBusy){Save-ClientStatus 'waiting_for_transaction' $job;return}
  if(Test-Path -LiteralPath (Join-Path $root 'native-started.json')){Send-Progress $job 'recovery_required' $null 'setup_outcome_unknown';return}
  $fresh=Get-ClientHello
  if(!$fresh.ready){Save-ClientStatus 'waiting_for_agent' $job;return}
  if($fresh.foundation_version -cne $before.foundation.version -or $fresh.core_version -cne $before.core.version -or
     ($fresh.foundation_msi_sha256 -and $fresh.foundation_msi_sha256 -cne $before.foundation.package_sha256)){
   Save-ClientStatus 'waiting_for_source_confirmation' $job;return
  }
  $accepted=Invoke-EndpointJson 'POST' '/agent/v1/setup-updates/hello' $fresh
  if($accepted.device_id -cne $script:DeviceId){throw 'authenticated_device_differs'}
  Send-Progress $job 'installing'
  if($job.phase -cne 'installing'){return}
  $script:Stage='native_setup';Invoke-NativeSetup $job $setup
  Complete-NativeJob $job $setup
 }finally{if($pin){$pin.Dispose()}}
 Save-ClientStatus 'operation_reported' $job
}

$script:Stage='entry';$script:Http=$null;$script:Credential=$null;$mutex=$null;$held=$false
try{
 Assert-System
 if($Mode -ceq 'Install'){Install-SetupClient;exit 0}
 $security=New-ClientMutexSecurity
 [bool]$created=$false;$mutex=[Threading.Mutex]::new($false,'Global\EndpointSetupUpdater-v1',[ref]$created,$security)
 $acl=$mutex.GetAccessControl()
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'client_mutex_unsafe'}
 foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($rule.IdentityReference.Value -cnotin @('S-1-5-18','S-1-5-32-544') -or $rule.AccessControlType -ne 'Allow'){throw 'client_mutex_unsafe'}}
 try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
 if(!$held){exit 0}
 Invoke-SetupClient
}catch{
 # Only a fixed code and line number leave the exception boundary. Neither
 # response bodies nor credentials, paths or arbitrary exception text are logged.
 $localCode=Get-LocalFailureCode $_.Exception $script:Stage
 $failure=if($localCode -ceq 'artifact_security_blocked'){$localCode}else{Get-PermanentFailureCode $_.Exception.Message}
 try{Report-ClientFailure $script:CurrentJob $failure}catch{}
 try{Save-ClientStatus $localCode $script:CurrentJob $_.InvocationInfo.ScriptLineNumber}catch{}
 exit 20
}finally{
 if($script:Http){$script:Http.Dispose()};$script:Credential=$null
 if($held -and $mutex){$mutex.ReleaseMutex()};if($mutex){$mutex.Dispose()}
}
