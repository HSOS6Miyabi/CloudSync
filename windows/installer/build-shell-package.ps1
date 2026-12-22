param(
    [Parameter(Mandatory=$true)][string]$StageDirectory,
    [Parameter(Mandatory=$true)][string]$Version,
    [Parameter(Mandatory=$true)][string]$Publisher,
    [Parameter(Mandatory=$true)][string]$SignTool,
    [Parameter(Mandatory=$true)][string[]]$SigningArguments
)
$ErrorActionPreference = 'Stop'
$sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
function Find-SdkTool([string]$Name) {
    $p = Get-ChildItem $sdk -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "x64/$Name.exe" } |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $p) { throw "Missing Windows SDK tool: $Name" }
    return $p
}
$mt = Find-SdkTool 'mt'
$makeappx = Find-SdkTool 'makeappx'
$publisherXml = [Security.SecurityElement]::Escape($Publisher)
$dir = Join-Path $StageDirectory 'shell-package'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
foreach ($size in 44,50,150) { Copy-Item (Join-Path $StageDirectory "Logo$size.png") $dir }
$manifest = @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
 xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
 xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
 xmlns:desktop4="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4"
 xmlns:desktop5="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"
 xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10"
 xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
 IgnorableNamespaces="uap uap10 desktop4 desktop5 com rescap">
 <Identity Name="CloudSync.Shell" Publisher="$publisherXml" Version="$Version.0" ProcessorArchitecture="neutral"/>
 <Properties><DisplayName>CloudSync</DisplayName><PublisherDisplayName>CloudSync</PublisherDisplayName><Logo>Logo50.png</Logo><uap10:AllowExternalContent>true</uap10:AllowExternalContent></Properties>
 <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.22000.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
 <Resources><Resource Language="en-us"/></Resources>
 <Applications>
  <Application Id="CloudSyncShell" Executable="CloudSyncShellHost.exe" uap10:TrustLevel="mediumIL" uap10:RuntimeBehavior="win32App">
   <uap:VisualElements DisplayName="CloudSync" Description="CloudSync Explorer commands" BackgroundColor="transparent" Square150x150Logo="Logo150.png" Square44x44Logo="Logo44.png" AppListEntry="none"/>
   <Extensions>
    <com:Extension Category="windows.comServer">
     <com:ComServer><com:SurrogateServer DisplayName="CloudSync Explorer">
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a41" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a42" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a43" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a44" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a45" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a46" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
      <com:Class Id="c41ee697-c171-4b53-bc66-d48830897a47" Path="CloudSyncShell.dll" ThreadingModel="STA"/>
     </com:SurrogateServer></com:ComServer>
    </com:Extension>
    <desktop4:Extension Category="windows.fileExplorerContextMenus">
     <desktop4:FileExplorerContextMenus>
      <desktop5:ItemType Type="*">
       <desktop5:Verb Id="CloudSyncExclude" Clsid="c41ee697-c171-4b53-bc66-d48830897a41"/>
       <desktop5:Verb Id="CloudSyncInclude" Clsid="c41ee697-c171-4b53-bc66-d48830897a42"/>
       <desktop5:Verb Id="CloudSyncHistory" Clsid="c41ee697-c171-4b53-bc66-d48830897a43"/>
       <desktop5:Verb Id="CloudSyncMount" Clsid="c41ee697-c171-4b53-bc66-d48830897a44"/>
       <desktop5:Verb Id="CloudSyncOpen" Clsid="c41ee697-c171-4b53-bc66-d48830897a46"/>
      </desktop5:ItemType>
      <desktop5:ItemType Type="Directory">
       <desktop5:Verb Id="CloudSyncExcludeFolder" Clsid="c41ee697-c171-4b53-bc66-d48830897a41"/>
       <desktop5:Verb Id="CloudSyncIncludeFolder" Clsid="c41ee697-c171-4b53-bc66-d48830897a42"/>
       <desktop5:Verb Id="CloudSyncMountFolder" Clsid="c41ee697-c171-4b53-bc66-d48830897a44"/>
       <desktop5:Verb Id="CloudSyncUnmountFolder" Clsid="c41ee697-c171-4b53-bc66-d48830897a45"/>
       <desktop5:Verb Id="CloudSyncOpenFolder" Clsid="c41ee697-c171-4b53-bc66-d48830897a46"/>
       <desktop5:Verb Id="CloudSyncPinFolder" Clsid="c41ee697-c171-4b53-bc66-d48830897a47"/>
      </desktop5:ItemType>
      <desktop5:ItemType Type="Drive">
       <desktop5:Verb Id="CloudSyncUnmountDrive" Clsid="c41ee697-c171-4b53-bc66-d48830897a45"/>
       <desktop5:Verb Id="CloudSyncOpenDrive" Clsid="c41ee697-c171-4b53-bc66-d48830897a46"/>
       <desktop5:Verb Id="CloudSyncPinDrive" Clsid="c41ee697-c171-4b53-bc66-d48830897a47"/>
      </desktop5:ItemType>
     </desktop4:FileExplorerContextMenus>
    </desktop4:Extension>
   </Extensions>
  </Application>
 </Applications>
 <Capabilities><rescap:Capability Name="runFullTrust"/><rescap:Capability Name="unvirtualizedResources"/></Capabilities>
</Package>
"@
[IO.File]::WriteAllText((Join-Path $dir 'AppxManifest.xml'),$manifest,[Text.UTF8Encoding]::new($false))
$fusion = @"
<?xml version="1.0" encoding="utf-8"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
 <assemblyIdentity name="CloudSyncShellHost" version="$Version.0" type="win32"/>
 <msix xmlns="urn:schemas-microsoft-com:msix.v1" publisher="$publisherXml" packageName="CloudSync.Shell" applicationId="CloudSyncShell"/>
</assembly>
"@
$fusionPath = Join-Path $StageDirectory 'ShellHost.manifest'
[IO.File]::WriteAllText($fusionPath,$fusion,[Text.UTF8Encoding]::new($false))
$hostExe = Join-Path $StageDirectory 'CloudSyncShellHost.exe'
& $mt -nologo -manifest $fusionPath "-outputresource:$hostExe;#1"
if ($LASTEXITCODE -ne 0) { throw 'Shell host identity embedding failed' }
$out = Join-Path $StageDirectory 'CloudSync.Shell.msix'
& $makeappx pack /o /nv /d $dir /p $out
if ($LASTEXITCODE -ne 0) { throw 'Explorer package creation failed' }
& $SignTool @SigningArguments $out
if ($LASTEXITCODE -ne 0) { throw 'Explorer package signing failed' }
& $SignTool verify /pa $out
if ($LASTEXITCODE -ne 0) { throw 'Explorer package signature verification failed' }
