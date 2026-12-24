[CmdletBinding()]
param([string]$Dotnet='dotnet',[string]$OfflineNuGet,[switch]$LauncherZip)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$projects=@('src/FreshRoot/FreshRoot.csproj','GmWeb/GmWeb.csproj','Launcher/Elf.csproj')
foreach($p in $projects){
 $argsList=@('build',(Join-Path $root $p),'-c','Release','-m:1','-p:UseSharedCompilation=false')
 if($OfflineNuGet){$argsList+=@('--source',(Resolve-Path -LiteralPath $OfflineNuGet).Path,'-p:NuGetAudit=false')}
 & $Dotnet @argsList
 if($LASTEXITCODE){throw "Build failed ($LASTEXITCODE): $p"}
}
if(!$LauncherZip){return}
$changes=git -C $root status --porcelain --untracked-files=normal -- Launcher tools/build-all-v4.ps1
if($LASTEXITCODE -or $changes){throw 'Commit the launcher and packaging changes first; never name uncommitted builds with an earlier commit hash.'}
$sha=(git -C $root rev-parse --short HEAD).Trim()
if($LASTEXITCODE -or $sha -notmatch '^[a-f0-9]{7,40}$'){throw 'Git revision is unknown'}
$art=Join-Path $root 'artifacts'
$null=New-Item -Path $art -ItemType Directory -Force
$zip=Join-Path $art "ElfPoem-100-Launcher-V4-preview-$sha.zip"
if(Test-Path -LiteralPath $zip){throw "Archive already exists, not overwritten: $zip"}
$stage=Join-Path $art ('staging-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -Path $stage -ItemType Directory
$folder=Join-Path $root 'Launcher/bin/Release/net10.0-windows'
$payload=@('DnfBridge.exe','DnfBridge.dll','DnfBridge.runtimeconfig.json','DnfBridge.deps.json')
if(Test-Path -LiteralPath (Join-Path $root 'Launcher/launcher-v4.json')){$payload+='launcher-v4.json'}
foreach($name in $payload){
 Copy-Item -LiteralPath (Join-Path $folder $name) -Destination $stage
}
Copy-Item -LiteralPath (Join-Path $root 'Launcher/使用说明.txt') -Destination $stage
Compress-Archive -LiteralPath (Get-ChildItem -LiteralPath $stage -File).FullName -DestinationPath $zip
Get-FileHash -LiteralPath $zip -Algorithm SHA256 | Format-List Path,Hash
# Only remove the known staging files we just created. Do not touch user packages.
foreach($name in ($payload+@('使用说明.txt'))){
 Remove-Item -LiteralPath (Join-Path $stage $name)
}
Remove-Item -LiteralPath $stage

