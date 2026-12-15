param(
    [string]$Version = '',
    [ValidateSet('Release', 'Debug')]
    [string]$Config = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$cmakePath = Join-Path $root 'CMakeLists.txt'
$cmakeText = Get-Content -LiteralPath $cmakePath -Raw
if ($cmakeText -notmatch 'project\s*\(\s*ArtObjectLeakFix\s+VERSION\s+(\d+\.\d+\.\d+)') {
    throw "Could not parse project VERSION from $cmakePath"
}
$cmakeVersion = $Matches[1]
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = $cmakeVersion
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Invalid -Version '$Version' (expected semantic version X.Y.Z)"
}
if ($Version -ne $cmakeVersion) {
    throw "Requested -Version '$Version' does not match CMakeLists.txt VERSION '$cmakeVersion'"
}

$dllSrc = Join-Path $root "build\$Config\ArtObjectLeakFix.dll"
$pdbSrc = Join-Path $root "build\$Config\ArtObjectLeakFix.pdb"
$iniSrc = Join-Path $root 'data\ArtObjectLeakFix.ini'
$readmeSrc = Join-Path $root 'README.md'
$licenseSrc = Join-Path $root 'LICENSE'

if (-not (Test-Path -LiteralPath $dllSrc)) {
    throw "Build artifact missing: $dllSrc. Run .\build.ps1 first."
}

# Refuse to package a stale DLL if any source file or CMakeLists.txt is newer than the built DLL.
$dllTime = (Get-Item -LiteralPath $dllSrc).LastWriteTimeUtc
$newerSrc = Get-ChildItem -LiteralPath (Join-Path $root 'src') -Recurse -File |
    Where-Object { $_.LastWriteTimeUtc -gt $dllTime }
if ((Get-Item -LiteralPath $cmakePath).LastWriteTimeUtc -gt $dllTime) {
    $newerSrc = @($newerSrc) + (Get-Item -LiteralPath $cmakePath)
}
if ($newerSrc) {
    $names = ($newerSrc | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', '
    throw "Built DLL is older than source files ($names). Re-run .\build.ps1 first."
}

# Verify embedded SKSEPlugin_Version struct, SKSEPlugin_Query + SKSEPlugin_Load exports, and stripped PDB path.
$parts = $Version.Split('.') | ForEach-Object { [int]$_ }
$expectedPacked = ($parts[0] -shl 24) -bor ($parts[1] -shl 16) -bor ($parts[2] -shl 8)
$pyCheck = @"
import os, pefile, struct, sys

dll_path = sys.argv[1]
expected_ver = int(sys.argv[2])
pdb_path = sys.argv[3] if len(sys.argv) > 3 else ''

pe = pefile.PE(dll_path)
exports = {exp.name for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols if exp.name}
for req in (b'SKSEPlugin_Version', b'SKSEPlugin_Query', b'SKSEPlugin_Load'):
    if req not in exports:
        raise SystemExit(f'missing export {req!r}')

for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if exp.name == b'SKSEPlugin_Version':
        off = pe.get_offset_from_rva(exp.address)
        data = pe.__data__[off:off+0x350]
        dv, pv = struct.unpack_from('<II', data, 0)
        vex, vi = struct.unpack_from('<II', data, 772)
        if dv != 1:
            raise SystemExit(f'bad dataVersion {dv}')
        if pv != expected_ver:
            raise SystemExit(f'DLL pluginVersion 0x{pv:08X} != expected 0x{expected_ver:08X}')
        if vex != 1:
            raise SystemExit(f'expected versionIndependenceEx=0x1, got 0x{vex:X}')
        if vi != 2:
            raise SystemExit(f'expected versionIndependence=0x2 (Signatures), got 0x{vi:X}')

cv_entries = [d for d in getattr(pe, 'DIRECTORY_ENTRY_DEBUG', []) if d.struct.Type == 2]
if cv_entries:
    raw_cv = pe.__data__[cv_entries[0].struct.PointerToRawData:cv_entries[0].struct.PointerToRawData + cv_entries[0].struct.SizeOfData]
    if raw_cv[:4] != b'RSDS':
        raise SystemExit('unexpected CodeView signature')
    cv_guid = raw_cv[4:20]
    cv_pdb_name = raw_cv[24:].split(b'\x00', 1)[0].decode('utf-8', errors='replace')
    if '\\' in cv_pdb_name or '/' in cv_pdb_name or ':' in cv_pdb_name:
        raise SystemExit(f'DLL leaks local PDB path: {cv_pdb_name!r}')
    if pdb_path and os.path.isfile(pdb_path):
        with open(pdb_path, 'rb') as f:
            pdb_bytes = f.read()
        if cv_guid not in pdb_bytes:
            raise SystemExit('PDB GUID does not match DLL CodeView record')
"@
& python -c $pyCheck $dllSrc $expectedPacked $pdbSrc
if ($LASTEXITCODE -ne 0) { throw "DLL metadata verification failed" }

$distDir = [System.IO.Path]::GetFullPath((Join-Path $root 'dist'))
New-Item -ItemType Directory -Force $distDir | Out-Null
$stageDir = [System.IO.Path]::GetFullPath((Join-Path $distDir "stage-$Version"))
if (-not $stageDir.StartsWith($distDir + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing unsafe stage path outside dist: $stageDir"
}

$pluginsDir = Join-Path $stageDir 'SKSE\Plugins'
if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
New-Item -ItemType Directory -Force $pluginsDir | Out-Null

Copy-Item -LiteralPath $dllSrc -Destination (Join-Path $pluginsDir 'ArtObjectLeakFix.dll')
Copy-Item -LiteralPath $iniSrc -Destination (Join-Path $pluginsDir 'ArtObjectLeakFix.ini')
Copy-Item -LiteralPath $readmeSrc -Destination (Join-Path $pluginsDir 'ArtObjectLeakFix_README.txt')
Copy-Item -LiteralPath $licenseSrc -Destination (Join-Path $pluginsDir 'ArtObjectLeakFix_LICENSE.txt')

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function New-PosixZip {
    param(
        [Parameter(Mandatory)][string]$DestinationPath,
        [Parameter(Mandatory)][hashtable]$Entries
    )
    if (Test-Path -LiteralPath $DestinationPath) { Remove-Item -LiteralPath $DestinationPath -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($DestinationPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($entryName in ($Entries.Keys | Sort-Object)) {
            $posixName = $entryName -replace '\\', '/'
            if ($posixName.Contains('\')) { throw "Non-POSIX ZIP entry name: $posixName" }
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $Entries[$entryName],
                $posixName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }
}

$zipPath = Join-Path $distDir "ArtObjectLeakFix-$Version.zip"
New-PosixZip -DestinationPath $zipPath -Entries @{
    'SKSE/Plugins/ArtObjectLeakFix.dll'         = (Join-Path $pluginsDir 'ArtObjectLeakFix.dll')
    'SKSE/Plugins/ArtObjectLeakFix.ini'         = (Join-Path $pluginsDir 'ArtObjectLeakFix.ini')
    'SKSE/Plugins/ArtObjectLeakFix_README.txt'  = (Join-Path $pluginsDir 'ArtObjectLeakFix_README.txt')
    'SKSE/Plugins/ArtObjectLeakFix_LICENSE.txt' = (Join-Path $pluginsDir 'ArtObjectLeakFix_LICENSE.txt')
}

$pdbZip = Join-Path $distDir "ArtObjectLeakFix-$Version-PDB.zip"
if (Test-Path -LiteralPath $pdbSrc) {
    New-PosixZip -DestinationPath $pdbZip -Entries @{
        'ArtObjectLeakFix.pdb' = $pdbSrc
    }
} elseif (Test-Path -LiteralPath $pdbZip) {
    Remove-Item -LiteralPath $pdbZip -Force
}

Remove-Item -LiteralPath $stageDir -Recurse -Force

Get-Item -LiteralPath $zipPath | Select-Object Name, Length, LastWriteTime
Write-Host "ZIP SHA-256: $((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash)"
Write-Host "DLL SHA-256: $((Get-FileHash -LiteralPath $dllSrc -Algorithm SHA256).Hash)"
