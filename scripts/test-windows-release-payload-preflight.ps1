# Native unsigned negative control; no signing, no execution of the PE or SDK
# fixture. The packaging wrapper must fail at actual Authenticode verification
# and leave the new output absent. Synthetic metadata is not an approval.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Native fixture host required' }
$root=Join-Path ([IO.Path]::GetTempPath()) ('bc-release-payload-negative-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $runtime=Join-Path $root 'burncloud.exe'; $archive=Join-Path $root 'original.zip'; $notice=Join-Path $root 'NSIS-NOTICES.txt';$readme=Join-Path $root 'RELEASE-README.txt'; $sdk=Join-Path $root 'signtool.exe';$record=Join-Path $root 'record.json';$out=Join-Path $root 'never-created'
    [IO.File]::WriteAllBytes($runtime,[Text.Encoding]::ASCII.GetBytes('MZ inert unsigned test runtime'))
    [IO.File]::WriteAllBytes($archive,[Text.Encoding]::ASCII.GetBytes('not a real archive; must not be read for staging'))
    [IO.File]::WriteAllBytes($notice,[Text.Encoding]::ASCII.GetBytes('synthetic notice'))
    [IO.File]::WriteAllBytes($readme,[Text.Encoding]::ASCII.GetBytes('synthetic guide'))
    [IO.File]::WriteAllBytes($sdk,[Text.Encoding]::ASCII.GetBytes('MZ inert fake SDK; must never execute'))
    function Pin([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
    $py=(Get-Command python.exe -CommandType Application).Source
    $meta=[ordered]@{schema=1;scope='independently-approved-runtime-signing-record';version='0.3.2';source_sha=('1'*40);ci_run_id='12345';unsigned_archive_sha256=(Pin $archive);unsigned_archive_bytes=(Get-Item -LiteralPath $archive).Length;unsigned_binary_sha256=('a'*64);signed_runtime_sha256=(Pin $runtime);signed_runtime_bytes=(Get-Item -LiteralPath $runtime).Length;signer_certificate_sha256=('b'*64);signtool_sha256=(Pin $sdk);nsis_notice_sha256=(Pin $notice);release_readme_sha256=(Pin $readme);publisher='Synthetic fixture only'}
    [IO.File]::WriteAllText($record,($meta|ConvertTo-Json -Compress -Depth 4),(New-Object Text.UTF8Encoding($false)))
    $before=Pin $runtime
    $refused=$false
    try {
        & (Join-Path $PSScriptRoot 'prepare-windows-release-payload.ps1') -SigningRecord $record -SigningRecordSha256 (Pin $record) -OriginalPortable $archive -SignedRuntime $runtime -SdkSignTool $sdk -NsisNotice $notice -ReleaseReadme $readme -Python $py -PythonSha256 (Pin $py) -OutputDirectory $out | Out-Null
    } catch {
        if ($_.Exception.Message -notmatch 'Valid embedded Authenticode signature and timestamp required') { throw }
        $refused=$true
    }
    if (-not $refused -or (Test-Path -LiteralPath $out) -or (Pin $runtime) -cne $before) { throw 'Unsigned or changed runtime reached staging' }
    Write-Output 'PASS actual unsigned runtime rejected before staging; inert SDK and runtime never executed.'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
