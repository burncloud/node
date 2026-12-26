# Benchmark-only verified aliases for Windows native MSVC paths.
# Does not modify the system PATH, filesystem names, registry or permissions.
if (-not ('BurnCloudCachePath.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace BurnCloudCachePath {
    public static class Native {
        [DllImport("kernel32.dll", EntryPoint="GetShortPathNameW", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        public static extern uint Short(string path, StringBuilder output, uint length);
        [DllImport("kernel32.dll", EntryPoint="GetFinalPathNameByHandleW", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        public static extern uint Final(SafeFileHandle handle, StringBuilder output, uint length, uint flags);
    }
}
'@
}
# Resolve a live file handle to the normalized DOS path. A GetLongPathName
# string lookup may fail on a short alias or ambiguous PATH search results.
function Get-CanonicalWindowsPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path.Replace('/','\'))
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Selected compiler path is not a file: $full"
    }
    $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $buffer = [Text.StringBuilder]::new(32768)
        $size = [BurnCloudCachePath.Native]::Final($stream.SafeFileHandle, $buffer, [uint32]$buffer.Capacity, 0)
        $nativeError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($size -eq 0 -or $size -ge $buffer.Capacity) {
            throw "Cannot resolve actual compiler file handle (Win32 $nativeError): $full"
        }
        return $buffer.ToString()
    } finally { $stream.Dispose() }
}
function Get-VerifiedShortCompilerPath([string]$Path) {
    $buffer = [Text.StringBuilder]::new(32768)
    $full = [IO.Path]::GetFullPath($Path.Replace('/','\'))
    $size = [BurnCloudCachePath.Native]::Short($full, $buffer, [uint32]$buffer.Capacity)
    $nativeError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($size -eq 0 -or $size -ge $buffer.Capacity) {
        throw "Actual Windows short alias unavailable (Win32 $nativeError): $full"
    }
    $short = $buffer.ToString()
    if ($short -match '\s' -or (Get-CanonicalWindowsPath $short) -ine (Get-CanonicalWindowsPath $full) -or
        (Get-FileHash -LiteralPath $short -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash) {
        throw 'Short alias is not the exact selected MSVC compiler without spaces'
    }
    return $short
}
