# Benchmark-only verified aliases for Windows native MSVC paths.
# Does not modify the system PATH, filesystem names, registry or permissions.
if (-not ('BurnCloudCachePath.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace BurnCloudCachePath {
    public static class Native {
        [DllImport("kernel32.dll", EntryPoint="GetShortPathNameW", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern uint Short(string path, StringBuilder output, uint length);
        [DllImport("kernel32.dll", EntryPoint="GetLongPathNameW", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern uint Long(string path, StringBuilder output, uint length);
    }
}
'@
}
function Get-CanonicalWindowsPath([string]$Path) {
    $buffer = [Text.StringBuilder]::new(32768)
    $size = [BurnCloudCachePath.Native]::Long($Path, $buffer, [uint32]$buffer.Capacity)
    if ($size -eq 0 -or $size -ge $buffer.Capacity) { throw 'Cannot resolve actual long Windows path' }
    return $buffer.ToString()
}
function Get-VerifiedShortCompilerPath([string]$Path) {
    $buffer = [Text.StringBuilder]::new(32768)
    $size = [BurnCloudCachePath.Native]::Short($Path, $buffer, [uint32]$buffer.Capacity)
    if ($size -eq 0 -or $size -ge $buffer.Capacity) { throw 'Actual Windows short alias unavailable' }
    $short = $buffer.ToString()
    if ($short -match '\s' -or (Get-CanonicalWindowsPath $short) -ine (Get-CanonicalWindowsPath $Path) -or
        (Get-FileHash -LiteralPath $short -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash) {
        throw 'Short alias is not the exact selected MSVC compiler without spaces'
    }
    return $short
}
