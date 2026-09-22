# test_getshortpathname.ps1 -- dynamic verification for Report 02.
#
# winlogon.exe func_1400044c0 (0x1400044c0) canonicalizes TEMP/TMP with:
#
#     DVar3 = GetShortPathNameW(param_3, local_2028, 0x1000);
#     if (DVar3 == 0) { string_copy_bounded(local_2028, 0x1000, param_3); }
#     ...
#     RtlInitUnicodeStringEx(&local_2048, local_2028);
#
# Only a zero return is treated as failure. This script demonstrates that a
# NON-ZERO return also means failure whenever it exceeds cchBuffer, and that in
# that case the buffer is left without a NUL terminator -- which is precisely the
# state winlogon then hands to RtlInitUnicodeStringEx.
#
# Safe: reads paths only, allocates its own buffers, changes nothing.
# Run:  powershell -ExecutionPolicy Bypass -File test_getshortpathname.ps1

Add-Type -Namespace W -Name K -MemberDefinition @'
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern uint GetShortPathNameW(string lpszLongPath, System.IntPtr lpszShortPath, uint cchBuffer);
'@

$R = [System.Runtime.InteropServices.Marshal]

function Test-Case([string]$path, [uint32]$cch) {
    $bytes = [int]$cch * 2
    $buf = $R::AllocHGlobal($bytes)
    # Fill with a sentinel that contains no NUL, so any NUL we find was written
    # by the API and "untouched" is detectable.
    for ($i = 0; $i -lt $bytes; $i++) { $R::WriteByte($buf, $i, 0x5A) }

    $ret = [W.K]::GetShortPathNameW($path, $buf, $cch)

    $raw = New-Object byte[] $bytes
    $R::Copy($buf, $raw, 0, $bytes)
    $hasNul = $false
    for ($i = 0; $i -lt $bytes; $i += 2) {
        if ($raw[$i] -eq 0 -and $raw[$i + 1] -eq 0) { $hasNul = $true }
    }
    $untouched = -not ($raw | Where-Object { $_ -ne 0x5A })

    $verdict = "ok"
    if ($ret -ne 0 -and $ret -gt $cch -and -not $hasNul) {
        $verdict = "<== winlogon skips its fallback here and forwards an UNTERMINATED buffer"
    }

    "{0,-26} cch={1,-5} ret={2,-5} buffer_untouched={3,-5} contains_NUL={4,-5} {5}" -f `
        ('"' + $path + '"'), $cch, $ret, $untouched, $hasNul, $verdict

    $R::FreeHGlobal($buf)
}

"GetShortPathNameW return-value contract (REPORT-02)"
"Documented: on success returns length EXCLUDING the NUL; if the buffer is too"
"small returns the required size INCLUDING the NUL (non-zero) and does not"
"produce a usable, terminated result."
""
Test-Case "$env:SystemRoot\System32" 4
Test-Case "$env:SystemRoot\System32" 8
Test-Case "$env:SystemRoot\System32" 260
Test-Case "C:\Program Files" 4
Test-Case "C:\__does_not_exist__\x" 260
""
"The final row (ret=0, ERROR_PATH_NOT_FOUND) is the only failure mode winlogon"
"handles -- which is plausibly why the missing branch went unnoticed."
