# Prints the user saved by SsoProvider in Windows Credential Manager (identity claims only, no tokens).
#   .\show_stored_user.ps1
#   .\show_stored_user.ps1 -Service ccppoauth2-xrite-uat -Account "Autura-Local@https://account-uat.xrite.com/connect/authorize"
param(
    [string]$Service = "ccppoauth2-xrite-uat",
    [string]$Account = "Autura-Local@https://account-uat.xrite.com/connect/authorize"
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CredReader {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CREDENTIAL {
        public uint Flags; public uint Type; public string TargetName; public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist;
        public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CredReadW(string target, uint type, uint flags, out IntPtr cred);
    [DllImport("advapi32.dll")] static extern void CredFree(IntPtr cred);
    public static byte[] Read(string target) {
        IntPtr p;
        if (!CredReadW(target, 1, 0, out p)) return null;
        try {
            var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
            var b = new byte[c.CredentialBlobSize];
            Marshal.Copy(c.CredentialBlob, b, 0, b.Length);
            return b;
        } finally { CredFree(p); }
    }
}
'@

$target = "$Service/$Account"
$header = [CredReader]::Read($target)
if (-not $header) { Write-Host "No stored session for $target"; exit 1 }

$count = [int][Text.Encoding]::UTF8.GetString($header)
$bytes = New-Object System.Collections.Generic.List[byte]
for ($i = 0; $i -lt $count; $i++) { $bytes.AddRange([CredReader]::Read("$target#$i")) }
$record = [Text.Encoding]::UTF8.GetString($bytes.ToArray()) | ConvertFrom-Json

$payload = $record.id_token.Split('.')[1].Replace('-', '+').Replace('_', '/')
$payload = $payload.PadRight($payload.Length + (4 - $payload.Length % 4) % 4, '=')
$claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json

$expires = [DateTimeOffset]::FromUnixTimeSeconds($record.expires_at).LocalDateTime
[pscustomobject]@{
    Target             = $target
    Subject            = $claims.sub
    Name               = $claims.name
    Email              = $claims.email
    PreferredUsername  = $claims.preferred_username
    AccessTokenExpires = $expires
    HasRefreshToken    = [bool]$record.refresh_token
    Scope              = $record.scope
} | Format-List
