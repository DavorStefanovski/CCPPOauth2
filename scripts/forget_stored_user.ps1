# Deletes the session SsoProvider saved in Windows Credential Manager (the header entry and all its #n chunks).
# Local only: nothing is revoked at the provider, the next login simply opens the browser again.
#   .\forget_stored_user.ps1
#   .\forget_stored_user.ps1 -Service ccppoauth2-xrite-uat -Account "Autura-Local@https://account-uat.xrite.com/connect/authorize"
param(
    [string]$Service = "ccppoauth2-xrite-uat",
    [string]$Account = "Autura-Local@https://account-uat.xrite.com/connect/authorize"
)

$target = "$Service/$Account"

# Remove the header first, then chunks #0, #1, ... until one does not exist.
$removed = 0
cmdkey /delete:"$target" *> $null
if ($LASTEXITCODE -eq 0) { $removed++ }
for ($i = 0; $i -lt 64; $i++) {
    cmdkey /delete:"$target#$i" *> $null
    if ($LASTEXITCODE -ne 0) { break }
    $removed++
}

if ($removed -eq 0) {
    Write-Host "Nothing to forget: no stored session for $target"
} else {
    Write-Host "Forgot the stored session for $target ($removed credential entries removed)."
}
