$ErrorActionPreference = "Continue"
$LogFile = "C:\ProgramData\wazuh-remediation-windows.log"
"[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] === Debut remediation Windows ===" | Tee-Object -FilePath $LogFile -Append

try {
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Pare-feu active sur Domain, Public, Private" | Tee-Object -FilePath $LogFile -Append
} catch {
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Erreur pare-feu : $_" | Tee-Object -FilePath $LogFile -Append
}

try {
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Verification SMBv1 effectuee" | Tee-Object -FilePath $LogFile -Append
} catch {
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Erreur SMBv1 : $_" | Tee-Object -FilePath $LogFile -Append
}

try {
    Update-MpSignature -ErrorAction SilentlyContinue
    Start-MpScan -ScanType QuickScan -ErrorAction SilentlyContinue
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Signatures Defender mises a jour et scan rapide lance" | Tee-Object -FilePath $LogFile -Append
} catch {
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Erreur Defender : $_" | Tee-Object -FilePath $LogFile -Append
}

$ArDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"
if (Test-Path $ArDir) {
    $TargetPs1 = "$ArDir\remediate-windows.ps1"
    $TargetCmd = "$ArDir\run-remediate-windows.cmd"
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Copy-Item -Path $PSCommandPath -Destination $TargetPs1 -Force
    }
    $CmdContent = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$TargetPs1`" >> `"$LogFile`" 2>&1`r`nexit /b 0`r`n"
    Set-Content -Path $TargetCmd -Value $CmdContent -Encoding ASCII
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Lanceur et script prets dans $ArDir" | Tee-Object -FilePath $LogFile -Append
}

"[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] === Fin remediation Windows ===" | Tee-Object -FilePath $LogFile -Append
