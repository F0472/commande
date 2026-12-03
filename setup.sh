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
    Copy-Item -Path $PSCommandPath -Destination "$ArDir\remediate-windows.ps1" -Force
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Copie vers $ArDir\remediate-windows.ps1 effectuee" | Tee-Object -FilePath $LogFile -Append
}

"[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] === Fin remediation Windows ===" | Tee-Object -FilePath $LogFile -Append
