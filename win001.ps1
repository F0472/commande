param(
    [string]$AgentId = $(if ($env:AGENT_ID) { $env:AGENT_ID } else { "001" }),
    [int]$MaxTokens = $(if ($env:MAX_TOKENS) { [int]$env:MAX_TOKENS } else { 2048 }),
    [string]$DryRun = $(if ($env:DRY_RUN) { $env:DRY_RUN } else { "0" }),
    [string]$WazuhApiUrl = $(if ($env:WAZUH_API_URL) { $env:WAZUH_API_URL } else { "" }),
    [string]$WazuhUser = $(if ($env:WAZUH_USER) { $env:WAZUH_USER } else { "" }),
    [string]$WazuhPass = $(if ($env:WAZUH_PASS) { $env:WAZUH_PASS } else { "" }),
    [string]$OpenRouterKey = $(if ($env:OPENROUTER_API_KEY) { $env:OPENROUTER_API_KEY } else { "" }),
    [string]$OpenRouterModel = $(if ($env:OPENROUTER_MODEL) { $env:OPENROUTER_MODEL } else { "openrouter/free" }),
    [string]$LogFile = "C:\Temp\vuln-win001.log",
    [switch]$Schedule,
    [switch]$SelfUpdate
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path (Split-Path -Parent $LogFile) -Force | Out-Null

function Write-Log {
    param([string]$Msg)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Msg"
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}

if ($SelfUpdate) {
    try {
        Invoke-RestMethod -Uri "https://raw.githubusercontent.com/F0472/commande/main/win001.ps1" -OutFile "C:\Temp\win001.ps1"
    } catch {
        Write-Log "WARN : auto-update GitHub impossible ($($_.Exception.Message))."
    }
}

if ($Schedule) {
    try {
        $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\Temp\win001.ps1 -SelfUpdate"
        $trg = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
        Register-ScheduledTask -TaskName "WazuhWin001Remediation" -Action $act -Trigger $trg -Force | Out-Null
        Write-Log "INFO : tache planifiee WazuhWin001Remediation activee (toutes les 5 min)."
    } catch {
        Write-Log "WARN : creation tache planifiee impossible ($($_.Exception.Message))."
    }
}

Write-Log "=== PIPELINE REMEDIATION CVE WAZUH WINDOWS - win001.ps1 (AGENT $AgentId) ==="

$cveList = @()

if (-not [string]::IsNullOrWhiteSpace($WazuhApiUrl) -and -not [string]::IsNullOrWhiteSpace($WazuhUser) -and -not [string]::IsNullOrWhiteSpace($WazuhPass)) {
    try {
        add-type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) { return true; }
}
"@
        [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
        $pair = "$WazuhUser`:$WazuhPass"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($pair)
        $base64 = [System.Convert]::ToBase64String($bytes)
        $authResp = Invoke-RestMethod -Uri "$WazuhApiUrl/security/user/authenticate" -Method Post -Headers @{ Authorization = "Basic $base64" }
        $token = $authResp.data.token
        $vulnResp = Invoke-RestMethod -Uri "$WazuhApiUrl/vulnerability/$AgentId" -Method Get -Headers @{ Authorization = "Bearer $token" }
        if ($vulnResp.data.affected_items) {
            $cveList = $vulnResp.data.affected_items | Select-Object -First 15 | ForEach-Object {
                "$($_.cve) | $($_.name) $($_.version) | severity=$($_.severity)"
            }
        }
    } catch {
        Write-Log "WARN : recuperation API Wazuh impossible ($($_.Exception.Message))."
    }
}

if ($cveList.Count -eq 0) {
    Write-Log "INFO : aucune CVE remontee ou API non configuree."
    Write-Log "Commande IA : echo NO_ACTION"
    Write-Log "INFO : aucune commande executee (echo NO_ACTION)."
    Write-Log "TERMINE."
    exit 0
}

$cmdToRun = "echo NO_ACTION"

if (-not [string]::IsNullOrWhiteSpace($OpenRouterKey)) {
    try {
        $prompt = "Tu es un assistant securite Windows. Voici les CVE de l'agent $AgentId :`n$($cveList -join "`n")`nRenvoie UNIQUEMENT une commande PowerShell safe et sans explication, ou exactement 'echo NO_ACTION' si aucune action n'est requise."
        $body = @{
            model = $OpenRouterModel
            max_tokens = $MaxTokens
            messages = @(
                @{ role = "user"; content = $prompt }
            )
        } | ConvertTo-Json -Depth 5

        $aiResp = Invoke-RestMethod -Uri "https://openrouter.ai/api/v1/chat/completions" -Method Post -Headers @{
            "Authorization" = "Bearer $OpenRouterKey"
            "Content-Type"  = "application/json"
        } -Body $body

        $rawContent = $aiResp.choices[0].message.content
        if ([string]::IsNullOrWhiteSpace($rawContent)) {
            Write-Log "ERREUR : EMPTY_CONTENT recu depuis OpenRouter."
            Write-Log "TERMINE."
            exit 1
        }
        $cmdToRun = ($rawContent -replace '```[a-zA-Z]*', '' -replace '```', '').Trim()
    } catch {
        Write-Log "ERREUR appel OpenRouter : $($_.Exception.Message)"
        Write-Log "TERMINE."
        exit 1
    }
}

Write-Log "Commande IA : $cmdToRun"

if ($cmdToRun -eq "echo NO_ACTION" -or $cmdToRun -eq "NO_ACTION") {
    Write-Log "INFO : aucune commande executee (echo NO_ACTION)."
    Write-Log "TERMINE."
    exit 0
}

if ($DryRun -eq "1") {
    Write-Log "INFO : DRY_RUN=1, commande non executee."
    Write-Log "TERMINE."
    exit 0
}

try {
    $out = Invoke-Expression $cmdToRun 2>&1 | Out-String
    Write-Log "SORTIE : $($out.Trim())"
} catch {
    Write-Log "ERREUR execution commande : $($_.Exception.Message)"
}

Write-Log "TERMINE."
