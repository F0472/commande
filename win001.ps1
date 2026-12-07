param(
    [string]$AgentId = $(if ($env:AGENT_ID) { $env:AGENT_ID } else { "001" }),
    [int]$MaxTokens = $(if ($env:MAX_TOKENS) { [int]$env:MAX_TOKENS } else { 2048 }),
    [string]$DryRun = $(if ($env:DRY_RUN) { $env:DRY_RUN } else { "0" }),
    [string]$WazuhApiUrl = $(if ($env:WAZUH_API_URL) { $env:WAZUH_API_URL } else { "https://127.0.0.1:55000" }),
    [string]$WazuhUser = $(if ($env:WAZUH_USER) { $env:WAZUH_USER } else { "wazuh" }),
    [string]$WazuhPass = $(if ($env:WAZUH_PASS) { $env:WAZUH_PASS } else { "wazuh" }),
    [string]$OpenRouterKey = $(if ($env:OPENROUTER_API_KEY) { $env:OPENROUTER_API_KEY } else { "" }),
    [string]$OpenRouterModel = $(if ($env:OPENROUTER_MODEL) { $env:OPENROUTER_MODEL } else { "openrouter/free" }),
    [string]$KeyFile = "C:\Temp\openrouter.key",
    [string]$LogFile = "C:\Temp\vuln-win001.log",
    [string]$RecapFile = "C:\Temp\recap-win001.md",
    [switch]$Schedule,
    [switch]$SelfUpdate
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path (Split-Path -Parent $LogFile) -Force | Out-Null
New-Item -ItemType Directory -Path (Split-Path -Parent $RecapFile) -Force | Out-Null
New-Item -ItemType Directory -Path (Split-Path -Parent $KeyFile) -Force | Out-Null

function Write-Log {
    param([string]$Msg)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Msg"
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}

function Resolve-OpenRouterKey {
    param([string]$CurrentKey, [string]$PathKey)

    if (-not [string]::IsNullOrWhiteSpace($CurrentKey)) {
        Set-Content -Path $PathKey -Value $CurrentKey.Trim() -NoNewline -Force
        [System.Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY", $CurrentKey.Trim(), "Machine")
        $env:OPENROUTER_API_KEY = $CurrentKey.Trim()
        return $CurrentKey.Trim()
    }

    if (Test-Path $PathKey) {
        $saved = (Get-Content -Path $PathKey -Raw).Trim()
        if (-not [string]::IsNullOrWhiteSpace($saved)) {
            $env:OPENROUTER_API_KEY = $saved
            return $saved
        }
    }

    if ([Environment]::UserInteractive) {
        $entered = Read-Host "Entre ta cle API OpenRouter"
        if (-not [string]::IsNullOrWhiteSpace($entered)) {
            $clean = $entered.Trim()
            Set-Content -Path $PathKey -Value $clean -NoNewline -Force
            [System.Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY", $clean, "Machine")
            $env:OPENROUTER_API_KEY = $clean
            Write-Log "INFO : cle API OpenRouter sauvegardee dans $PathKey et variables systeme."
            return $clean
        }
    }

    return ""
}

function Invoke-OpenRouterChat {
    param([string]$PromptText, [string]$ApiKey)
    $body = @{
        model = $OpenRouterModel
        max_tokens = $MaxTokens
        messages = @(
            @{ role = "user"; content = $PromptText }
        )
    } | ConvertTo-Json -Depth 5

    $aiResp = Invoke-RestMethod -Uri "https://openrouter.ai/api/v1/chat/completions" -Method Post -Headers @{
        "Authorization" = "Bearer $ApiKey"
        "Content-Type"  = "application/json"
    } -Body $body

    $rawContent = $aiResp.choices[0].message.content
    if ([string]::IsNullOrWhiteSpace($rawContent)) {
        throw "EMPTY_CONTENT"
    }
    return ($rawContent -replace '```[a-zA-Z]*', '' -replace '```', '').Trim()
}

function Write-AiRecap {
    param(
        [string]$StatusText,
        [string]$CommandText,
        [string]$OutputText,
        [string[]]$Cves,
        [string]$ApiKey
    )
    $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $recapBody = ""

    if (-not [string]::IsNullOrWhiteSpace($ApiKey)) {
        try {
            $cveSummary = if ($Cves.Count -gt 0) { ($Cves -join "`n") } else { "Aucune CVE remontee" }
            $recapPrompt = @"
Redige un recapitulatif court, clair et structure en francais de ce qui vient d'etre fait sur l'agent Windows $AgentId :
- Date : $stamp
- Statut : $StatusText
- Commande IA : $CommandText
- Resultat / sortie : $OutputText
- CVE examinees :
$cveSummary

Format attendu : un court resume (3 à 6 lignes max), sans code block inutile.
"@
            $recapBody = Invoke-OpenRouterChat -PromptText $recapPrompt -ApiKey $ApiKey
        } catch {
            $recapBody = "Resume auto : statut=$StatusText | commande=$CommandText | resultat=$OutputText"
        }
    } else {
        $recapBody = "Resume local (sans cle OpenRouter) : statut=$StatusText | commande=$CommandText | resultat=$OutputText"
    }

    $entry = @"
## Recap agent $AgentId - $stamp
$recapBody

---
"@
    Add-Content -Path $RecapFile -Value $entry
    Write-Log "INFO : recapitulatif IA mis a jour dans $RecapFile."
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

$OpenRouterKey = Resolve-OpenRouterKey -CurrentKey $OpenRouterKey -PathKey $KeyFile

$cveList = @()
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

if ($cveList.Count -eq 0) {
    Write-Log "INFO : aucune CVE remontee ou API non accessible."
    Write-Log "Commande IA : echo NO_ACTION"
    Write-Log "INFO : aucune commande executee (echo NO_ACTION)."
    Write-AiRecap -StatusText "Aucune CVE ou API non accessible" -CommandText "echo NO_ACTION" -OutputText "Aucune commande executee" -Cves $cveList -ApiKey $OpenRouterKey
    Write-Log "TERMINE."
    exit 0
}

$cmdToRun = "echo NO_ACTION"

if (-not [string]::IsNullOrWhiteSpace($OpenRouterKey)) {
    try {
        $prompt = "Tu es un assistant securite Windows. Voici les CVE de l'agent $AgentId :`n$($cveList -join "`n")`nRenvoie UNIQUEMENT une commande PowerShell safe et sans explication, ou exactement 'echo NO_ACTION' si aucune action n'est requise."
        $cmdToRun = Invoke-OpenRouterChat -PromptText $prompt -ApiKey $OpenRouterKey
    } catch {
        Write-Log "ERREUR appel OpenRouter : $($_.Exception.Message)"
        Write-AiRecap -StatusText "Erreur appel OpenRouter" -CommandText "N/A" -OutputText $_.Exception.Message -Cves $cveList -ApiKey $OpenRouterKey
        Write-Log "TERMINE."
        exit 1
    }
}

Write-Log "Commande IA : $cmdToRun"

if ($cmdToRun -eq "echo NO_ACTION" -or $cmdToRun -eq "NO_ACTION") {
    Write-Log "INFO : aucune commande executee (echo NO_ACTION)."
    Write-AiRecap -StatusText "Aucune action requise" -CommandText $cmdToRun -OutputText "Aucune commande executee" -Cves $cveList -ApiKey $OpenRouterKey
    Write-Log "TERMINE."
    exit 0
}

if ($DryRun -eq "1") {
    Write-Log "INFO : DRY_RUN=1, commande non executee."
    Write-AiRecap -StatusText "DRY_RUN=1 (simulation)" -CommandText $cmdToRun -OutputText "Commande non executee" -Cves $cveList -ApiKey $OpenRouterKey
    Write-Log "TERMINE."
    exit 0
}

$execOut = ""
try {
    $execOut = (Invoke-Expression $cmdToRun 2>&1 | Out-String).Trim()
    Write-Log "SORTIE : $execOut"
    Write-AiRecap -StatusText "Commande executee" -CommandText $cmdToRun -OutputText $execOut -Cves $cveList -ApiKey $OpenRouterKey
} catch {
    $execOut = $_.Exception.Message
    Write-Log "ERREUR execution commande : $execOut"
    Write-AiRecap -StatusText "Erreur execution commande" -CommandText $cmdToRun -OutputText $execOut -Cves $cveList -ApiKey $OpenRouterKey
}

Write-Log "TERMINE."
