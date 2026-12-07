[CmdletBinding()]
param(
    [string]$AgentId = "001",
    [int]$DryRun =$(if ($env:DRY_RUN) { [int]$env:DRY_RUN } else { 0 }),
    [string]$WazuhApiUrl =$(if ($env:WAZUH_API_URL) {$env:WAZUH_API_URL } else { "https://10.200.192.130:55000" }),
    [string]$WazuhIndexerUrl =$(if ($env:WAZUH_INDEXER_URL) {$env:WAZUH_INDEXER_URL } else { "https://10.200.192.130:9200" }),
    [string]$WazuhUser =$(if ($env:WAZUH_USER) {$env:WAZUH_USER } else { "admin" }),
    [string]$WazuhPass =$(if ($env:WAZUH_PASS) {$env:WAZUH_PASS } else { "SecretPassword" }),
    [string]$OpenRouterModel =$(if ($env:OPENROUTER_MODEL) {$env:OPENROUTER_MODEL } else { "openrouter/free" }),
    [string]$PersistKeyFile = $(if ($env:PERSIST_KEY_FILE) { $env:PERSIST_KEY_FILE } else { "$env:USERPROFILE\.openrouter.key" }),
    [string]$KeyFile =$(if ($env:KEY_FILE) {$env:KEY_FILE } else { "C:\Temp\openrouter.key" }),
    [string]$LogFile =$(if ($env:LOG_FILE) {$env:LOG_FILE } else { "C:\Temp\vuln-win001-5min.log" }),
    [string]$RecapFile =$(if ($env:RECAP_FILE) {$env:RECAP_FILE } else { "C:\Temp\recap-win001.md" }),
    [string]$RawUrl = "https://raw.githubusercontent.com/F0472/commande/main/win001.ps1",
    [switch]$SelfUpdate,
    [switch]$Schedule,
    [switch]$NoPrompt
)

$ErrorActionPreference = "Stop"

foreach ($dir in @(
    (Split-Path -Parent $LogFile),
    (Split-Path -Parent $RecapFile),
    (Split-Path -Parent $KeyFile),
    (Split-Path -Parent $PersistKeyFile)
)) {
    if ($dir -and -not (Test-Path$dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

$mutexName = "Global\Win001VulnRemediationMutex"
$createdNew =$false
$mutex = New-Object System.Threading.Mutex($false, $mutexName, [ref]$createdNew)
if (-not $mutex.WaitOne(0)) {$ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "[$ts] INFO : une instance de win001.ps1 tourne deja, sortie propre." -Encoding UTF8
    exit 0
}

try {
    function Write-Log {
        param([string]$Message)$ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $line = "[$ts]$Message"
        Add-Content -Path $LogFile -Value$line -Encoding UTF8
        Write-Host $line
    }

    function Clean-KeyString {
        param([string]$Raw)
        if (-not $Raw) { return "" }
        return ($Raw -replace "[^A-Za-z0-9._-]", "")
    }

    function Save-KeyEverywhere {
        param([string]$RawKey)
        $clean = Clean-KeyString$RawKey
        if (-not $clean) { return$false }
        Set-Content -Path $PersistKeyFile -Value$clean -NoNewline -Encoding ASCII
        Set-Content -Path $KeyFile -Value$clean -NoNewline -Encoding ASCII
        [Environment]::SetEnvironmentVariable("OPENROUTER_API_KEY", $clean, "Process")
        return $true
    }

    function Resolve-OpenRouterKey {
        if ($env:OPENROUTER_API_KEY) {
            if (Save-KeyEverywhere $env:OPENROUTER_API_KEY) { return$true }
        }
        $machineKey = [Environment]::GetEnvironmentVariable("OPENROUTER_API_KEY", "Machine")
        if ($machineKey -and (Save-KeyEverywhere $machineKey)) { return$true }

        $userKey = [Environment]::GetEnvironmentVariable("OPENROUTER_API_KEY", "User")
        if ($userKey -and (Save-KeyEverywhere $userKey)) { return$true }

        foreach ($cand in @($PersistKeyFile,$KeyFile)) {
            if ($cand -and (Test-Path$cand)) {
                $content = Get-Content -Path$cand -Raw -ErrorAction SilentlyContinue
                if (Save-KeyEverywhere $content) { return$true }
            }
        }
        if (-not $NoPrompt -and [Environment]::UserInteractive) {$entered = Read-Host "Entre ta cle API OpenRouter (sk-or-...)"
            if ($entered -and (Save-KeyEverywhere$entered)) {
                Write-Log "INFO : cle OpenRouter nettoyee et enregistree dans $PersistKeyFile et$KeyFile."
                return $true
            }
        }
        return $false
    }

    function Invoke-OpenRouterPrompt {
        param([string]$PromptText)
        $models = @($OpenRouterModel,
            "openrouter/free",
            "meta-llama/llama-3.3-70b-instruct:free",
            "qwen/qwen-2.5-72b-instruct:free",
            "mistralai/mistral-small-3.1-24b-instruct:free"
        ) | Where-Object { $_ } | Select-Object -Unique

        $headers = @{
            "Authorization" = "Bearer $($env:OPENROUTER_API_KEY)"
            "Content-Type"  = "application/json"
            "HTTP-Referer"  = "https://github.com/F0472/commande"
            "X-Title"       = "Wazuh-CVE-Remediation-Win001"
        }

        $lastErr = "UNKNOWN_ERROR"
        foreach ($m in $models) {$bodyObj = @{
                model       = $m
                temperature = 0.1
                messages    = @(@{ role = "user"; content = $PromptText })
            }
            $bodyJson =$bodyObj | ConvertTo-Json -Depth 5 -Compress
            try {
                $resp = Invoke-RestMethod -Uri "https://openrouter.ai/api/v1/chat/completions" -Method Post -Headers $headers -Body $bodyJson -TimeoutSec 120$rawContent = ""
                if ($resp.choices -and $resp.choices.Count -gt 0 -and$resp.choices[0].message) {
                    $rawContent = [string]$resp.choices[0].message.content
                }
                $lines =$rawContent -split "`r?`n"
                $kept = New-Object System.Collections.Generic.List[string]
                foreach ($ln in$lines) {
                    if ($ln.Trim() -notmatch '^```') {
                        $kept.Add($ln)
                    }
                }
                $cleanText = (($kept -join "`n").Trim())
                if ($cleanText) {
                    return $cleanText
                }
                $lastErr = "EMPTY_CONTENT ($m)"
            }
            catch {
                $lastErr = "ERR ($m): $($_.Exception.Message)"
            }
        }
        Write-Log "DEBUG_OPENROUTER : $lastErr"
        return $null
    }

    function Write-AiRecap {
        param(
            [string]$StatusText,
            [string]$CmdText,
            [string]$OutText,
            [string]$CvesText
        )
        $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $body = ""
        if ($env:OPENROUTER_API_KEY) {
            $cveSection = if ($CvesText) { $CvesText } else { "Aucune CVE remontee" }
            $recapPrompt = "Redige un recapitulatif clair, precis et concis en francais de l'intervention sur l'agent Windows $AgentId :`n- Date : $stamp`n- Statut : $StatusText`n- Commande IA : $CmdText`n- Resultat / sortie : $OutText`n- CVE examinees :`n$cveSection`n`nFormat attendu : 3 a 6 lignes maximum, sans bloc de code."
            $body = Invoke-OpenRouterPrompt -PromptText $recapPrompt
        }
        if (-not $body) {
            $body = "Resume auto : statut=$StatusText | commande=$CmdText | resultat=$OutText"
        }
        $entry = "## Recap agent $AgentId - $stamp`r`n$body`r`n`r`n---`r`n"
        Add-Content -Path $RecapFile -Value $entry -Encoding UTF8
        Write-Log "INFO : recapitulatif IA mis a jour dans $RecapFile."
    }

    if ($SelfUpdate) {
        try {
            Invoke-WebRequest -Uri $RawUrl -OutFile "C:\Temp\win001.ps1.new" -UseBasicParsing -TimeoutSec 20
            $check = Get-Content "C:\Temp\win001.ps1.new" -Raw -ErrorAction SilentlyContinue
            if ($check -and $check.Contains("PIPELINE REMEDIATION CVE WAZUH WINDOWS")) {
                Move-Item -Path "C:\Temp\win001.ps1.new" -Destination "C:\Temp\win001.ps1" -Force
                Write-Log "INFO : auto-update win001.ps1 effectue depuis GitHub."
            }
            else {
                Remove-Item "C:\Temp\win001.ps1.new" -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
            Remove-Item "C:\Temp\win001.ps1.new" -Force -ErrorAction SilentlyContinue
            Write-Log "WARN : auto-update GitHub impossible ($($_.Exception.Message))."
        }
    }

    if ($Schedule) {
        $taskName = "WazuhWin001Remediation"
        $argList = "-NoProfile -ExecutionPolicy Bypass -File `"C:\Temp\win001.ps1`" -AgentId `"$AgentId`" -SelfUpdate -NoPrompt"
        $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argList
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
        Write-Log "INFO : tache planifiee $taskName activee (toutes les 5 min)."
    }

    Write-Log "=== PIPELINE REMEDIATION CVE WAZUH WINDOWS - win001.ps1 (AGENT $AgentId) ==="

    if (Resolve-OpenRouterKey) {
        Write-Log "INFO : OPENROUTER_API_KEY chargee ($($env:OPENROUTER_API_KEY.Length) caracteres, sauvegardee dans $PersistKeyFile)."
    }
    else {
        Write-Log "WARN : OPENROUTER_API_KEY absente. Lance le script dans un terminal interactif pour la saisir."
    }

    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    $pair = "$WazuhUser`:$WazuhPass"
    $basicAuth = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))

    $cveLines = New-Object System.Collections.Generic.List[string]
    $resolvedAgent = $AgentId

    try {
        $authResp = Invoke-RestMethod -Uri "$WazuhApiUrl/security/user/authenticate" -Method Post -Headers @{ Authorization = $basicAuth } -TimeoutSec 15
        $token = $authResp.data.token
        $bearerHeaders = @{ Authorization = "Bearer $token" }

        $vulnResp = Invoke-RestMethod -Uri "$WazuhApiUrl/vulnerability/$resolvedAgent" -Method Get -Headers $bearerHeaders -TimeoutSec 20
        $items = @($vulnResp.data.affected_items)

        if ($items.Count -eq 0) {
            $agentsResp = Invoke-RestMethod -Uri "$WazuhApiUrl/agents?limit=20" -Method Get -Headers $bearerHeaders -TimeoutSec 15
            foreach ($ag in @($agentsResp.data.affected_items)) {
                $aid = [string]$ag.id
                if ($aid -and $aid -ne "000" -and $aid -ne $resolvedAgent) {
                    $v2 = Invoke-RestMethod -Uri "$WazuhApiUrl/vulnerability/$aid" -Method Get -Headers $bearerHeaders -TimeoutSec 15
                    $it2 = @($v2.data.affected_items)
                    if ($it2.Count -gt 0) {
                        $items = $it2
                        $resolvedAgent = $aid
                        break
                    }
                }
            }
        }

        foreach ($it in ($items | Select-Object -First 15)) {
            $cveLines.Add("$($it.cve) | $($it.name) $($it.version) | severity=$($it.severity)")
        }
    }
    catch {
        Write-Log "WARN : recuperation API Wazuh impossible ($($_.Exception.Message))."
    }

    if ($cveLines.Count -eq 0) {
        try {
            $idxQuery = @{
                size  = 15
                query = @{
                    bool = @{
                        should = @(
                            @{ term = @{ "agent.id" = $resolvedAgent } }
                            @{ wildcard = @{ "rule.description" = "*CVE*" } }
                        )
                        minimum_should_match = 1
                    }
                }
            } | ConvertTo-Json -Depth 6 -Compress

            $idxResp = Invoke-RestMethod -Uri "$WazuhIndexerUrl/wazuh-states-vulnerabilities-*/_search" -Method Post -Headers @{ Authorization = $basicAuth; "Content-Type" = "application/json" } -Body $idxQuery -TimeoutSec 15
            foreach ($h in @($idxResp.hits.hits)) {
                $src = $h._source
                $cveId = if ($src.vulnerability.id) { $src.vulnerability.id } elseif ($src.vulnerability.cve) { $src.vulnerability.cve } else { "CVE-UNKNOWN" }
                $pkgName = if ($src.package.name) { $src.package.name } elseif ($src.data.vulnerability.package.name) { $src.data.vulnerability.package.name } else { "pkg" }
                $pkgVer = if ($src.package.version) { $src.package.version } else { "" }
                $sev = if ($src.vulnerability.severity) { $src.vulnerability.severity } else { "" }
                $cveLines.Add("$cveId | $pkgName $pkgVer | severity=$sev")
            }
        }
        catch {
            Write-Log "WARN : recuperation Indexer Wazuh impossible ($($_.Exception.Message))."
        }
    }

    $AgentId = $resolvedAgent
    $cveText = ($cveLines -join "`n")

    if ($cveLines.Count -eq 0) {
        Write-Log "INFO : aucune CVE remontee ou API non accessible (agent cible=$AgentId)."
        Write-Log "Commande IA : echo NO_ACTION"
        Write-Log "INFO : aucune commande executee (echo NO_ACTION)."
        Write-AiRecap -StatusText "Aucune CVE ou API non accessible" -CmdText "echo NO_ACTION" -OutText "Aucune commande executee" -CvesText ""
        Write-Log "TERMINE."
        exit 0
    }

    Write-Log "INFO : $($cveLines.Count) CVE recuperees pour l'agent $AgentId."

    $cmdToRun = "echo NO_ACTION"
    if ($env:OPENROUTER_API_KEY) {
        $prompt = "Tu es un administrateur systeme Windows senior avec les pleins pouvoirs Administrateur sur la machine (agent $AgentId). Voici les $($cveLines.Count) CVE detectees :`n$cveText`n`nConsignes strictes :`n1. Propose directement une commande PowerShell non-interactive pour mettre a jour les logiciels/paquets concernes (ex: winget upgrade --id <Id> -h --accept-package-agreements --accept-source-agreements ou Get-WindowsUpdate).`n2. Ne renvoie 'echo NO_ACTION' QUE si aucun paquet/logiciel n'est exploitable.`n3. Renvoie UNIQUEMENT la commande PowerShell brute, sur une ou deux lignes, sans markdown, sans explication, sans question."
        $rawAi = Invoke-OpenRouterPrompt -PromptText $prompt
        if (-not $rawAi) {
            Write-Log "ERREUR : appel OpenRouter echoue sur tous les modeles."
            Write-AiRecap -StatusText "Erreur appel OpenRouter" -CmdText "N/A" -OutText "Appel API OpenRouter echoue" -CvesText $cveText
            Write-Log "TERMINE."
            exit 1
        }
        $rawLines = ($rawAi -split "`r?`n") | Where-Object { $_.Trim() -ne "" } | Select-Object -First 20
        $cmdToRun = ($rawLines -join "`n")
        if (-not $cmdToRun) { $cmdToRun = "echo NO_ACTION" }
    }

    Write-Log "Commande IA : $cmdToRun"

    if ($cmdToRun -eq "echo NO_ACTION" -or $cmdToRun -eq "NO_ACTION") {
        Write-Log "INFO : aucune commande executee (echo NO_ACTION)."
        Write-AiRecap -StatusText "Aucune action requise" -CmdText $cmdToRun -OutText "Aucune commande executee" -CvesText $cveText
        Write-Log "TERMINE."
        exit 0
    }

    if ($DryRun -eq 1) {
        Write-Log "INFO : DRY_RUN=1, commande non executee."
        Write-AiRecap -StatusText "DRY_RUN=1 (simulation)" -CmdText $cmdToRun -OutText "Commande non executee" -CvesText $cveText
        Write-Log "TERMINE."
        exit 0
    }

    $execRc = 0
    $execOut = ""
    try {
        $execOut = (Invoke-Expression $cmdToRun | Out-String).Trim()
        $execRc = if ($LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0) { $LASTEXITCODE } else { 0 }
    }
    catch {
        $execOut = $_.Exception.Message
        $execRc = 1
    }

    Write-Log "SORTIE (code=$execRc) : $execOut"
    if ($execRc -eq 0) {
        Write-AiRecap -StatusText "Commande executee avec succes" -CmdText $cmdToRun -OutText $execOut -CvesText $cveText
    }
    else {
        Write-AiRecap -StatusText "Erreur execution commande (code $execRc)" -CmdText $cmdToRun -OutText $execOut -CvesText $cveText
    }

    Write-Log "TERMINE."
}
finally {
    if ($mutex) {
        $mutex.ReleaseMutex() | Out-Null
        $mutex.Dispose()
    }
}
