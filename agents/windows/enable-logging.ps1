<#
  Labo CTI - poste Windows de P4 (agent Wazuh windows-sysmon)
  À lancer dans un PowerShell ADMINISTRATEUR :
      Set-ExecutionPolicy -Scope Process Bypass -Force
      .\enable-logging.ps1 -SysmonConfig C:\chemin\sysmonconfig-export.xml

  Ce que fait le script (relançable sans risque) :
   1. active la journalisation des blocs de script PowerShell (événement 4104),
      utilisée par les règles 100730-100733 ;
   2. active l'audit "Autres événements d'accès aux objets" (4698 = tâche planifiée créée) ;
   3. si -SysmonConfig est donné : ajoute à la config Sysmon SwiftOnSecurity
      - ProcessAccess (événement 10) vers lsass.exe  -> règles 100721/100722 et 92900
      - FileCreate (événement 11) des fichiers .dmp   -> règle 100723
      puis recharge Sysmon (sysmon64 -c). Une copie .bak de la config est gardée.
  Les canaux Sysmon / PowerShell / Defender sont déjà dans l'ossec.conf de l'agent :
  rien à changer côté Wazuh.
#>
param([string]$SysmonConfig = "")

$ErrorActionPreference = "Stop"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "Lancer PowerShell en administrateur" -ForegroundColor Red; exit 1 }

Write-Host "[1/3] Journalisation des blocs de script PowerShell (4104)"
$k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord
Write-Host "    OK ($k\EnableScriptBlockLogging = 1)"

Write-Host "[2/3] Audit des tâches planifiées (4698)"
# GUID de la sous-catégorie "Other Object Access Events" (le nom change selon la langue de Windows)
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null
Write-Host "    OK"

if ($SysmonConfig -eq "") {
    Write-Host "[3/3] Sysmon : ignoré (donner -SysmonConfig <fichier xml> pour ajouter LSASS et .dmp)"
    exit 0
}

Write-Host "[3/3] Sysmon : accès à LSASS (10) et fichiers .dmp (11)"
if (-not (Test-Path $SysmonConfig)) { Write-Host "    $SysmonConfig introuvable" -ForegroundColor Red; exit 1 }
$sysmon = @("$env:SystemRoot\Sysmon64.exe", "$env:SystemRoot\Sysmon.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $sysmon) { $sysmon = (Get-Command sysmon64.exe, sysmon.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
if (-not $sysmon) { Write-Host "    Sysmon64.exe introuvable" -ForegroundColor Red; exit 1 }

[xml]$x = Get-Content -Raw -Path $SysmonConfig
$ef = $x.Sysmon.EventFiltering
if (-not $ef) { Write-Host "    pas de <EventFiltering> dans $SysmonConfig" -ForegroundColor Red; exit 1 }

function Add-Include($type, $field, $cond, $value) {
    # cherche un bloc <$type onmatch="include"> (SwiftOnSecurity en a un, parfois vide)
    $node = $ef.SelectNodes(".//$type[@onmatch='include']") | Select-Object -First 1
    if (-not $node) {
        $rg = $x.CreateElement("RuleGroup"); $rg.SetAttribute("name", ""); $rg.SetAttribute("groupRelation", "or")
        $node = $x.CreateElement($type); $node.SetAttribute("onmatch", "include")
        [void]$rg.AppendChild($node); [void]$ef.AppendChild($rg)
    }
    foreach ($c in $node.SelectNodes($field)) {
        if ($c.InnerText -eq $value -and $c.GetAttribute("condition") -eq $cond) { Write-Host "    déjà présent : $type $field $value"; return }
    }
    $e = $x.CreateElement($field); $e.SetAttribute("condition", $cond); $e.InnerText = $value
    $e.SetAttribute("name", "technique_id=T1003.001,technique_name=LSASS Memory")
    [void]$node.AppendChild($e)
    Write-Host "    ajouté : $type $field $cond $value"
}

Add-Include "ProcessAccess" "TargetImage" "end with" "lsass.exe"
Add-Include "FileCreate" "TargetFilename" "end with" ".dmp"

$bak = "$SysmonConfig.bak-" + (Get-Date -Format "yyyyMMdd-HHmmss")
Copy-Item $SysmonConfig $bak
$x.Save((Resolve-Path $SysmonConfig).Path)
& $sysmon -c $SysmonConfig | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "    Sysmon refuse la config, retour à la sauvegarde $bak" -ForegroundColor Red
    Copy-Item $bak $SysmonConfig -Force
    & $sysmon -c $SysmonConfig | Out-Null
    exit 1
}
Write-Host "    OK, config rechargée (sauvegarde : $bak)"
Write-Host "Fini. Test : Get-Process lsass ; dans le dashboard, chercher rule.id:100721 après le scénario."
