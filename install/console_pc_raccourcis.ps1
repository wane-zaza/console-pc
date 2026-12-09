# Raccourcis de Monitoring PC (application de supervision à part, sans connexion) :
#   - Bureau « Monitoring PC » : ouvre la fenêtre (lance l'application si besoin) ;
#   - Démarrage de Windows : lance l'application en arrière-plan (icône près de l'horloge, notifications).
# Retirer les deux : -Retirer
param([switch]$Retirer)
$ErrorActionPreference = "Stop"
$Racine = Split-Path -Parent $PSScriptRoot
$Pyw = Join-Path $Racine ".venv\Scripts\pythonw.exe"
$App = Join-Path $Racine "app\console_pc_app.py"
$Icone = Join-Path $Racine "app\console_pc.ico"
$Bureau = Join-Path ([Environment]::GetFolderPath("Desktop")) "Monitoring PC.lnk"
$Demarrage = Join-Path ([Environment]::GetFolderPath("Startup")) "Monitoring PC.lnk"

# Ancien nom de l'application : ses raccourcis sont remplacés
$Anciens = foreach ($d in "Desktop", "Startup") { Join-Path ([Environment]::GetFolderPath($d)) "Console PC.lnk" }

if ($Retirer) {
    foreach ($f in @($Bureau, $Demarrage) + $Anciens) { if (Test-Path $f) { Remove-Item $f; Write-Host "Retiré : $f" } }
    return
}
if (-not (Test-Path $Pyw)) { throw "Environnement Python introuvable : $Pyw (lance d'abord install\installer.ps1)" }
$shell = New-Object -ComObject WScript.Shell
function New-Raccourci([string]$Chemin, [string]$Arguments) {
    $lien = $shell.CreateShortcut($Chemin)
    $lien.TargetPath = $Pyw
    $lien.Arguments = $Arguments
    $lien.WorkingDirectory = $Racine
    $lien.IconLocation = "$Icone,0"
    $lien.Description = "Monitoring PC : supervision du PC"
    $lien.Save()
    Write-Host "Créé : $Chemin"
}
New-Raccourci $Bureau "`"$App`" --ouvrir"
New-Raccourci $Demarrage "`"$App`""
foreach ($f in $Anciens) { if ((Test-Path $f) -and $shell.CreateShortcut($f).TargetPath -eq $Pyw) { Remove-Item $f } }
