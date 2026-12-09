# Retire Monitoring PC : programme, donnees, raccourcis, et (si les capteurs ont ete actives) la tache planifiee.
param([string]$Dest = (Split-Path -Parent $PSScriptRoot), [switch]$Oui)
$ErrorActionPreference = "Stop"
try {
    $Dest = (Resolve-Path $Dest).Path.TrimEnd("\")
    # Garde-fou : seulement un dossier installe par Installer.cmd, jamais une racine de disque ni un dossier quelconque
    foreach ($f in "app\console_pc_app.py", "outils\uv.exe", ".venv\pyvenv.cfg") { if (-not (Test-Path (Join-Path $Dest $f))) { throw "$Dest n'est pas un Monitoring PC installe" } }
    if (-not $Oui -and (Read-Host "  Supprimer Monitoring PC et ses donnees ? (o/n)") -notmatch '^[oOyY]') { Write-Host "  Rien n'a ete fait."; exit 0 }

    $prog = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*$Dest\app\console_pc_app.py*" })
    if ($prog.Count) {
        try { Invoke-RestMethod -Method Post "http://127.0.0.1:8095/api/pc/arreter" -Headers @{ "X-Console" = "1" } -TimeoutSec 10 | Out-Null } catch {}      # rend les ventilateurs au BIOS
        for ($i = 0; $i -lt 20 -and (Get-Process -Id $prog.ProcessId -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
        Get-Process -Id $prog.ProcessId -ErrorAction SilentlyContinue | Stop-Process -Force
    }
    if (Get-ScheduledTask -TaskName "Console PC - capteurs" -ErrorAction SilentlyContinue) {
        Write-Host "  Windows demande ton accord pour retirer la lecture des capteurs."
        try { Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "-NoProfile -Command Unregister-ScheduledTask -TaskName 'Console PC - capteurs' -Confirm:`$false" } catch { Write-Host "  Tache « Console PC - capteurs » laissee en place." }
    }
    $ws = New-Object -ComObject WScript.Shell
    foreach ($d in "Desktop", "Startup") { foreach ($n in "Monitoring PC", "Console PC") {
        $l = Join-Path ([Environment]::GetFolderPath($d)) "$n.lnk"
        if ((Test-Path $l) -and $ws.CreateShortcut($l).TargetPath -like "$Dest\*") { Remove-Item $l }
    } }
    $cle = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ConsolePC"
    if ((Test-Path $cle) -and (Get-ItemProperty $cle).InstallLocation -eq $Dest) { Remove-Item $cle -Recurse }
    Set-Location $env:TEMP
    Remove-Item -LiteralPath $Dest -Recurse -Force
    Write-Host "`n  Monitoring PC supprime.`n" -ForegroundColor Green
}
catch {
    Write-Host "`n  Desinstallation incomplete : $($_.Exception.Message)`n" -ForegroundColor Red
    exit 1
}
