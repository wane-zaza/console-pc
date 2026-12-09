# Installe (ou met a jour) Monitoring PC pour CE compte Windows, sans droits administrateur.
# Tout va dans un seul dossier, choisi au debut (par defaut %LOCALAPPDATA%\Programs\ConsolePC) : le programme, son propre Python et tes donnees. Rien d'autre n'est modifie sur le PC,
# a part un raccourci sur le Bureau, un autre au demarrage de Windows, et la ligne « Monitoring PC » dans Applications installees.
param([string]$Dest, [switch]$SansRaccourcis, [switch]$SansLancer, [switch]$MiseAJour)      # MiseAJour : lance par l'application elle-meme
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$source = Split-Path -Parent $PSScriptRoot
$port = 8095
$habituel = Join-Path $env:LOCALAPPDATA "Programs\ConsolePC"
$cle = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ConsolePC"
$uvVersion = "0.13.13"
$uvSha = "b656d0fee47bfac6d2656743c74131b248aaadcfa7359fa0b0c05b07d8ed576a"

function Etape($t) { Write-Host "  - $t" -ForegroundColor Cyan }
function Executer($exe, [string[]]$arguments, $quoi) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "$quoi a echoue (code $LASTEXITCODE)" }
}
# Un dossier a nous : le programme ET ses donnees (le zip extrait, lui, n'a pas de dossier « donnees » ; le projet IA locale, qui a le meme code, a un config.yaml)
function Test-Installe($d) { ((Test-Path -LiteralPath "$d\app\console_pc_app.py") -or (Test-Path -LiteralPath "$d\ancienne\app\console_pc_app.py")) -and (Test-Path -LiteralPath "$d\donnees") -and -not (Test-Path -LiteralPath "$d\config.yaml") }
# Le programme a toujours son propre sous-dossier : il n'est jamais melange a d'autres fichiers
function Get-Cible($d) { if ((Test-Installe $d) -or (Split-Path $d -Leaf) -eq "Monitoring PC") { $d } else { Join-Path $d "Monitoring PC" } }
# Pourquoi ce dossier ne convient pas (vide si tout va bien)
function Get-Probleme($d) {
    if ($d -notmatch '^[A-Za-z]:\\') { return "choisis un dossier d'un disque de ce PC (pas un dossier reseau)" }
    if ($d -match '[\[\]%&^;`$!'']') { return "ce chemin contient un caractere qui pose probleme ([ ] % & ^ ; ! `$ ou apostrophe)" }
    if ($d.Length -gt 110) { return "ce chemin est trop long" }
    if ("$d\" -like "$env:windir\*") { return "c'est le dossier de Windows" }
    foreach ($o in $env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer) { if ($o -and "$d\" -like "$o\*") { return "ce dossier est synchronise par OneDrive" } }
    $disque = New-Object IO.DriveInfo $d.Substring(0, 1)
    if ($disque.DriveType -ne "Fixed") { return "il faut un disque interne, pas une cle USB ni un lecteur reseau" }
    if ($disque.DriveFormat -ne "NTFS") { return "ce disque n'est pas au format NTFS" }
    if ($disque.AvailableFreeSpace -lt 500MB) { return "il faut 500 Mo libres sur ce disque" }
    if ((Test-Path -LiteralPath $d) -and -not (Test-Installe $d) -and (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) { return "$d existe deja et contient autre chose" }
    try {
        # Essai d'ecriture dans le premier dossier qui existe deja
        $p = $d; while (-not (Test-Path -LiteralPath $p)) { $p = Split-Path $p }
        $essai = Join-Path $p "monitoring-pc-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory $essai | Out-Null; Remove-Item -LiteralPath $essai
    } catch { return "Windows reserve ce dossier aux administrateurs" }
}
function Start-Application([string]$plus) { Start-Process "$Dest\.venv\Scripts\pythonw.exe" -ArgumentList "`"$Dest\app\console_pc_app.py`"$plus" -WorkingDirectory $Dest }
function Get-Application { Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*$Dest\app\console_pc_app.py*" } }
function Write-Resultat($etat, $detail) {            # lu par la page (maj_app.py)
    if ($MiseAJour) { [IO.File]::WriteAllText("$Dest\donnees\console_pc_maj_app.json", (@{ etat = $etat; detail = $detail } | ConvertTo-Json), (New-Object Text.UTF8Encoding $false)) }
}
function Select-Dossier {
    Write-Host "  Ou installer Monitoring PC ?`n"
    Write-Host "    1 - Dossier habituel (conseille) : $habituel"
    Write-Host "    2 - Choisir un autre dossier`n"
    while ($true) {
        $choix = (Read-Host "  Ton choix, 1 ou 2 (Entree = 1)").Trim()
        if ($choix -in "", "1") { return $habituel }
        if ($choix -ne "2") { continue }
        Add-Type -AssemblyName System.Windows.Forms
        $devant = New-Object Windows.Forms.Form -Property @{ TopMost = $true }       # sinon la fenetre s'ouvre derriere
        $boite = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = "Ou installer Monitoring PC ? Un dossier « Monitoring PC » y sera cree."; ShowNewFolderButton = $true }
        $ok = $boite.ShowDialog($devant); $devant.Dispose()
        if ($ok -ne "OK") { continue }
        $cible = Get-Cible $boite.SelectedPath.TrimEnd("\")
        if ($pb = Get-Probleme $cible) { Write-Host "`n  Impossible ici : $pb.`n" -ForegroundColor Yellow; continue }
        Write-Host "`n  Monitoring PC ira dans : $cible"
        if ((Read-Host "  C'est bon ? (Entree = oui, n = choisir un autre dossier)") -notmatch '^[nN]') { return $cible }
    }
}

$garde = $null; $relancer = $false
try {
    if (-not [Environment]::Is64BitOperatingSystem -or [Environment]::OSVersion.Version.Build -lt 17763) { throw "il faut Windows 10 (1809) ou plus recent, en 64 bits" }
    if (-not (Test-Path (Join-Path $source "app\console_pc_app.py"))) { throw "fichiers manquants : extrais tout le zip dans un dossier, puis relance Installer.cmd" }
    if (-not $Dest) {
        # Deja installe : on met a jour au meme endroit, sans rien demander
        $connu = (Get-ItemProperty $cle -ErrorAction SilentlyContinue).InstallLocation
        $Dest = @($connu, $habituel) | Where-Object { $_ -and (Test-Installe $_) } | Select-Object -First 1
        if ($Dest) { Etape "Mise a jour de $Dest (pour changer de dossier : desinstalle d'abord)" } else { $Dest = Select-Dossier }
    }
    $Dest = [IO.Path]::GetFullPath($Dest).TrimEnd("\")
    if ($Dest -ne $habituel -and ($pb = Get-Probleme $Dest)) { throw $pb }
    $deja = Test-Installe $Dest
    if ($Dest -eq $habituel -and (Test-Path $Dest) -and -not $deja -and (Get-ChildItem $Dest -Force | Select-Object -First 1)) { throw "le dossier $Dest existe deja et contient autre chose" }

    # Un Monitoring PC deja ouvert : on l'arrete si c'est celle qu'on met a jour, sinon on ne touche a rien
    $actives = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*console_pc_app.py*" })
    $notres = @($actives | Where-Object { $_.CommandLine -like "*$Dest\app\*" })
    if ($actives.Count -gt $notres.Count -and -not $SansLancer) { throw "un autre Monitoring PC tourne deja sur ce PC : arrete-le d'abord" }
    if ($notres.Count) {
        Etape "Arret de Monitoring PC en cours"
        $relancer = $true
        try { Invoke-RestMethod -Method Post "http://127.0.0.1:$port/api/pc/arreter" -Headers @{ "X-Console" = "1" } -TimeoutSec 10 | Out-Null } catch {}
        for ($i = 0; $i -lt 20 -and (Get-Process -Id $notres.ProcessId -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
        if (Get-Process -Id $notres.ProcessId -ErrorAction SilentlyContinue) { throw "Monitoring PC ne s'arrete pas : clic droit sur son icone pres de l'horloge, Arreter, puis recommence" }
    }

    Etape "Copie dans $Dest"
    New-Item -ItemType Directory -Force $Dest | Out-Null
    if ($deja -and $source -ne $Dest) {
        # L'ancienne version est gardee jusqu'a ce que la nouvelle marche. Un « ancienne » deja la : mise a jour coupee en route, c'est elle la bonne
        $garde = Join-Path $Dest "ancienne"
        if (-not (Test-Path "$garde\complet")) {
            if (Test-Path $garde) { Remove-Item $garde -Recurse -Force }
            New-Item -ItemType Directory $garde | Out-Null
            foreach ($n in "app", "install", "requirements.txt", "Desinstaller.cmd") { Copy-Item (Join-Path $Dest $n) $garde -Recurse -Force }
            New-Item -ItemType File "$garde\complet" | Out-Null
        }
    }
    if (-not $deja -and $Dest -notlike "$env:USERPROFILE\*") {
        # Hors de ton compte (D:\ par exemple), les autres comptes du PC pourraient modifier le programme : seuls toi, Windows et les administrateurs y ont acces
        $moi = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        icacls.exe $Dest /inheritance:r /grant:r "*${moi}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "impossible de proteger $Dest" }
    }
    New-Item -ItemType Directory -Force (Join-Path $Dest "donnees") | Out-Null
    foreach ($d in "app", "install") {
        if ((Join-Path $source $d) -ne (Join-Path $Dest $d)) {
            if (Test-Path (Join-Path $Dest $d)) { Remove-Item (Join-Path $Dest $d) -Recurse -Force }
            Copy-Item (Join-Path $source $d) $Dest -Recurse -Force
        }
    }
    foreach ($f in "requirements.txt", "Desinstaller.cmd") { if ((Join-Path $source $f) -ne (Join-Path $Dest $f)) { Copy-Item (Join-Path $source $f) $Dest -Force } }
    New-Item -ItemType Directory -Force (Join-Path $Dest "journaux") | Out-Null
    Get-ChildItem (Join-Path $Dest "app"), (Join-Path $Dest "install"), (Join-Path $Dest "Desinstaller.cmd") -Recurse -File | Unblock-File

    $uv = Join-Path $Dest "outils\uv.exe"
    if (-not (Test-Path $uv) -or (& $uv --version) -notmatch [regex]::Escape($uvVersion)) {
        Etape "Telechargement de l'installateur de Python (uv, 25 Mo)"
        $tmp = Join-Path $env:TEMP "console-pc-$([guid]::NewGuid().ToString('N'))"; New-Item -ItemType Directory $tmp | Out-Null
        try {
            Invoke-WebRequest "https://github.com/astral-sh/uv/releases/download/$uvVersion/uv-x86_64-pc-windows-msvc.zip" -OutFile "$tmp\uv.zip" -UseBasicParsing
            if ((Get-FileHash "$tmp\uv.zip" -Algorithm SHA256).Hash -ne $uvSha) { throw "le fichier telecharge n'est pas celui attendu : rien n'a ete execute" }
            Expand-Archive "$tmp\uv.zip" "$tmp\uv"
            New-Item -ItemType Directory -Force (Split-Path $uv) | Out-Null
            Copy-Item (Get-ChildItem "$tmp\uv" -Recurse -Filter uv.exe | Select-Object -First 1).FullName $uv -Force
        } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }

    Etape "Installation de Python et des bibliotheques (1 a 2 minutes)"
    $env:UV_PYTHON_INSTALL_DIR = Join-Path $Dest "python"
    $env:UV_PYTHON_PREFERENCE = "only-managed"           # son propre Python : celui du PC n'est ni utilise ni modifie
    $env:UV_PYTHON_INSTALL_BIN = "0"; $env:UV_PYTHON_INSTALL_REGISTRY = "0"; $env:UV_NO_CONFIG = "1"; $env:UV_LINK_MODE = "copy"
    $env:UV_SYSTEM_CERTS = "true"                         # reseaux d'entreprise : certificats de Windows
    $venv = Join-Path $Dest ".venv"
    if (-not (Test-Path (Join-Path $venv "Scripts\pythonw.exe"))) { Executer $uv @("venv", "--quiet", "--clear", "--python", "cpython-3.12-windows-x86_64-none", $venv) "l'installation de Python" }
    Executer $uv @("pip", "install", "--quiet", "--python", (Join-Path $venv "Scripts\python.exe"), "--require-hashes", "--only-binary", ":all:", "-r", (Join-Path $Dest "requirements.txt")) "l'installation des bibliotheques"
    Executer (Join-Path $venv "Scripts\python.exe") @("-c", "import sys; sys.path.insert(0, sys.argv[1]); import console_pc_app", (Join-Path $Dest "app")) "la verification"

    if (-not $SansRaccourcis -and -not $MiseAJour) {
        Etape "Raccourcis"
        & (Join-Path $Dest "install\console_pc_raccourcis.ps1") | Out-Null
        New-Item $cle -Force | Out-Null
        foreach ($p in @{ DisplayName = "Monitoring PC"; Publisher = "Monitoring PC"; InstallLocation = $Dest; DisplayIcon = (Join-Path $Dest "app\console_pc.ico"); UninstallString = "`"$(Join-Path $Dest 'Desinstaller.cmd')`"" }.GetEnumerator()) { Set-ItemProperty $cle -Name $p.Key -Value $p.Value }
        foreach ($n in "NoModify", "NoRepair") { Set-ItemProperty $cle -Name $n -Value 1 -Type DWord }
    }
    if (-not $SansLancer) {
        Start-Application $(if (-not $MiseAJour) { " --ouvrir" })
        if ($MiseAJour) {
            $repond = $false
            for ($i = 0; $i -lt 30 -and -not $repond; $i++) { Start-Sleep 2; try { $repond = [bool](Invoke-RestMethod "http://127.0.0.1:$port/api/pc/application" -TimeoutSec 5).version } catch {} }
            if (-not $repond) { throw "la nouvelle version ne demarre pas" }
        }
    }
    Write-Resultat "ok" ""
    if ($garde) { Remove-Item $garde -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "`n  Monitoring PC $(if ($deja) { 'mis a jour' } else { 'installe' }). Il s'ouvre maintenant ; ensuite : icone « Monitoring PC » du Bureau.`n" -ForegroundColor Green
}
catch {
    $raison = $_.Exception.Message
    if ($garde -and (Test-Path "$garde\complet")) {
        Etape "Retour a l'ancienne version"
        try {
            Get-Application | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            foreach ($n in "app", "install", "requirements.txt", "Desinstaller.cmd") {
                if (Test-Path (Join-Path $Dest $n)) { Remove-Item (Join-Path $Dest $n) -Recurse -Force }
                Copy-Item (Join-Path $garde $n) $Dest -Recurse -Force
            }
            # Sans « throw » : si les bibliotheques n'ont pas change, il n'y a rien a refaire et Internet peut manquer
            if ($uv) { & $uv pip install --quiet --offline --python "$Dest\.venv\Scripts\python.exe" --require-hashes --only-binary ":all:" -r "$Dest\requirements.txt" }
            Remove-Item $garde -Recurse -Force
        } catch { $raison += " ; retour incomplet : $($_.Exception.Message)" }
    }
    try { Write-Resultat "echec" $raison } catch {}
    if ($relancer -and -not $SansLancer -and -not (Get-Application)) { Start-Application }
    Write-Host "`n  Installation impossible : $raison`n" -ForegroundColor Red
    exit 1
}
