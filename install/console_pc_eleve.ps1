# Actions de Monitoring PC qui demandent les droits administrateur. Lance par le gestionnaire via « Start-Process -Verb RunAs » :
# Windows affiche la fenetre UAC sur le PC, rien ne se passe sans ton « Oui ». Liste FIXE d'actions, aucune commande ni adresse recue de l'exterieur.
# Resultat : donnees\console_pc_eleve.json (lu par la console) ; detail : journaux\console_pc_eleve.log.
param([Parameter(Mandatory = $true)][ValidateSet("windows_update", "nvidia", "capteurs", "securite", "maintenance", "pilotes", "disques", "acces")][string]$Action)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$racine = Split-Path -Parent $PSScriptRoot
$suffixe = $(if ($Action -eq "securite") { "" } else { "_$Action" })      # un etat par genre d'action : elles tournent en parallele sans se bloquer
$etat = Join-Path $racine "donnees\console_pc_eleve$suffixe.json"
$arret = Join-Path $racine "donnees\console_pc_arret.json"
$suivi = Join-Path $racine "journaux\console_pc_reparation.txt"      # ce que dit l'outil en cours, montre dans la mini-console
$debut = (Get-Date).ToString("yyyy-MM-dd HH:mm")
$journal = Join-Path $racine "journaux\console_pc_eleve.log"
function Ecrire($e, $detail) {
    $json = @{ action = $Action; etat = $e; detail = $detail; date = (Get-Date).ToString("yyyy-MM-dd HH:mm"); debut = $debut; pid = $PID; arretable = ($Action -eq "maintenance") } | ConvertTo-Json
    [IO.File]::WriteAllText($etat, $json, (New-Object Text.UTF8Encoding $false))      # sans BOM : JSON lisible partout (sauvegarde comprise)
    "$(Get-Date -Format s) [$Action] $e : $detail" | Out-File $journal -Append -Encoding utf8
}

# Programme long : attend sa fin, ou l'interrompt des que le bouton Arreter pose le fichier d'arret (ce fichier ne sait faire que cela).
function Suivre($exe, $arguments) {
    $p = Start-Process $exe -ArgumentList $arguments -NoNewWindow -RedirectStandardOutput $suivi -PassThru; $null = $p.Handle
    while (-not $p.HasExited) {
        Start-Sleep -Seconds 2
        if (Test-Path $arret) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; throw "arrete a ta demande" }
    }
    return $p.ExitCode
}
# Liste JSON -> objets a plat (PowerShell 5.1 imbrique les listes si on ecrit @(... | ConvertFrom-Json))
function Lire-Liste($f) { $x = Get-Content $f -Raw -Encoding utf8 | ConvertFrom-Json; @($x | ForEach-Object { $_ } | Where-Object { $_.code }) }

try {
    Ecrire "en_cours" "demarrage"
    if ($Action -eq "windows_update") {
        $session = New-Object -ComObject Microsoft.Update.Session
        $r = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        if ($r.Updates.Count -eq 0) { Ecrire "ok" "Aucune mise a jour Windows en attente."; exit 0 }
        $liste = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$liste.Add($u) }
        Ecrire "en_cours" "telechargement de $($liste.Count) mise(s) a jour"
        $dl = $session.CreateUpdateDownloader(); $dl.Updates = $liste; [void]$dl.Download()
        Ecrire "en_cours" "installation de $($liste.Count) mise(s) a jour"
        $inst = $session.CreateUpdateInstaller(); $inst.Updates = $liste; $res = $inst.Install()
        $ok = 0; for ($i = 0; $i -lt $liste.Count; $i++) { if ($res.GetUpdateResult($i).ResultCode -eq 2) { $ok++ } }
        $msg = "$ok / $($liste.Count) installee(s)" + $(if ($res.RebootRequired) { " - REDEMARRAGE NECESSAIRE pour terminer (fais-le quand tu veux, rien n'est force)" } else { "" })
        Ecrire $(if ($ok -eq $liste.Count) { "ok" } else { "echec" }) $msg
    }
    elseif ($Action -eq "disques") {
        # Compteurs d'usure des disques (SMART), en lecture seule
        $lecteurs = @(Get-CimInstance Win32_DiskDrive)
        $predit = @{}; $brut = @{}
        try { Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop | ForEach-Object { $predit[$_.InstanceName.ToUpper()] = [bool]$_.PredictFailure } } catch {}
        try { Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictData -ErrorAction Stop | ForEach-Object { $brut[$_.InstanceName.ToUpper()] = [byte[]]$_.VendorSpecific } } catch {}
        $mesures = @(); $lus = 0
        foreach ($d in Get-PhysicalDisk) {
            $cle = "$(($lecteurs | Where-Object { "$($_.Index)" -eq "$($d.DeviceId)" } | Select-Object -First 1).PNPDeviceID)_0".ToUpper()
            $m = [ordered]@{ id = "$($d.DeviceId)"; nom = $d.FriendlyName; predit = $predit[$cle]; attributs = @{}; usure = $null; erreurs_lecture = $null; heures = $null }
            $v = $brut[$cle]
            if ($v) {
                for ($i = 2; $i + 11 -lt $v.Length; $i += 12) {
                    if ($v[$i] -in 5, 187, 197, 198) { $m.attributs["$($v[$i])"] = [BitConverter]::ToUInt32($v, $i + 5) }
                    if ($v[$i] -eq 9) { $m.heures = [BitConverter]::ToUInt32($v, $i + 5) -band 0xFFFFFF }
                }
            }
            try {
                $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop
                if ("$($d.BusType)" -eq "NVMe") { $m.usure = $c.Wear; $m.erreurs_lecture = $c.ReadErrorsUncorrected }      # en SATA, ces deux-la ne veulent rien dire
                if (-not $m.heures -and $c.PowerOnHours) { $m.heures = $c.PowerOnHours }
            } catch {}
            if ($m.attributs.Count -or $null -ne $m.predit -or $null -ne $m.usure) { $lus++ }
            $mesures += [pscustomobject]$m
        }
        if (-not $lus) { Ecrire "echec" "Ces disques ne donnent pas leur usure a Windows."; exit 0 }
        $json = ConvertTo-Json -InputObject @{ date = (Get-Date).ToString("yyyy-MM-dd HH:mm"); disques = $mesures } -Depth 5
        [IO.File]::WriteAllText((Join-Path $racine "donnees\console_pc_smart.json"), $json, (New-Object Text.UTF8Encoding $false))
        Ecrire "ok" "Usure lue sur $lus disque(s) sur $($mesures.Count)."
    }
    elseif ($Action -eq "acces") {
        # Une seule fois : ton compte rejoint "Utilisateurs du journal de performances" (S-1-5-32-559), qui a le droit de lire le debit reseau. Rien d'autre.
        $compte = (Get-CimInstance Win32_ComputerSystem).UserName      # la session ouverte, meme si la fenetre UAC a utilise un autre compte
        if (-not $compte) { throw "session Windows introuvable" }
        try { Add-LocalGroupMember -SID "S-1-5-32-559" -Member $compte } catch { if ($_.FullyQualifiedErrorId -notmatch "MemberExists") { throw } }
        Ecrire "ok" "Droit accorde. Il prend effet a ta prochaine ouverture de session Windows (ou redemarrage)."
    }
    elseif ($Action -eq "pilotes") {
        # Pilotes choisis dans Monitoring PC : seulement ceux que Windows Update propose vraiment, retrouves par leur identifiant
        $f = Join-Path $racine "donnees\console_pc_pilotes_a_faire.json"
        $ids = @(Lire-Liste $f | ForEach-Object { [string]$_.id }); Remove-Item $f -Force
        $session = New-Object -ComObject Microsoft.Update.Session
        $r = $session.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Driver'")
        $liste = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) { if ($ids -contains $u.Identity.UpdateID) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$liste.Add($u) } }
        if ($liste.Count -eq 0) { Ecrire "ok" "Windows Update ne propose plus ce pilote : rien a installer."; exit 0 }
        Ecrire "en_cours" "telechargement de $($liste.Count) pilote(s)"
        $dl = $session.CreateUpdateDownloader(); $dl.Updates = $liste; [void]$dl.Download()
        Ecrire "en_cours" "installation de $($liste.Count) pilote(s)"
        $inst = $session.CreateUpdateInstaller(); $inst.Updates = $liste; $res = $inst.Install()
        $ok = 0; for ($i = 0; $i -lt $liste.Count; $i++) { if ($res.GetUpdateResult($i).ResultCode -eq 2) { $ok++ } }
        Ecrire $(if ($ok -eq $liste.Count) { "ok" } else { "echec" }) ("$ok / $($liste.Count) pilote(s) installe(s)" + $(if ($res.RebootRequired) { " - redemarrage necessaire pour terminer" } else { "" }))
    }
    elseif ($Action -eq "nvidia") {
        $ref = Get-Content (Join-Path $racine "donnees\console_pc_nvidia.json") -Raw | ConvertFrom-Json      # reference de la carte, trouvee pendant la recherche
        $api = "https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php?func=DriverManualLookup&psid=$([int]$ref.psid)&pfid=$([int]$ref.pfid)&osID=57&languageCode=1033&isWHQL=1&dch=1&sort1=0&numberOfResults=1"
        $info = (Invoke-RestMethod $api -TimeoutSec 30).IDS[0].downloadInfo
        $url = [uri]::UnescapeDataString($info.DownloadURL)
        if ($url -notmatch '^https://(us|international)\.download\.nvidia\.com/') { throw "adresse de telechargement inattendue : $url" }
        $dossier = Join-Path $env:TEMP "console-pc-nvidia"; New-Item -ItemType Directory -Force $dossier | Out-Null
        $exe = Join-Path $dossier ("nvidia-" + $info.Version + ".exe")
        Ecrire "en_cours" "telechargement du pilote $($info.Version) (environ 700 Mo)"
        Invoke-WebRequest $url -OutFile $exe -UseBasicParsing -TimeoutSec 3600
        $sig = Get-AuthenticodeSignature $exe
        if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "NVIDIA Corporation") { Remove-Item $exe -Force; throw "signature du fichier invalide ($($sig.Status)) : fichier supprime, rien n'a ete installe" }
        Ecrire "en_cours" "installation du pilote $($info.Version) (l'ecran peut clignoter)"
        $p = Start-Process $exe -ArgumentList "-s", "-noreboot" -Wait -PassThru
        Remove-Item $exe -Force -ErrorAction SilentlyContinue
        if ($p.ExitCode -eq 0) { Ecrire "ok" "Pilote NVIDIA $($info.Version) installe." } else { Ecrire "echec" "l'installateur NVIDIA a rendu le code $($p.ExitCode)" }
    }
    elseif ($Action -eq "capteurs") {
        $id = Get-Content (Join-Path $racine "donnees\console_pc_capteurs.json") -Raw -Encoding utf8 | ConvertFrom-Json
        if ($id.compte -and $id.compte -ne $env:USERNAME) { throw "les capteurs demandent une session administrateur : ici la fenetre UAC a utilise le compte $env:USERNAME" }
        $nomTache = $(if (Test-Path (Join-Path $racine "config.yaml")) { "IA locale - capteurs" } else { "Console PC - capteurs" })
        $exe = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages") -Recurse -Filter "LibreHardwareMonitor.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $exe) { throw "LibreHardwareMonitor introuvable : installe-le (winget install LibreHardwareMonitor.LibreHardwareMonitor)" }
        $config = Join-Path $exe.DirectoryName "LibreHardwareMonitor.config"
        function Configurer($motDePasse, $auth) {
            Get-Process LibreHardwareMonitor -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 2      # il reecrit sa configuration en quittant
            $cles = [ordered]@{ runWebServerMenuItem = "true"; listenerIp = "127.0.0.1"; listenerPort = "$($id.port)"; authenticationEnabled = "$auth".ToLower();
                authenticationUserName = $id.utilisateur; authenticationPassword = $motDePasse; startMinMenuItem = "true"; minTrayMenuItem = "true"; minCloseMenuItem = "true" }
            $xml = "<?xml version=""1.0"" encoding=""utf-8""?>`r`n<configuration>`r`n  <appSettings>`r`n"
            if (Test-Path $config) {
                try { foreach ($a in ([xml](Get-Content $config -Raw)).configuration.appSettings.add) { if (-not $cles.Contains($a.key)) { $xml += "    <add key=""$([Security.SecurityElement]::Escape($a.key))"" value=""$([Security.SecurityElement]::Escape($a.value))"" />`r`n" } } } catch {}
            }
            foreach ($k in $cles.Keys) { $xml += "    <add key=""$k"" value=""$([Security.SecurityElement]::Escape($cles[$k]))"" />`r`n" }
            $xml += "  </appSettings>`r`n</configuration>`r`n"
            [IO.File]::WriteAllText($config, $xml, (New-Object Text.UTF8Encoding $false))
            Start-ScheduledTask -TaskName $nomTache
            for ($i = 0; $i -lt 15; $i++) {
                Start-Sleep -Seconds 2
                try {
                    $jeton = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($id.utilisateur):$($id.mot_de_passe)"))
                    $r = Invoke-WebRequest "http://127.0.0.1:$($id.port)/data.json" -Headers @{ Authorization = "Basic $jeton" } -UseBasicParsing -TimeoutSec 5
                    if ($r.StatusCode -eq 200) { return $true }
                } catch { if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) { return $false } }
            }
            return $false
        }
        # Lancement a chaque ouverture de session, avec les droits necessaires pour lire les capteurs (sans fenetre UAC ensuite)
        $tache = New-ScheduledTaskAction -Execute $exe.FullName
        $declencheur = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
        $reglages = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $nomTache -Action $tache -Trigger $declencheur -Principal $principal -Settings $reglages -Force | Out-Null
        $sha = -join ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($id.mot_de_passe)) | ForEach-Object { $_.ToString("x2") })
        $ok = "Capteurs actifs (serveur local 127.0.0.1:$($id.port), protege par mot de passe, lance a chaque ouverture de session)."
        if (Configurer $sha $true) { Ecrire "ok" $ok }
        elseif (Configurer $id.mot_de_passe $true) { Ecrire "ok" $ok }
        elseif (Configurer "" $false) { Ecrire "ok" "Capteurs actifs (serveur local 127.0.0.1:$($id.port) seulement, sans mot de passe : cette version n'accepte pas le notre)." }
        else { Ecrire "echec" "LibreHardwareMonitor ne repond pas apres configuration (voir journaux\console_pc_eleve.log)" }
    }
    elseif ($Action -in "securite", "maintenance") {
        # Corrections choisies dans Monitoring PC (donnees\console_pc_corrections_a_faire.json, ecrit par le serveur a partir de SA derniere analyse).
        # Codes FIXES ci-dessous ; les cibles ne servent que de parametres (-Name, -LiteralPath...), jamais executees. Resultat : donnees\console_pc_corrections.json
        $fichier = Join-Path $racine "donnees\console_pc_corrections_a_faire$suffixe.json"
        $histo = Join-Path $racine "donnees\console_pc_corrections.json"
        $liste = @(Lire-Liste $fichier)
        Remove-Item $fichier -Force
        $faits = @()
        $nbOk = 0
        foreach ($c in $liste) {
            $ok = $true; $detail = ""
            Ecrire "en_cours" "$($c.libelle)"
            try {
                switch ([string]$c.code) {
                    "pare_feu_activer" { if ($c.cible -notin @("Domain", "Private", "Public")) { throw "profil invalide" }; Set-NetFirewallProfile -Name $c.cible -Enabled True }
                    "pare_feu_bloquer" { if ($c.cible -notin @("Domain", "Private", "Public")) { throw "profil invalide" }; Set-NetFirewallProfile -Name $c.cible -DefaultInboundAction Block }
                    "regles_desactiver" { foreach ($n in @($c.cible)) { Disable-NetFirewallRule -Name ([string]$n) -ErrorAction Stop }; $detail = "$(@($c.cible).Count) regle(s) desactivee(s)" }
                    "regles_reactiver" { foreach ($n in @($c.cible)) { Enable-NetFirewallRule -Name ([string]$n) -ErrorAction Stop }; $detail = "$(@($c.cible).Count) regle(s) reactivee(s)" }
                    "rdp_couper" { Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 1; Get-NetFirewallRule -Group "@FirewallAPI.dll,-28752" | Disable-NetFirewallRule }
                    "smb1_couper" {
                        # Coupure directe (immediate) : ne passe pas par l'installateur de Windows, qui ne fait qu'une chose a la fois et peut rester bloque longtemps
                        $svc = "HKLM:\SYSTEM\CurrentControlSet\Services"
                        Set-ItemProperty "$svc\LanmanServer\Parameters" -Name SMB1 -Value 0 -Type DWord
                        try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false } catch {}
                        $w = @((Get-ItemProperty "$svc\LanmanWorkstation").DependOnService)
                        if ($w -contains "MRxSmb10") { Set-ItemProperty "$svc\LanmanWorkstation" -Name DependOnService -Value ([string[]]@($w | Where-Object { $_ -ne "MRxSmb10" })) -Type MultiString }
                        if (Test-Path "$svc\mrxsmb10") { Set-ItemProperty "$svc\mrxsmb10" -Name Start -Value 4 -Type DWord }
                        $detail = "desactive ; le prochain redemarrage termine"
                    }
                    "invite_desactiver" { Get-LocalUser | Where-Object { $_.SID -like "*-501" } | Disable-LocalUser }
                    "admin_integre_desactiver" { Get-LocalUser | Where-Object { $_.SID -like "*-500" } | Disable-LocalUser }
                    "service_couper" { if ($c.cible -notin @("RemoteRegistry", "WinRM", "sshd")) { throw "service invalide" }; Stop-Service $c.cible -Force; Set-Service $c.cible -StartupType Disabled }
                    "defender_temps_reel" { Set-MpPreference -DisableRealtimeMonitoring $false }
                    "defender_pua" { Set-MpPreference -PUAProtection Enabled }
                    "defender_reseau" { Set-MpPreference -EnableNetworkProtection Enabled }
                    "uac_retablir" { $k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Set-ItemProperty $k -Name EnableLUA -Value 1; Set-ItemProperty $k -Name ConsentPromptBehaviorAdmin -Value 5; $detail = "redemarrage necessaire" }
                    "proxy_couper" { Set-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name ProxyEnable -Value 0 }
                    "hosts_nettoyer" {
                        $h = "$env:windir\System32\drivers\etc\hosts"; $copie = "$h.console-pc-$(Get-Date -Format yyyyMMdd-HHmm).bak"; Copy-Item $h $copie
                        $garde = @(Get-Content $h | Where-Object { $_ -match '^\s*(#|$)' -or $_ -match '(localhost|docker\.internal)\s*$' })
                        [IO.File]::WriteAllLines($h, [string[]]$garde, (New-Object Text.UTF8Encoding $false)); ipconfig /flushdns | Out-Null
                        $detail = "ancien fichier garde : $copie"
                    }
                    "strategie_defaut" { Set-ExecutionPolicy RemoteSigned -Scope LocalMachine -Force }
                    "tache_desactiver" { $p = ([string]$c.cible).Split("|"); Disable-ScheduledTask -TaskPath $p[0] -TaskName $p[1] -ErrorAction Stop | Out-Null }
                    "rat_nettoyer" {
                        foreach ($d in @($c.cible.dossiers)) {
                            $d = [string]$d
                            $permis = @($env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData) | Where-Object { $_ -and $d.StartsWith($_ + "\", [StringComparison]::OrdinalIgnoreCase) }
                            if (-not $permis -or -not (Test-Path -LiteralPath (Join-Path $d "client32.ini"))) { throw "dossier refuse : $d" }
                            $inv = Get-ChildItem -LiteralPath $d -Recurse -File -Force | ForEach-Object { "$($_.Name) $($_.Length) o sha256 $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
                            Remove-Item -LiteralPath $d -Recurse -Force
                            $detail += "Supprime $d ($($inv -join ' ; ')). "
                        }
                        foreach ($n in @($c.cible.regles)) { Remove-NetFirewallRule -Name ([string]$n) -ErrorAction SilentlyContinue }
                        $detail += "$(@($c.cible.regles).Count) regle(s) du pare-feu supprimee(s)."
                    }
                    "disque_analyser" {
                        if ([string]$c.cible -notmatch '^[A-Z]$') { throw "lecteur invalide" }
                        $r = Suivre "chkdsk.exe" @("$($c.cible):", "/scan")
                        if ($r -eq 0) { $detail = "aucune erreur trouvee" } else { $r2 = Repair-Volume -DriveLetter $c.cible -SpotFix; $detail = "analyse : code $r ; reparation : $r2" }
                    }
                    "systeme_reparer" {
                        $dism = Suivre "DISM.exe" @("/Online", "/Cleanup-Image", "/RestoreHealth")
                        $sfc = Suivre "sfc.exe" @("/scannow")
                        $detail = "DISM code $dism, SFC code $sfc (0 = rien a reparer ou repare)"; if ($dism -ne 0) { $ok = $false }
                    }
                    "memoire_tester" { Start-Process mdsched.exe; $detail = "choisis le moment du redemarrage dans la fenetre de Windows" }
                    "demarrage_basculer" {
                        $p = ([string]$c.cible.id).Split("|", 3)
                        if ($p[0] -ne "machine" -or $p[1] -notin @("Run", "Run32", "StartupFolder") -or -not $p[2]) { throw "entree invalide" }
                        $cle = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + $p[1]
                        if (-not (Test-Path $cle)) { New-Item $cle -Force | Out-Null }
                        $val = if ($c.cible.actif) { [byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) } else { [byte[]](@(3, 0, 0, 0) + [BitConverter]::GetBytes((Get-Date).ToFileTime())) }
                        Set-ItemProperty -Path $cle -Name $p[2] -Value $val -Type Binary
                    }
                    default { throw "code inconnu : $($c.code)" }
                }
            } catch { $ok = $false; $detail = $_.Exception.Message }
            if ($ok) { $nbOk++ }
            $faits += [pscustomobject]@{ date = (Get-Date).ToString("yyyy-MM-dd HH:mm"); code = $c.code; cible = $c.cible; libelle = $c.libelle; ok = $ok; detail = $detail }
        }
        $avant = @(); if (Test-Path $histo) { try { $avant = @(Lire-Liste $histo) } catch {} }      # relu au moment d'ecrire : une autre action a pu finir entre-temps
        $faits = @(@($avant) + @($faits) | Select-Object -Last 200)
        [IO.File]::WriteAllText($histo, (ConvertTo-Json -InputObject $faits -Depth 6), (New-Object Text.UTF8Encoding $false))
        if (Test-Path $arret) { Remove-Item $arret -Force; Ecrire "echec" "Reparation arretee a ta demande."; exit 0 }
        Ecrire $(if ($nbOk -eq $liste.Count) { "ok" } else { "echec" }) "$nbOk / $($liste.Count) correction(s) appliquee(s) - detail dans l'onglet Securite"
    }
}
catch {
    Ecrire "echec" "$($_.Exception.Message)"
    exit 1
}
