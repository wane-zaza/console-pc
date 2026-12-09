"""État de la sécurité du PC (Monitoring PC, onglet Sécurité) : ce qui est anormal, bizarre ou à corriger, et la correction proposée.

- `analyser(ps)` : lecture SEULE, sans droits administrateur (~5 s, cache 30 min) : pare-feu (profils et règles entrantes), Bureau à distance,
  SMB1, comptes Invité/Administrateur, Defender, Secure Boot, UAC, proxy, fichier hosts, stratégie PowerShell, tâches planifiées élevées.
- `constats(brut)` : fonction pure (testée) -> liste de constats {id, gravite, titre, detail, etapes, corrections[], points}.
- Corrections : liste FIXE de codes (CODES) appliqués par install\\console_pc_eleve.ps1 -Action securite (fenêtre UAC, rien sans ton « Oui »).
  La page n'envoie que des identifiants de correction ; le serveur les retrouve dans la dernière analyse (jamais de commande reçue de la page).
  Chaque correction est notée (donnees/console_pc_corrections.json) ; les règles de pare-feu désactivées peuvent être réactivées."""
from __future__ import annotations

import json
import logging
import re
import time

import psutil

import config

log = logging.getLogger("console_pc")
D = config.DOSSIER_DONNEES
FICHIER_A_FAIRE = D / "console_pc_corrections_a_faire.json"     # lu par le script élevé
FICHIER_HISTORIQUE = D / "console_pc_corrections.json"           # écrit par le script élevé (ce qui a été fait)

SCRIPT_AUDIT = r"""
$ErrorActionPreference = 'SilentlyContinue'
function Reg($c, $n) { try { (Get-ItemProperty -Path $c -Name $n -ErrorAction Stop).$n } catch { $null } }
# Faux seulement si on est SÛR que le fichier manque : dossier illisible, application du Store ou disque absent = on ne dit rien
function Present($f) {
  if ([IO.File]::Exists($f) -or $f -match '\\WindowsApps\\') { return $true }
  $d = [IO.Path]::GetDirectoryName($f)
  while ($d -and -not [IO.Directory]::Exists($d)) { $d = [IO.Path]::GetDirectoryName($d) }
  if (-not $d) { return $true }
  try { $null = [IO.Directory]::GetFileSystemEntries($d); return $false } catch { return $true }
}
# Programme déplacé : même chemin sur les autres disques, bibliothèques Steam, puis dossiers des programmes installés
$lecteurs = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and "$($_.DriveType)" -eq 'Fixed' } | ForEach-Object { $_.Name })
$steam = @($lecteurs | ForEach-Object { "${_}SteamLibrary", "${_}Steam", "${_}Launcher\Steam", "${_}Program Files (x86)\Steam" } | Where-Object { [IO.Directory]::Exists("$_\steamapps") })
$installes = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  ForEach-Object { "$($_.InstallLocation)".Trim('"', ' ') } | Where-Object { $_.Length -gt 4 } | Select-Object -Unique)
function Ailleurs($f) {
  if ($f -notmatch '^[A-Za-z]:\\(.+)$') { return '' }
  $suite = $Matches[1]; $essais = @($lecteurs | ForEach-Object { $_ + $suite })
  if ($suite -match '(?i)(steamapps\\.+)$') { $q = $Matches[1]; $essais += @($steam | ForEach-Object { "$_\$q" }) }
  $court = [IO.Path]::GetFileName($f); $morceaux = $suite.ToLower().Split([char]92)
  $essais += @($installes | Where-Object { $_.TrimEnd([char]92).Split([char]92)[-1].ToLower() -in $morceaux } | ForEach-Object { $_.TrimEnd([char]92) + [char]92 + $court })
  foreach ($x in $essais) { if ($x -ne $f -and [IO.File]::Exists($x)) { return $x } }
  return ''
}
# Détails des règles : registre (complet sans droits administrateur ; Get-NetFirewall*Filter en refuse une partie). PFN, AppPkgId, Svc = règle réservée à une
# application du Store ou un service. Règle introuvable : ports « ? », jamais prise pour une règle qui ouvre tout.
$detail = @{}; $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
foreach ($k in "$base\FirewallRules", "$base\RestrictedServices\AppIso\FirewallRules", 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules') {
  $cle = Get-Item $k; if (-not $cle) { continue }
  foreach ($n in $cle.GetValueNames()) {
    $d = @{ app = 'Any'; proto = 'Any'; ports = @(); distant = @(); limite = $false }
    foreach ($m in "$($cle.GetValue($n))".Split('|')) {
      $q = $m.IndexOf('='); if ($q -lt 1) { continue }
      $c = $m.Substring(0, $q); $v = $m.Substring($q + 1)
      switch -Regex ($c) { '^App$' { $d.app = $v } '^Protocol$' { $d.proto = $(switch ($v) { '6' { 'TCP' } '17' { 'UDP' } default { $v } }) } '^LPort' { $d.ports += $v } '^RA[46]' { $d.distant += $v } '^(PFN|AppPkgId|Svc)$' { $d.limite = $true } }
    }
    $detail[$n] = $d
  }
}
$existe = @{}
$regles = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | ForEach-Object {
  $x = $detail[$_.Name]; if (-not $x) { $x = @{ app = ''; proto = '?'; ports = @('?'); distant = @('?'); limite = $false } }
  $p = $x.app
  if ($p -and $p -notin @('Any', 'System') -and -not $existe.ContainsKey($p)) { $existe[$p] = Present ([Environment]::ExpandEnvironmentVariables($p)) }
  @{ nom = $_.Name; affiche = $_.DisplayName; groupe = "$($_.Group)"; profils = "$($_.Profile)"; programme = "$p"; existe = $(if ($existe.ContainsKey("$p")) { $existe["$p"] } else { $true });
     proto = $x.proto; ports = $(if ($x.ports) { $x.ports -join ',' } else { 'Any' }); distant = $(if ($x.distant) { $x.distant -join ',' } else { 'Any' }); limite = $x.limite; ailleurs = $(if ($existe.ContainsKey("$p") -and -not $existe["$p"]) { Ailleurs ([Environment]::ExpandEnvironmentVariables($p)) } else { '' }) } })
$mp = Get-MpComputerStatus; $pref = Get-MpPreference
$cle = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
@{
  profils = @(Get-NetFirewallProfile | ForEach-Object { @{ nom = "$($_.Name)"; actif = [bool]$_.Enabled; entrant = "$($_.DefaultInboundAction)" } })
  reseaux = @(Get-NetConnectionProfile | ForEach-Object { @{ nom = "$($_.Name)"; carte = "$($_.InterfaceAlias)"; categorie = "$($_.NetworkCategory)" } })
  regles = $regles
  rdp = (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections)
  smb1 = [bool]((Get-Service mrxsmb10) -and ((Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' Start) -ne 4 -or (Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' SMB1) -ne 0))
  services = @(Get-Service RemoteRegistry, WinRM, sshd | ForEach-Object { @{ nom = $_.Name; etat = "$($_.Status)"; demarrage = "$($_.StartType)" } })
  comptes = @(Get-LocalUser | Where-Object { $_.SID -like '*-500' -or $_.SID -like '*-501' } | ForEach-Object { @{ nom = $_.Name; sid = "$($_.SID)"; actif = [bool]$_.Enabled } })
  autre_antivirus = [bool](Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Where-Object { $_.displayName -notmatch 'Defender' -and ($_.productState -band 0x1000) })
  defender = @{ temps_reel = $mp.RealTimeProtectionEnabled; inviolable = $mp.IsTamperProtected; pua = $(if ($pref) { [int]$pref.PUAProtection }); filtrage = $(if ($pref) { [int]$pref.EnableNetworkProtection }) }
  secure_boot = (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' UEFISecureBootEnabled)
  uac = @{ lua = (Reg $cle EnableLUA); admin = (Reg $cle ConsentPromptBehaviorAdmin) }
  proxy = @{ actif = (Reg $inet ProxyEnable); serveur = "$(Reg $inet ProxyServer)" }
  hosts = @(Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' } | ForEach-Object { $_.Trim() })
  strategie = "$(Get-ExecutionPolicy -Scope LocalMachine)"
  rat = @(Get-ChildItem $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData -Directory -Force | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Filter client32.ini -File -Force | Select-Object -First 1 } |
    ForEach-Object { @{ dossier = $_.DirectoryName; date = $_.LastWriteTime.ToString('yyyy-MM-dd'); passerelle = "$((Select-String -LiteralPath $_.FullName -Pattern '^GatewayAddress=(.*)$' | Select-Object -First 1).Matches.Groups[1].Value)" } })
  taches = @(Get-ScheduledTask | Where-Object { $_.Principal.RunLevel -eq 'Highest' -and $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object {
    @{ chemin = $_.TaskPath; nom = $_.TaskName; programme = "$(($_.Actions | Select-Object -First 1).Execute)".Trim('"') } })
} | ConvertTo-Json -Depth 5 -Compress
"""

# code -> (libellé, annulable par) ; le script élevé ne connaît QUE ces codes
CODES = {
    "pare_feu_activer": "Réactiver le pare-feu", "pare_feu_bloquer": "Bloquer par défaut les connexions entrantes",
    "regles_desactiver": "Désactiver des règles du pare-feu", "regles_reactiver": "Réactiver des règles du pare-feu",
    "rdp_couper": "Couper le Bureau à distance", "smb1_couper": "Désactiver SMB1 (ancien partage de fichiers)", "invite_desactiver": "Désactiver le compte Invité",
    "admin_integre_desactiver": "Désactiver le compte Administrateur intégré", "service_couper": "Arrêter et désactiver un service",
    "defender_temps_reel": "Réactiver la protection en temps réel", "defender_pua": "Bloquer les applications potentiellement indésirables",
    "defender_reseau": "Activer la protection réseau de Defender", "uac_retablir": "Rétablir le contrôle de compte (UAC)",
    "proxy_couper": "Couper le proxy", "hosts_nettoyer": "Remettre le fichier hosts d'origine (copie gardée)",
    "strategie_defaut": "Stratégie PowerShell par défaut (RemoteSigned)", "tache_desactiver": "Désactiver une tâche planifiée",
    "rat_nettoyer": "Supprimer l'outil de prise de contrôle à distance (dossier + règles du pare-feu)",
    "disque_analyser": "Analyser et réparer un lecteur", "systeme_reparer": "Réparer les fichiers de Windows (DISM + SFC)", "memoire_tester": "Tester la mémoire (au redémarrage)",
}
GROUPES_RISQUES = {             # groupes Windows (identifiant de ressource) qui ne devraient pas être ouverts sur un réseau public (Bureau à distance : constat « rdp »)
    "@FirewallAPI.dll,-28502": ("Partage de fichiers et d'imprimantes", "moyen"),
    "@FirewallAPI.dll,-33002": ("Assistance à distance", "moyen"), "@FirewallAPI.dll,-30267": ("Gestion à distance de Windows (WinRM)", "moyen"),
    "@FirewallAPI.dll,-32752": ("Découverte du réseau", "info"),
}
DOSSIERS_DOUTEUX = re.compile(r"\\(downloads|téléchargements|desktop|bureau|temp|tmp)\\|\\appdata\\local\\temp\\", re.I)
RAT = re.compile(r"netsupport|client32\.exe|screenconnect|remcos|asyncrat|quasar|njrat|darkcomet", re.I)
HOSTS_NORMAUX = re.compile(r"(localhost|docker\.internal|kubernetes\.docker\.internal)$", re.I)
POINTS = {"grave": 5, "moyen": 2, "info": 0}
ANALYSE: dict = {"t": 0.0, "brut": None, "constats": None, "en_cours": False}


def _c(id_, gravite, titre, detail, etapes, corrections=(), points=None) -> dict:
    return {"id": id_, "gravite": gravite, "titre": titre, "detail": detail, "etapes": list(etapes),
            "corrections": [{"id": f"{id_}#{i}", "code": code, "cible": cible, "libelle": libelle or CODES[code]} for i, (code, cible, libelle) in enumerate(corrections)],
            "points": POINTS[gravite] if points is None else points}


def _public(profils: str) -> bool:
    return bool(re.search(r"public|any", profils or "", re.I))


def constats(b: dict) -> list[dict]:
    res = []
    reseaux_publics = [r["nom"] for r in b.get("reseaux") or [] if r.get("categorie") == "Public"]
    # --- pare-feu : profils (déjà comptés dans le score principal -> 0 point ici)
    for p in b.get("profils") or []:
        if not p.get("actif"):
            res.append(_c(f"pare_feu:{p['nom']}", "grave", f"Pare-feu coupé (profil {p['nom']})", "Toute connexion entrante est acceptée sur ce type de réseau.",
                          ["Le bouton le réactive.", "Si un programme ne marche plus ensuite, autorise-le lui seul (Sécurité Windows → Pare-feu → Autoriser une application)."],
                          [("pare_feu_activer", p["nom"], None)], points=0))
        elif p.get("entrant") == "Allow":
            res.append(_c(f"pare_feu_entrant:{p['nom']}", "grave", f"Pare-feu ouvert par défaut (profil {p['nom']})", "Les connexions entrantes non prévues sont ACCEPTÉES au lieu d'être bloquées.",
                          ["Le bouton remet le blocage par défaut (réglage normal de Windows)."], [("pare_feu_bloquer", p["nom"], None)]))
    # --- pare-feu : règles entrantes
    regles = b.get("regles") or []
    par_programme: dict = {}
    for r in regles:
        if not r.get("groupe", "").startswith("@") and r.get("programme"):
            par_programme.setdefault(r["programme"].lower(), []).append(r)
    rat_regles = [r for r in regles if RAT.search(f"{r.get('affiche')} {r.get('programme')}")]
    rat_dossiers = b.get("rat") or []
    if rat_regles or rat_dossiers:
        quoi = sorted({r.get("affiche") or "" for r in rat_regles} | {"NetSupport"} if rat_dossiers else {r.get("affiche") or "" for r in rat_regles})
        detail = []
        for d in rat_dossiers:
            detail.append(f"dossier {d['dossier']} (installé le {d.get('date')}" + (f", se connecte à {d['passerelle']}" if d.get("passerelle") else "") + ")")
        if rat_regles:
            detail.append(f"{len(rat_regles)} règle(s) du pare-feu l'autorisent à recevoir des connexions")
        res.append(_c("rat", "grave", f"Outil de prise de contrôle à distance installé en cachette : {', '.join(quoi)}", " ; ".join(detail) + ".",
                      ["PC du travail : demande d'abord à ton service informatique, c'est peut-être son outil de dépannage.", "Ce type d'outil, réglé en mode invisible, sert aux pirates à prendre la main sur le PC (souvent arrivé avec un jeu ou logiciel « cracké » ou une fausse mise à jour).",
                       "1. Le bouton supprime le dossier et ses règles du pare-feu (liste des fichiers et empreintes gardée dans l'historique).",
                       "2. Lance l'« Analyse hors ligne » de Microsoft Defender : Sécurité Windows → Protection contre les virus → Options d'analyse (le PC redémarre ~15 min).",
                       "3. Depuis un AUTRE appareil (téléphone), change les mots de passe importants : boîte mail d'abord, puis banque, Steam, Discord, Google ; active la double authentification.",
                       "4. Regarde les connexions récentes de tes comptes (Google, Microsoft, Steam) et déconnecte les appareils inconnus."],
                      [("rat_nettoyer", {"dossiers": [d["dossier"] for d in rat_dossiers], "regles": sorted({r["nom"] for r in rat_regles})}, None)], points=10))
    orphelines = []
    for prog, rs in par_programme.items():
        noms = sorted({r["nom"] for r in rs})
        nom_aff = rs[0].get("affiche") or prog
        if RAT.search(f"{nom_aff} {prog}"):
            continue
        if not rs[0].get("existe", True):
            orphelines.append((nom_aff, noms, rs[0].get("programme") or prog))
        elif DOSSIERS_DOUTEUX.search(prog) and any(_public(r.get("profils")) for r in rs):
            res.append(_c(f"regle_douteuse:{prog}", "moyen", f"Programme téléchargé autorisé à recevoir des connexions : {nom_aff}",
                          f"{rs[0]['programme']} (dossier Téléchargements/Temp/Bureau) peut recevoir des connexions depuis le réseau, même public.",
                          ["Un installateur n'a pas besoin de recevoir des connexions : désactive la règle (réactivable).", "Si tu ne connais pas ce programme, fais une analyse Defender du fichier (clic droit → Analyser)."],
                          [("regles_desactiver", noms, None)]))
    if orphelines:
        fichier = lambda p: str(p or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
        presents = {}                    # même programme, règle valable ailleurs : il est toujours installé, seule l'ancienne adresse est morte
        for r in regles:
            if r.get("programme") not in (None, "", "Any", "System") and r.get("existe", True):
                presents.setdefault((r.get("affiche"), fichier(r["programme"])), r["programme"])
            elif r.get("ailleurs"):      # cherché sur tous les disques pendant l'analyse
                presents.setdefault((r.get("affiche"), fichier(r["programme"])), r["ailleurs"])
        lignes: dict = {}
        for nom, _, chemin in orphelines:
            lignes.setdefault(nom, []).append(chemin)
        texte = [f"{nom} : {chemins[0]}" + (f" (+ {len(chemins) - 1} autre(s))" if len(chemins) > 1 else "")
                 + next((f" -> toujours installé ici : {presents[nom, fichier(x)]}" for x in chemins if (nom, fichier(x)) in presents), "") for nom, chemins in sorted(lignes.items(), key=lambda e: e[0].lower())]
        res.append(_c("regles_orphelines", "info", f"{len(orphelines)} ancien(s) emplacement(s) de programme encore autorisé(s) dans le pare-feu",
                      "\n".join(texte)[:6000], ["Chaque programme a été cherché sur tous les disques. Ces règles visent un fichier qui n'existe plus à cet endroit (programme désinstallé, déplacé sur un autre disque, ou ancienne version).",
                       "Le bouton désactive seulement ces anciennes adresses : un jeu installé ailleurs garde ses propres règles.",
                       "Réactivable d'un clic dans l'historique. Les fichiers impossibles à vérifier (dossier protégé, disque débranché) ne sont pas comptés."],
                      [("regles_desactiver", sorted({x for _, ns, _ in orphelines for x in ns}), "Désactiver ces anciennes règles")]))
    tout_ouvert = [r for r in regles if (r.get("programme") in ("", "Any", None)) and r.get("ports") in ("Any", "", None)
                   and r.get("distant") in ("Any", "", None) and _public(r.get("profils")) and not r.get("groupe", "").startswith("@") and not r.get("limite")]
    if tout_ouvert:
        res.append(_c("regles_tout_ouvert", "grave", f"{len(tout_ouvert)} règle(s) du pare-feu ouvrent TOUT (tous programmes, tous ports, depuis n'importe où)",
                      ", ".join(sorted({r["affiche"] for r in tout_ouvert}))[:300], ["Le bouton les désactive (réactivables).", "Si un programme ne marche plus ensuite, autorise-le lui seul."],
                      [("regles_desactiver", sorted({r["nom"] for r in tout_ouvert}), None)]))
    for groupe, (libelle, gravite) in GROUPES_RISQUES.items():
        ouvertes = [r for r in regles if r.get("groupe") == groupe and _public(r.get("profils"))]
        if not ouvertes:
            continue
        res.append(_c(f"groupe:{groupe}", gravite, f"{libelle} : ouvert sur les réseaux publics",
                      f"{len(ouvertes)} règle(s) acceptent ces connexions sur un réseau « Public »" + (f" (ton Wi-Fi « {reseaux_publics[0]} » est en Public)" if reseaux_publics else "") + ".",
                      ["Si tu ne t'en sers pas depuis un autre appareil du réseau local, ferme-le (réactivable).", "Tailscale (réseau privé) n'est pas concerné si la règle est aussi sur le profil Privé."],
                      [("regles_desactiver", sorted(r["nom"] for r in ouvertes), f"Fermer « {libelle} » (réactivable)")]))
    # --- accès à distance, services, comptes
    if b.get("rdp") == 0:
        res.append(_c("rdp", "grave", "Bureau à distance activé", "Le PC accepte les connexions Bureau à distance (port 3389) : cible n°1 des attaques par mot de passe.",
                      ["Si tu ne prends jamais la main sur ce PC à distance, coupe-le.", "Si tu t'en sers via Tailscale, laisse-le mais garde un mot de passe solide."],
                      [("rdp_couper", None, None)]))
    if b.get("smb1"):
        res.append(_c("smb1", "moyen", "SMB1 actif (ancien partage de fichiers)", "Protocole de 1990 utilisé par les rançongiciels WannaCry/NotPetya ; plus rien de récent n'en a besoin.",
                      ["Le bouton le désactive en quelques secondes.", "Un redémarrage termine l'opération (rien n'est forcé)."], [("smb1_couper", None, None)]))
    for s in b.get("services") or []:
        if s.get("etat") == "Running":
            libelle = {"RemoteRegistry": "Registre à distance", "WinRM": "Gestion à distance (WinRM)", "sshd": "Serveur SSH"}.get(s["nom"], s["nom"])
            res.append(_c(f"service:{s['nom']}", "moyen", f"Service « {libelle} » en marche", "Il permet d'administrer le PC depuis le réseau.",
                          ["Si tu ne l'as pas activé exprès, arrête-le."], [("service_couper", s["nom"], None)]))
    for c in b.get("comptes") or []:
        if c.get("actif") and str(c.get("sid", "")).endswith("-501"):
            res.append(_c("invite", "grave", "Compte Invité activé", f"Le compte « {c['nom']} » permet d'ouvrir une session sans mot de passe.", ["Le bouton le désactive."], [("invite_desactiver", None, None)]))
        elif c.get("actif") and str(c.get("sid", "")).endswith("-500"):
            res.append(_c("admin_integre", "moyen", "Compte Administrateur intégré activé", f"Le compte « {c['nom']} » n'a jamais de fenêtre UAC : cible classique.",
                          ["Ton compte a déjà les droits administrateur : celui-ci ne sert pas.", "Le bouton le désactive (réactivable par un administrateur)."], [("admin_integre_desactiver", None, None)]))
    # --- Defender, démarrage sécurisé, UAC
    dfd = {} if b.get("autre_antivirus") else b.get("defender") or {}          # un autre antivirus remplace Defender
    if dfd.get("temps_reel") is False:
        res.append(_c("defender_temps_reel", "grave", "Protection en temps réel de Defender coupée", "Les fichiers ne sont plus analysés à l'ouverture.", ["Le bouton la réactive."],
                      [("defender_temps_reel", None, None)], points=0))
    if dfd.get("inviolable") is False:
        res.append(_c("defender_inviolable", "moyen", "Protection contre les falsifications coupée", "Un logiciel malveillant peut désactiver Defender sans que tu le voies.",
                      ["Windows interdit de l'activer par script : Sécurité Windows → Protection contre les virus et menaces → Gérer les paramètres.",
                       "Active « Protection contre les falsifications », puis relance l'analyse ici."]))
    if dfd.get("pua") not in (None, 1):
        res.append(_c("defender_pua", "moyen", "Applications potentiellement indésirables non bloquées", "Barres d'outils, mineurs de cryptomonnaie et faux optimiseurs s'installent sans alerte.",
                      ["Le bouton active le blocage (réglage recommandé par Microsoft)."], [("defender_pua", None, None)]))
    if dfd.get("filtrage") not in (None, 1):
        res.append(_c("defender_reseau", "moyen", "Protection réseau de Defender désactivée", "Les connexions vers des sites malveillants connus ne sont pas bloquées pour tous les programmes (seulement dans Edge).",
                      ["Le bouton l'active.", "Rare : si un jeu en ligne ne se connecte plus, reviens ici pour la couper."], [("defender_reseau", None, None)]))
    if b.get("secure_boot") == 0:
        res.append(_c("secure_boot", "moyen", "Démarrage sécurisé (Secure Boot) désactivé", "Un programme malveillant peut se charger avant Windows.",
                      ["Se règle dans le BIOS (rien n'est flashé) : redémarre, ouvre le BIOS (touche Suppr, F2 ou F10 selon la marque).", "Cherche « Secure Boot » (onglet Boot ou Security ; chez ASUS : OS Type « Windows UEFI mode »), puis enregistre.",
                       "Si Windows ne démarre plus, remets le réglage d'avant : rien n'est perdu."]))
    uac = b.get("uac") or {}
    if uac.get("lua") == 0 or uac.get("admin") == 0:
        res.append(_c("uac", "grave", "Contrôle de compte (UAC) désactivé", "Tout programme obtient les droits administrateur sans te demander.", ["Le bouton le rétablit (redémarrage nécessaire)."],
                      [("uac_retablir", None, None)], points=0))
    # --- détournements
    px = b.get("proxy") or {}
    if px.get("actif") == 1 and px.get("serveur"):
        res.append(_c("proxy", "moyen", "Un proxy est configuré", f"Ta navigation passe par {px['serveur']}. Normal en entreprise, suspect sur un PC perso.",
                      ["Si tu ne l'as pas réglé toi-même, coupe-le.", "Puis fais une analyse complète Defender."], [("proxy_couper", None, None)]))
    hosts = [h for h in b.get("hosts") or [] if not HOSTS_NORMAUX.search(h.split("#")[0].strip())]
    if hosts:
        ips = sorted({h.split()[0] for h in hosts})
        res.append(_c("hosts", "moyen", f"Le fichier hosts redirige {len(hosts)} adresse(s)", f"Vers {', '.join(ips[:4])}. Exemples : " + " · ".join(h.split("#")[0].split()[1] for h in hosts[:3] if len(h.split()) > 1)
                      + (f" (commentaire : « {hosts[0].split('#', 1)[1].strip()[:60]} »)" if "#" in hosts[0] else ""),
                      ["Ce fichier décide où mènent les adresses web, avant Internet : un détournement classique.",
                       "Si c'est toi qui as ajouté ces lignes (liste de blocage), ne fais rien.",
                       "Sinon, le bouton remet le fichier d'origine (lignes Docker gardées, copie de l'ancien à côté)."], [("hosts_nettoyer", None, None)]))
    if b.get("strategie") in ("Unrestricted", "Bypass"):
        res.append(_c("strategie", "moyen", f"PowerShell exécute n'importe quel script (stratégie {b['strategie']})", "Un script téléchargé s'exécute sans vérification.",
                      ["Le bouton remet RemoteSigned (les scripts de ce PC marchent toujours)."], [("strategie_defaut", None, None)]))
    for t in b.get("taches") or []:
        prog = (t.get("programme") or "").lower()
        if t.get("nom") in ("IA locale - capteurs", "Console PC - capteurs"):
            continue
        if DOSSIERS_DOUTEUX.search(prog) or re.search(r"skipuac", t.get("nom", ""), re.I):
            res.append(_c(f"tache:{t['chemin']}{t['nom']}", "moyen", f"Tâche planifiée avec droits administrateur : {t['nom']}",
                          f"Lance {t.get('programme') or '?'} avec les droits administrateur sans fenêtre UAC.",
                          ["Si tu ne connais pas ce programme ou ne t'en sers plus, désactive la tâche (réactivable dans le Planificateur de tâches)."],
                          [("tache_desactiver", f"{t['chemin']}|{t['nom']}", None)]))
    ordre = {"grave": 0, "moyen": 1, "info": 2}
    return sorted(res, key=lambda c: ordre[c["gravite"]])


def regles_tierces(b: dict) -> list[dict]:
    """Règles entrantes ajoutées par des programmes (hors Windows), une ligne par programme, pour la liste de l'onglet Sécurité."""
    par: dict = {}
    for r in (b or {}).get("regles") or []:
        if r.get("groupe", "").startswith("@"):
            continue
        g = par.setdefault((r.get("programme") or r.get("affiche") or "").lower(), {"nom": r.get("affiche"), "programme": r.get("programme"), "profils": set(), "regles": []})
        g["profils"].update(x.strip() for x in (r.get("profils") or "").split(","))
        g["regles"].append(r["nom"])
    return sorted(({**g, "profils": sorted(g["profils"])} for g in par.values()), key=lambda g: (g["nom"] or "").lower())


async def analyser(ps, forcer: bool = False) -> list[dict] | None:
    if ANALYSE["en_cours"] or (not forcer and ANALYSE["constats"] is not None and time.time() - ANALYSE["t"] < 1800):
        return ANALYSE["constats"]
    ANALYSE["en_cours"] = True
    try:
        brut = json.loads((await ps(SCRIPT_AUDIT, delai=180)).strip() or "{}")
        if not isinstance(brut, dict) or "profils" not in brut:          # réponse vide (PowerShell trop lent au démarrage) : on réessaiera
            raise ValueError("analyse vide")
        ANALYSE.update(brut=brut, constats=constats(brut), t=time.time(), date=time.strftime("%Y-%m-%d %H:%M"))
    except Exception:
        log.info("Monitoring PC : analyse de sécurité impossible", exc_info=True)
    finally:
        ANALYSE["en_cours"] = False
    return ANALYSE["constats"]


def pertes(liste: list[dict] | None) -> list[dict]:
    """Points perdus (score logiciel, plafond 20), une ligne par constat noté."""
    res, total = [], 0
    for c in liste or []:
        if c["points"] and total < 20:
            pts = min(c["points"], 20 - total)
            total += pts
            res.append({"points": pts, "categorie": "sécurité", "critere": "Réglages de sécurité", "onglet": "securite", "texte": f"{c['titre']}.", "cle": f"secu:{c['id']}"})
    return res


# ------------------------------------------------------------------ corrections
def historique() -> list:
    try:
        x = json.loads(FICHIER_HISTORIQUE.read_text(encoding="utf-8-sig"))
        plat = [e for g in (x if isinstance(x, list) else []) for e in (g if isinstance(g, list) else [g])]       # PowerShell 5.1 a pu imbriquer des listes
        return [e for e in plat if isinstance(e, dict) and e.get("code")]
    except (OSError, ValueError):
        return []


def lecteurs_locaux() -> set[str]:
    return {p.mountpoint.rstrip("\\").upper() for p in psutil.disk_partitions(all=False) if re.fullmatch(r"[A-Z]:\\?", p.mountpoint)}


def retrouver(ids: list) -> list[dict]:
    """Identifiants envoyés par la page -> corrections {code, cible, libelle}. Seulement : une correction de la dernière analyse, une réactivation
    de règles notée dans l'historique, ou un remède fixe (réparer Windows, tester la mémoire, analyser un lecteur EXISTANT). Sinon ValueError."""
    if not isinstance(ids, list) or not ids or len(ids) > 30 or not all(isinstance(i, str) for i in ids):
        raise ValueError("liste de corrections invalide")
    connues = {k["id"]: k for c in ANALYSE["constats"] or [] for k in c["corrections"]}
    faites = {f"annuler#{i}": h for i, h in enumerate(historique()) if h.get("code") == "regles_desactiver" and h.get("ok")}
    res = []
    for i in ids:
        if i in connues:
            res.append({k: connues[i][k] for k in ("code", "cible", "libelle")})
        elif i in faites:
            res.append({"code": "regles_reactiver", "cible": faites[i]["cible"], "libelle": "Réactiver : " + str(faites[i].get("libelle", ""))[:80]})
        elif i.startswith("regles_programme:") and (g := next((g for g in regles_tierces(ANALYSE["brut"]) if (g["programme"] or g["nom"] or "").lower() == i[17:]), None)):
            res.append({"code": "regles_desactiver", "cible": g["regles"], "libelle": f"Désactiver les règles du pare-feu de « {g['nom']} »"})
        elif i in ("systeme_reparer", "memoire_tester"):
            res.append({"code": i, "cible": None, "libelle": CODES[i]})
        elif i.startswith("disque_analyser:") and i.split(":", 1)[1].upper() in lecteurs_locaux():
            res.append({"code": "disque_analyser", "cible": i.split(":", 1)[1].upper()[0], "libelle": f"Analyser et réparer {i.split(':', 1)[1].upper()}"})
        else:
            raise ValueError(f"correction inconnue : {i} (relance l'analyse)")
    return res


# Réparations qui durent (de quelques minutes à plusieurs heures) : lancées à part (action « maintenance ») pour ne pas bloquer le reste.
LONGUES = ("disque_analyser", "systeme_reparer")


def preparer(corrections: list[dict], action: str = "securite") -> None:
    fichier = FICHIER_A_FAIRE if action == "securite" else FICHIER_A_FAIRE.with_stem(FICHIER_A_FAIRE.stem + "_maintenance")
    config.ecrire_atomique(fichier, json.dumps(corrections, ensure_ascii=False))
