"""Monitoring PC : revue complète de l'ordinateur, dans un onglet à part du panneau (/pc).

Inventaire du matériel, capteurs (LibreHardwareMonitor + nvidia-smi + psutil) avec 24 h / 7 jours d'historique, mises à jour
(logiciels via winget, Windows Update, pilote NVIDIA, BIOS ASUS), sécurité (Defender, pare-feu, failles exploitées CISA KEV),
nettoyage et démarrage, score global sur 100.

Lecture : jamais de droits administrateur. Installation : uniquement au clic de l'utilisateur ; ce qui demande les droits passe par
une fenêtre UAC sur le PC (install/console_pc_eleve.ps1, liste fixe d'actions, aucune commande transmise) — aucun droit élevé permanent.
Le BIOS n'est JAMAIS flashé par la console : version disponible + lien du fabricant (un flash raté peut rendre le PC inutilisable).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path

import aiohttp
import psutil
from aiohttp import web

import acquits_pc
import bilan_pc
import config
import demarrage_pc
import debit_pc
import disques_pc
import journaux_pc
import maj_app
import materiel_pc
import rapport_pc
import securite_pc
import trous_pc
import solutions_pc
import supervision_pc as sup
import ventilateurs

SANS_FENETRE = getattr(subprocess, "CREATE_NO_WINDOW", 0)

log = logging.getLogger("console_pc")

DOSSIER = Path(__file__).resolve().parent
PAGE = DOSSIER / "console_pc.html"
D = config.DOSSIER_DONNEES
FICHIER_MAJ = D / "console_pc_maj.json"              # dernière recherche de mises à jour
FICHIER_MAJ_IGNOREES = D / "console_pc_maj_ignorees.json"      # {identifiant winget: version proposée que l'utilisateur a écartée}
FICHIER_PILOTES = D / "console_pc_pilotes_a_faire.json"      # pilotes choisis, lu par le script élevé
FICHIER_HISTO = D / "console_pc_historique.json"     # 30 jours, un point toutes les 10 min
OFFICE_C2R = Path(os.environ.get("CommonProgramFiles", r"C:\Program Files\Common Files")) / "microsoft shared" / "ClickToRun" / "OfficeC2RClient.exe"
FICHIER_ELEVE = D / "console_pc_eleve.json"          # résultat de la dernière action avec droits administrateur (UAC)
FICHIER_ARRET = D / "console_pc_arret.json"          # posé par le bouton « Arrêter » : le script de réparation s'interrompt
FICHIER_LHM = D / "console_pc_capteurs.json"         # identifiants du serveur local de LibreHardwareMonitor (127.0.0.1 seulement)
FICHIER_ACCUEIL = D / "console_pc_accueil.json"      # écrans de bienvenue déjà vus
FICHIER_KEV = D / "console_pc_kev.json"              # catalogue CISA des failles exploitées (cache 24 h)
SCRIPT_ELEVE = config.RACINE / "install" / "console_pc_eleve.ps1"
FICHIER_NVIDIA = D / "console_pc_nvidia.json"        # référence de la carte chez NVIDIA {psid, pfid}, lue par le script élevé
URL_BIOS_ASUS = "https://www.asus.com/support/api/product.asmx/GetPDBIOS?website=global&model={modele}&cpu="
URL_OFFICE = "https://clients.config.office.net/releases/v1.0/OfficeReleases"      # dernière version d'Office par canal (Microsoft)
URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Mises à jour qui coupent quelque chose dont la console dépend : jamais dans « tout mettre à jour », une par une et en connaissance de cause.
SENSIBLES = {"microsoft.wsl": "redémarre WSL : Docker et ce qui tourne dedans s'arrêtent pendant la mise à jour",
             "docker.dockerdesktop": "arrête Docker et tout ce qui tourne dedans pendant la mise à jour",
             "tailscale.tailscale": "coupe l'accès à distance pendant la mise à jour",
             "librehardwaremonitor.librehardwaremonitor": "les capteurs s'arrêtent : il faudra les réactiver"}
PREFIXES_SENSIBLES = ("python.python", "nvidia.")
INTERVALLE_S = 30
DIRECT: deque = deque(maxlen=24 * 3600 // INTERVALLE_S)       # 24 h en mémoire
ETAT: dict = {"inventaire": None, "inventaire_t": 0.0, "recherche": None, "installation": None,
              "net": None, "disque": None, "capteurs": None, "capteurs_t": 0.0, "lhm_secret": None, "lhm_essai_t": 0.0}
DANS_APP = False                      # vrai dans l'application à part (console_pc_app.py) : c'est elle qui mesure, le gestionnaire ne fait plus que lire


# ------------------------------------------------------------------ outils
async def _ps(script: str, delai: float = 120) -> str:
    """PowerShell sans fenêtre, sortie en UTF-8."""
    entete = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; $ErrorActionPreference='SilentlyContinue'; "
    p = await asyncio.create_subprocess_exec("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", entete + script,
                                             stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, creationflags=SANS_FENETRE)
    try:
        sortie, _ = await asyncio.wait_for(p.communicate(), timeout=delai)
    except asyncio.TimeoutError:
        p.kill()
        raise RuntimeError("PowerShell n'a pas répondu à temps")
    return sortie.decode("utf-8", errors="replace")


def _lire(fichier: Path, defaut):
    try:
        return json.loads(fichier.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return defaut


def _nombre(texte) -> float | None:
    m = re.search(r"-?\d+(?:[.,]\d+)?", str(texte or ""))
    return float(m.group(0).replace(",", ".")) if m else None


def _maintenant() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")


# ------------------------------------------------------------------ inventaire (cache 30 min)
SCRIPT_INVENTAIRE = r"""
$o = [ordered]@{}
$b = Get-CimInstance Win32_BaseBoard; $bi = Get-CimInstance Win32_BIOS; $cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$o.machine = @{ nom = $cs.Name; fabricant = $cs.Manufacturer; modele = $cs.Model; gere = [bool]($cs.PartOfDomain -or (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo')) }
$pleine = (Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity | Select-Object -First 1).FullChargedCapacity
if ($pleine) { $o.batterie = @{ pleine = $pleine; neuve = (Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData | Select-Object -First 1).DesignedCapacity } }
$o.carte_mere = @{ fabricant = $b.Manufacturer; modele = $b.Product; version = $b.Version }
$o.bios = @{ version = $bi.SMBIOSBIOSVersion; date = $(if ($bi.ReleaseDate) { $bi.ReleaseDate.ToString('yyyy-MM-dd') }); fabricant = $bi.Manufacturer }
$o.systeme = @{ nom = $os.Caption; version = $cv.DisplayVersion; build = "$($os.BuildNumber).$($cv.UBR)"; demarrage = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'); installe = $os.InstallDate.ToString('yyyy-MM-dd') }
$o.cpu = @(Get-CimInstance Win32_Processor | ForEach-Object { @{ nom = $_.Name.Trim(); coeurs = $_.NumberOfCores; threads = $_.NumberOfLogicalProcessors; mhz = $_.MaxClockSpeed } })
$o.ram = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { @{ emplacement = $_.DeviceLocator; go = [math]::Round($_.Capacity / 1GB); mhz = $_.ConfiguredClockSpeed; fabricant = "$($_.Manufacturer)".Trim(); reference = "$($_.PartNumber)".Trim() } })
$o.gpu = @(Get-CimInstance Win32_VideoController | ForEach-Object { @{ nom = $_.Name; pilote = $_.DriverVersion; date_pilote = $(if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null }); resolution = "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)"; hz = $_.CurrentRefreshRate } })
$o.disques = @(Get-PhysicalDisk | ForEach-Object { @{ id = "$($_.DeviceId)"; nom = $_.FriendlyName; type = "$($_.MediaType)"; bus = "$($_.BusType)"; go = [math]::Round($_.Size / 1GB); sante = "$($_.HealthStatus)"; etat = "$($_.OperationalStatus)" } })
$o.ecrans = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID | ForEach-Object { @{ nom = (($_.UserFriendlyName | Where-Object { $_ }) | ForEach-Object { [char]$_ }) -join ''; fabricant = (($_.ManufacturerName | Where-Object { $_ }) | ForEach-Object { [char]$_ }) -join ''; annee = $_.YearOfManufacture } })
$o.reseau = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object { @{ nom = $_.InterfaceDescription; vitesse = "$($_.LinkSpeed)" } })
$o.pilotes = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName -and $_.DriverProviderName -and $_.DriverProviderName -notmatch '^(Microsoft|\(Standard)' -and $_.DeviceClass -in @('DISPLAY','NET','MEDIA','SYSTEM','HDC','SCSIADAPTER','USB','BLUETOOTH','HIDCLASS') } |
    Sort-Object DeviceName -Unique | ForEach-Object { @{ appareil = $_.DeviceName; classe = $_.DeviceClass; fournisseur = $_.DriverProviderName; version = $_.DriverVersion; hwid = $_.HardWareID; date = $(if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null }) } })
$mp = Get-MpComputerStatus
# Un autre antivirus (entreprise, Avast…) remplace Defender : productState & 0x1000 = actif
$autre = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Where-Object { $_.displayName -notmatch 'Defender' -and ($_.productState -band 0x1000) } | ForEach-Object { $_.displayName })
$o.securite = @{ autre_antivirus = ($autre -join ', '); antivirus = $(if ($mp) { [bool]$mp.AntivirusEnabled }); temps_reel = $(if ($mp) { [bool]$mp.RealTimeProtectionEnabled }); signatures_jours = $mp.AntivirusSignatureAge; analyse_jours = $mp.QuickScanAge;
    pare_feu = @(Get-NetFirewallProfile | ForEach-Object { @{ profil = "$($_.Name)"; actif = [bool]$_.Enabled } });
    uac = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA -eq 1) }
$o.demarrage = @(Get-CimInstance Win32_StartupCommand | ForEach-Object { @{ nom = $_.Name; commande = $_.Command; emplacement = $_.Location } })
$o.logiciels = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
    Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } | Sort-Object DisplayName -Unique | ForEach-Object { @{ nom = $_.DisplayName; version = "$($_.DisplayVersion)"; editeur = "$($_.Publisher)"; mo = $(if ($_.EstimatedSize) { [math]::Round($_.EstimatedSize / 1024) } else { 0 }); installe = "$($_.InstallDate)" } })
$o | ConvertTo-Json -Depth 5 -Compress
"""


async def inventaire(rafraichir: bool = False) -> dict:
    if not rafraichir and ETAT["inventaire"] and time.time() - ETAT["inventaire_t"] < 1800:
        return ETAT["inventaire"]
    brut = await _ps(SCRIPT_INVENTAIRE, delai=180)
    try:
        inv = json.loads(brut[brut.index("{"):])
    except ValueError:
        raise RuntimeError("inventaire illisible")
    for cle in ("cpu", "ram", "gpu", "disques", "ecrans", "reseau", "pilotes", "demarrage", "logiciels"):      # PowerShell rend un objet seul au lieu d'une liste
        if isinstance(inv.get(cle), dict):
            inv[cle] = [inv[cle]]
        inv[cle] = inv.get(cle) or []
    pf = inv.get("securite", {}).get("pare_feu")
    if isinstance(pf, dict):
        inv["securite"]["pare_feu"] = [pf]
    inv["ram_totale_go"] = round(psutil.virtual_memory().total / 1024**3)
    inv["volumes"] = []
    for p in psutil.disk_partitions(all=False):
        if "cdrom" in p.opts:                # un DVD est toujours « plein »
            continue
        try:
            u = shutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        inv["volumes"].append({"lecteur": p.mountpoint.rstrip("\\"), "fs": p.fstype, "total_go": round(u.total / 1024**3), "libre_go": round(u.free / 1024**3, 1),
                               "pct": round(100 * (u.total - u.free) / u.total) if u.total else 0})
    limite = (datetime.now() - timedelta(days=730)).strftime("%Y-%m-%d")
    for p in inv["pilotes"]:
        p["ancien"] = bool(p.get("date")) and p["date"] < limite
    inv["date"] = _maintenant()
    ETAT.update(inventaire=inv, inventaire_t=time.time())
    return inv


# ------------------------------------------------------------------ capteurs : LibreHardwareMonitor (serveur local 127.0.0.1, protégé), nvidia-smi, psutil
def _identifiants_lhm() -> dict | None:
    d = _lire(FICHIER_LHM, None)
    if not (isinstance(d, dict) and d.get("utilisateur") and d.get("mot_de_passe") and isinstance(d.get("port"), int)):
        return None
    if ETAT["lhm_secret"] and ETAT["lhm_secret"][0] == d["mot_de_passe"]:
        d["mot_de_passe"] = ETAT["lhm_secret"][1]
    return d


async def _lire_lhm(s: aiohttp.ClientSession, ident: dict) -> dict | None:
    """data.json de LibreHardwareMonitor. Défaut connu : en se fermant, il enregistre l'EMPREINTE de son mot de passe, puis la relit comme si c'était le
    mot de passe ; après chaque redémarrage du PC, le mot de passe attendu est donc l'empreinte du précédent. On suit cette chaîne depuis le nôtre."""
    async def essai(secret: str):
        async with s.get(f"http://127.0.0.1:{ident['port']}/data.json", auth=aiohttp.BasicAuth(ident["utilisateur"], secret)) as r:
            return r.status, (await r.json(content_type=None) if r.status == 200 else None)

    code, arbre = await essai(ident["mot_de_passe"])
    if code == 401 and time.time() >= ETAT["lhm_essai_t"]:
        base = secret = _lire(FICHIER_LHM, {}).get("mot_de_passe", "")
        for _ in range(300):
            code, arbre = await essai(secret)
            if code != 401:
                break
            secret = hashlib.sha256(secret.encode()).hexdigest()
        if code == 200:
            ETAT["lhm_secret"] = (base, secret)
        else:
            ETAT["lhm_essai_t"] = time.time() + 300           # rien ne convient : pas plus d'une recherche toutes les 5 min
    return arbre


def _aplatir_lhm(noeud: dict, chemin: list, sortie: list) -> None:
    """Arbre LHM : « Sensor » > nom du PC > matériel (processeur, carte mère…) > [puce, ex. Nuvoton] > groupe (Temperatures…) > capteur."""
    enfants = noeud.get("Children") or []
    if not enfants and noeud.get("Type") and noeud.get("Value") not in (None, ""):
        sortie.append({"materiel": chemin[2] if len(chemin) > 3 else (chemin[-2] if len(chemin) > 1 else ""), "puce": chemin[3] if len(chemin) > 4 else "",
                       "groupe": chemin[-1] if chemin else "", "nom": noeud.get("Text", ""), "id": noeud.get("SensorId"), "type": noeud["Type"], "valeur": _nombre(noeud["Value"]), "texte": noeud["Value"]})
    for e in enfants:
        _aplatir_lhm(e, chemin + [noeud.get("Text", "")], sortie)


async def capteurs_lhm() -> dict | None:
    """Capteurs de LibreHardwareMonitor ({'cpu_c', 'carte_mere_c', 'ventilateurs', 'disques', 'tous'}) ou None s'il ne tourne pas."""
    ident = _identifiants_lhm()
    if not ident:
        return None
    if ETAT["capteurs"] is not None and time.time() - ETAT["capteurs_t"] < 4:
        return ETAT["capteurs"]
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=4)) as s:
            arbre = await _lire_lhm(s, ident)
            if not arbre:
                return None
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        return None
    tous: list = []
    _aplatir_lhm(arbre, [], tous)
    temp = [c for c in tous if c["type"] == "Temperature" and c["valeur"] is not None]
    cpu = next((c["valeur"] for c in temp if materiel_pc.est_processeur(c) and re.search(r"tctl|tdie|package|core \(", c["nom"], re.I)), None)
    cpu = cpu if cpu is not None else max((c["valeur"] for c in temp if materiel_pc.est_processeur(c)), default=None)
    puce = [c for c in temp if c["puce"].lower().startswith(("nuvoton", "ite", "fintek"))]       # puce de supervision de la carte mère
    nommee = [c["valeur"] for c in puce if re.search(r"motherboard|system|carte", c["nom"], re.I)]
    # capteurs sans nom (« Temperature #3 ») : certains sont flottants ou mesurent autre chose -> seul le n°1 (SYSTIN, carte mère) est retenu
    carte = max(nommee) if nommee else next((c["valeur"] for c in puce if c["nom"] == "Temperature #1"), None)
    proc = [c for c in tous if materiel_pc.est_processeur(c)]
    coeurs: dict = {}
    for c in proc:                                 # cœur par cœur : température (Intel), fréquence, puissance, tension
        m = re.fullmatch(r"(?:CPU )?Core #(\d+)(?: \((SMU)\)| (VID))?", c["nom"])
        if not m or c["valeur"] is None:
            continue
        k = {"Temperature": "temp_c", "Clock": "mhz", "Power": "watts", "Voltage": "volts"}.get(c["type"])
        if k:
            coeurs.setdefault(int(m.group(1)), {"n": int(m.group(1))})[k] = c["valeur"]
    coeurs_l = [coeurs[n] for n in sorted(coeurs) if len(coeurs[n]) > 1]
    zones = [{"nom": c["nom"], "temp_c": c["valeur"]} for c in proc if c["type"] == "Temperature" and not re.fullmatch(r"(?:CPU )?Core #\d+", c["nom"])]
    ventilos = [{"nom": c["nom"], "tr_min": round(c["valeur"])} for c in tous if c["type"] == "Fan" and c["valeur"]]
    disques: dict = {}
    for c in tous:
        if ((c.get("id") or "").startswith(("/nvme", "/ssd", "/hdd", "/ata")) or re.search(r"ssd|hdd|nvme|wd|samsung|crucial|toshiba|st\d|hgst|ct\d", c["materiel"], re.I)) and c["type"] in ("Temperature", "Level", "Data"):
            d = disques.setdefault(c["materiel"], {"nom": c["materiel"]})
            if c["type"] == "Temperature" and "temp_c" not in d:
                d["temp_c"] = c["valeur"]
            elif c["type"] == "Level" and re.search(r"remaining life|available spare$", c["nom"], re.I) and "vie_pct" not in d:
                d["vie_pct"] = c["valeur"]
            elif c["type"] == "Level" and re.search(r"percentage used", c["nom"], re.I) and "vie_pct" not in d:
                d["vie_pct"] = max(0.0, 100 - c["valeur"])
            elif c["type"] == "Data" and re.search(r"(total )?(data|host) written", c["nom"], re.I):
                d["ecrit_go"] = c["valeur"]
    vitesses = {c["id"]: c["valeur"] for c in tous if c["type"] == "Fan" and c.get("id")}
    controles = [{"id": c["id"], "nom": c["nom"], "materiel": c["materiel"], "pct": c["valeur"], "rpm": vitesses.get(c["id"].replace("/control/", "/fan/"))}
                 for c in tous if c["type"] == "Control" and c.get("id")]
    controles = [c for c in controles if c["id"].startswith("/gpu") or c["rpm"]]          # carte mère : seulement les prises où un ventilateur tourne
    for c in controles:          # pompe de watercooling probable : plus de 3 200 tr/min à 100 % (un ventilateur de boîtier dépasse rarement 2 000)
        c["pompe"] = not c["id"].startswith("/gpu") and bool(c["rpm"] and c["pct"]) and c["rpm"] * 100 / max(c["pct"], 1) > 3200
    res = {"gpu": materiel_pc.gpu_lhm(tous), "cpu_c": cpu, "carte_mere_c": carte, "controles": controles, "ventilateurs": ventilos, "disques": list(disques.values()), "coeurs": coeurs_l, "zones_cpu": zones,
           "temp_par_coeur": any("temp_c" in c for c in coeurs_l),
           "tous": [{k: c[k] for k in ("materiel", "nom", "type", "texte")} for c in tous if c["type"] in ("Temperature", "Fan", "Power", "Clock", "Voltage", "Load")][:400]}
    ETAT.update(capteurs=res, capteurs_t=time.time())
    return res


async def gpu_nvidia() -> dict | None:
    champs = "name,utilization.gpu,temperature.gpu,memory.used,memory.total,power.draw,fan.speed,clocks.gr,driver_version"
    try:
        p = await asyncio.create_subprocess_exec("nvidia-smi", f"--query-gpu={champs}", "--format=csv,noheader,nounits",
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, creationflags=SANS_FENETRE)
        sortie, _ = await asyncio.wait_for(p.communicate(), timeout=5)
        v = [x.strip() for x in sortie.decode("utf-8", errors="replace").splitlines()[0].split(",")]
        return {"nom": v[0], "charge_pct": _nombre(v[1]), "temp_c": _nombre(v[2]), "vram_go": round((_nombre(v[3]) or 0) / 1024, 1),
                "vram_totale_go": round((_nombre(v[4]) or 0) / 1024, 1), "watts": _nombre(v[5]), "ventilo_pct": _nombre(v[6]), "mhz": _nombre(v[7]), "pilote": v[8]}
    except (OSError, asyncio.TimeoutError, IndexError, ValueError):
        return None


def _debits() -> dict:
    """Débits réseau et disque depuis le dernier appel (Mo/s)."""
    t = time.time()
    n, d = psutil.net_io_counters(), psutil.disk_io_counters()
    res = {"net_recu": 0.0, "net_envoye": 0.0, "disque_lu": 0.0, "disque_ecrit": 0.0}
    if ETAT["net"] and t > ETAT["net"][0]:
        dt = t - ETAT["net"][0]
        res["net_recu"] = round((n.bytes_recv - ETAT["net"][1].bytes_recv) / dt / 1024**2, 2)
        res["net_envoye"] = round((n.bytes_sent - ETAT["net"][1].bytes_sent) / dt / 1024**2, 2)
        if d and ETAT["disque"]:
            res["disque_lu"] = round((d.read_bytes - ETAT["disque"].read_bytes) / dt / 1024**2, 1)
            res["disque_ecrit"] = round((d.write_bytes - ETAT["disque"].write_bytes) / dt / 1024**2, 1)
    ETAT.update(net=(t, n), disque=d)
    return res


async def direct(detail: bool = True) -> dict:
    vm = psutil.virtual_memory()
    gpu, lhm = await asyncio.gather(gpu_nvidia(), capteurs_lhm())
    gpu = gpu or (lhm or {}).get("gpu")                 # AMD, Intel
    batterie = psutil.sensors_battery()
    m = {"t": time.time(), "cpu_pct": psutil.cpu_percent(interval=None), "ram_pct": vm.percent, "ram_go": round(vm.used / 1024**3, 1),
         "gpu_pct": gpu["charge_pct"] if gpu else None, "gpu_c": gpu["temp_c"] if gpu else None, "cpu_c": lhm["cpu_c"] if lhm else None, **_debits()}
    if not detail:
        return m
    freq = psutil.cpu_freq()
    return {**m, "batterie": {"pct": round(batterie.percent), "secteur": bool(batterie.power_plugged)} if batterie else None, "coeurs": psutil.cpu_percent(interval=None, percpu=True), "cpu_mhz": round(freq.current) if freq else None,
            "ram_totale_go": round(vm.total / 1024**3), "swap_pct": psutil.swap_memory().percent, "gpu": gpu, "capteurs": lhm,
            "capteurs_actifs": lhm is not None, "capteurs_configures": _identifiants_lhm() is not None,
            "demarre_depuis_h": round((time.time() - psutil.boot_time()) / 3600, 1),
            **(await sup.programmes()), "activite_disques": sup.activite_disques(), "internet": sup.etat_internet()}


async def boucle_mesures(ctrl) -> None:
    """Un point toutes les 30 s (24 h en mémoire), une moyenne toutes les 10 min sur disque (30 jours), sonde Internet, incidents (seuils réglables),
    journal Windows toutes les 10 min. Une seule boucle tourne sur le PC : quand l'application à part est en marche, le gestionnaire lui laisse la main."""
    histo = _lire(FICHIER_HISTO, [])
    histo = histo if isinstance(histo, list) else []
    psutil.cpu_percent(interval=None)
    _debits()
    sup.reprendre_ouverts()
    pilote = asyncio.create_task(boucle_ventilateurs())
    try:
        await _boucle_mesures(histo)
    finally:
        pilote.cancel()
        await asyncio.gather(pilote, return_exceptions=True)          # attend que les ventilateurs soient rendus au BIOS


async def boucle_ventilateurs() -> None:
    """Mode de ventilation (ventilateurs.py) recalculé toutes les 3 s ; à l'arrêt, tout ce qui a été touché revient au BIOS."""
    try:
        while True:
            try:
                if DANS_APP or not sup.app_active():
                    lhm = await capteurs_lhm()
                    gpu = (await gpu_nvidia() or lhm.get("gpu")) if lhm and lhm.get("controles") else None
                    await ventilateurs.piloter(_identifiants_lhm(), (lhm or {}).get("controles") or [], (lhm or {}).get("cpu_c"), (gpu or {}).get("temp_c"), sup.seuils())
            except Exception:
                log.debug("Monitoring PC : pilotage des ventilateurs impossible", exc_info=True)
            await asyncio.sleep(3)
    finally:
        await asyncio.shield(ventilateurs.rendre_au_bios(_identifiants_lhm()))


async def noter() -> None:
    """Note du jour pour la courbe, même fenêtre fermée. Rien si une source manque encore : une note partielle serait trop bonne."""
    journal, constats = sup.JOURNAL["donnees"], securite_pc.ANALYSE["constats"]
    if constats is None:
        constats = await securite_pc.analyser(_ps)
    if journal is not None and constats is not None:
        note = score(await inventaire(), lire_maj(), await direct(detail=False), journal, sup.etat_internet(), constats)
        bilan_pc.noter(note)
        for a in note["avis_disques"].values():
            sup.condition("disque_panne:" + str(a["nom"]), a["niveau"] == "critique" and not a.get("acquitte"), "grave", "Disque près de la panne", f"{a['nom']} : {', '.join(a['raisons'])}. Sauvegarde-le maintenant.", suite=1)


async def _boucle_mesures(histo: list) -> None:
    while True:
        try:
            if not DANS_APP and sup.app_active():
                await asyncio.sleep(INTERVALLE_S)
                continue
            m = await direct(detail=False)
            DIRECT.append(m)
            internet = sup.etat_internet() if (await sup.sonder_internet()) else {}
            sup.verifier(m, ETAT["capteurs"] if time.time() - ETAT["capteurs_t"] < 60 else None, internet, sup.lecteurs(), sup.seuils())
            sup.verifier_journal(await sup.lire_journal(_ps))
            if not histo or m["t"] - histo[-1]["t"] >= 600:
                fenetre = [x for x in DIRECT if x["t"] > m["t"] - 600]
                moy = {"t": m["t"]}
                for k in ("cpu_pct", "ram_pct", "gpu_pct", "gpu_c", "cpu_c", "net_recu", "net_envoye", "disque_lu", "disque_ecrit"):
                    vals = [x[k] for x in fenetre if x.get(k) is not None]
                    moy[k] = round(sum(vals) / len(vals), 1) if vals else None
                histo = [h for h in histo if h.get("t", 0) > m["t"] - 30 * 86400] + [moy]
                config.ecrire_atomique(FICHIER_HISTO, json.dumps(histo))
                await noter()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.debug("Monitoring PC : mesure impossible", exc_info=True)
        await asyncio.sleep(INTERVALLE_S)


PERIODES = {"15min": (900, 1), "1h": (3600, 1), "6h": (21600, 3), "24h": (86400, 10), "3j": (3 * 86400, 1), "7j": (7 * 86400, 1), "30j": (30 * 86400, 3)}


def historique(periode: str, evts: list | None = None) -> dict:
    """{"points", "trous", "debut", "fin"} de la période. Points : en mémoire (30 s) jusqu'à 24 h, complétés par les moyennes de 10 min sur disque pour ce
    qui précède ; un point sur `pas` pour garder la page légère. Trous : PC éteint ou sans mesure (trous_pc.py)."""
    duree, pas = PERIODES.get(periode, PERIODES["1h"])
    disque = _lire(FICHIER_HISTO, [])
    disque = [x for x in (disque if isinstance(disque, list) else []) if isinstance(x, dict) and x.get("t")]
    direct_ = list(DIRECT) if duree <= 86400 else []
    fin = time.time()
    ancien = [x for x in disque if not direct_ or x["t"] < direct_[0]["t"]]
    premiere = min((x["t"] for x in ancien[:1] + direct_[:1]), default=fin)
    debut = max(fin - duree, premiere)           # jamais avant la toute première mesure : avant, on ne sait rien
    points = [x for x in ancien if x["t"] >= debut][::-1][::pas if not direct_ else 1][::-1] + [x for x in direct_ if x["t"] >= debut][::-1][::pas][::-1]
    temps = [x["t"] for x in ancien + direct_]
    trous = trous_pc.trous(temps, debut, fin, evts or [], 1500 if len(ancien) and (not direct_ or debut < direct_[0]["t"]) else 150, 900)
    return {"points": points, "trous": trous, "debut": debut, "fin": fin}


# ------------------------------------------------------------------ mises à jour
def lire_winget(sortie: str) -> list[dict]:
    """Tableau de « winget upgrade » (colonnes alignées, titres traduits) -> [{nom, id, version, disponible, source}]."""
    lignes = [l.rstrip() for l in re.split(r"\r?\n|\r", sortie)]      # \r\n = une seule fin de ligne (sinon l'en-tête est perdu)
    res = []
    i = 0
    while i < len(lignes):
        if re.fullmatch(r"-{10,}", lignes[i].strip()) and i > 0:
            entete = lignes[i - 1]
            debuts = [m.start() for m in re.finditer(r"\S+", entete)]
            if len(debuts) < 4:
                i += 1
                continue
            i += 1
            while i < len(lignes) and lignes[i].strip() and not re.match(r"^\d+ (mises?|upgrades?|package)", lignes[i].strip(), re.I):
                l = lignes[i]
                champs = [l[debuts[k]:(debuts[k + 1] if k + 1 < len(debuts) else None)].strip() for k in range(len(debuts))]
                if len(champs) >= 4 and champs[1] and " " not in champs[1]:
                    res.append({"nom": champs[0], "id": champs[1], "version": champs[2], "disponible": champs[3], "source": champs[4] if len(champs) > 4 else ""})
                i += 1
        i += 1
    for p in res:
        cle = p["id"].lower()
        p["sensible"] = SENSIBLES.get(cle) or ("met à jour un composant dont d'autres programmes dépendent" if cle.startswith(PREFIXES_SENSIBLES) else None)
    return res


async def _winget(commande: str = "upgrade") -> list[dict]:
    """« upgrade » : ce qui a une mise à jour ; « list » : tout ce qui est installé (source « winget » = suivi par winget)."""
    options = ["--include-unknown"] if commande == "upgrade" else []
    try:
        _, sortie = await _executer(["winget", commande, *options, "--accept-source-agreements", "--disable-interactivity"], delai=300)
    except FileNotFoundError:
        raise RuntimeError("winget absent : installe « Programme d'installation d'application » depuis le Microsoft Store") from None
    return lire_winget(sortie)


# Jamais RebootRequired : cette question attend que Windows ait fini ses réparations en cours (bloquée des heures parfois).
SCRIPT_WU = r"""
$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
@($r.Updates | ForEach-Object { @{ titre = $_.Title; kb = (@($_.KBArticleIDs) -join ','); categories = (@($_.Categories | ForEach-Object Name) -join ' / '); gravite = "$($_.MsrcSeverity)"; mo = [math]::Round($_.MaxDownloadSize / 1MB) } }) | ConvertTo-Json -Depth 3 -Compress
"""


async def _windows_update() -> list[dict]:
    brut = (await _ps(SCRIPT_WU, delai=300)).strip()
    if not brut:
        return []
    donnees = json.loads(brut[brut.index(next(c for c in brut if c in "[{")):])
    liste = donnees if isinstance(donnees, list) else [donnees]
    for u in liste:
        u["securite"] = bool(u.get("gravite")) or bool(re.search(r"s[ée]curit|security|defender", (u.get("categories") or "") + (u.get("titre") or ""), re.I))
    return liste


SCRIPT_PILOTES = r"""
$ErrorActionPreference = 'Stop'
$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$r = $s.Search("IsInstalled=0 and Type='Driver'")
@{ ok = ($r.ResultCode -in 2, 3); liste = @($r.Updates | ForEach-Object { @{ id = "$($_.Identity.UpdateID)"; titre = $_.Title; modele = "$($_.DriverModel)"; hwid = "$($_.DriverHardwareID)"; fournisseur = "$($_.DriverProvider)"; date = $(if ($_.DriverVerDate) { $_.DriverVerDate.ToString('yyyy-MM-dd') } else { '' }); mo = [math]::Round($_.MaxDownloadSize / 1MB, 1) } }) } | ConvertTo-Json -Depth 4 -Compress
"""


async def _pilotes_wu() -> list[dict]:
    """Pilotes proposés par Windows Update. Une recherche ratée lève une erreur : elle ne doit pas passer pour « aucune mise à jour »."""
    brut = (await _ps(SCRIPT_PILOTES, delai=300)).strip()
    d = json.loads(brut[brut.index("{"):]) if "{" in brut else {}
    if not d.get("ok"):
        raise RuntimeError("Windows Update n'a pas répondu")
    liste = d.get("liste") or []
    return liste if isinstance(liste, list) else [liste]


async def _nvidia(gpu: dict | None) -> dict | None:
    if not gpu:
        return None
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40), trust_env=True) as s:
        async with s.get(materiel_pc.URL_CARTES_NVIDIA) as r:
            ref = materiel_pc.reference_nvidia(await r.text(), gpu["nom"])
        if not ref:
            return {"installe": gpu["pilote"], "disponible": None, "date": None, "a_jour": None, "nom": gpu["nom"], "notes": "https://www.nvidia.com/fr-fr/drivers/"}
        async with s.get(materiel_pc.URL_PILOTE_NVIDIA.format(**ref)) as r:
            d = (await r.json(content_type=None))["IDS"][0]["downloadInfo"]
    config.ecrire_atomique(FICHIER_NVIDIA, json.dumps(ref))
    derniere = d["Version"]
    installe = gpu["pilote"]
    a_jour = tuple(int(x) for x in re.findall(r"\d+", installe)) >= tuple(int(x) for x in re.findall(r"\d+", derniere))
    return {"installe": installe, "disponible": derniere, "date": d.get("ReleaseDateTime"), "a_jour": a_jour, "nom": gpu["nom"],
            "notes": "https://www.nvidia.com/fr-fr/drivers/details/" if not a_jour else None}


async def _bios(inv: dict) -> dict:
    cm, bios, pc = inv.get("carte_mere") or {}, inv.get("bios") or {}, inv.get("machine") or {}
    res = {"installe": bios.get("version"), "date_installe": bios.get("date"), "modele": cm.get("modele"), "fabricant": cm.get("fabricant"),
           "disponible": None, "date": None, "a_jour": None,
           "lien": materiel_pc.lien_bios(cm.get("fabricant") or "", cm.get("modele") or "", pc.get("fabricant") or "", pc.get("modele") or ""),
           "conseil": "Mets le BIOS à jour toi-même avec l'outil du fabricant, sur courant stable : la console ne le fait jamais."}
    if "asus" in (cm.get("fabricant") or "").lower() and cm.get("modele"):
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20), trust_env=True, headers={"User-Agent": "Mozilla/5.0"}) as s:
            async with s.get(URL_BIOS_ASUS.format(modele=cm["modele"].replace(" ", "%20"))) as r:
                d = await r.json(content_type=None)
        objets = (d.get("Result") or {}).get("Obj") or []
        fichiers = next((o.get("Files") or [] for o in objets if "bios" in (o.get("Name") or "").lower()), [])
        if fichiers:
            res.update(disponible=fichiers[0].get("Version"), date=(fichiers[0].get("ReleaseDate") or "").replace("/", "-"),
                       description=re.sub(r"<[^>]+>", " ", fichiers[0].get("Description") or "").strip()[:400])
            if all(re.fullmatch(r"\d+", str(res[k] or "").strip()) for k in ("installe", "disponible")):      # « X515EA.312 » : numéros pas comparables
                res["a_jour"] = int(res["installe"]) >= int(res["disponible"])
    return res


async def _kev() -> dict:
    cache = _lire(FICHIER_KEV, {})
    if isinstance(cache, dict) and time.time() - cache.get("t", 0) < 86400 and isinstance(cache.get("liste"), list):
        return cache
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60), trust_env=True, headers={"User-Agent": "console-pc"}) as s:
        async with s.get(URL_KEV) as r:
            r.raise_for_status()
            vulns = (await r.json(content_type=None)).get("vulnerabilities", [])
    limite = (datetime.now() - timedelta(days=730)).strftime("%Y-%m-%d")
    liste = [{"cve": v.get("cveID"), "editeur": v.get("vendorProject", ""), "produit": v.get("product", ""), "ajoutee": v.get("dateAdded", ""),
              "nom": v.get("vulnerabilityName", ""), "action": v.get("requiredAction", "")} for v in vulns if isinstance(v, dict) and v.get("dateAdded", "") >= limite]
    cache = {"t": time.time(), "liste": liste}
    config.ecrire_atomique(FICHIER_KEV, json.dumps(cache))
    return cache


def _office_installe() -> tuple[str, str] | None:
    """(version, identifiant du canal de mise à jour) d'Office Click-to-Run, ou None."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            version = winreg.QueryValueEx(k, "VersionToReport")[0]
            for nom in ("UpdateChannel", "CDNBaseUrl"):
                try:
                    if canal := str(winreg.QueryValueEx(k, nom)[0]).rstrip("/").rsplit("/", 1)[-1].lower():
                        return version, canal
                except OSError:
                    continue
    except OSError:
        pass
    return None


def version_office(installe: str, canal: str, publiees: list) -> dict:
    """Compare Office à la dernière version publiée pour SON canal ; a_jour None si le canal est inconnu."""
    derniere = next((c.get("latestVersion") for c in publiees if any(canal in str(v.get("cdnBaseUrl")).lower() for v in c.get("officeVersions") or [])), None)
    nombres = lambda v: tuple(int(x) for x in re.findall(r"\d+", v))
    return {"installe": installe, "disponible": derniere, "a_jour": nombres(installe) >= nombres(derniere) if derniere else None}


async def _office() -> dict | None:
    if not (o := _office_installe()):
        return None
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), trust_env=True) as s:
        async with s.get(URL_OFFICE) as r:
            r.raise_for_status()
            return version_office(*o, await r.json(content_type=None))


_MOTS_VIDES = {"microsoft", "windows", "the", "for", "and", "app", "server", "client", "desktop", "player", "media", "x64", "x86", "64-bit", "edition"}


def croiser_kev(logiciels: list[dict], kev: list[dict]) -> list[dict]:
    """Logiciels installés qui ont une faille ACTIVEMENT EXPLOITÉE récente (CISA KEV) : le produit doit apparaître dans le nom du logiciel
    et l'éditeur dans son nom ou son éditeur. Ta version n'est pas forcément touchée : la mise à jour est la correction."""
    res = []
    for l in logiciels:
        nom = (l.get("nom") or "").lower()
        editeur = (l.get("editeur") or "").lower() + " " + nom
        for k in kev:
            produit, ed = k["produit"].lower(), k["editeur"].lower()
            if produit.startswith("chromium") and re.search(r"\b(chrome|edge|brave|opera|vivaldi)\b", nom):     # failles Chromium = tous les navigateurs bâtis dessus
                res.append({"logiciel": l.get("nom"), "version": l.get("version"), **k, "via_chromium": True})
                continue
            mots = [m for m in re.findall(r"[a-z0-9+#.-]{3,}", produit) if m not in _MOTS_VIDES]
            if not mots or not all(re.search(rf"(?<![a-z0-9]){re.escape(m)}(?![a-z0-9])", nom) for m in mots):     # mots entiers (« git » n'est pas dans « logitech »)
                continue
            prefixe = "|".join(re.escape(m) for m in re.findall(r"[a-z0-9]{3,}", ed))
            # le produit OUVRE le nom, éventuellement après l'éditeur : « Microsoft Office Pro » oui, « Teams Add-in for Microsoft Office » non
            meme_produit = re.match(rf"(?:(?:{prefixe})\s+)?{re.escape(mots[0])}(?![a-z0-9])", nom) if prefixe else nom.startswith(mots[0])
            if meme_produit and (nom.startswith(mots[0]) or any(m in editeur for m in re.findall(r"[a-z0-9]{3,}", ed))):
                res.append({"logiciel": l.get("nom"), "version": l.get("version"), **k})
    vus, uniques = set(), []
    for r in sorted(res, key=lambda r: r["ajoutee"], reverse=True):
        if (r["logiciel"], r["cve"]) not in vus and sum(u["logiciel"] == r["logiciel"] for u in uniques) < 5:      # 5 plus récentes par logiciel
            vus.add((r["logiciel"], r["cve"]))
            uniques.append(r)
    return uniques[:40]


def _meme_logiciel(a: str, b: str) -> bool:
    a, b = a.lower().rstrip("…"), b.lower().rstrip("…")          # winget tronque les noms longs par « … »
    return a.startswith(b[:20]) or b.startswith(a[:20])


def _paquet(nom: str, perimes: list[dict], suivis: list[dict]) -> dict | None:
    """Mise à jour winget de ce logiciel. Le nom exact prime : une mise à jour de « GitHub Desktop » n'est pas celle de « Git »."""
    exact = next((s for s in suivis if s["nom"].lower() == nom.lower() and s.get("id") and "…" not in s["id"]), None)
    if exact:
        return next((p for p in perimes if p["id"].lower() == exact["id"].lower()), None)
    return next((p for p in perimes if p["nom"].lower() == nom.lower()), None) or next((p for p in perimes if _meme_logiciel(nom, p["nom"])), None)


def corriger_failles(failles: list[dict], perimes: list[dict], suivis: list[dict], office: dict | None = None) -> None:
    """Pour chaque faille, comment la corriger : « winget » (paquet à mettre à jour), « office » (Click-to-Run) ou un conseil expliquant pourquoi rien."""
    for f in failles:
        p = _paquet(f["logiciel"], perimes, suivis)
        f.update(maj_disponible=bool(p), action=None, conseil=None)
        if p:
            f.update(action="winget", id_winget=p["id"], disponible=p["disponible"], sensible=p.get("sensible"))
        elif re.match(r"microsoft (office|365)", f["logiciel"].lower()):
            if office and office["a_jour"]:
                f["conseil"] = "Office est à jour : Microsoft n'a rien publié de plus récent."
                continue
            if office and office["disponible"]:
                f.update(maj_disponible=True, disponible=office["disponible"])
            f.update(action="office" if OFFICE_C2R.exists() else None,
                     conseil="Office ne passe pas par winget : il se met à jour par Click-to-Run." + ("" if OFFICE_C2R.exists() else " Dans Word : Fichier > Compte > Options de mise à jour."))
        elif any(_meme_logiciel(f["logiciel"], s["nom"]) for s in suivis if s.get("source") == "winget"):
            f["conseil"] = "winget n'a rien de plus récent : tu as déjà la dernière version publiée."
        else:
            f["conseil"] = "Pas suivi par winget : mets-le à jour depuis le logiciel lui-même ou le site de l'éditeur."


def _failles(res: dict, inv: dict) -> None:
    """Remplit res["failles"] à partir de ce qui vient d'être cherché ; retire les données de travail (kev, suivis)."""
    kev = (res.pop("kev", None) or {}).get("liste", [])
    failles = croiser_kev(inv.get("logiciels", []), kev) if kev else []
    corriger_failles(failles, res.get("logiciels") or [], res.pop("suivis", None) or [], res.get("office"))
    res["failles"] = [f for f in failles if f["maj_disponible"] or not f.pop("via_chromium", False)]     # navigateur à jour : la faille Chromium est déjà corrigée
    res["failles_date"] = _maintenant()


async def rechercher_failles(etat: dict) -> None:
    """Seulement les logiciels qui ont une faille (acquittée ou non) : y a-t-il une mise à jour ? Une source en panne laisse l'ancien résultat intact."""
    etat["phase"] = "Mises à jour des logiciels avec faille"
    inv = await inventaire(rafraichir=True)
    logiciels, suivis, kev = await _winget(), await _winget("list"), await _kev()
    maj = _lire(FICHIER_MAJ, {})
    try:
        office = await _office()
    except Exception:
        log.warning("Monitoring PC : dernière version d'Office inconnue", exc_info=True)
        office = maj.get("office") if (maj.get("office") or {}).get("installe") == (_office_installe() or ("",))[0] else None
    res = {**maj, "logiciels": logiciels, "office": office, "suivis": suivis, "kev": kev}
    _failles(res, inv)
    config.ecrire_atomique(FICHIER_MAJ, json.dumps(res, ensure_ascii=False))


async def rechercher(etat: dict) -> None:
    """Toutes les sources, chacune indépendante (une panne n'empêche pas les autres). Résultat gardé sur disque."""
    res: dict = {"date": _maintenant(), "erreurs": {}}
    async def etape(cle, libelle, coro):
        etat["phase"] = libelle
        try:
            res[cle] = await coro
        except Exception as err:
            res[cle] = None
            res["erreurs"][cle] = f"{err.__class__.__name__} : {str(err)[:200]}"
    inv = await inventaire(rafraichir=True)
    await etape("logiciels", "Logiciels (winget)", _winget())
    await etape("suivis", "Logiciels suivis par winget", _winget("list"))
    await etape("windows", "Windows Update", _windows_update())
    await etape("pilotes_wu", "Pilotes (Windows Update)", _pilotes_wu())
    await etape("nvidia", "Pilote NVIDIA", _nvidia(await gpu_nvidia()))
    await etape("bios", "BIOS", _bios(inv))
    await etape("office", "Microsoft Office", _office())
    await etape("kev", "Failles exploitées (CISA)", _kev())
    _failles(res, inv)
    res["pilotes_anciens"] = [p for p in inv.get("pilotes", []) if p.get("ancien")]
    config.ecrire_atomique(FICHIER_MAJ, json.dumps(res, ensure_ascii=False))


RELECTURE = {"en_cours": False}
ACTIONS_A_RELIRE = ("windows_update", "pilotes", "nvidia")


def a_relire(maj: dict | None) -> list[str]:
    """Installations (fenêtre UAC) finies depuis la dernière recherche et pas encore prises en compte dans la liste des mises à jour."""
    if not isinstance(maj, dict):
        return []
    finies = {a: e for a in ACTIONS_A_RELIRE if (e := etat_eleve(a)) and e.get("etat") in ("ok", "echec")}
    return [a for a, e in finies.items() if str(e.get("date")) >= str(maj.get("date")) and (maj.get("relus") or {}).get(a) != e.get("date")]


async def relire_apres_action() -> None:
    """Relit seulement ce que l'installation a changé : sans cela, la page continuait à réclamer des mises à jour déjà faites."""
    if RELECTURE["en_cours"] or TACHES.get("recherche", {}).get("en_cours"):
        return
    RELECTURE["en_cours"] = True
    try:
        for action in a_relire(_lire(FICHIER_MAJ, None)):
            date, neuf = etat_eleve(action)["date"], {}
            try:
                inv = await inventaire(rafraichir=True)
                neuf["pilotes_anciens"] = [p for p in inv.get("pilotes", []) if p.get("ancien")]
                if action == "nvidia":
                    neuf["nvidia"] = await _nvidia(await gpu_nvidia())
                else:
                    neuf["pilotes_wu"] = await _pilotes_wu()
                if action == "windows_update":
                    neuf["windows"] = await _windows_update()
            except Exception:
                log.warning("Monitoring PC : relecture après « %s » impossible", action, exc_info=True)
            maj = _lire(FICHIER_MAJ, {})
            config.ecrire_atomique(FICHIER_MAJ, json.dumps({**maj, **neuf, "relus": {**(maj.get("relus") or {}), action: date}}, ensure_ascii=False))
    finally:
        RELECTURE["en_cours"] = False


# ------------------------------------------------------------------ installations (plusieurs à la fois)
async def _executer(args: list[str], delai: float) -> tuple[int, str]:
    p = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, creationflags=SANS_FENETRE)
    try:
        sortie, _ = await asyncio.wait_for(p.communicate(), timeout=delai)
    except asyncio.TimeoutError:
        p.kill()
        return 1, "délai dépassé"
    return p.returncode, sortie.decode("utf-8", errors="replace")


def lire_maj() -> dict | None:
    """Dernière recherche ; les mises à jour écartées passent dans « ignores » (hors liste et hors score). Une version plus récente les fait revenir."""
    maj = _lire(FICHIER_MAJ, None)
    if not isinstance(maj, dict):
        return None
    ign = _lire(FICHIER_MAJ_IGNOREES, {})
    ign = ign if isinstance(ign, dict) else {}
    ecartee = lambda p: p.get("id") in ign and ign[p["id"]] == p.get("disponible")
    tous = maj.get("logiciels") or []
    reste, acquittees = acquits_pc.separer_failles(maj.get("failles") or [])
    return {**maj, "failles": reste, "failles_acquittees": acquittees, "logiciels": [p for p in tous if not ecartee(p)], "ignores": [p for p in tous if ecartee(p)]}


def ignorer_maj(identifiant, ignorer: bool) -> dict:
    p = next((p for p in (_lire(FICHIER_MAJ, {}) or {}).get("logiciels") or [] if p.get("id") == identifiant), None)
    if not p:
        raise ValueError("Logiciel inconnu : relance la recherche des mises à jour.")
    ign = _lire(FICHIER_MAJ_IGNOREES, {})
    ign = ign if isinstance(ign, dict) else {}
    if ignorer:
        ign[p["id"]] = p.get("disponible")
    else:
        ign.pop(p["id"], None)
    config.ecrire_atomique(FICHIER_MAJ_IGNOREES, json.dumps(ign, ensure_ascii=False))
    return p


MAJ_ENSEMBLE = 3                      # logiciels mis à jour en même temps
INSTALLEUR_OCCUPE = 0x8A150102        # winget : Windows Installer ne fait qu'une installation à la fois -> on attend son tour


async def _maj_un(i: str, etat: dict) -> None:
    etat["actifs"].append(i)
    etat["phase"] = "Mise à jour : " + ", ".join(etat["actifs"])
    try:
        for essai in range(20):
            code, sortie = await _executer(["winget", "upgrade", "--id", i, "-e", "--silent", "--accept-package-agreements", "--accept-source-agreements",
                                            "--disable-interactivity"], delai=1800)
            if code & 0xFFFFFFFF != INSTALLEUR_OCCUPE and not (code and re.search(r"\b1618\b", sortie)):
                break
            await asyncio.sleep(20)
    finally:
        etat["actifs"].remove(i)
        etat["phase"] = "Mise à jour : " + ", ".join(etat["actifs"])
    derniere = next((l.strip() for l in reversed(sortie.replace("\r", "\n").split("\n")) if l.strip() and not re.fullmatch(r"[\s\-\|/█▒]*[\d.]*\s*(%|[KMG]B.*)?", l.strip())), "")
    etat["etapes"].append({"etape": i, "ok": code == 0, "detail": derniere[:300]})
    cache = _lire(FICHIER_MAJ, {})
    if code == 0:
        nom = next((p.get("nom") for p in (cache.get("logiciels") or []) if p.get("id") == i), None) if isinstance(cache, dict) else None
        bilan_pc.ajouter_fait(f"{nom or i} mis à jour")
    if code == 0 and isinstance(cache, dict) and isinstance(cache.get("logiciels"), list):
        cache["logiciels"] = [p for p in cache["logiciels"] if p["id"].lower() != i.lower()]
        cache["failles"] = [f for f in cache.get("failles") or [] if (f.get("id_winget") or "").lower() != i.lower()]     # mise à jour faite = faille corrigée
        config.ecrire_atomique(FICHIER_MAJ, json.dumps(cache, ensure_ascii=False))


async def maj_winget(ids: list[str], etat: dict) -> None:
    """Plusieurs logiciels à la fois ; on peut en ajouter à etat["file"] pendant ce temps. Les mises à jour sensibles passent à la fin, seules."""
    etat.update(file=list(ids), actifs=[])
    logiciels = _lire(FICHIER_MAJ, {}).get("logiciels") or []
    sensibles = {p["id"] for p in logiciels if p.get("sensible")}

    def suivant(sensible: bool) -> str | None:
        i = next((x for x in etat["file"] if (x in sensibles) == sensible), None)
        if i:
            etat["file"].remove(i)
        return i

    async def ouvrier() -> None:
        while i := suivant(False):
            await _maj_un(i, etat)

    while etat["file"]:
        await asyncio.gather(*(ouvrier() for _ in range(MAJ_ENSEMBLE)))
        if i := suivant(True):
            await _maj_un(i, etat)


async def maj_office(etat: dict) -> None:
    """Office (Click-to-Run) : demande la mise à jour au service d'Office, qui la télécharge et l'installe lui-même en arrière-plan."""
    etat["phase"] = "Mise à jour d'Office (Click-to-Run)"
    code, sortie = await _executer([str(OFFICE_C2R), "/update", "user", "displaylevel=false", "forceappshutdown=false"], delai=300)
    etat["etapes"].append({"etape": "Microsoft Office", "ok": code == 0, "detail": "Lancée : Office se met à jour en arrière-plan (ferme Word/Excel/Outlook pour qu'elle "
                           "s'applique), puis relance la recherche." if code == 0 else sortie.strip()[-300:] or f"code {code}"})


ACTIONS_ELEVEES = {"windows_update": "Installation des mises à jour Windows", "nvidia": "Installation du pilote NVIDIA",
                   "capteurs": "Activation des capteurs (LibreHardwareMonitor)", "securite": "Corrections de sécurité et de maintenance", "pilotes": "Mise à jour de pilotes", "maintenance": "Réparation longue", "disques": "Lecture de l'usure des disques",
                   "acces": "Accès au débit par programme"}


async def preparer_capteurs() -> None:
    """Avant la fenêtre UAC : LibreHardwareMonitor installé (winget, sans droits) et un port libre pour son serveur local."""
    if not _identifiants_lhm():
        def libre(port):
            with socket.socket() as s:
                s.settimeout(0.5)
                return s.connect_ex(("127.0.0.1", port)) != 0
        port = await asyncio.to_thread(lambda: next((p for p in range(8085, 8095) if libre(p)), 8085))
        config.ecrire_atomique(FICHIER_LHM, json.dumps({"utilisateur": "console", "mot_de_passe": secrets.token_urlsafe(24), "port": port, "compte": os.environ.get("USERNAME", "")}))
    paquets = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages"
    if not any(paquets.glob("LibreHardwareMonitor*/**/LibreHardwareMonitor.exe")):
        try:
            await _executer(["winget", "install", "--id", "LibreHardwareMonitor.LibreHardwareMonitor", "-e", "--silent", "--accept-package-agreements",
                             "--accept-source-agreements", "--disable-interactivity"], delai=300)
        except FileNotFoundError:
            pass                              # winget absent : le script élevé dira que LibreHardwareMonitor manque


async def lancer_eleve(action: str) -> None:
    """Script à droits administrateur : Windows affiche la fenêtre UAC sur le PC ; l'utilisateur dit oui ou non. Aucune donnée de la requête n'est transmise."""
    if action not in ACTIONS_ELEVEES:
        raise ValueError("action inconnue")
    fichier = fichier_eleve(action)
    if action == "maintenance":
        FICHIER_ARRET.unlink(missing_ok=True)
    config.ecrire_atomique(fichier, json.dumps({"action": action, "etat": "attente_uac", "detail": "Accepte la fenêtre Windows (UAC) sur le PC.", "date": _maintenant()}))
    if action == "capteurs":
        await preparer_capteurs()
    arguments = f"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{SCRIPT_ELEVE}\" -Action {action}".replace("'", "''")
    code, sortie = await _executer(["powershell.exe", "-NoProfile", "-Command",
                                    f"Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '{arguments}'"], delai=120)
    if code != 0:            # UAC refusée ou impossible
        config.ecrire_atomique(fichier, json.dumps({"action": action, "etat": "echec", "detail": "Fenêtre Windows refusée ou fermée : rien n'a été fait.", "date": _maintenant()}))


def _analyse_perimee() -> bool:
    """Une action élevée « securite » s'est terminée après la dernière analyse : il faut relire l'état."""
    e = etat_eleve() or {}
    return e.get("action") == "securite" and e.get("etat") in ("ok", "echec") and e.get("date") != securite_pc.ANALYSE.get("eleve_vu")


def fichier_eleve(action: str) -> Path:
    """Un fichier d'état par genre d'action : elles tournent en parallèle."""
    return FICHIER_ELEVE if action == "securite" else FICHIER_ELEVE.with_stem(f"{FICHIER_ELEVE.stem}_{action}")


def etat_eleve(action: str = "securite") -> dict | None:
    """Dernière action élevée (réparations longues à part). Commencée avant le démarrage de Windows et jamais finie = interrompue."""
    d = _lire(fichier_eleve(action), None)
    if not isinstance(d, dict):
        return None
    if d.get("etat") in ("attente_uac", "en_cours") and str(d.get("date", "")) < datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M"):
        d.update(etat="echec", detail="Interrompue par l'arrêt du PC.")
    elif d.get("etat") == "attente_uac" and str(d.get("date", "")) < (datetime.now() - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M"):
        d.update(etat="echec", detail="Fenêtre Windows jamais acceptée : rien n'a été fait.")
    elif d.get("etat") == "en_cours" and isinstance(d.get("pid"), int) and not psutil.pid_exists(d["pid"]):
        # script disparu sans rendre compte ici : son résultat est peut-être dans l'historique des corrections
        fait = next((h for h in reversed(securite_pc.historique()) if h["code"] in securite_pc.LONGUES and str(h.get("date", "")) >= str(d.get("debut") or d["date"])), None)
        d.update(etat="ok" if fait and fait.get("ok") else "echec", detail=f"{fait['libelle']} : {fait.get('detail') or 'terminé'}" if fait else "Le programme s'est arrêté sans donner de résultat.",
                 date=fait["date"] if fait else _maintenant())
        config.ecrire_atomique(fichier_eleve(action), json.dumps(d))         # retenu : l'heure de fin ne bouge plus
    return d


FICHIER_SUIVI = config.RACINE / "journaux" / "console_pc_reparation.txt"
SUIVI: dict = {"t": 0.0, "cle": None, "res": {}}


def lire_suivi(brut: bytes) -> tuple[list[str], float | None]:
    """Sortie de chkdsk / DISM / sfc -> (dernières lignes, avancement en % ou None). sfc écrit en UTF-16, les autres en page de code DOS."""
    texte = brut.decode("utf-16-le" if brut.count(b"\0") > len(brut) / 4 else "cp850", errors="replace")
    lignes = [l.strip() for l in re.split(r"[\r\n]+", texte.replace("\0", "")) if l.strip()]
    uniques = [l for i, l in enumerate(lignes) if i + 1 == len(lignes) or re.sub(r"[\d.,=%\[\] ]+", "", l) != re.sub(r"[\d.,=%\[\] ]+", "", lignes[i + 1])]       # une progression = sa dernière valeur
    pct = next((float(m[-1].replace(",", ".")) for l in reversed(uniques) if (m := re.findall(r"(\d{1,3}(?:[.,]\d+)?)\s*%", l))), None)
    return uniques[-10:], pct


async def suivi_reparation() -> dict | None:
    """Mini-console : où en est la réparation longue, et peut-on marquer les erreurs comme traitées ?"""
    e = etat_eleve("maintenance")
    if not e:
        return None
    actif = e.get("etat") in ("attente_uac", "en_cours")
    if not actif and sup.traites().get("disque", "") >= str(e.get("date")):          # déjà marquée comme traitée : plus rien à montrer
        return None
    debut, r = str(e.get("debut") or e.get("date") or ""), dict(e)
    lettre = (re.search(r"\b([A-Z]):", str(e.get("lecteur") or e.get("detail") or "")) or [None, None])[1]
    r.update(actif=actif, debut=debut, lignes=[], pct=None)
    try:
        if actif and e.get("arretable") and FICHIER_SUIVI.stat().st_mtime >= datetime.strptime(debut, "%Y-%m-%d %H:%M").timestamp():
            r["lignes"], r["pct"] = lire_suivi(FICHIER_SUIVI.read_bytes()[-20000:])
    except (OSError, ValueError):
        pass
    depuis = debut if actif else str(e.get("date"))
    if lettre and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d", depuis):
        if time.time() - SUIVI["t"] > (8 if actif else 60) or SUIVI["cle"] != (depuis, lettre):
            SUIVI.update(t=time.time(), cle=(depuis, lettre))
            try:
                SUIVI["res"] = json.loads(await _ps(
                    f"$n = @(Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='disk'; Id=7; StartTime=[datetime]::ParseExact('{depuis}','yyyy-MM-dd HH:mm',$null)}}).Count; "
                    f"$p = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk | Where-Object Name -match '{lettre}:' | Select-Object -First 1; "
                    "@{ erreurs = $n; occupe = 100 - [int]$p.PercentIdleTime; octets = [long]$p.DiskBytesPersec } | ConvertTo-Json -Compress", 25))
            except (ValueError, RuntimeError, OSError):
                SUIVI["res"] = {}
        x = SUIVI["res"]
        r.update(lettre=lettre, erreurs=x.get("erreurs"), occupe=x.get("occupe"), mo_s=round(x["octets"] / 1024**2, 1) if "octets" in x else None)
    n = r.get("erreurs") or 0
    if actif:
        bloque = (r.get("occupe") or 0) > 90 and (r.get("mo_s") or 0) < 1 and n > 20
        r.update(acquittable=False, conseil=(f"Le disque {lettre}: bute sur des zones abîmées ({n} erreurs depuis le début) et n'avance presque plus : ça peut durer des heures. "
                                             "Mieux vaut arrêter, copier tes fichiers importants, puis remplacer le disque." if bloque else
                                             "Ça avance. Pas encore à marquer comme traité : attends la fin."), bloque=bloque)
    else:
        r.update(acquittable=True, bloque=n > 0, conseil=f"Fini, mais {n} nouvelle(s) erreur(s) depuis : le disque continue de lâcher, sauvegarde-le et remplace-le." if n
                 else "Fini et aucune nouvelle erreur : tu peux marquer comme traité." if e.get("etat") == "ok" else "Pas allée au bout. Tu peux marquer comme traité, ou relancer plus tard.")
    return r


def occupee(action: str) -> str | None:
    """Message d'erreur si une action élevée du même genre est en cours, sinon None."""
    e = etat_eleve(action) or {}
    duree = timedelta(minutes=3) if e.get("etat") == "attente_uac" else timedelta(hours=12 if action == "maintenance" else 2)
    if e.get("etat") in ("attente_uac", "en_cours") and e.get("date", "") >= (datetime.now() - duree).strftime("%Y-%m-%d %H:%M"):
        return f"Déjà en cours : {e.get('detail') or 'une action avec droits administrateur'}."
    return None


# ------------------------------------------------------------------ nettoyage et démarrage
def _taille(dossier: Path, budget_s: float = 8.0, plus_vieux_que: float | None = None) -> tuple[int, int]:
    """(octets, fichiers), en s'arrêtant après budget_s secondes (gros dossiers)."""
    total = n = 0
    fin = time.time() + budget_s
    for racine, _, fichiers in os.walk(dossier, onerror=lambda e: None):
        for f in fichiers:
            try:
                st = os.stat(os.path.join(racine, f))
            except OSError:
                continue
            if plus_vieux_que is None or st.st_mtime < plus_vieux_que:
                total += st.st_size
                n += 1
        if time.time() > fin:
            break
    return total, n


def nettoyage() -> dict:
    profil = Path(os.environ["USERPROFILE"])
    temp = Path(os.environ.get("TEMP", profil / "AppData" / "Local" / "Temp"))
    systeme = os.environ.get("SystemDrive", "C:") + "/"
    vieux = time.time() - 7 * 86400
    t_vieux, n_vieux = _taille(temp, 10, vieux)
    espaces = [{"nom": "Fichiers temporaires de plus de 7 jours", "chemin": str(temp), "go": round(t_vieux / 1024**3, 2), "fichiers": n_vieux, "action": "temp"}]
    for nom, chemin in (("Téléchargements", profil / "Downloads"), ("Corbeille", Path(systeme + "$Recycle.Bin")),
                        ("Disque virtuel de Docker (WSL)", Path(os.environ.get("LOCALAPPDATA", "")) / "Docker" / "wsl"), ("Ancien Windows (Windows.old)", Path(systeme + "Windows.old"))):
        if chemin.exists():
            t, n = _taille(chemin, 6)
            espaces.append({"nom": nom, "chemin": str(chemin), "go": round(t / 1024**3, 2), "fichiers": n,
                            "conseil": {"Disque virtuel de Docker (WSL)": "se compacte avec install\\compacter_docker.ps1 (l'IA doit être arrêtée)" if materiel_pc.IA_LOCALE else "« docker system prune » libère ce qui ne sert plus",
                                        "Ancien Windows (Windows.old)": "supprimable avec « Nettoyage de disque » de Windows (Nettoyer les fichiers système)",
                                        "Corbeille": "vide-la depuis le bureau si rien ne doit être récupéré"}.get(nom)})
    return {"espaces": espaces, "date": _maintenant()}


def vider_temp() -> dict:
    """Seulement le dossier temporaire de l'utilisateur, seulement les fichiers de plus de 7 jours ; un fichier ouvert est simplement ignoré."""
    temp = Path(os.environ["TEMP"])
    vieux = time.time() - 7 * 86400
    liberes = n = 0
    for racine, dossiers, fichiers in os.walk(temp, topdown=False, onerror=lambda e: None):
        for f in fichiers:
            chemin = os.path.join(racine, f)
            try:
                st = os.lstat(chemin)
                if st.st_mtime < vieux:
                    os.remove(chemin)
                    liberes += st.st_size
                    n += 1
            except OSError:
                continue
        for d in dossiers:
            try:
                os.rmdir(os.path.join(racine, d))             # uniquement s'il est devenu vide
            except OSError:
                pass
    return {"fichiers": n, "go": round(liberes / 1024**3, 2)}


# ------------------------------------------------------------------ score sur 100 : chaque point perdu dit comment le regagner
CRITERES_SCORE = [("Antivirus", "securite"), ("Pare-feu", "securite"), ("Contrôle de compte (UAC)", "securite"), ("Failles exploitées", "securite"),
                  ("Windows Update", "maj"), ("Logiciels à jour", "maj"), ("Pilote NVIDIA", "maj"), ("BIOS", "maj"), ("Recherche de mises à jour", "maj"),
                  ("Pilotes", "materiel"), ("Santé des disques", "materiel"), ("Place sur les lecteurs", "disques"), ("Températures", "capteurs"), ("Réglages de sécurité", "securite")] + sup.CRITERES_SUPERVISION


PLAFOND_URGENT = 60
ORDRE_URGENCE = ("urgent", "important", "confort")


def urgence(cle: str, disque_mourant: bool) -> str:
    """urgent : données ou PC en danger ; confort : le PC marche très bien sans ; important : le reste."""
    if cle in ("failles", "antivirus_off", "temps_reel_off", "pare_feu_off", "secu:rat") or cle.startswith(("disque_sante:", "disque_panne:")) or (cle == "journal:disque" and disque_mourant):
        return "urgent"
    return "confort" if cle in ("pilotes_anciens", "nvidia", "bios", "internet_lent") else "important"


def score(inv: dict | None, maj: dict | None, d: dict | None, journal: dict | None = None, internet: dict | None = None, constats: list | None = None) -> dict:
    """Trois scores sur 100 (matériel, logiciel, global = moyenne des deux) ; seuils de température, d'usure et de place réglables (supervision_pc)."""
    s_ = sup.seuils()
    pertes: list[dict] = []
    def perdre(points, categorie, texte, critere, onglet, cle):
        if points > 0:
            pertes.append({"points": round(points), "categorie": categorie, "texte": texte, "critere": critere, "onglet": onglet, "cle": cle})
    if inv:
        s = inv.get("securite") or {}
        autre = s.get("autre_antivirus")               # un autre antivirus actif remplace Defender : rien à reprocher à celui-ci
        if s.get("antivirus") is False and not autre:
            perdre(20, "sécurité", "Antivirus Microsoft Defender désactivé : réactive-le (Sécurité Windows).", "Antivirus", "securite", "antivirus_off")
        if s.get("temps_reel") is False and not autre:
            perdre(10, "sécurité", "Protection en temps réel de Defender coupée : réactive-la.", "Antivirus", "securite", "temps_reel_off")
        if (s.get("signatures_jours") or 0) > 3 and not autre:
            perdre(5, "sécurité", f"Signatures antivirus vieilles de {s['signatures_jours']} jours : lance Windows Update.", "Antivirus", "securite", "signatures")
        off = [p["profil"] for p in s.get("pare_feu") or [] if not p.get("actif")]
        perdre(min(20, 10 * len(off)), "sécurité", f"Pare-feu désactivé ({', '.join(off)}) : réactive-le.", "Pare-feu", "securite", "pare_feu_off")
        if s.get("uac") is False:
            perdre(5, "sécurité", "Contrôle de compte d'utilisateur (UAC) désactivé : réactive-le.", "Contrôle de compte (UAC)", "securite", "uac_off")
        for disque in inv.get("disques") or []:
            if disque.get("sante") and disque["sante"] not in ("Healthy", "Unknown"):        # inconnu : certaines clés USB et grappes RAID
                perdre(15, "matériel", f"Disque « {disque['nom']} » signalé {disque['sante']} par Windows : sauvegarde son contenu et prévois son remplacement.", "Santé des disques", "materiel", f"disque_sante:{disque['nom']}")
        for v in inv.get("volumes") or []:
            if v["pct"] >= s_["disque_plein_pct"]:
                perdre(4, "logiciel", f"Lecteur {v['lecteur']} plein à {v['pct']} % ({v['libre_go']} Go libres) : fais de la place (onglet Nettoyage).", "Place sur les lecteurs", "nettoyage", f"lecteur_plein:{v['lecteur']}")
        anciens = [p for p in acquits_pc.annoter_pilotes(inv.get("pilotes") or [], (maj or {}).get("pilotes_wu")) if p.get("ancien") and p["suivi"] != "acquitte"]
        perdre(min(2, len(anciens)), "mises à jour", f"{len(anciens)} pilote(s) de plus de 2 ans : mets-les à jour ou acquitte-les (onglet Matériel).", "Pilotes", "materiel", "pilotes_anciens")
    if maj:
        logiciels = maj.get("logiciels") or []
        perdre(min(12, len(logiciels) * 0.75), "mises à jour", f"{len(logiciels)} logiciel(s) pas à jour : « Tout mettre à jour » (onglet Mises à jour).", "Logiciels à jour", "maj", "logiciels")
        wu = maj.get("windows") or []
        secu = [u for u in wu if u.get("securite")]
        perdre(min(15, 5 * len(secu) + 1 * (len(wu) - len(secu))), "sécurité" if secu else "mises à jour",
               f"{len(wu)} mise(s) à jour Windows en attente{' dont ' + str(len(secu)) + ' de sécurité' if secu else ''} : installe-les.", "Windows Update", "maj", "windows_update")
        failles = maj.get("failles") or []
        perdre(min(20, 7 * len({f['logiciel'] for f in failles})), "sécurité", f"Faille(s) activement exploitée(s) connue(s) sur {len({f['logiciel'] for f in failles})} logiciel(s) installé(s) : mets-les à jour en priorité.", "Failles exploitées", "securite", "failles")
        if (maj.get("nvidia") or {}).get("a_jour") is False:
            perdre(2, "mises à jour", f"Pilote NVIDIA {maj['nvidia']['installe']} → {maj['nvidia']['disponible']} disponible.", "Pilote NVIDIA", "maj", "nvidia")
        if (maj.get("bios") or {}).get("a_jour") is False:
            perdre(1, "mises à jour", f"BIOS {maj['bios']['installe']} → {maj['bios']['disponible']} disponible (à faire toi-même, voir l'onglet Mises à jour).", "BIOS", "maj", "bios")
        age = (datetime.now() - datetime.strptime(maj["date"][:10], "%Y-%m-%d")).days if maj.get("date") else 99
        if age > 7:
            perdre(5, "mises à jour", f"Dernière recherche de mises à jour il y a {age} jours : relance-la.", "Recherche de mises à jour", "maj", "recherche")
    else:
        perdre(10, "mises à jour", "Aucune recherche de mises à jour encore faite : lance-la.", "Recherche de mises à jour", "maj", "recherche")
    if d:
        if (d.get("gpu_c") or 0) >= s_["gpu_c"]:
            perdre(5, "matériel", f"Carte graphique à {d['gpu_c']:.0f} °C : vérifie la ventilation et la poussière.", "Températures", "capteurs", "gpu_chaud")
        if (d.get("cpu_c") or 0) >= s_["cpu_c"]:
            perdre(5, "matériel", f"Processeur à {d['cpu_c']:.0f} °C : vérifie le refroidissement.", "Températures", "capteurs", "cpu_chaud")
        for disque in ((d.get("capteurs") or {}).get("disques") or []):
            if disque.get("vie_pct") is not None and disque["vie_pct"] < s_["ssd_vie_pct"]:
                perdre(8, "matériel", f"SSD « {disque['nom']} » usé ({disque['vie_pct']:.0f} % de vie restante) : prévois son remplacement.", "Santé des disques", "materiel", f"ssd_use:{disque['nom']}")
            if (disque.get("temp_c") or 0) >= s_["disque_c"]:
                perdre(3, "matériel", f"Disque « {disque['nom']} » à {disque['temp_c']:.0f} °C.", "Températures", "capteurs", f"disque_chaud:{disque['nom']}")
    avis = disques_pc.avis((inv or {}).get("disques") or [], journal)
    # Disque mourant acquitté (« je sais, je m'en occupe ») : ni ses points ni le blocage de la note ; il reste affiché dans l'onglet Disques.
    for i, r in acquits_pc.disques_acquittes(avis).items():
        avis[i]["acquitte"] = r["date"]
    pertes += sup.pertes_supervision(journal, internet, d, s_) + securite_pc.pertes(constats) + disques_pc.pertes(avis)
    pannes = {p["cle"].replace("disque_panne:", "disque_sante:") for p in pertes if p["cle"].startswith("disque_panne:")}
    pertes = [p for p in pertes if p["cle"] not in pannes]               # un disque mourant = une seule ligne (la plus précise), pas deux
    sains = {a["nom"] for a in avis.values() if not a.get("acquitte") and a["niveau"] in ("critique", "surveiller")}
    acquittes = {a["nom"] for a in avis.values() if a.get("acquitte")} - sains
    pertes = [p for p in pertes if not (p["cle"].startswith(("disque_panne:", "disque_sante:", "disque_use:", "ssd_use:")) and p["cle"].split(":", 1)[1] in acquittes)]
    g = next((x for x in (journal or {}).get("categories", []) if x["categorie"] == "disque"), None)
    if g and acquittes:          # erreurs du journal : seule la part des disques NON acquittés compte encore
        total = sum(o["fois"] for o in g.get("objets") or []) or 1
        reste = sum(o["fois"] for o in g.get("objets") or [] if o["nom"] not in {f"Disque n°{i}" for i, a in avis.items() if a.get("acquitte")})
        _l, _m, par_evenement, plafond, _c = sup.CATEGORIES["disque"]
        for p in pertes:
            if p["cle"] == "journal:disque":
                p["points"] = min(plafond, round(par_evenement * g.get("nouveaux", g["nombre"]) * reste / total))
        pertes = [p for p in pertes if p["points"] > 0]
    solutions_pc.ajouter(pertes, journal, constats)
    disque_mourant = any(a["niveau"] == "critique" and not a.get("acquitte") for a in avis.values())
    for p in pertes:
        p["urgence"] = urgence(p["cle"], disque_mourant)
    total = sup.trois_scores(pertes)
    if total["score"] > PLAFOND_URGENT and any(p["urgence"] == "urgent" for p in pertes):      # un PC en danger n'est jamais « bon », même si tout le reste est parfait
        total.update(score=PLAFOND_URGENT, niveau=sup.niveau(PLAFOND_URGENT), plafond=PLAFOND_URGENT)
    return {**total, "avis_disques": avis, "pertes": sorted(pertes, key=lambda p: (ORDRE_URGENCE.index(p["urgence"]), -p["points"])),
            # Détail cliquable dans Monitoring PC : chaque critère vérifié, ses points perdus et l'onglet où agir.
            "criteres": [{"nom": nom, "onglet": onglet, "perdu": sum(p["points"] for p in pertes if p["critere"] == nom)} for nom, onglet in CRITERES_SCORE]}


def resume_pour_brief() -> list[tuple[str, str]]:
    """Recommandations pour le brief quotidien (niveau, texte), depuis la dernière recherche et les alertes : rien n'est lancé."""
    recos = []
    maj = lire_maj()
    if isinstance(maj, dict):
        failles = maj.get("failles") or []
        if failles:
            recos.append(("haute", f"Monitoring PC : faille activement exploitée connue sur {', '.join(sorted({f['logiciel'] for f in failles})[:4])} — mets à jour (onglet Mises à jour)."))
        secu = [u for u in maj.get("windows") or [] if u.get("securite")]
        if secu:
            recos.append(("haute" if len(secu) > 1 else "moyenne", f"Monitoring PC : {len(secu)} mise(s) à jour de sécurité Windows en attente."))
        n = len(maj.get("logiciels") or [])
        if n:
            recos.append(("info", f"Monitoring PC : {n} logiciel(s) à mettre à jour (recherche du {maj.get('date', '?')})."))
        for cle, nom in (("nvidia", "Pilote NVIDIA"), ("bios", "BIOS")):
            x = maj.get(cle) or {}
            if x.get("a_jour") is False:
                recos.append(("info", f"Monitoring PC : {nom} {x.get('installe')} → {x.get('disponible')} disponible."))
    for i in sup.incidents(jours=1):                     # incidents des dernières 24 h (fichier : marche aussi quand c'est l'application à part qui mesure)
        recos.append(("haute" if i["niveau"] == "grave" else "moyenne", f"Monitoring PC ({i['debut']}) : {i['titre']} — {i['detail']}"))
    return recos


# ------------------------------------------------------------------ routes (/pc et /api/pc/…, permission infra_modifier : voir admin.ROUTES_PERMISSIONS)
TACHES: dict = {}


def enregistrer_routes(app: web.Application, ctrl, page_avec_nonce) -> None:
    def demarrer_tache(nom: str, coro_fabrique, utilisateur: str, libelle: str) -> web.Response:
        t = TACHES.get(nom)
        if t and t.get("en_cours"):
            return web.json_response({"erreur": "Déjà en cours."}, status=409)
        etat = {"en_cours": True, "debut": _maintenant(), "fin": None, "phase": "", "etapes": [], "erreur": None}
        TACHES[nom] = etat

        async def executer():
            try:
                await coro_fabrique(etat)
            except Exception as err:
                log.exception("Monitoring PC : %s", libelle)
                etat["erreur"] = f"{err.__class__.__name__} : {str(err)[:300]}"
            etat.update(en_cours=False, fin=_maintenant(), phase="")
            config.journaliser_action(utilisateur, f"Monitoring PC : {libelle}" + (" (échec)" if etat["erreur"] or any(not e["ok"] for e in etat["etapes"]) else ""))
        import fond
        fond.lancer(executer())
        return web.json_response({"ok": True})

    async def get_page(requete):
        return page_avec_nonce(PAGE.read_text(encoding="utf-8"))

    async def get_etat(requete):
        maj = lire_maj()
        d = await direct(detail=True)
        try:
            inv = await inventaire()
        except Exception as err:
            inv = None
            log.info("Monitoring PC : inventaire indisponible (%s)", err)
        import fond
        if a_relire(maj):
            fond.lancer(relire_apres_action())
        if sup.JOURNAL["donnees"] is None and not sup.JOURNAL["en_cours"]:
            fond.lancer(sup.lire_journal(_ps))             # première lecture (quelques secondes) : la page l'affichera au rafraîchissement suivant
        if not securite_pc.ANALYSE["en_cours"] and (securite_pc.ANALYSE["constats"] is None or time.time() - securite_pc.ANALYSE["t"] > 1800
                                                     or _analyse_perimee()):
            securite_pc.ANALYSE["eleve_vu"] = (etat_eleve() or {}).get("date")
            fond.lancer(securite_pc.analyser(_ps, forcer=True))
        journal, constats = sup.JOURNAL["donnees"], securite_pc.ANALYSE["constats"]
        if journal:
            journal = {**journal, "categories": [{**g, "solution": solutions_pc.sans_traiter(s) if not g["nouveaux"] else s} for g in journal["categories"]
                                                    for s in [solutions_pc.pour(f"journal:{g['categorie']}", journal, constats)]]}
        reseau = {"cartes": sup.cartes_reseau()}
        if inv:
            inv = {**inv, "pilotes": acquits_pc.annoter_pilotes(inv.get("pilotes") or [], (maj or {}).get("pilotes_wu"))}
        note = score(inv, maj, d, journal, d.get("internet"), constats)
        eleves = [e for a in ACTIONS_ELEVEES if a != "maintenance" and (e := etat_eleve(a))]
        for e in eleves:
            if e.get("etat") == "ok" and e.get("action") in ("windows_update", "nvidia", "pilotes"):
                bilan_pc.ajouter_fait(f"{ACTIONS_ELEVEES[e['action']]} : {e.get('detail') or 'terminée'}", e.get("date"))
        if inv and journal and constats is not None:
            bilan_pc.noter(note)
        smart = disques_pc.lire()
        return web.json_response({"inventaire": inv, "maj": maj, "direct": d, "score": note, "taches": TACHES,
                                  "smart": {"date": smart["date"], "a_relire": disques_pc.a_relire(smart)},
                                  "accueil": DANS_APP and not materiel_pc.IA_LOCALE and not FICHIER_ACCUEIL.exists() and not FICHIER_MAJ.exists(),
                                  "eleves": eleves, "maintenance": etat_eleve("maintenance"), "journal": journal, "reseau": reseau, "lecteurs": sup.lecteurs(), "seuils": sup.description_seuils(),
                                  "incidents": sup.incidents(30)[:200], "ouverts": list(sup.OUVERTS), "application": DANS_APP, "ia_locale": materiel_pc.IA_LOCALE, "application_maj": maj_app.etat() if DANS_APP else None, "page": PAGE.stat().st_mtime,
                                  "securite": {"constats": constats, "date": securite_pc.ANALYSE.get("date"), "en_cours": securite_pc.ANALYSE["en_cours"],
                                               "regles": securite_pc.regles_tierces(securite_pc.ANALYSE["brut"]), "historique": [{**h, "i": i} for i, h in enumerate(securite_pc.historique())][-30:]},
                                  "demarrage": await asyncio.to_thread(demarrage_pc.liste),
                                  "ventilation": {**ventilateurs.reglage(), "modes": {k: {"libelle": v["libelle"], "detail": v["detail"]} for k, v in ventilateurs.MODES.items()},
                                                  "pilotes": ventilateurs.DERNIER}})

    async def get_bilan(requete):
        mesures = _lire(FICHIER_HISTO, [])
        return web.json_response(bilan_pc.bilan(sup.incidents(30), mesures if isinstance(mesures, list) else [], securite_pc.historique()))

    async def get_rapport(requete):
        try:
            inv = await inventaire()
        except Exception:                  # un rapport doit pouvoir partir même quand l'inventaire est en panne
            inv = None
        eleves = [e for a in ACTIONS_ELEVEES if (e := etat_eleve(a))]
        version = (maj_app.installee() or {}).get("version")
        return web.json_response({"texte": await asyncio.to_thread(rapport_pc.rapport, inv, lire_maj(), eleves, version, bool(ETAT["capteurs"]))})

    async def post_accueil(requete):
        config.ecrire_atomique(FICHIER_ACCUEIL, json.dumps({"vu": _maintenant()}))
        return web.json_response({"ok": True})

    async def post_traiter(requete):
        corps = await requete.json()
        try:
            sup.traiter(corps.get("categorie") if isinstance(corps, dict) else None)
        except ValueError as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], f"Monitoring PC : journal « {corps['categorie']} » marqué traité")
        return web.json_response({"ok": True, "message": "Marqué comme traité : seuls les nouveaux événements compteront."})

    async def post_securite_analyser(requete):
        await securite_pc.analyser(_ps, forcer=True)
        return web.json_response({"ok": True})

    async def post_securite_corriger(requete):
        corps = await requete.json()
        try:
            corrections = securite_pc.retrouver(corps.get("ids") if isinstance(corps, dict) else None)
        except ValueError as err:
            return web.json_response({"erreur": str(err)}, status=400)
        lots = {a: [c for c in corrections if (c["code"] in securite_pc.LONGUES) == (a == "maintenance")] for a in ("securite", "maintenance")}
        lots = {a: l for a, l in lots.items() if l}
        for a in lots:
            if err := occupee(a):
                return web.json_response({"erreur": err}, status=409)
        for a, l in lots.items():
            securite_pc.preparer(l, a)
            await lancer_eleve(a)
        config.journaliser_action(requete["utilisateur"], "Monitoring PC : corrections (fenêtre UAC)", ", ".join(c["libelle"] for c in corrections)[:300])
        return web.json_response({"ok": True, "message": "Accepte la fenêtre Windows (UAC) sur le PC."})

    async def get_maintenance(requete):
        return web.json_response(await suivi_reparation())

    async def post_maintenance_arreter(requete):
        config.ecrire_atomique(FICHIER_ARRET, json.dumps({"date": _maintenant()}))
        config.journaliser_action(requete["utilisateur"], "Monitoring PC : arrêt de la réparation demandé")
        return web.json_response({"ok": True, "message": "Arrêt demandé : effectif en quelques secondes."})

    async def post_demarrage(requete):
        corps = await requete.json()
        if not isinstance(corps, dict) or not isinstance(corps.get("id"), str) or not isinstance(corps.get("actif"), bool):
            return web.json_response({"erreur": "Requête invalide."}, status=400)
        try:
            e = await asyncio.to_thread(demarrage_pc.retrouver, corps["id"])
            if e["portee"] == "compte":
                await asyncio.to_thread(demarrage_pc.basculer_compte, corps["id"], corps["actif"])
                message = f"« {e['nom']} » {'réactivé' if corps['actif'] else 'désactivé'} au démarrage."
            elif err := occupee("securite"):
                return web.json_response({"erreur": err}, status=409)
            else:
                securite_pc.preparer([{"code": "demarrage_basculer", "cible": {"id": corps["id"], "actif": corps["actif"]},
                                       "libelle": f"{'Réactiver' if corps['actif'] else 'Désactiver'} « {e['nom']} » au démarrage"}])
                await lancer_eleve("securite")
                message = "Accepte la fenêtre Windows (UAC) sur le PC."
        except (ValueError, OSError) as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], f"Monitoring PC : démarrage, {e['nom']} -> {'activé' if corps['actif'] else 'désactivé'}")
        return web.json_response({"ok": True, "message": message})

    async def post_demarrage_supprimer(requete):
        corps = await requete.json()
        try:
            nom = await asyncio.to_thread(demarrage_pc.supprimer, str(corps.get("id")) if isinstance(corps, dict) else "")
        except (ValueError, OSError) as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], f"Monitoring PC : ligne de démarrage « {nom} » supprimée")
        return web.json_response({"ok": True, "message": f"« {nom} » retiré du démarrage."})

    async def post_demarrage_traces(requete):
        n = await asyncio.to_thread(demarrage_pc.effacer_traces)
        config.journaliser_action(requete["utilisateur"], "Monitoring PC : traces de démarrage effacées", str(n))
        return web.json_response({"ok": True, "message": f"{n} trace(s) effacée(s)."})

    async def post_ventilation(requete):
        try:
            r = ventilateurs.enregistrer(await requete.json())
        except ValueError as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], f"Monitoring PC : ventilation en mode {r['mode']}")
        return web.json_response({"ok": True, "message": f"Mode {ventilateurs.MODES[r['mode']]['libelle']} : appliqué en quelques secondes.", "ventilation": r})

    async def get_incidents(requete):
        return web.json_response(sup.incidents(90))

    async def post_seuils(requete):
        try:
            s = sup.enregistrer_seuils(await requete.json())
        except ValueError as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], "Monitoring PC : seuils d'alerte modifiés")
        return web.json_response({"ok": True, "seuils": s})

    async def post_journal(requete):
        sup.JOURNAL["t"] = 0.0
        return web.json_response(await sup.lire_journal(_ps) or {})

    async def get_direct(requete):
        return web.json_response(await direct(detail=True))

    async def get_reseau(requete):
        """Programmes connectés et débit de chacun : demandé toutes les 3 s tant que l'onglet Réseau est ouvert (l'écoute s'arrête ensuite seule)."""
        import fond
        debit = debit_pc.mesurer(fond.lancer)
        if debit["etat"] == "refus" and (etat_eleve("acces") or {}).get("etat") == "ok":
            debit["etat"] = "erreur" if debit_pc.dans_le_groupe() else "reconnexion"
        return web.json_response({"debit": debit["etat"], "connectes": await asyncio.to_thread(sup.programmes_connectes, debit["debits"])})

    async def get_journaux(requete):
        return web.json_response(await journaux_pc.lister(_ps))

    async def get_journaux_lire(requete):
        q = requete.query
        try:
            return web.json_response(await journaux_pc.lire(_ps, q.get("nom", journaux_pc.TOUS), int(q.get("jours", "7")), q.get("tout") == "1"))
        except (ValueError, RuntimeError) as err:
            return web.json_response({"erreur": str(err)}, status=400)

    async def get_historique(requete):
        return web.json_response(historique(requete.query.get("periode", "1h"), await trous_pc.evenements(_ps)))

    async def post_inventaire(requete):
        return web.json_response(await inventaire(rafraichir=True))

    async def post_rechercher(requete):
        return demarrer_tache("recherche", rechercher, requete["utilisateur"], "recherche des mises à jour")

    async def post_rechercher_failles(requete):
        return demarrer_tache("recherche", rechercher_failles, requete["utilisateur"], "recherche des mises à jour des logiciels avec faille")

    async def post_maj_ignorer(requete):
        corps = await requete.json()
        if not isinstance(corps, dict) or not isinstance(corps.get("id"), str) or not isinstance(corps.get("ignorer"), bool):
            return web.json_response({"erreur": "Requête invalide."}, status=400)
        try:
            p = ignorer_maj(corps["id"], corps["ignorer"])
        except ValueError as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], f"Monitoring PC : mise à jour de {p['nom']} {'ignorée' if corps['ignorer'] else 'rétablie'}")
        return web.json_response({"ok": True, "message": f"{p['nom']} : ignoré jusqu'à la prochaine version." if corps["ignorer"] else f"{p['nom']} : de nouveau proposé."})

    async def post_acquitter(requete):
        corps = await requete.json()
        if not isinstance(corps, dict) or corps.get("genre") not in ("pilote", "faille", "disque") or not isinstance(corps.get("nom"), str) or not isinstance(corps.get("oui"), bool):
            return web.json_response({"erreur": "Requête invalide."}, status=400)
        try:
            brut = _lire(FICHIER_MAJ, {}) or {}
            pilotes = acquits_pc.annoter_pilotes((await inventaire())["pilotes"], brut.get("pilotes_wu")) if corps["genre"] == "pilote" else []
            avis = disques_pc.avis((await inventaire())["disques"], sup.JOURNAL["donnees"]) if corps["genre"] == "disque" else None
            noms = acquits_pc.acquitter(corps["genre"], corps["nom"], corps["oui"], pilotes, brut.get("failles") or [], avis)
        except (ValueError, RuntimeError) as err:
            return web.json_response({"erreur": str(err)}, status=400)
        config.journaliser_action(requete["utilisateur"], f"Monitoring PC : {'acquitté' if corps['oui'] else 'remis à traiter'}", ", ".join(noms)[:300])
        return web.json_response({"ok": True, "message": f"{len(noms)} élément(s) {'acquitté(s)' if corps['oui'] else 'remis à traiter'}."})

    async def post_installer(requete):
        corps = await requete.json()
        if not isinstance(corps, dict):
            return web.json_response({"erreur": "Requête invalide."}, status=400)
        type_ = corps.get("type")
        if type_ == "winget":
            maj = lire_maj() or {}
            connus = {p["id"]: p for p in maj.get("logiciels") or []}
            ids = corps.get("ids")
            if ids == "tout":
                ids = [i for i, p in connus.items() if not p.get("sensible")]
            if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i in connus for i in ids):    # seulement des identifiants trouvés par la recherche
                return web.json_response({"erreur": "Logiciel inconnu : relance la recherche des mises à jour."}, status=400)
            t = TACHES.get("installation", {})
            if t.get("en_cours"):                # déjà en train : on ajoute à la file
                nouveaux = [i for i in ids if i not in t["file"] and i not in t["actifs"]]
                t["file"] += nouveaux
                return web.json_response({"ok": True, "message": f"{len(nouveaux)} ajouté(s) à la file." if nouveaux else "Déjà dans la file."})
            return demarrer_tache("installation", lambda etat: maj_winget(ids, etat), requete["utilisateur"], f"mise à jour de {len(ids)} logiciel(s)")
        if type_ == "office":
            if not OFFICE_C2R.exists():
                return web.json_response({"erreur": "Office Click-to-Run introuvable sur ce PC."}, status=400)
            return demarrer_tache("office", maj_office, requete["utilisateur"], "mise à jour d'Office (Click-to-Run)")
        if type_ == "pilotes":
            connus = {w["id"] for w in (lire_maj() or {}).get("pilotes_wu") or []}
            ids = corps.get("ids")
            if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i in connus for i in ids):
                return web.json_response({"erreur": "Pilote inconnu : relance la recherche des mises à jour."}, status=400)
            if err := occupee("pilotes"):
                return web.json_response({"erreur": err}, status=409)
            config.ecrire_atomique(FICHIER_PILOTES, json.dumps([{"code": "pilote", "id": i} for i in ids]))
            await lancer_eleve("pilotes")
            config.journaliser_action(requete["utilisateur"], f"Monitoring PC : mise à jour de {len(ids)} pilote(s) (fenêtre UAC)")
            return web.json_response({"ok": True, "message": "Accepte la fenêtre Windows (UAC) sur le PC."})
        if type_ in ("windows_update", "nvidia", "capteurs", "disques", "acces"):          # « securite » et « maintenance » : seulement par /securite/corriger
            if err := occupee(type_):
                return web.json_response({"erreur": err}, status=409)
            if type_ == "nvidia" and not FICHIER_NVIDIA.is_file():
                return web.json_response({"erreur": "Pas de pilote NVIDIA à installer : relance la recherche des mises à jour."}, status=400)
            await lancer_eleve(type_)
            config.journaliser_action(requete["utilisateur"], f"Monitoring PC : {ACTIONS_ELEVEES[type_]} (fenêtre UAC)")
            return web.json_response({"ok": True, "message": "Accepte la fenêtre Windows (UAC) sur le PC."})
        return web.json_response({"erreur": "Type inconnu."}, status=400)

    async def get_nettoyage(requete):
        return web.json_response(await asyncio.to_thread(nettoyage))

    async def post_vider_temp(requete):
        r = await asyncio.to_thread(vider_temp)
        config.journaliser_action(requete["utilisateur"], "Monitoring PC : fichiers temporaires vidés", f"{r['fichiers']} fichiers, {r['go']} Go")
        return web.json_response(r)

    app.router.add_get("/pc", get_page)
    app.router.add_get("/api/pc/etat", get_etat)
    app.router.add_get("/api/pc/direct", get_direct)
    app.router.add_get("/api/pc/historique", get_historique)
    app.router.add_get("/api/pc/reseau", get_reseau)
    app.router.add_get("/api/pc/journaux", get_journaux)
    app.router.add_get("/api/pc/journaux/lire", get_journaux_lire)
    app.router.add_post("/api/pc/inventaire", post_inventaire)
    app.router.add_post("/api/pc/rechercher", post_rechercher)
    app.router.add_post("/api/pc/failles/rechercher", post_rechercher_failles)
    app.router.add_post("/api/pc/installer", post_installer)
    app.router.add_post("/api/pc/acquitter", post_acquitter)
    app.router.add_post("/api/pc/maj/ignorer", post_maj_ignorer)
    app.router.add_get("/api/pc/nettoyage", get_nettoyage)
    app.router.add_post("/api/pc/nettoyage/temp", post_vider_temp)
    app.router.add_get("/api/pc/incidents", get_incidents)
    app.router.add_post("/api/pc/seuils", post_seuils)
    app.router.add_post("/api/pc/journal", post_journal)
    app.router.add_post("/api/pc/traiter", post_traiter)
    app.router.add_post("/api/pc/securite/analyser", post_securite_analyser)
    app.router.add_post("/api/pc/securite/corriger", post_securite_corriger)
    app.router.add_get("/api/pc/maintenance", get_maintenance)
    app.router.add_post("/api/pc/maintenance/arreter", post_maintenance_arreter)
    app.router.add_post("/api/pc/demarrage", post_demarrage)
    app.router.add_post("/api/pc/demarrage/supprimer", post_demarrage_supprimer)
    app.router.add_post("/api/pc/demarrage/traces", post_demarrage_traces)
    app.router.add_get("/api/pc/bilan", get_bilan)
    app.router.add_get("/api/pc/rapport", get_rapport)
    app.router.add_post("/api/pc/accueil", post_accueil)
    app.router.add_post("/api/pc/ventilation", post_ventilation)
