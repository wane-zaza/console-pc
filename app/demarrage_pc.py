"""Programmes lancés au démarrage de Windows : liste RÉELLE (registre Run + dossiers Démarrage, pas le cache WMI), état activé/désactivé comme
le Gestionnaire des tâches (clés StartupApproved), et bascule depuis Monitoring PC.

- Entrées de TON compte (HKCU, ton dossier Démarrage) : basculées directement, sans droits administrateur.
- Entrées de la machine (HKLM, dossier Démarrage commun) : basculées par le script élevé (fenêtre UAC), code « demarrage_basculer ».
- Désactiver ne supprime rien (comme le Gestionnaire des tâches) : réactivable d'un clic.
- Traces : marques StartupApproved d'entrées qui n'existent plus (programmes désinstallés ou supprimés) ; nettoyables (ton compte)."""
from __future__ import annotations

import os
import re
import shutil
import struct
import time
import winreg
from pathlib import Path

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROUVE = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
DOUTEUX = re.compile(r"\\(downloads|téléchargements|temp|tmp)\\|\\appdata\\roaming\\[^\\]+\.exe", re.I)
SOURCES = [   # (portée, ruche, clé Run ou dossier, sous-clé StartupApproved)
    ("compte", winreg.HKEY_CURRENT_USER, RUN, "Run"),
    ("machine", winreg.HKEY_LOCAL_MACHINE, RUN, "Run"),
    ("machine", winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32"),
]
DOSSIERS = [("compte", winreg.HKEY_CURRENT_USER, Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
            ("machine", winreg.HKEY_LOCAL_MACHINE, Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup")]


def _valeurs(ruche, cle: str) -> dict:
    try:
        with winreg.OpenKey(ruche, cle) as k:
            res, i = {}, 0
            while True:
                try:
                    nom, val, _ = winreg.EnumValue(k, i)
                except OSError:
                    return res
                res[nom] = val
                i += 1
    except OSError:
        return {}


def _actif(approuve: dict, nom: str) -> bool:
    v = approuve.get(nom)
    return not (isinstance(v, bytes) and v and v[0] & 1)          # 02/06 = activé, 03/07 = désactivé (absent = activé)


def _exe(commande: str) -> str:
    c = os.path.expandvars(str(commande)).strip()
    m = re.match(r'"([^"]+)"', c) or re.match(r"(.+?\.exe)(?:\s|$)", c, re.I) or re.match(r"(\S+)", c)
    return m.group(1) if m else c


def _existe(exe: str) -> bool:
    if re.match(r"[a-z]:\\", exe, re.I):
        return Path(exe).exists() or "\\windowsapps\\" in exe.lower()
    return ":" in exe or shutil.which(exe) is not None                    # shell:AppsFolder… ; sinon un programme du chemin de Windows (rundll32)


def liste() -> dict:
    entrees, traces = [], []
    for portee, ruche, cle, sous in SOURCES:
        approuve = _valeurs(ruche, f"{APPROUVE}\\{sous}")
        run = _valeurs(ruche, cle)
        for nom, cmd in run.items():
            exe = _exe(cmd)
            entrees.append({"id": f"{portee}|{sous}|{nom}", "nom": nom, "commande": str(cmd)[:300], "portee": portee, "actif": _actif(approuve, nom),
                            "existe": (la := _existe(exe)), "supprimable": portee == "compte" and not la, "douteux": bool(DOUTEUX.search(exe))})
        if portee == "compte":
            traces += [{"id": f"{portee}|{sous}|{n}", "nom": n} for n in approuve if n not in run]
    for portee, ruche, dossier in DOSSIERS:
        approuve = _valeurs(ruche, f"{APPROUVE}\\StartupFolder")
        try:
            fichiers = [f for f in dossier.iterdir() if f.is_file() and f.name.lower() != "desktop.ini"]
        except OSError:
            fichiers = []
        for f in fichiers:
            entrees.append({"id": f"{portee}|StartupFolder|{f.name}", "nom": f.stem, "commande": str(f), "portee": portee, "actif": _actif(approuve, f.name),
                            "existe": True, "douteux": bool(DOUTEUX.search(str(f)))})
        if portee == "compte":
            noms = {f.name for f in fichiers}
            traces += [{"id": f"{portee}|StartupFolder|{n}", "nom": n} for n in approuve if n not in noms]
    entrees.sort(key=lambda e: (not e["douteux"], e["existe"], e["nom"].lower()))
    return {"entrees": entrees, "traces": traces}


def _valeur_approuve(actif: bool) -> bytes:
    if actif:
        return bytes([2]) + bytes(11)
    ft = int((time.time() + 11644473600) * 10_000_000)                    # date de désactivation (FILETIME), comme le Gestionnaire des tâches
    return bytes([3, 0, 0, 0]) + struct.pack("<Q", ft)


def retrouver(id_: str) -> dict:
    """Un identifiant de la liste actuelle (jamais un nom choisi par la page) ; ValueError sinon."""
    l = liste()
    e = next((x for x in l["entrees"] if x["id"] == id_), None) or next(({**x, "trace": True} for x in l["traces"] if x["id"] == id_), None)
    if not e:
        raise ValueError("entrée de démarrage inconnue : actualise la liste")
    return e


def basculer_compte(id_: str, actif: bool) -> None:
    """Entrée de ton compte : écrit StartupApproved (HKCU), sans droits administrateur."""
    portee, sous, nom = id_.split("|", 2)
    if portee != "compte":
        raise ValueError("entrée de la machine : passe par la fenêtre UAC")
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, f"{APPROUVE}\\{sous}", 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, nom, 0, winreg.REG_BINARY, _valeur_approuve(actif))


def supprimer(id_: str) -> str:
    """Retire une ligne morte (programme absent) du démarrage de ton compte ; refuse tout le reste. Rend le nom."""
    e = retrouver(id_)
    if not e.get("supprimable"):
        raise ValueError("ce programme existe encore : désactive-le plutôt")
    _, sous, nom = id_.split("|", 2)
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as k:
        winreg.DeleteValue(k, nom)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{APPROUVE}\\{sous}", 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, nom)
    except OSError:
        pass                                                              # jamais désactivée : pas de marque
    return nom


def effacer_traces() -> int:
    n = 0
    for t in liste()["traces"]:
        _, sous, nom = t["id"].split("|", 2)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{APPROUVE}\\{sous}", 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, nom)
                n += 1
        except OSError:
            continue
    return n
