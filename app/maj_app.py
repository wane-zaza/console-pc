"""Monitoring PC installé seul : sa propre mise à jour depuis GitHub (rien ne s'installe sans un clic dans la page).

- app/version.json (publié avec le programme) : version et nouveautés. Absent dans le projet IA locale, d'où part la version publiée : on y compare
  seulement (publication/version.json), sans jamais rien remplacer.
- Recherche : le même fichier sur GitHub. Installation : zip de l'étiquette « vX.Y.Z », puis SON installer.ps1 -MiseAJour, qui arrête
  l'application, remplace le programme, vérifie qu'il démarre et remet l'ancienne version en cas d'échec."""
from __future__ import annotations

import asyncio
import io
import json
import logging
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

import aiohttp

import config

DEPOT = "https://github.com/wane-zaza/monitoring-pc"
FICHIER_VERSION = Path(__file__).resolve().parent / "version.json"
FICHIER_PROJET = config.RACINE / "publication" / "version.json"
DOSSIER = config.DOSSIER_DONNEES / "maj_app"
RESULTAT = config.DOSSIER_DONNEES / "console_pc_maj_app.json"          # écrit par installer.ps1 -MiseAJour
TAILLE_MAX = 60 * 1024 * 1024
ETAT = {"disponible": None, "verifie": None, "erreur": None, "telechargement": False, "processus": None}
log = logging.getLogger("maj_app")


def lire_version(texte: str) -> dict | None:
    """Contenu d'un version.json ; None s'il est invalide (il vient d'Internet : rien n'est cru sur parole)."""
    try:
        d = json.loads(texte)
        if not re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", d["version"]):
            return None
        return {"version": d["version"], "nouveautes": [str(n)[:200] for n in d.get("nouveautes", [])][:8]}
    except (ValueError, KeyError, TypeError):
        return None


def installee() -> dict | None:
    try:
        return lire_version((FICHIER_PROJET if projet() else FICHIER_VERSION).read_text(encoding="utf-8"))
    except OSError:
        return None


def projet() -> bool:
    """Lancé depuis le projet IA locale, et non depuis une version installée."""
    return not FICHIER_VERSION.is_file()


def plus_recente(a: str, b: str) -> bool:
    return [int(x) for x in a.split(".")] > [int(x) for x in b.split(".")]


def etat() -> dict | None:
    ici = installee()
    if not ici:
        return None
    dispo, proc = ETAT["disponible"], ETAT["processus"]
    try:
        resultat = json.loads(RESULTAT.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        resultat = None
    return {"version": ici["version"], "disponible": dispo if dispo and not projet() and plus_recente(dispo["version"], ici["version"]) else None,
            "github": dispo and dispo["version"], "verifie": ETAT["verifie"], "erreur": ETAT["erreur"], "projet": projet(),
            "en_cours": ETAT["telechargement"] or bool(proc and proc.poll() is None), "resultat": resultat}


async def _telecharger(url: str, maxi: int) -> bytes:
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=180), trust_env=True) as s:
        async with s.get(url) as r:
            r.raise_for_status()
            morceaux, taille = [], 0
            async for m in r.content.iter_chunked(65536):
                taille += len(m)
                if taille > maxi:
                    raise ValueError("fichier trop gros")
                morceaux.append(m)
            return b"".join(morceaux)


async def verifier() -> None:
    if not installee():
        return
    try:
        trouvee = lire_version((await _telecharger(f"{DEPOT}/raw/main/app/version.json", 65536)).decode("utf-8"))
        if not trouvee:
            raise ValueError("version illisible")
        ETAT.update(disponible=trouvee, verifie=time.strftime("%Y-%m-%d %H:%M"), erreur=None)
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as err:
        ETAT["erreur"] = "GitHub ne répond pas : vérifie ta connexion, puis réessaie."
        log.info("recherche d'une nouvelle version impossible (%s)", err)


async def boucle() -> None:
    await asyncio.sleep(3)
    while not projet():
        await verifier()
        await asyncio.sleep(6 * 3600)


def extraire(contenu: bytes, version: str, dossier: Path) -> Path:
    """Zip de GitHub (un seul dossier à la racine) -> dossier du programme, seulement si c'est bien la version attendue."""
    shutil.rmtree(dossier, ignore_errors=True)
    dossier.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(contenu)) as z:
        if sum(i.file_size for i in z.infolist()) > 3 * TAILLE_MAX:
            raise ValueError("fichier trop gros")
        z.extractall(dossier)
    racines = [d for d in dossier.iterdir() if d.is_dir()]
    if len(racines) != 1:
        raise ValueError("contenu inattendu")
    src = racines[0]
    v = src / "app" / "version.json"
    trouvee = lire_version(v.read_text(encoding="utf-8")) if v.is_file() else None
    if not trouvee or trouvee["version"] != version or not (src / "install" / "installer.ps1").is_file():
        raise ValueError("ce n'est pas la version attendue")
    return src


async def installer() -> None:
    """Télécharge puis lance l'installateur de la nouvelle version (il arrête cette application). ValueError : message pour l'utilisateur."""
    e = etat()
    if not e or not e["disponible"]:
        raise ValueError("Monitoring PC est déjà à jour.")
    if e["en_cours"]:
        raise ValueError("La mise à jour est déjà en cours.")
    version = e["disponible"]["version"]
    ETAT["telechargement"] = True
    try:
        RESULTAT.unlink(missing_ok=True)
        contenu = await _telecharger(f"{DEPOT}/archive/refs/tags/v{version}.zip", TAILLE_MAX)
        src = await asyncio.to_thread(extraire, contenu, version, DOSSIER)
        with open(config.RACINE / "journaux" / "maj_app.log", "ab") as journal:
            ETAT["processus"] = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(src / "install" / "installer.ps1"), "-Dest", str(config.RACINE), "-MiseAJour"],
                cwd=tempfile.gettempdir(), stdin=subprocess.DEVNULL, stdout=journal, stderr=journal,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, zipfile.BadZipFile, ValueError) as err:
        log.warning("mise à jour impossible : %s", err)
        raise ValueError(f"Téléchargement impossible : {str(err) or 'GitHub ne répond pas'}.") from err
    finally:
        ETAT["telechargement"] = False
