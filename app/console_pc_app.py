"""Monitoring PC en application à part : supervision du PC sans le panneau d'administration et sans connexion.

- Serveur local http://127.0.0.1:8095/pc (jamais sur le réseau). Pas de mot de passe : seuls ce PC et ses programmes y accèdent.
  Protections : hôte vérifié (anti réassociation DNS), toute modification exige l'en-tête X-Console (une page web d'un autre site ne peut pas l'envoyer)
  et une origine locale, CSP à nonce comme le panneau.
- Icône près de l'horloge (flèche ^) : Ouvrir, Arrêter ; notifications Windows des incidents.
- Fenêtre à part (Edge ou Chrome en mode application), bouton « Arrêter Monitoring PC » dans la page.

Lancer : pythonw app\\console_pc_app.py           (démarrage de Windows : icône seulement)
         pythonw app\\console_pc_app.py --ouvrir  (raccourci du Bureau : ouvre aussi la fenêtre ; si elle tourne déjà, ouvre seulement la fenêtre)
Raccourcis : install\\console_pc_raccourcis.ps1"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import winreg
from logging.handlers import RotatingFileHandler
from pathlib import Path

from aiohttp import web

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config                                       # noqa: E402
import console_pc                                   # noqa: E402
import maj_app                                      # noqa: E402
import supervision_pc as sup                        # noqa: E402

PORT = 8095
URL = f"http://127.0.0.1:{PORT}/pc"
HOTES = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ORIGINES = {f"http://{h}" for h in HOTES}
DOSSIER = Path(__file__).resolve().parent
ICONE = DOSSIER / "console_pc.ico"
CSP = ("default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'")
log = logging.getLogger("console_pc_app")


# ------------------------------------------------------------------ fenêtre
def navigateur_defaut() -> str | None:
    """Exécutable du navigateur par défaut de Windows, s'il accepte le mode application (famille Chromium)."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice") as k:
            prog = winreg.QueryValueEx(k, "ProgId")[0]
        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, prog + r"\shell\open\command") as k:
            exe = re.match(r'"?([^"]+?\.exe)', winreg.QueryValueEx(k, "")[0], re.I)
    except OSError:
        return None
    return exe.group(1) if exe and Path(exe.group(1)).name.lower() in ("brave.exe", "chrome.exe", "msedge.exe", "vivaldi.exe") else None


def ouvrir_fenetre() -> None:
    """Une fenêtre à elle, sans onglets ni barre d'adresse : navigateur par défaut s'il sait le faire (Brave, Chrome, Edge…), sinon Edge ou Chrome."""
    candidats = [navigateur_defaut(), shutil.which("msedge"), r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                 shutil.which("chrome"), r"C:\Program Files\Google\Chrome\Application\chrome.exe"]
    for exe in candidats:
        if exe and Path(exe).is_file():
            subprocess.Popen([exe, f"--app={URL}", "--window-size=1440,920"], creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
            return
    import webbrowser
    webbrowser.open(URL)


def deja_lancee() -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def port_pris_par_un_autre() -> bool:
    """Le port répond, mais ce n'est pas Monitoring PC."""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(URL, timeout=10) as r:
            return b"<title>Monitoring PC</title>" not in r.read(4000)
    except (OSError, ValueError):
        return True


# ------------------------------------------------------------------ serveur
@web.middleware
async def securite(requete: web.Request, handler):          # aiohttp passe « handler » par son nom
    if requete.host not in HOTES:
        return web.Response(status=403, text="Hôte refusé.")
    if requete.method not in ("GET", "HEAD"):
        origine = requete.headers.get("Origin")
        if requete.headers.get("X-Console") != "1" or (origine and origine not in ORIGINES):
            return web.json_response({"erreur": "Requête refusée (origine)."}, status=403)
    requete["utilisateur"] = "Monitoring PC"
    try:
        reponse = await handler(requete)
    except json.JSONDecodeError:
        return web.json_response({"erreur": "Requête invalide."}, status=400)
    reponse.headers.setdefault("X-Content-Type-Options", "nosniff")
    reponse.headers.setdefault("Referrer-Policy", "no-referrer")
    reponse.headers.setdefault("X-Frame-Options", "DENY")
    if requete.path.startswith("/api/"):
        reponse.headers.setdefault("Cache-Control", "no-store")
    return reponse


def page_avec_nonce(html: str) -> web.Response:
    nonce = secrets.token_urlsafe(18)
    return web.Response(text=html.replace("<script>", f'<script nonce="{nonce}">'), content_type="text/html",
                        headers={"Content-Security-Policy": CSP.format(nonce=nonce), "Cache-Control": "no-store"})


def creer_app(arreter) -> web.Application:
    app = web.Application(middlewares=[securite], client_max_size=256 * 1024)
    console_pc.enregistrer_routes(app, None, page_avec_nonce)

    async def accueil(requete):
        raise web.HTTPFound("/pc")

    async def police(requete):
        nom = requete.match_info["nom"]
        if not all(c.isalnum() or c in "-_." for c in nom) or nom.startswith("."):
            raise web.HTTPNotFound()
        f = DOSSIER / "polices" / nom
        if not f.is_file():
            raise web.HTTPNotFound()
        return web.FileResponse(f, headers={"Cache-Control": "max-age=604800"})

    async def post_arreter(requete):
        asyncio.get_running_loop().call_later(0.3, arreter)
        return web.json_response({"ok": True, "message": "Monitoring PC s'arrête. Relance-le avec l'icône « Monitoring PC » du Bureau."})

    async def post_ouvrir(requete):
        """Ouvre un lien de la page dans le navigateur par défaut de Windows (sinon la fenêtre de l'application l'ouvrirait dans Edge)."""
        corps = await requete.json()
        url = corps.get("url") if isinstance(corps, dict) else None
        if not isinstance(url, str) or len(url) > 2000 or not re.fullmatch(r"(https://[A-Za-z0-9.-]+|http://127\.0\.0\.1:8090)(/[^\s\"'<>\\]*)?", url):
            return web.json_response({"erreur": "Lien refusé."}, status=400)
        await asyncio.to_thread(os.startfile, url)
        return web.json_response({"ok": True})

    async def get_application(requete):
        return web.json_response(maj_app.etat() or {})

    async def post_verifier(requete):
        await maj_app.verifier()
        return web.json_response(maj_app.etat() or {})

    async def post_maj(requete):
        if any(t.get("en_cours") for t in console_pc.TACHES.values()):
            return web.json_response({"erreur": "Une recherche ou une installation est en cours : attends qu'elle finisse."}, status=409)
        try:
            await maj_app.installer()
        except ValueError as err:
            return web.json_response({"erreur": str(err)}, status=409)
        return web.json_response({"ok": True})

    app.router.add_get("/api/pc/application", get_application)
    app.router.add_post("/api/pc/application/verifier", post_verifier)
    app.router.add_post("/api/pc/application/maj", post_maj)
    app.router.add_post("/api/pc/ouvrir", post_ouvrir)
    app.router.add_get("/", accueil)
    app.router.add_get("/polices/{nom}", police)
    app.router.add_post("/api/pc/arreter", post_arreter)
    return app


# ------------------------------------------------------------------ icône près de l'horloge
def image_icone():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2, 2, 62, 62), radius=14, fill=(139, 108, 255, 255))
    d.rounded_rectangle((13, 15, 51, 41), radius=4, outline="white", width=5)
    d.line((22, 50, 42, 50), fill="white", width=5)
    d.line((19, 33, 27, 33, 31, 23, 36, 37, 39, 30, 45, 30), fill=(62, 224, 138, 255), width=3)        # tracé de supervision
    return img


def lancer_icone(arreter):
    try:
        import pystray
    except ImportError:
        log.warning("pystray absent : pas d'icône près de l'horloge")
        return None
    icone = pystray.Icon("console_pc", image_icone(), "Monitoring PC — supervision du PC",
                         pystray.Menu(pystray.MenuItem("Ouvrir Monitoring PC", lambda *_: ouvrir_fenetre(), default=True),
                                      pystray.MenuItem("Arrêter Monitoring PC", lambda *_: arreter())))
    threading.Thread(target=icone.run, name="icone", daemon=True).start()

    def notifier(titre: str, message: str) -> None:
        if getattr(icone, "HAS_NOTIFICATION", False):
            icone.notify(message[:240], titre[:60])
    sup.NOTIFIER = notifier
    return icone


# ------------------------------------------------------------------ programme
async def principal(ouvrir: bool) -> None:
    fin = asyncio.Event()
    boucle = asyncio.get_running_loop()
    icone = None

    def arreter():
        boucle.call_soon_threadsafe(fin.set)

    console_pc.DANS_APP = True
    icone = lancer_icone(arreter)
    runner = web.AppRunner(creer_app(arreter), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", PORT).start()
    config.ecrire_atomique(sup.FICHIER_APP, json.dumps({"pid": os.getpid(), "port": PORT, "debut": time.strftime("%Y-%m-%d %H:%M")}))
    mesures = asyncio.create_task(console_pc.boucle_mesures(None))
    nouveautes = asyncio.create_task(maj_app.boucle())
    prechauffe = asyncio.gather(console_pc.inventaire(), sup.lire_journal(console_pc._ps), return_exceptions=True)   # ~20 s : prêts avant l'ouverture de la page
    log.info("Monitoring PC démarré sur %s", URL)
    if ouvrir:
        ouvrir_fenetre()
    try:
        await fin.wait()
    finally:
        log.info("Monitoring PC arrêté")
        mesures.cancel()
        nouveautes.cancel()
        prechauffe.cancel()
        await asyncio.wait([mesures], timeout=15)                  # ventilateurs rendus au BIOS avant de quitter
        try:
            sup.FICHIER_APP.unlink()
        except OSError:
            pass
        await runner.cleanup()
        if icone:
            icone.stop()


def main() -> None:
    ouvrir = "--ouvrir" in sys.argv
    journal = config.RACINE / "journaux" / "console_pc.log"
    journal.parent.mkdir(exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s",
                        handlers=[RotatingFileHandler(journal, maxBytes=1_000_000, backupCount=2, encoding="utf-8")])
    if deja_lancee():                   # un seul Monitoring PC : le raccourci du Bureau ouvre juste la fenêtre
        if port_pris_par_un_autre():
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, f"Un autre programme utilise déjà le port {PORT} : Monitoring PC ne peut pas démarrer.", "Monitoring PC", 0x10)
        elif ouvrir:
            ouvrir_fenetre()
        return
    asyncio.run(principal(ouvrir))


if __name__ == "__main__":
    main()
